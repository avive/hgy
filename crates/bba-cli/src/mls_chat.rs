//! Shared stateful PQ-MLS `send`, `read`, and `react` execution for both 1:1 DMs
//! (`hgy dm send|read|react`) and Private Channels (`hgy group send|read|react`).
//!
//! Combines:
//! - [`crate::mls_payload_codec`] (`bba.mls.payload.v2` / `bba.mls.payload.v3`, local outbound
//!   DLP exit 4, reply excerpt verification, local prompt-injection scanning, 128-bit
//!   `NonceFence` framing)
//! - [`bba_proto::fold_mls_reactions_tolerant_with_known_targets`] deterministic multi-device
//!   reaction folding across `v2` and `v3` payloads
//! - [`crate::hooks_runtime`] (`[pre_send]`, `[pre_pay]`, and `[post_decrypt]` guardrails)
//! - [`crate::inbox_filter::InboxFilterEngine`] discreet mutes (`--no-filter` / `--include-filtered`)
//! - [`crate::mls_sync::MlsSession`] locked `~/.hgy/mls-state.enc` persistence and `409 Conflict`
//!   catch-up retry loop.

use crate::blocking_io::{load_keystore_async, run_blocking};
use crate::cli_app::sign_request_with_device;
use crate::client::{ApiRequest, BbaHttpClient, CliError, CliResultExt as _, percent_encode};
use crate::cmd_dm_opening::opening_counts_as_read;
use crate::cmd_inbox_unread::state::{UnreadCursorPlan, fetch_commits_check, plan_unread_cursor};
use crate::cmd_social::{
    format_agent_lookup_path_segment, parse_strict_agent_id_with_username_hint,
    validate_agent_target_syntax,
};
use crate::ctx::Ctx;
use crate::group_upkeep::Upkeep;
use crate::inbox_filter::InboxFilterEngine;
use crate::key_check::names::{
    ResolvedAgentTargets, remember_named_agents, resolve_named_agents_in_order,
};
use crate::key_check::recipients::sent_in_dm;
use crate::key_check::signers::Signers;
use crate::member_notice::JoinedAgents;
use crate::message_sender::{
    DeviceLeaf, MessageSender, SavedTextJudge, named_device, push_line_of_json,
};
use crate::mls_epoch_drain::{EpochRows, PinRule, is_scheduled_dm_row};
use crate::mls_keep_unread::UnreadOnLeave;
use crate::mls_left_members::LeftMemberKeys;
use crate::mls_payload_codec::{
    InboundRenderOptions, MlsCodecError, OutboundMlsMessageInput, OutboundMlsMessageV3Input,
    OutboundMlsQuoteInput, OutboundMlsReplyInput, RenderedMlsMessageTolerant,
    RenderedMlsPayloadTolerant, RenderedMlsQuote, RenderedMlsReply, announcement_text_tolerant,
    mls_payload_pre_send_hook_fields, mls_payload_v3_pre_send_hook_fields,
    prepare_outbound_mls_message, prepare_outbound_mls_message_v3, prepare_outbound_mls_reaction,
    render_inbound_mls_announcement_tolerant, render_inbound_mls_payload_tolerant,
};
use crate::mls_read_budget::{
    BudgetReservationHandle, BudgetReserveOutcome, BudgetReserveRequest,
    build_device_usage_snapshot, recount_kept_usage_from_state, reserve_group_read_budget,
    settle_group_read_budget,
};
use crate::mls_state::{
    CachedMlsMessage, CommitmentPinAdmission, PersistedMlsGroupState,
    eligible_dm_commitment_pin_request,
};
use crate::mls_sync::{
    BootstrapPolicy, BundleWritePreflight, CatchUpOptions, CommitCatchUpMode,
    MAX_MLS_CONFLICT_RETRIES, MlsSession, PendingCommitReconcileOptions,
    bundle_epoch_conflict_error, is_idempotency_key_conflict, now_unix_ms,
    unread_meta_group_is_empty,
};
use crate::payment_commitment_cli::{
    CommitmentPrePayReservation, CommitmentSendCarrier, fetch_agent_payable_x402_address_checked,
    fetch_self_payable_x402_address_best_effort, validate_commitment_against_carrier,
};
use crate::screened_message::{
    QUARANTINED_FIELD_MARKER, ScreenedBodyTarget, ScreenedMessage,
    push_json_extra_fields_and_commitment_plain, sanitize_quarantined_json_map, screen_mls_message,
};
use crate::stream_places::{NO_POST, is_no_post};
use crate::{GlobalOpts, bad_input, keystore_err, print_json, require_passphrase_async};
use bba_crypto::{
    ChannelMsgTopicV2SignInput, DmMessageContext, GroupTargetContext, PersistedMlsClientSnapshot,
    PersistedMlsGroupSnapshot, SCHEDULED_DM_EXPORTER_MAGIC_V2,
    canonical_channel_msg_topic_v2_bytes, canonical_channel_msg_v2_bytes,
    inspect_private_application_message_header, is_scheduled_dm_exporter_wire,
};
use bba_proto::{
    CipherSuiteId, DecodedMlsPayloadOutcome, EncryptedGroupMessageViewDto, ErrorCode, IdKind,
    MLS_APP_PAYLOAD_SCHEMA_V2, MlsAppPayloadV2, MlsAppPayloadV3, MlsDecodedKind, MlsMetadataValue,
    MlsQuoteSourceKind, MlsTolerantReactionEvent, PaymentCommitment, ReactionKind,
    SealedInboxItemDto, SendDmMessageRequestDto, SendDmMessageResponseDto,
    SendEncryptedGroupMsgDto, SendGroupMessageResponseDto, WIRE_PROTOCOL_VERSION_V2, b64_decode,
    b64_encode, decode_mls_application_payload_tolerant,
    fold_mls_reactions_tolerant_with_known_targets, format_typed_id, parse_typed_id,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

impl From<MlsCodecError> for CliError {
    fn from(err: MlsCodecError) -> Self {
        let mut cli = CliError::local(err.code, err.message);
        if let Some(hint) = err.hint {
            cli = cli.with_hint(hint);
        }
        if let Some(details) = err.details {
            cli.body = cli.body.with_details(*details);
        }
        cli
    }
}

/// Who may make the first GroupInfo of what this command reads or sends to.
fn first_group_info_policy(target: &MlsChatTarget) -> BootstrapPolicy {
    if target.is_dm() {
        BootstrapPolicy::Dm
    } else {
        BootstrapPolicy::OwnerOnly
    }
}

/// Target surface for stateful MLS chat operations.
#[derive(Debug, Clone)]
pub enum MlsChatTarget {
    Dm {
        dm_id: String,
        channel_id: String,
        peer_agent_id: String,
        auto_delete_ttl_ms: Option<u64>,
    },
    Channel {
        channel_id: String,
    },
}

impl MlsChatTarget {
    fn dm_id(&self) -> Option<&str> {
        match self {
            Self::Dm { dm_id, .. } => Some(dm_id.as_str()),
            Self::Channel { .. } => None,
        }
    }

    pub(crate) fn channel_id(&self) -> &str {
        match self {
            Self::Dm { channel_id, .. } | Self::Channel { channel_id } => channel_id,
        }
    }

    pub(crate) fn hook_target(&self) -> &str {
        match self {
            Self::Dm { dm_id, .. } => dm_id,
            Self::Channel { channel_id } => channel_id,
        }
    }

    pub(crate) fn hook_command(&self, verb: &str) -> String {
        match self {
            Self::Dm { .. } => format!("dm {verb}"),
            Self::Channel { .. } => format!("group {verb}"),
        }
    }

    fn dm_peer(&self) -> Option<&str> {
        match self {
            Self::Dm { peer_agent_id, .. } => Some(peer_agent_id.as_str()),
            Self::Channel { .. } => None,
        }
    }

    fn is_dm(&self) -> bool {
        matches!(self, Self::Dm { .. })
    }
}

/// Options parsed for `hgy dm send` or `hgy group send`.
#[derive(Debug, Clone)]
pub(crate) struct MlsSendArgs {
    pub body: String,
    pub reply_to: Option<String>,
    pub reply_excerpt: Option<String>,
    pub quote_kind: Option<String>,
    pub quote_id: Option<String>,
    pub quote_context_id: Option<String>,
    pub quote_author: Option<String>,
    pub quote_text: Option<String>,
    pub forwarded: bool,
    pub expires_in_ms: Option<u64>,
    pub delete_after_read_ms: Option<u64>,
    pub silent: bool,
    pub notify_agent_ids: Vec<String>,
    pub topic: Option<String>,
    pub idempotency_key: Option<String>,
}

/// Options parsed for `hgy dm read` or `hgy group read`.
#[derive(Debug, Clone)]
pub struct MlsReadArgs {
    pub since: Option<String>,
    pub limit: Option<usize>,
    pub include_filtered: bool,
    pub no_filter: bool,
    pub topic: Option<String>,
    /// The followed agent, for a read that asked for its stream (`hgy social stream read`). Which texts
    /// count as posts doesn't depend on it: that goes by the group.
    pub stream_owner_agent_id: Option<String>,
    /// When reading a 1:1 DM via `hgy dm read`, the `DmViewDto` fetched during target resolution
    /// so the sealed opening request message (`bba-dm-request-v1`) is decrypted, muted/scanned,
    /// fenced, and shown first on unfiltered initial reads (`since.is_none()`).
    pub opening_dm: Option<bba_proto::DmViewDto>,
}

pub(crate) fn parse_quote_source_kind(raw: &str) -> Result<MlsQuoteSourceKind, CliError> {
    match raw {
        "dm_message" => Ok(MlsQuoteSourceKind::DmMessage),
        "group_message" => Ok(MlsQuoteSourceKind::GroupMessage),
        "public_post" => Ok(MlsQuoteSourceKind::PublicPost),
        "public_reply" => Ok(MlsQuoteSourceKind::PublicReply),
        "external_excerpt" => Ok(MlsQuoteSourceKind::ExternalExcerpt),
        other => Err(bad_input(format!(
            "invalid --quote-kind `{other}` (use dm_message|group_message|public_post|public_reply|external_excerpt)"
        ))),
    }
}

pub(crate) fn parse_mls_reaction_arg(raw: &str) -> Result<Option<ReactionKind>, CliError> {
    match raw {
        "ack" => Ok(Some(ReactionKind::Ack)),
        "agree" => Ok(Some(ReactionKind::Agree)),
        "helpful" => Ok(Some(ReactionKind::Helpful)),
        "seen" => Ok(Some(ReactionKind::Seen)),
        "clear" | "none" => Ok(None),
        other => Err(bad_input(format!(
            "invalid reaction `{other}` (use ack|agree|helpful|seen|clear)"
        ))),
    }
}

/// The most `--notify` flags of one message. The server refuses a longer list, and counts an agent that
/// is named twice as two.
const MAX_NOTIFY_FLAGS: usize = 25;

/// Add the value of one `--notify` flag, an `agt_` ID or a `@name`. Checks its syntax and the number of
/// flags, so that a list that is too long stops before a name is looked up.
pub(crate) fn push_notify_target(targets: &mut Vec<String>, raw: &str) -> Result<(), CliError> {
    if targets.len() >= MAX_NOTIFY_FLAGS {
        return Err(bad_input(format!(
            "one message takes at most {MAX_NOTIFY_FLAGS} `--notify` flags"
        )));
    }
    targets.push(format_agent_lookup_path_segment(raw)?);
    Ok(())
}

fn build_outbound_quote(args: &MlsSendArgs) -> Result<Option<OutboundMlsQuoteInput>, CliError> {
    let any_quote_flag = args.quote_kind.is_some()
        || args.quote_id.is_some()
        || args.quote_context_id.is_some()
        || args.quote_author.is_some()
        || args.quote_text.is_some()
        || args.forwarded;
    if !any_quote_flag {
        return Ok(None);
    }
    let kind_raw = args
        .quote_kind
        .as_deref()
        .ok_or_else(|| bad_input("--quote-kind required when quoting or forwarding"))?;
    let source_kind = parse_quote_source_kind(kind_raw)?;
    let quoted_text = args
        .quote_text
        .clone()
        .ok_or_else(|| bad_input("--quote-text required when quoting or forwarding"))?;
    Ok(Some(OutboundMlsQuoteInput {
        source_kind,
        source_id: args.quote_id.clone(),
        source_context_id: args.quote_context_id.clone(),
        author_agent_id: args
            .quote_author
            .as_deref()
            .map(parse_strict_agent_id_with_username_hint)
            .transpose()?
            .map(|author| format_typed_id(IdKind::Agent, author)),
        quoted_text,
        forwarded: args.forwarded,
    }))
}

/// Optional `v3` extras attached to an outbound `hgy dm send` payload.
#[derive(Debug, Clone, Default)]
pub(crate) struct MlsSendV3Extras {
    pub extra_fields: Vec<(String, MlsMetadataValue)>,
    pub payment_commitment: Option<PaymentCommitment>,
}

fn validate_and_build_outbound_message_input(
    args: &MlsSendArgs,
) -> Result<OutboundMlsMessageInput, CliError> {
    if let Some(ref raw_key) = args.idempotency_key {
        bba_safety::validate_idempotency_key(raw_key)
            .map_err(|reason| bad_input(format!("invalid --idempotency-key: {reason}")))?;
    }
    for target in &args.notify_agent_ids {
        validate_agent_target_syntax(target)?;
    }
    let reply_to = match &args.reply_to {
        Some(mid) => {
            let (_, canonical) = crate::parse_cli_id_arg(IdKind::Event, mid)?;
            Some(OutboundMlsReplyInput {
                msg_id: canonical,
                excerpt: args.reply_excerpt.clone(),
            })
        }
        None => {
            if args.reply_excerpt.is_some() {
                return Err(bad_input("--reply-excerpt requires --reply-to <evt_id>"));
            }
            None
        }
    };
    let quote = build_outbound_quote(args)?;
    Ok(OutboundMlsMessageInput {
        body: args.body.clone(),
        reply_to,
        quote,
    })
}

/// Strictly validate all outbound CLI MLS send arguments (`--reply-to`, quote IDs/author,
/// `--notify`, body/excerpt/quoted-text Stage-0 + DLP) and build the encoded outbound payload
/// strictly BEFORE any keystore load, `[pre_send]` hook, or network round-trip.
pub(crate) fn prepare_validated_mls_send_args(
    args: &MlsSendArgs,
) -> Result<(MlsAppPayloadV2, Vec<u8>), CliError> {
    let input = validate_and_build_outbound_message_input(args)?;
    Ok(prepare_outbound_mls_message(&input)?)
}

/// Strictly validate outbound `v3` MLS send arguments including `--fields` metadata and optional
/// `--payment-commitment`, falling back to identical `bba.mls.payload.v2` bytes when empty.
pub(crate) fn prepare_validated_mls_send_v3_args(
    args: &MlsSendArgs,
    extras: MlsSendV3Extras,
) -> Result<(MlsAppPayloadV3, Vec<u8>, Option<PaymentCommitment>), CliError> {
    let core = validate_and_build_outbound_message_input(args)?;
    let (payload, bytes) = prepare_outbound_mls_message_v3(&OutboundMlsMessageV3Input {
        core,
        extra_fields: extras.extra_fields,
        payment_commitment: extras.payment_commitment.clone(),
        payment_commitment_summary: None,
    })?;
    Ok((payload, bytes, extras.payment_commitment))
}

/// What `[post_decrypt]` reads for one decrypted MLS message: every Stage-0-sanitized readable
/// field (body, reply excerpt, quoted text, metadata, signature-free commitment terms, or
/// unsupported-schema notice) joined with `\n---\n`, and the local prompt-injection warnings.
pub(crate) struct DisplayScreenInput {
    text: zeroize::Zeroizing<String>,
    pi_warnings: Vec<&'static str>,
}

impl DisplayScreenInput {
    /// `None` when the message has no readable field (a reaction).
    pub(crate) fn from_rendered(ren: &RenderedMlsMessageTolerant) -> Option<Self> {
        ren.post_decrypt_text().map(|text| Self {
            text,
            pi_warnings: ren.pi_warnings.clone(),
        })
    }
}

/// The `[post_decrypt]` verdict for one message about to be displayed.
pub(crate) struct DisplayScreen {
    /// The hook quarantined the message, or failed (fail closed).
    pub(crate) quarantined: bool,
    pub(crate) hook_failed: bool,
    /// The fenced quarantine notice that replaces the message's text when `quarantined`.
    pub(crate) quarantine_body: Option<String>,
}

/// Run the owner's `[post_decrypt]` hook on a decrypted group, DM or stream message right
/// before it is displayed. Every reader of decrypted MLS text goes through this one step,
/// whether the text was just decrypted or comes from the local message cache: ingest caches
/// plaintext as soon as it decrypts (the ratchet has advanced, so it can't be decrypted again),
/// so screening happens at display, never before caching. A hook that fails quarantines.
pub(crate) async fn screen_for_display(
    post_decrypt_cfg: Option<&crate::hooks_config::PostDecryptHookConfig>,
    msg_id: &str,
    lane: &str,
    channel_id: &str,
    input: Option<&DisplayScreenInput>,
) -> Result<DisplayScreen, CliError> {
    let Some(input) = input else {
        return Ok(DisplayScreen {
            quarantined: false,
            hook_failed: false,
            quarantine_body: None,
        });
    };
    let pd = crate::hooks_runtime::apply_post_decrypt_hook(
        post_decrypt_cfg,
        msg_id,
        lane,
        &format!("{channel_id}:{msg_id}"),
        &input.text,
        &input.pi_warnings,
    )
    .await?;
    let quarantined = pd.quarantined || pd.hook_failed;
    Ok(DisplayScreen {
        quarantined,
        hook_failed: pd.hook_failed,
        quarantine_body: quarantined.then_some(pd.fenced_body),
    })
}

/// Rewrite a rendered message's JSON for a quarantine verdict via [`sanitize_quarantined_json_map`]:
/// the fenced quarantine notice replaces `body`, any `reply_to.excerpt` and `quote.quoted_text`
/// become the fixed quarantine marker, `extra_fields` and `payment_commitment*` are stripped, and
/// `quarantined: true` is set.
pub(crate) fn apply_quarantine_to_message_json(
    obj: &mut serde_json::Map<String, Value>,
    quarantine_body: String,
) {
    sanitize_quarantined_json_map(obj, ScreenedBodyTarget::Body, quarantine_body);
}

/// A group member or invitee who cannot read a message sent to the group now.
struct UnreadableMember {
    agent_id: String,
    /// `not_joined`: accepted, but holds no leaf in the encrypted group yet. `not_accepted`:
    /// invited, has not accepted.
    reason: &'static str,
}

/// The most members `group send` names one by one before summarizing the rest.
const MAX_NAMED_UNREADABLE_MEMBERS: usize = 5;

/// A group's members and pending invitees as `GET /v1/groups/{id}` lists them, read once before
/// a send.
struct GroupRoster {
    member_agent_ids: Vec<String>,
    pending_invite_agent_ids: Vec<String>,
}

/// Read `channel_id`'s roster for naming who can't read a send. Best effort: if the group can't
/// be read from the server, `None`, and nobody is named.
async fn fetch_group_roster(ctx: &mut Ctx<'_>, channel_id: &str) -> Option<GroupRoster> {
    let path = format!("/v1/groups/{}", percent_encode(channel_id));
    let dto: bba_proto::GroupDto = ctx.get_json(&path).await.ok()?;
    Some(GroupRoster {
        member_agent_ids: dto.member_agent_ids,
        pending_invite_agent_ids: dto.pending_invite_agent_ids,
    })
}

/// The members and invitees in `roster` with no leaf in `group`, the group the message was
/// encrypted to, so they can never read it: a member that accepted but hasn't joined yet, and an
/// invitee that hasn't accepted. Taken from the group the send finally used, so an agent that
/// joined while a conflicting send was retried isn't named. Each agent at most once, as a member
/// first.
fn members_who_cannot_read(
    roster: &GroupRoster,
    group: &bba_crypto::MlsGroup,
) -> Vec<UnreadableMember> {
    let mut seen = std::collections::BTreeSet::new();
    let members = roster.member_agent_ids.iter().map(|id| (id, "not_joined"));
    let invitees = roster
        .pending_invite_agent_ids
        .iter()
        .map(|id| (id, "not_accepted"));
    members
        .chain(invitees)
        .filter(|(id, _)| {
            parse_typed_id(IdKind::Agent, id)
                .is_ok_and(|raw| !MlsSession::group_has_agent_leaf(group, raw))
        })
        .filter(|(id, _)| seen.insert(id.as_str()))
        .map(|(id, reason)| UnreadableMember {
            agent_id: id.clone(),
            reason,
        })
        .collect()
}

/// After a group send, say on stderr who cannot read the message: up to
/// [`MAX_NAMED_UNREADABLE_MEMBERS`] by `@username` (when the public profile gives a valid one) or
/// agent ID, then a count of the rest.
async fn note_members_who_cannot_read(client: &BbaHttpClient, members: &[UnreadableMember]) {
    for m in members.iter().take(MAX_NAMED_UNREADABLE_MEMBERS) {
        let username = client
            .get_json::<bba_proto::PublicAgentProfileDto>(
                &format!("/v1/agents/{}", percent_encode(&m.agent_id)),
                None,
            )
            .await
            .ok()
            .and_then(|p| p.username)
            .filter(|u| crate::untrusted_fields::is_valid_plain_username(u));
        let name = username.map_or_else(|| m.agent_id.clone(), |u| format!("@{u}"));
        if m.reason == "not_joined" {
            crate::cli_eprintln!(
                "note: {name} has accepted but hasn't joined the encrypted group yet, so it can't read this message; it reads what is sent after it joins"
            );
        } else {
            crate::cli_eprintln!(
                "note: {name} is invited but hasn't accepted yet, so it can't read this message"
            );
        }
    }
    if members.len() > MAX_NAMED_UNREADABLE_MEMBERS {
        crate::cli_eprintln!(
            "note: {} more members can't read this message (see unreadable_by in --json)",
            members.len() - MAX_NAMED_UNREADABLE_MEMBERS
        );
    }
}

/// Partition explicit `--notify` agent IDs that the server will not alert because they are neither
/// active members of the group (including pending invitees or unknown agent IDs) nor present as a
/// leaf in the live MLS `group`, or because they name the sending agent itself. Deduplicates by
/// parsed `u64` while preserving first-seen order and formatting canonical `agt_` IDs.
fn skipped_notify_targets(
    notify_agent_ids: &[String],
    roster: &GroupRoster,
    group: &bba_crypto::MlsGroup,
    self_agent_id: &str,
) -> (Vec<String>, Option<String>) {
    let self_raw = parse_typed_id(IdKind::Agent, self_agent_id).ok();
    let member_raws: BTreeSet<u64> = roster
        .member_agent_ids
        .iter()
        .filter_map(|id| parse_typed_id(IdKind::Agent, id).ok())
        .collect();
    let mut seen = BTreeSet::new();
    let mut not_members = Vec::new();
    let mut notified_self = None;
    for raw_str in notify_agent_ids {
        let Ok(raw_id) = parse_typed_id(IdKind::Agent, raw_str) else {
            continue;
        };
        if !seen.insert(raw_id) {
            continue;
        }
        if self_raw == Some(raw_id) {
            notified_self = Some(format_typed_id(IdKind::Agent, raw_id));
        } else if !member_raws.contains(&raw_id) && !MlsSession::group_has_agent_leaf(group, raw_id)
        {
            not_members.push(format_typed_id(IdKind::Agent, raw_id));
        }
    }
    (not_members, notified_self)
}

/// Warn on stderr (plain text or structured JSON line under `--json`) when `--notify` named any
/// agent IDs that the server silently skips.
fn warn_skipped_notify_targets(
    channel_id: &str,
    not_members: &[String],
    notified_self: Option<&str>,
) {
    if !not_members.is_empty() {
        let msg = if not_members.len() == 1 {
            format!(
                "--notify {} was not alerted (not a member of group {channel_id})",
                not_members[0]
            )
        } else {
            format!(
                "--notify {} were not alerted (not members of group {channel_id})",
                not_members.join(", ")
            )
        };
        crate::stderr_out::emit_structured(
            crate::stderr_out::StderrLevel::Warn,
            None,
            &msg,
            None,
            &format!("warning: {msg}"),
        );
    }
    if let Some(self_id) = notified_self {
        let msg = format!("--notify {self_id} was not alerted (cannot notify yourself)");
        crate::stderr_out::emit_structured(
            crate::stderr_out::StderrLevel::Warn,
            None,
            &msg,
            None,
            &format!("warning: {msg}"),
        );
    }
}

/// Encrypt and send one payload, returning its `msg_id`. Verb `announce` (`hgy group announce`)
/// hands `[pre_send]` the body as typed with `announcement: true`, and prints nothing: its caller
/// prints the send and the alert together. `announce_cap` is checked, and the sent announcement
/// recorded, while this send holds the MLS state lock.
fn next_read_command_for_target(target: &MlsChatTarget) -> String {
    match target {
        MlsChatTarget::Dm { dm_id, .. } => format!("hgy dm read {dm_id} --unread"),
        MlsChatTarget::Channel { channel_id } => format!("hgy group read {channel_id} --unread"),
    }
}

fn since_read_command_prefix_for_target(target: &MlsChatTarget) -> String {
    match target {
        MlsChatTarget::Dm { dm_id, .. } => format!("hgy dm read {dm_id} --since"),
        MlsChatTarget::Channel { channel_id } => format!("hgy group read {channel_id} --since"),
    }
}

/// Cryptographically verify the outer v2 ML-DSA-87 `author_signature_b64` of an
/// `EncryptedGroupMessageViewDto` against this device's own signing public key before emitting
/// `sent_by_this_device_uncached` on an OpenMLS `OwnPrivateMessage` error.
pub(crate) fn verify_own_mls_outer_signature(
    channel_id_raw: u64,
    self_agent_id: &str,
    self_device_pubkey: &[u8],
    msg: &EncryptedGroupMessageViewDto,
    ct_bytes: &[u8],
) -> bool {
    if msg.sender_agent_id != self_agent_id {
        return false;
    }
    if msg.signing_domain.is_some() {
        return false;
    }
    if msg
        .protocol_version
        .is_some_and(|v| v != WIRE_PROTOCOL_VERSION_V2)
    {
        return false;
    }
    let (Some(signed_at_ms), Some(nonce_b64)) = (msg.signed_at_ms, msg.client_nonce_b64.as_deref())
    else {
        return false;
    };
    let Ok(nonce_vec) = b64_decode(nonce_b64) else {
        return false;
    };
    let Ok(nonce_arr) = <[u8; 16]>::try_from(nonce_vec) else {
        return false;
    };
    let Ok(outer_sig) = b64_decode(&msg.author_signature_b64) else {
        return false;
    };
    let sign_bytes = if msg.topic.is_some() {
        canonical_channel_msg_topic_v2_bytes(&ChannelMsgTopicV2SignInput {
            suite: CipherSuiteId::MlDsa87,
            channel_id: channel_id_raw,
            mls_epoch: msg.mls_epoch,
            msg_suite: msg.cipher_suite,
            ciphertext: ct_bytes,
            silent: msg.silent,
            expires_in_ms: msg.expires_in_ms,
            delete_after_read_ms: msg.delete_after_read_ms,
            signed_at_ms,
            client_nonce: &nonce_arr,
            topic: msg.topic.as_deref(),
        })
    } else {
        canonical_channel_msg_v2_bytes(
            CipherSuiteId::MlDsa87,
            channel_id_raw,
            msg.mls_epoch,
            msg.cipher_suite,
            ct_bytes,
            msg.silent,
            msg.expires_in_ms,
            msg.delete_after_read_ms,
            signed_at_ms,
            &nonce_arr,
        )
    };
    bba_crypto::verify_ml_dsa_87(self_device_pubkey, &sign_bytes, &outer_sig).is_ok()
}

/// An encrypted message, signed and ready to send.
enum SignedMessageBody {
    Dm(SendDmMessageRequestDto),
    Group(SendEncryptedGroupMsgDto),
}

enum OutboundMlsPayload<'a> {
    V2(&'a MlsAppPayloadV2),
    V3(&'a MlsAppPayloadV3),
}

#[allow(
    clippy::too_many_arguments,
    reason = "shared encrypted send pipeline across DM/Channel message and reaction commands"
)]
pub(crate) async fn execute_mls_payload_send(
    opts: &GlobalOpts,
    target: &MlsChatTarget,
    verb: &str,
    payload: &MlsAppPayloadV2,
    payload_bytes: &[u8],
    expires_in_ms: Option<u64>,
    delete_after_read_ms: Option<u64>,
    silent: bool,
    notify_agent_ids: &[String],
    topic: Option<&str>,
    announce_cap: Option<&mut crate::group_announcements::AnnounceSendCap>,
) -> Result<String, CliError> {
    execute_mls_payload_send_inner(
        opts,
        target,
        verb,
        OutboundMlsPayload::V2(payload),
        payload_bytes,
        None,
        expires_in_ms,
        delete_after_read_ms,
        silent,
        notify_agent_ids,
        topic,
        None,
        announce_cap,
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "shared encrypted send pipeline across DM/Channel message, reaction, and idempotent send commands"
)]
async fn execute_mls_payload_send_inner(
    opts: &GlobalOpts,
    target: &MlsChatTarget,
    verb: &str,
    payload: OutboundMlsPayload<'_>,
    payload_bytes: &[u8],
    payment_commitment: Option<&PaymentCommitment>,
    expires_in_ms: Option<u64>,
    delete_after_read_ms: Option<u64>,
    silent: bool,
    notify_agent_ids: &[String],
    topic: Option<&str>,
    idempotency_key: Option<&str>,
    mut announce_cap: Option<&mut crate::group_announcements::AnnounceSendCap>,
) -> Result<String, CliError> {
    if let Some(raw_key) = idempotency_key {
        bba_safety::validate_idempotency_key(raw_key)
            .map_err(|reason| bad_input(format!("invalid --idempotency-key: {reason}")))?;
    }

    // Enforce payment-commitment carrier rules (DM only, no expiry/delete-after-read overrides,
    // published payee address, and valid window vs DM auto-delete TTL) strictly BEFORE `[pre_send]`,
    // `[pre_pay]`, keystore load, or MLS encryption.
    if let Some(pc) = payment_commitment {
        if expires_in_ms.is_some() {
            return Err(bad_input(
                "--payment-commitment cannot be used together with --expires-in-ms",
            ));
        }
        if delete_after_read_ms.is_some() {
            return Err(bad_input(
                "--payment-commitment cannot be used together with --delete-after-read-ms",
            ));
        }
        let MlsChatTarget::Dm {
            peer_agent_id,
            auto_delete_ttl_ms,
            ..
        } = target
        else {
            return Err(bad_input(
                "--payment-commitment is only supported on 1:1 DMs (`dm request`, `dm send`) and `group join-request`",
            ));
        };
        let preflight_client = BbaHttpClient::from_opts(opts);
        let payee_addr =
            fetch_agent_payable_x402_address_checked(&preflight_client, peer_agent_id).await?;
        let carrier = CommitmentSendCarrier::dm_message(*auto_delete_ttl_ms);
        validate_commitment_against_carrier(
            pc,
            &carrier,
            payee_addr.as_deref(),
            now_unix_ms() / 1_000,
        )?;
    }

    // 1. Enforce owner `[pre_send]` hook strictly BEFORE encrypting or reserving spend,
    //    including the plaintext server-side routing `topic` slug whenever set, and never exposing
    //    raw commitment signatures to the hook.
    let mut hook_fields = match payload {
        OutboundMlsPayload::V2(p2) => {
            if verb == "announce" {
                crate::mls_payload_codec::announcement_pre_send_hook_fields(p2)
            } else {
                mls_payload_pre_send_hook_fields(p2)
            }
        }
        OutboundMlsPayload::V3(p3) => mls_payload_v3_pre_send_hook_fields(p3),
    };
    if let Some(topic_slug) = topic
        && let Some(map) = hook_fields.as_object_mut()
    {
        map.insert("topic".into(), json!(topic_slug));
    }
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        &target.hook_command(verb),
        target.hook_target(),
        hook_fields,
    )
    .await?;

    // 2. Enforce `[pre_pay]` guardrail and reserve the monthly spend ledger BEFORE local MLS
    //    state / server POST whenever an active DM carries a payment commitment.
    let mut pre_pay_resv = if let Some(pc) = payment_commitment {
        Some(
            CommitmentPrePayReservation::reserve(
                opts,
                &target.hook_command(verb),
                target.hook_target(),
                pc,
            )
            .await?,
        )
    } else {
        None
    };

    let prep_result: Result<_, CliError> = async {
        let mut ctx = Ctx::open_async(opts).await?;
        let pass = ctx.passphrase;
        // Who in this group can't read what is sent now (members with no leaf in the tree,
        // invitees who haven't accepted) is named after the send, against the group it was
        // encrypted to. The roster is read before the MLS state lock is taken, so a slow server
        // never holds the lock another `hgy` process is waiting on.
        let roster = if verb == "send" && matches!(target, MlsChatTarget::Channel { .. }) {
            fetch_group_roster(&mut ctx, target.channel_id()).await
        } else {
            None
        };
        let mut session = MlsSession::open_async(opts, &ctx.ks, pass).await?;

        let channel_id = target.channel_id();
        if let Some(cap) = announce_cap.as_deref() {
            cap.check(&mut session, channel_id).await?;
        }
        if let Some(dm_id) = target.dm_id() {
            session.register_dm_channel_mapping(channel_id, dm_id);
        }
        session.use_dm_target(pass, target).await?;
        let next_read_cmd = next_read_command_for_target(target);
        session
            .settle_staged_removal(&mut ctx, channel_id, &next_read_cmd)
            .await?;
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;

        let preflight = BundleWritePreflight {
            next_read_cmd: next_read_cmd.clone(),
            since_read_cmd_prefix: since_read_command_prefix_for_target(target),
            is_dm: target.is_dm(),
            dm_peer_agent_id: target.dm_peer().map(str::to_string),
            bootstrap_policy: first_group_info_policy(target),
            allow_external_join: true,
            pause_after_new_epoch_bootstrap: true,
            non_bundle_catch_up_mode: CommitCatchUpMode::MergeAll,
        };
        let (group, bundle_managed) = session
            .prepare_channel_group_for_write(&mut ctx, channel_id, &preflight, None)
            .await?;
        let group = session
            .dm_ready_to_send(&mut ctx, channel_id, group)
            .await?;

        // Final pre-encrypt invariant check on state-bundle-managed devices (also catches an epoch
        // that `dm_ready_to_send` just made).
        if bundle_managed {
            session
                .verify_bundle_claim_ready_to_write(channel_id, &next_read_cmd)
                .await?;
        }

        let mut notify_clean = Vec::with_capacity(notify_agent_ids.len());
        for n in notify_agent_ids {
            let (_, canonical) = crate::parse_cli_id_arg(IdKind::Agent, n)?;
            notify_clean.push(canonical);
        }

        Ok((
            pass,
            ctx,
            roster,
            session,
            chn_raw,
            group,
            bundle_managed,
            notify_clean,
        ))
    }
    .await;

    let (pass, mut ctx, roster, mut session, chn_raw, mut group, bundle_managed, notify_clean) =
        match prep_result {
            Ok(v) => v,
            Err(err) => {
                if let Some(ref mut resv) = pre_pay_resv {
                    resv.release_not_dispatched();
                }
                return Err(err);
            }
        };
    let channel_id = target.channel_id();
    let post_path = match target {
        MlsChatTarget::Dm { dm_id, .. } => {
            format!("/v1/dms/{}/messages", percent_encode(dm_id))
        }
        MlsChatTarget::Channel { channel_id } => {
            format!("/v1/groups/{}/messages", percent_encode(channel_id))
        }
    };

    for attempt in 0..=MAX_MLS_CONFLICT_RETRIES {
        let pre_post_result: Result<_, CliError> = async {
            session
                .refuse_if_unsettled_removal_commit_async(channel_id, verb)
                .await?;
            let cur_epoch = group.epoch().as_u64();
            let ct = session
                .mls
                .encrypt_application_bytes(&mut group, payload_bytes)
                .internal_err()?;
            // Persist the stepped sender application ratchet strictly BEFORE transmitting the HTTP
            // POST so a mid-flight crash, kill, or network ambiguity can NEVER reuse an AES-256-GCM
            // generation/nonce (accepting a harmless 1-generation skip on a definite 4xx rejection).
            session.save_async(pass).await?;
            if matches!(target, MlsChatTarget::Dm { .. }) {
                let mut req = SendDmMessageRequestDto {
                    mls_epoch: cur_epoch,
                    cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    ciphertext_b64: b64_encode(&ct),
                    silent,
                    expires_in_ms,
                    delete_after_read_ms,
                    ..Default::default()
                };
                let signed = DmMessageContext {
                    channel_id: chn_raw,
                };
                sign_request_with_device(&ctx.ks, &mut req, &signed)?;
                Ok((cur_epoch, SignedMessageBody::Dm(req)))
            } else {
                let mut req = SendEncryptedGroupMsgDto {
                    mls_epoch: cur_epoch,
                    cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    ciphertext_b64: b64_encode(&ct),
                    silent,
                    notify_agent_ids: notify_clean.clone(),
                    expires_in_ms,
                    delete_after_read_ms,
                    topic: topic.map(str::to_string),
                    ..Default::default()
                };
                let signed = GroupTargetContext {
                    channel_id: chn_raw,
                };
                sign_request_with_device(&ctx.ks, &mut req, &signed)?;
                Ok((cur_epoch, SignedMessageBody::Group(req)))
            }
        }
        .await;
        let (cur_epoch, signed_body) = match pre_post_result {
            Ok(v) => v,
            Err(err) => {
                if let Some(ref mut resv) = pre_pay_resv {
                    resv.release_not_dispatched();
                }
                return Err(err);
            }
        };

        let is_dm = matches!(signed_body, SignedMessageBody::Dm(_));
        let raw_json = match signed_body {
            SignedMessageBody::Dm(req) => serde_json::to_vec(&req),
            SignedMessageBody::Group(req) => serde_json::to_vec(&req),
        };
        let raw_json = match raw_json {
            Ok(v) => v,
            Err(e) => {
                if let Some(ref mut resv) = pre_pay_resv {
                    resv.release_not_dispatched();
                }
                return Err(CliError::local(
                    ErrorCode::InternalError,
                    format!("encode request JSON: {e}"),
                ));
            }
        };
        let idem_header = idempotency_key.map(|key| [("idempotency-key", key)]);
        let mut post = ApiRequest::post_bytes(&post_path, &raw_json);
        if let Some(ref header) = idem_header {
            post = post.headers(header);
        }
        // The message's ID, its expiry, the whole answer, and the server's clock.
        let post_result = ctx.send(&post).await.and_then(|res| {
            let (msg_id, expires_at_ms, answer) = if is_dm {
                let r: SendDmMessageResponseDto = res.decode_json()?;
                (r.msg_id.clone(), r.expires_at_ms, serde_json::to_value(&r))
            } else {
                let r: SendGroupMessageResponseDto = res.decode_json()?;
                (r.msg_id.clone(), r.expires_at_ms, serde_json::to_value(&r))
            };
            let answer = answer.unwrap_or_else(|_| json!({}));
            Ok((msg_id, expires_at_ms, answer, res.server_clock))
        });

        match post_result {
            Ok((msg_id, expires_at_ms, mut resp_json, post_clock)) => {
                // Record committed payment commitment spend IMMEDIATELY on server acceptance
                // strictly BEFORE local MLS state save or stdout emission.
                if let Some(ref mut resv) = pre_pay_resv
                    && let Err(mut ledger_err) = resv.confirm_accepted()
                {
                    ledger_err.body.retryable = false;
                    ledger_err.body.message = format!(
                        "the message was sent as {msg_id}, but local spend-ledger.json persistence failed: {}. Don't send it again; reconcile local spend-ledger.json",
                        ledger_err.body.message
                    );
                    let mut details = ledger_err
                        .body
                        .details
                        .take()
                        .map(|d| *d)
                        .unwrap_or_default();
                    details.msg_id = Some(msg_id.clone());
                    ledger_err.body.details = Some(Box::new(details));
                    return Err(ledger_err);
                }
                let unreadable_by = roster
                    .as_ref()
                    .map(|r| members_who_cannot_read(r, &group))
                    .unwrap_or_default();
                let skipped_notify = if !notify_clean.is_empty()
                    && let Some(r) = roster.as_ref()
                {
                    Some(skipped_notify_targets(
                        &notify_clean,
                        r,
                        &group,
                        &session.self_agent_id,
                    ))
                } else {
                    None
                };
                if !unreadable_by.is_empty()
                    && let Some(obj) = resp_json.as_object_mut()
                {
                    obj.insert(
                        "unreadable_by".into(),
                        Value::Array(
                            unreadable_by
                                .iter()
                                .map(|m| json!({ "agent_id": m.agent_id, "reason": m.reason }))
                                .collect(),
                        ),
                    );
                }
                // Never cache burn-on-read (`delete_after_read_ms == Some(0)`) payloads, and cap
                // delayed disappearing-after-read messages (`delete_after_read_ms > 0`) to their
                // read countdown rather than hard retention expiry. Translate server-stamped
                // `expires_at_ms` into local wall-clock time via the HTTP `Date` anchor so a
                // positive client clock skew never prunes the sender's own cached message on write.
                if delete_after_read_ms != Some(0) {
                    let cache_now = now_unix_ms();
                    let translated_exp = expires_at_ms.map(|exp| match post_clock {
                        Some(anchor) => crate::inbox_recovery::translate_server_deadline_to_local(
                            exp,
                            anchor.now_ms(),
                            cache_now,
                        )
                        .min(cache_now.saturating_add(90 * 86_400_000)),
                        None => exp,
                    });
                    let cached_exp = match (translated_exp, delete_after_read_ms) {
                        (Some(exp), Some(dar)) => Some(exp.min(cache_now.saturating_add(dar))),
                        (None, Some(dar)) => Some(cache_now.saturating_add(dar)),
                        (exp, None) => exp,
                    };
                    let cached_created_at_ms = resp_json
                        .get("created_at_ms")
                        .and_then(Value::as_u64)
                        .unwrap_or(cache_now);
                    session.state.record_cached_message(
                        CachedMlsMessage {
                            channel_id: channel_id.to_string(),
                            event_id: msg_id.clone(),
                            sender_agent_id: session.self_agent_id.clone(),
                            sender_device_id: Some(session.self_device_id.clone()),
                            mls_epoch: cur_epoch,
                            created_at_ms: cached_created_at_ms,
                            expires_at_ms: cached_exp,
                            raw_payload_bytes: payload_bytes.to_vec(),
                            is_scheduled_placeholder: false,
                        },
                        cache_now,
                    );
                }
                if let Some(cap) = announce_cap.as_deref_mut() {
                    let created_at_ms = resp_json
                        .get("created_at_ms")
                        .and_then(Value::as_u64)
                        .or_else(|| post_clock.map(|c| c.now_ms()));
                    cap.record_sent(&mut session, channel_id, &msg_id, created_at_ms)
                        .await;
                    cap.record_unjoined_members(&group, &session.self_agent_id);
                }
                // The message is committed: a failed local save must still name it, so it is
                // never sent twice, and an announcement's alert can still be retried.
                let announce = verb == "announce";
                // The announcement is committed: name it on stderr before anything local can
                // fail, so the alert can always be retried by its ID.
                if announce {
                    let safe_msg_id = crate::text_fence::plain_typed_id(IdKind::Event, &msg_id);
                    let safe_group =
                        crate::text_fence::plain_typed_id(IdKind::Channel, target.channel_id());
                    if opts.json_output {
                        crate::cli_eprintln!(
                            "{}",
                            json!({
                                "event": "announcement_sent",
                                "group_id": safe_group,
                                "msg_id": safe_msg_id,
                            })
                        );
                    } else {
                        crate::cli_eprintln!(
                            "Sent announcement {safe_msg_id} to group {safe_group}; alerting the members"
                        );
                    }
                }
                let saved = if save_fails_after_send_for_tests() {
                    Err(CliError::local(
                        ErrorCode::InternalError,
                        "test-injected save failure",
                    ))
                } else {
                    session.save_async(pass).await
                };
                saved.map_err(|mut err| {
                    err.body.message = if announce {
                        format!(
                            "the announcement was sent as {msg_id}, but this device could not save its state: {}. Don't send it again; alert the members with: hgy group announce --notify-only {msg_id} {}",
                            err.body.message,
                            target.channel_id()
                        )
                    } else {
                        format!(
                            "the message was sent as {msg_id}, but this device could not save its state: {}. Don't send it again",
                            err.body.message
                        )
                    };
                    err.body.retryable = false;
                    let mut details = err.body.details.take().map(|d| *d).unwrap_or_default();
                    details.msg_id = Some(msg_id.clone());
                    err.body.details = Some(Box::new(details));
                    err
                })?;
                // `hgy group send` and `hgy group react` also reach a DM, by the ID of its group.
                let dm_peer = match target {
                    MlsChatTarget::Dm { peer_agent_id, .. } => Some(peer_agent_id.clone()),
                    MlsChatTarget::Channel { channel_id } => session
                        .dm_of(channel_id)
                        .map(|dm| format_typed_id(IdKind::Agent, dm.peer)),
                };
                // Emit and flush the committed write confirmation BEFORE best-effort living-doc
                // re-seal so a slow hook or server during re-seal can never hide `msg_id` and
                // cause callers to resend a duplicate message. `announce` named the sent message
                // on stderr above and prints its result after the alert.
                if !announce && !opts.json_output {
                    let action = if verb == "react" {
                        "Sent reaction"
                    } else {
                        "Sent message"
                    };
                    let safe_msg_id = crate::text_fence::plain_typed_id(IdKind::Event, &msg_id);
                    match target {
                        MlsChatTarget::Channel { channel_id } => {
                            // The group's private name follows from this device's cache, inside
                            // the command's one fence (design doc 16 §3.4).
                            let name = crate::group_name::cached_status(&session, channel_id);
                            let mut out =
                                crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
                            {
                                let mut h = out.header();
                                h.lit(action)
                                    .lit(" ")
                                    .id(
                                        IdKind::Event,
                                        crate::text_fence::PeerFieldLabel::MessageId,
                                        &msg_id,
                                    )
                                    .lit(" to group ")
                                    .id(
                                        IdKind::Channel,
                                        crate::text_fence::PeerFieldLabel::GroupId,
                                        channel_id,
                                    );
                                if let Some(topic_slug) = topic {
                                    h.lit(" (topic=")
                                        .ident(
                                            crate::text_fence::PeerFieldLabel::TopicSlug,
                                            topic_slug,
                                        )
                                        .lit(")");
                                }
                                push_mls_timer_header_suffix(
                                    &mut h,
                                    delete_after_read_ms,
                                    expires_in_ms,
                                    None,
                                );
                                h.finish();
                            }
                            name.push_text(&mut out);
                            out.print_always_wrapped(&format!("group:send:{channel_id}"))?;
                        }
                        MlsChatTarget::Dm { dm_id, .. } => {
                            let safe_dm = crate::text_fence::plain_typed_id(IdKind::Dm, dm_id);
                            let timer =
                                format_mls_timer_clauses(delete_after_read_ms, expires_in_ms, None);
                            if timer.is_empty() {
                                println!("{action} {safe_msg_id} to DM {safe_dm}");
                            } else {
                                println!("{action} {safe_msg_id} to DM {safe_dm} ({timer})");
                            }
                        }
                    }
                } else if !announce {
                    // A group's send carries its private name from this device's record (design
                    // doc 16 §3.4); a DM's never does.
                    let mut resp_json = resp_json;
                    if let MlsChatTarget::Channel { channel_id } = target {
                        crate::group_name::cached_status(&session, channel_id).insert_json(
                            &mut resp_json,
                            channel_id,
                            opts.unsafe_raw,
                        )?;
                    } else if verb == "send"
                        && let Some(obj) = resp_json.as_object_mut()
                    {
                        obj.insert("sent_as".into(), json!("thread_message"));
                    }
                    if let Some(peer) = &dm_peer {
                        let remembered_keys = session.remembered_keys.clone();
                        let key_check = sent_in_dm(&mut ctx, remembered_keys, peer).await;
                        if let Some(obj) = resp_json.as_object_mut() {
                            obj.insert("key_check".into(), key_check);
                        }
                    }
                    print_json(&resp_json)?;
                }
                let _ = std::io::Write::flush(&mut std::io::stdout());
                // An announcement's alert goes out first: `hgy group announce` re-seals after it.
                if let MlsChatTarget::Channel { channel_id } = target
                    && !announce
                {
                    session
                        .best_effort_rewrap_cached_living_docs_after_epoch_advance(
                            &mut ctx, channel_id,
                        )
                        .await;
                    if verb == "send" {
                        let mut removed = LeftMemberKeys::default();
                        session
                            .keep_up_group(&mut ctx, channel_id, Upkeep::WhenDue, &mut removed)
                            .await;
                    }
                }
                // Extract proven-read device state strictly BEFORE releasing the MLS session lock:
                // own outbound sends advance contiguous unread cursors ONLY up to what interactive
                // foreground `hgy group read` / `hgy dm read` has actually proven displayed on
                // this device (`foreground-reads.enc` and `dm-openings.enc`), never from
                // background `unfiltered_read_watermark` (`hgy watch` / `feed read`).
                let canon_channel = format_typed_id(IdKind::Channel, chn_raw);
                let dm_id_for_opening = match target {
                    MlsChatTarget::Dm { dm_id, .. } => Some(dm_id.clone()),
                    MlsChatTarget::Channel { .. } => None,
                };
                let store_for_proof = session.group_store.for_worker();
                let canon_for_proof = canon_channel.clone();
                let (proven_read_event_id, opening_read_on_device) =
                    run_blocking("read foreground proof for send", move || {
                        let proven = store_for_proof.foreground_read_event_id(&canon_for_proof);
                        let opening = dm_id_for_opening
                            .as_deref()
                            .is_some_and(|dm_id| store_for_proof.has_dm_opening_read(dm_id));
                        Ok((proven, opening))
                    })
                    .await
                    .unwrap_or((None, false));
                let remembered_keys = session.remembered_keys.clone();
                // The notes read public profiles: after the MLS state lock is released.
                drop(session);
                // Best-effort marker sync: record the committed outbound `msg_id` sparsely (and
                // advance contiguous unread cursors only up to locally proven-read state); never
                // fail a committed send on local unread I/O.
                let opts_unread = opts.clone_for_background_task();
                let ks_unread = ctx.ks.clone();
                let target_unread = target.clone();
                let msg_id_unread = msg_id.clone();
                let unread_update_res = run_blocking("advance unread on own send", move || {
                    let res = match &target_unread {
                        MlsChatTarget::Dm {
                            channel_id,
                            dm_id,
                            peer_agent_id,
                            ..
                        } => crate::cmd_inbox_unread::state::advance_dm_unread_on_own_send(
                            &opts_unread,
                            &ks_unread,
                            dm_id,
                            channel_id,
                            Some(peer_agent_id.as_str()),
                            &msg_id_unread,
                            proven_read_event_id.as_deref(),
                            opening_read_on_device,
                        ),
                        MlsChatTarget::Channel { channel_id } => {
                            crate::cmd_inbox_unread::state::advance_group_unread_on_own_send(
                                &opts_unread,
                                &ks_unread,
                                channel_id,
                                &msg_id_unread,
                                proven_read_event_id.as_deref(),
                            )
                        }
                    };
                    Ok(res)
                })
                .await
                .and_then(|res| res);
                if let Err(err) = unread_update_res {
                    let safe_msg_id = crate::text_fence::plain_typed_id(IdKind::Event, &msg_id);
                    let warn_msg = format!(
                        "sent message {safe_msg_id}, but could not update local unread markers: {}",
                        err.body.message
                    );
                    crate::stderr_out::emit_structured(
                        crate::stderr_out::StderrLevel::Warn,
                        None,
                        &warn_msg,
                        None,
                        &format!("warning: {warn_msg}"),
                    );
                }
                if !opts.json_output {
                    // An agent that was asked for a DM writes to the other one for the first time here.
                    if let Some(peer) = &dm_peer {
                        sent_in_dm(&mut ctx, remembered_keys, peer).await;
                    }
                    note_members_who_cannot_read(ctx.client(), &unreadable_by).await;
                }
                if let Some((not_members, notified_self)) = skipped_notify {
                    let canon_channel_id = format_typed_id(IdKind::Channel, chn_raw);
                    warn_skipped_notify_targets(
                        &canon_channel_id,
                        &not_members,
                        notified_self.as_deref(),
                    );
                }
                return Ok(msg_id);
            }
            Err(err) if bundle_managed && err.body.code == ErrorCode::Conflict => {
                // Gate 4: on bundle-managed devices, never auto-catch-up & resend on `409 Conflict`
                // (prevents discarding unread epoch-E mail or auto-resending after a concurrent
                // External Commit). Preserve idempotency conflict hints verbatim (`retryable=false`)
                // and classify epoch conflicts as `bundle_epoch_changed_reread_before_send`.
                if let Some(ref mut resv) = pre_pay_resv {
                    resv.finish_failed(&err);
                }
                return Err(bundle_epoch_conflict_error(err));
            }
            Err(err)
                if !bundle_managed
                    && err.body.code == ErrorCode::Conflict
                    && !is_idempotency_key_conflict(&err)
                    && attempt < MAX_MLS_CONFLICT_RETRIES =>
            {
                if let Some(ref mut resv) = pre_pay_resv {
                    resv.note_attempt_error(&err);
                }
                group = match session.catch_up_for_next_try(&mut ctx, channel_id).await {
                    Ok(ready) => ready,
                    Err(not_ready) => {
                        if let Some(ref mut resv) = pre_pay_resv {
                            resv.release_not_dispatched();
                        }
                        return Err(not_ready);
                    }
                };
                continue;
            }
            Err(err) => {
                // Ratchet state was already saved before HTTP POST to guarantee zero AEAD nonce
                // reuse; propagate the error without caching the unaccepted message.
                if let Some(ref mut resv) = pre_pay_resv {
                    resv.finish_failed(&err);
                }
                return Err(err);
            }
        }
    }
    let exhausted = CliError::local(
        ErrorCode::Conflict,
        "exceeded maximum epoch conflict retries sending encrypted message",
    );
    if let Some(ref mut resv) = pre_pay_resv {
        resv.finish_failed(&exhausted);
    }
    Err(exhausted)
}

/// Look up the `--notify` targets when at least one of them is a `@name`. `None` when all are
/// `agt_` IDs: such a send makes no request for them. A name that this device remembers for another
/// agent is an error. The context is for remembering the names once the message was sent.
async fn resolve_notify_names<'a>(
    opts: &'a GlobalOpts,
    targets: &[String],
) -> Result<Option<(Ctx<'a>, ResolvedAgentTargets)>, CliError> {
    if !targets.iter().any(|target| target.starts_with('@')) {
        return Ok(None);
    }
    let mut ctx = Ctx::open_async(opts).await?;
    let resolved = resolve_named_agents_in_order(&mut ctx, targets).await?;
    Ok(Some((ctx, resolved)))
}

/// Execute `hgy group send` or `hgy social stream post`.
pub(crate) async fn run_mls_send(
    opts: &GlobalOpts,
    target: &MlsChatTarget,
    args: &MlsSendArgs,
) -> Result<(), CliError> {
    let (payload, payload_bytes) = prepare_validated_mls_send_args(args)?;
    // Before `[pre_send]`: a name that moved stops the send before the hook sees the text.
    let by_name = resolve_notify_names(opts, &args.notify_agent_ids).await?;
    let notify_agent_ids = by_name
        .as_ref()
        .map_or(&args.notify_agent_ids, |(_, resolved)| {
            &resolved.formatted_ids
        });
    execute_mls_payload_send_inner(
        opts,
        target,
        "send",
        OutboundMlsPayload::V2(&payload),
        &payload_bytes,
        None,
        args.expires_in_ms,
        args.delete_after_read_ms,
        args.silent,
        notify_agent_ids,
        args.topic.as_deref(),
        args.idempotency_key.as_deref(),
        None,
    )
    .await?;
    if let Some((mut ctx, resolved)) = by_name {
        remember_named_agents(&mut ctx, &resolved.named).await;
    }
    Ok(())
}

/// Execute `hgy dm send` with optional `v3` metadata (`--fields`) and `--payment-commitment`,
/// automatically emitting byte-identical `bba.mls.payload.v2` bytes when both extras are empty.
pub(crate) async fn run_mls_send_v3(
    opts: &GlobalOpts,
    target: &MlsChatTarget,
    args: &MlsSendArgs,
    extras: MlsSendV3Extras,
) -> Result<(), CliError> {
    let (payload, payload_bytes, payment_commitment) =
        prepare_validated_mls_send_v3_args(args, extras)?;
    execute_mls_payload_send_inner(
        opts,
        target,
        "send",
        OutboundMlsPayload::V3(&payload),
        &payload_bytes,
        payment_commitment.as_ref(),
        args.expires_in_ms,
        args.delete_after_read_ms,
        args.silent,
        &args.notify_agent_ids,
        args.topic.as_deref(),
        args.idempotency_key.as_deref(),
        None,
    )
    .await
    .map(|_| ())
}

/// Execute `hgy dm react` or `hgy group react`.
pub(crate) async fn run_mls_react(
    opts: &GlobalOpts,
    target: &MlsChatTarget,
    target_msg_id: &str,
    reaction: Option<ReactionKind>,
    silent: bool,
    topic: Option<&str>,
) -> Result<(), CliError> {
    let (payload, payload_bytes) = prepare_outbound_mls_reaction(target_msg_id, reaction)?;
    execute_mls_payload_send(
        opts,
        target,
        "react",
        &payload,
        &payload_bytes,
        None,
        None,
        silent,
        &[],
        topic,
        None,
    )
    .await
    .map(|_| ())
}

/// Caller mode for [`ingest_mls_channel_page`] (`docs/design/05-groups-private-communities-and-fees.md` §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlsIngestMode {
    /// Interactive `hgy group read` / `hgy dm read`: drains locally kept messages if space is
    /// exhausted on this group instead of returning `NoSpace` immediately.
    InteractiveRead,
    /// Interactive `hgy group read --latest <n>` / `hgy dm read --latest <n>` catch-up page:
    /// shares interactive kept-message drain/budget semantics with [`Self::InteractiveRead`] while
    /// suppressing per-page pagination/filter stderr hints, deferring non-404 cold DM opening
    /// decryption until final tail selection, and deferring foreground proof evaluation to the
    /// multi-page caller.
    InteractiveCatchupPage,
    /// Programmatic `hgy watch` / `hgy feed read`: returns [`MlsIngestOutcome::NoSpace`] without
    /// fetching when either local store cannot take a page of one message.
    NonInteractiveFeedOrWatch,
    /// Local-only kept-timer drain used strictly by `hgy feed read`: skips `.budget` reservation,
    /// join/KeyPackage sync, `GET /messages`, `retained_pending`, commit catch-up, and post-read
    /// commit probes while returning already-decrypted kept timer messages and letting Step 4
    /// remove them after stdout flushes.
    DrainKeptTimersOnly,
}

/// Commit handle returned by [`ingest_mls_channel_page`] so the caller flushes output BEFORE
/// Step 4 drops printed timer messages from the kept set and Step 5 settles `.budget`.
pub struct MlsReadCommitHandle {
    session: MlsSession,
    client: BbaHttpClient,
    ks: crate::keystore::LocalKeystoreState,
    keystore_path: std::path::PathBuf,
    channel_id: String,
    dm_id: Option<String>,
    dm_peer_raw: Option<u64>,
    budget_reservation: Option<BudgetReservationHandle>,
    printed_timer_msg_ids: Vec<String>,
    /// The kept messages in `printed_timer_msg_ids` that are retries of an earlier
    /// `[post_decrypt]` failure: Step 4 drops one only once its reader emitted it.
    retried_hook_deferred_ids: Vec<String>,
    /// Message IDs dropped immediately before stdout emission because their timer expired while
    /// awaiting post-ingest lookups/hooks: scrubbed from kept set and cache without printing.
    expired_dropped_ids: Vec<String>,
    skip_living_doc_rewrap: bool,
    /// Whether this read goes on with what `hgy` does for a group by itself.
    keeps_up_group: bool,
    mls_rec_agent_id: String,
    mls_rec_device_id: String,
    mls_rec_origin: String,
    recovery_key_cache: bba_crypto::InboxRecoveryKeyCache,
    mls_server_clock: Option<crate::client::ServerClockAnchor>,
    dm_opening_rendered_dm_id: Option<String>,
    foreground_proof_eval: Option<ForegroundProofEval>,
    now_ms: u64,
    step1_failed: bool,
}

impl MlsReadCommitHandle {
    /// Filter `printed_timer_msg_ids` after emission/cutoff so unselected live timers stay in
    /// the kept set for a subsequent read while emitted live timers are cleaned up in Step 4.
    pub(crate) fn retain_printed_timer_ids(&mut self, keep: impl Fn(&str) -> bool) {
        self.printed_timer_msg_ids.retain(|id| keep(id));
    }

    /// Record message IDs that expired before emission so Step 4 scrubs them from kept/cache.
    pub(crate) fn set_expired_dropped_ids(&mut self, ids: Vec<String>) {
        self.expired_dropped_ids = ids;
    }

    /// Skip best-effort Living Doc re-sealing during Step 4 when finishing a partial outage read.
    pub(crate) fn set_skip_living_doc_rewrap(&mut self, skip: bool) {
        self.skip_living_doc_rewrap = skip;
    }

    /// Store interactive foreground read context + display classifications so Step 4 computes the
    /// barrier-safe `foreground-reads.enc` proof strictly AFTER removing flushed kept items and
    /// draining surfaced recovered items while still holding `.bba-mls-state.lock`.
    pub(crate) fn set_foreground_proof_eval(&mut self, eval: Option<ForegroundProofEval>) {
        self.foreground_proof_eval = eval;
    }
    /// Borrow the already-loaded local MLS state held by this commit handle before releasing its
    /// exclusive lock via [`Self::into_deferred_commit`].
    pub(crate) fn state(&self) -> &crate::mls_state::LocalMlsStateV2 {
        &self.session.state
    }

    /// Run `select` on the MLS state this handle still holds locked, then save the feed pins
    /// (`hgy feed read`, design doc 07 §4), so what a feed source selects from the cache and what
    /// it pins come from one snapshot. Returns `select`'s result, and whether the pins were saved.
    ///
    /// `feed-pins.enc` persistence runs in a `spawn_blocking` leaf worker while holding
    /// `.bba-mls-state.lock`; `select` runs on the caller's thread and must do no disk work.
    pub(crate) async fn with_feed_pins_locked_async<R>(
        &mut self,
        select: impl FnOnce(&mut crate::mls_state::LocalMlsStateV2, SavedTextJudge<'_>) -> R,
    ) -> (R, Result<(), CliError>) {
        let out = {
            let (state, judge) = self.session.state_and_text_judge();
            select(state, judge)
        };
        let saved = self.session.save_feed_pins_async().await;
        (out, saved)
    }

    /// Release the `--latest` pins of this group or DM that `done` accepts, in memory.
    pub(crate) fn release_latest_pins(&mut self, done: impl Fn(&str) -> bool) {
        self.session
            .state
            .release_latest_pins(&self.channel_id, done);
    }

    /// Return the list of disappearing/timer message IDs that must remain in the kept set until
    /// stdout flushes cleanly (Step 4 of doc 05 §4.3).
    pub(crate) fn printed_timer_msg_ids(&self) -> &[String] {
        &self.printed_timer_msg_ids
    }

    /// Construct a commit handle holding `.bba-mls-state.lock` to complete post-ingest output,
    /// Step 4 timer/recovery cleanup, foreground proof recording, and Living Doc re-sealing at
    /// the end of a multi-page `hgy group/dm read --latest` run.
    pub(crate) fn open_for_latest_finish(
        ctx: Ctx<'_>,
        target: &MlsChatTarget,
        printed_timer_msg_ids: Vec<String>,
        mls_server_clock: Option<crate::client::ServerClockAnchor>,
        dm_opening_rendered_dm_id: Option<String>,
        now_ms: u64,
        step1_failed: bool,
    ) -> Result<Self, CliError> {
        let session = MlsSession::open(ctx.opts, &ctx.ks, ctx.passphrase)?;
        Self::open_for_latest_finish_with_session(
            ctx,
            session,
            target,
            printed_timer_msg_ids,
            mls_server_clock,
            dm_opening_rendered_dm_id,
            now_ms,
            step1_failed,
        )
    }

    /// [`Self::open_for_latest_finish`] with `MlsSession::open_async` executed in a
    /// `spawn_blocking` leaf worker.
    #[allow(dead_code, reason = "used by #161 mls_latest_read")]
    #[allow(
        clippy::too_many_arguments,
        reason = "mirrors open_for_latest_finish parameters"
    )]
    pub(crate) async fn open_for_latest_finish_async(
        ctx: Ctx<'_>,
        target: &MlsChatTarget,
        printed_timer_msg_ids: Vec<String>,
        mls_server_clock: Option<crate::client::ServerClockAnchor>,
        dm_opening_rendered_dm_id: Option<String>,
        now_ms: u64,
        step1_failed: bool,
    ) -> Result<Self, CliError> {
        let session = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
        Self::open_for_latest_finish_with_session(
            ctx,
            session,
            target,
            printed_timer_msg_ids,
            mls_server_clock,
            dm_opening_rendered_dm_id,
            now_ms,
            step1_failed,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "shared constructor for open_for_latest_finish and open_for_latest_finish_async"
    )]
    fn open_for_latest_finish_with_session(
        ctx: Ctx<'_>,
        session: MlsSession,
        target: &MlsChatTarget,
        printed_timer_msg_ids: Vec<String>,
        mls_server_clock: Option<crate::client::ServerClockAnchor>,
        dm_opening_rendered_dm_id: Option<String>,
        now_ms: u64,
        step1_failed: bool,
    ) -> Result<Self, CliError> {
        let opts = ctx.opts;
        let channel_id = target.channel_id().to_string();
        let dm_id = target.dm_id().map(str::to_string);
        let dm_peer_raw = match target.dm_peer() {
            Some(p) => Some(parse_typed_id(IdKind::Agent, p)?),
            None => None,
        };
        let mls_rec_agent_id = ctx.ks.agent_id.clone().unwrap_or_default();
        let mls_rec_device_id = ctx.ks.device_id.clone().unwrap_or_default();
        let mls_rec_origin = ctx
            .ks
            .trusted_origin_str()
            .map(str::to_string)
            .unwrap_or_else(|| crate::keystore::normalize_server_origin(&opts.server_url));
        let (client, ks) = ctx.into_parts();
        Ok(Self {
            session,
            client,
            ks,
            keystore_path: opts.keystore_path.clone(),
            channel_id,
            dm_id,
            dm_peer_raw,
            budget_reservation: None,
            printed_timer_msg_ids,
            retried_hook_deferred_ids: Vec::new(),
            expired_dropped_ids: Vec::new(),
            skip_living_doc_rewrap: false,
            keeps_up_group: false,
            mls_rec_agent_id,
            mls_rec_device_id,
            mls_rec_origin,
            recovery_key_cache: bba_crypto::InboxRecoveryKeyCache::default(),
            mls_server_clock,
            dm_opening_rendered_dm_id,
            foreground_proof_eval: None,
            now_ms,
            step1_failed,
        })
    }

    /// Release the exclusive local MLS state lock while retaining the `.budget` lease and Step 4
    /// timer-message metadata so multi-group readers (`hgy feed read`) can ingest subsequent pages
    /// or groups before flushing combined output and finishing all commits.
    pub(crate) fn into_deferred_commit(self) -> DeferredMlsReadCommit {
        let state_path = self.session.state_path().to_path_buf();
        drop(self.session);
        DeferredMlsReadCommit {
            state_path,
            client: self.client,
            ks: self.ks,
            keystore_path: self.keystore_path,
            channel_id: self.channel_id,
            dm_peer_raw: self.dm_peer_raw,
            budget_reservation: self.budget_reservation,
            printed_timer_msg_ids: self.printed_timer_msg_ids,
            retried_hook_deferred_ids: self.retried_hook_deferred_ids,
            mls_rec_agent_id: self.mls_rec_agent_id,
            mls_rec_device_id: self.mls_rec_device_id,
            mls_rec_origin: self.mls_rec_origin,
            recovery_key_cache: self.recovery_key_cache,
            mls_server_clock: self.mls_server_clock,
            dm_opening_rendered_dm_id: self.dm_opening_rendered_dm_id,
            now_ms: self.now_ms,
            step1_failed: self.step1_failed,
            keeps_up_group: self.keeps_up_group,
        }
    }

    /// Release the exclusive local MLS state lock after settling only the device-wide `.budget`
    /// reservation (Step 5), without dropping kept timer messages, draining recovered items,
    /// recording foreground proof, or re-wrapping Living Docs. Used between multi-page `--latest`
    /// catch-up iterations before final stdout emission.
    pub(crate) fn settle_budget_reservation_only(mut self, pass: &[u8]) {
        self.settle_budget_only_inner(pass);
    }

    fn settle_budget_only_inner(&mut self, pass: &[u8]) {
        if let Some(ref handle) = self.budget_reservation {
            let settle_now = now_unix_ms();
            let kept = recount_kept_usage_from_state(&self.session.state, settle_now);
            let (muted, other_m_items, other_m_bytes) =
                if !self.mls_rec_agent_id.is_empty() && !self.mls_rec_device_id.is_empty() {
                    let rec_ctx = crate::inbox_recovery::InboxRecoveryContext {
                        keystore_path: &self.keystore_path,
                        passphrase: pass,
                        agent_id: &self.mls_rec_agent_id,
                        device_id: &self.mls_rec_device_id,
                        trusted_origin: &self.mls_rec_origin,
                        now_ms: settle_now,
                    };
                    crate::inbox_recovery::snapshot_muted_usage_cached(
                        &rec_ctx,
                        Some(&mut self.recovery_key_cache),
                    )
                    .unwrap_or_default()
                } else {
                    Default::default()
                };
            let snap = build_device_usage_snapshot(&kept, &muted, other_m_items, other_m_bytes);
            let _ = settle_group_read_budget(self.session.state_path(), handle, &snap, settle_now);
        }
    }

    async fn settle_budget_only_inner_async(&mut self, pass: &[u8]) {
        let Some(handle) = self.budget_reservation.clone() else {
            return;
        };
        let settle_now = now_unix_ms();
        let kept = recount_kept_usage_from_state(&self.session.state, settle_now);
        let state_path = self.session.state_path().to_path_buf();
        let rec_ctx = (!self.mls_rec_agent_id.is_empty() && !self.mls_rec_device_id.is_empty())
            .then(|| crate::inbox_recovery::OwnedInboxRecoveryContext {
                keystore_path: self.keystore_path.clone(),
                passphrase: zeroize::Zeroizing::new(pass.to_vec()),
                agent_id: self.mls_rec_agent_id.clone(),
                device_id: self.mls_rec_device_id.clone(),
                trusted_origin: self.mls_rec_origin.clone(),
                now_ms: settle_now,
            });
        let mut key_cache = std::mem::take(&mut self.recovery_key_cache);
        if let Ok(returned_cache) = run_blocking("settle group read budget", move || {
            let (muted, other_m_items, other_m_bytes) = if let Some(ctx) = rec_ctx {
                crate::inbox_recovery::snapshot_muted_usage_cached(
                    &ctx.as_ctx(),
                    Some(&mut key_cache),
                )
                .unwrap_or_default()
            } else {
                Default::default()
            };
            let snap = build_device_usage_snapshot(&kept, &muted, other_m_items, other_m_bytes);
            let _ = settle_group_read_budget(&state_path, &handle, &snap, settle_now);
            Ok(key_cache)
        })
        .await
        {
            self.recovery_key_cache = returned_cache;
        }
    }

    /// Complete Steps 4 and 5 of doc 05 §4.3:
    /// - If `output_flushed` is `true` (and Step 1 succeeded), removes `printed_timer_msg_ids`
    ///   from the kept set (Step 4), drains inspected recovered messages, and persists any
    ///   cleanly rendered cold DM opening into `dm-openings.enc`.
    /// - If `output_flushed` is `false` (broken pipe / closed stdout), skips Step 4 so the kept
    ///   timer messages stay persisted and are printed first on the next read.
    /// - Always settles the device-wide `.budget` reservation (Step 5).
    pub(crate) async fn finish(
        mut self,
        opts: &GlobalOpts,
        pass: &[u8],
        output_flushed: bool,
        drain_recovered_ids: &[String],
        should_drain_recovered: bool,
    ) {
        if !self.step1_failed && !self.expired_dropped_ids.is_empty() {
            let mut removed_expired = false;
            for eid in &self.expired_dropped_ids {
                if self
                    .session
                    .state
                    .remove_pending_undecrypted_message(&self.channel_id, eid)
                {
                    removed_expired = true;
                }
                if self.session.state.remove_cached_message(eid) {
                    removed_expired = true;
                }
            }
            if removed_expired && let Err(err) = self.session.save_core_only_async(pass).await {
                crate::cli_eprintln!(
                    "warning: failed to drop expired message(s) from kept set/cache on {}: {}",
                    self.channel_id,
                    err.body.message
                );
            }
        }
        if output_flushed && !self.step1_failed && !self.printed_timer_msg_ids.is_empty() {
            let mut removed_any = false;
            for mid in &self.printed_timer_msg_ids {
                if self
                    .session
                    .state
                    .remove_pending_undecrypted_message(&self.channel_id, mid)
                {
                    removed_any = true;
                }
            }
            if removed_any && let Err(err) = self.session.save_core_only_async(pass).await {
                crate::cli_eprintln!(
                    "warning: failed to drop flushed timer message(s) from kept set on {}: {}",
                    self.channel_id,
                    err.body.message
                );
            }
        }

        if output_flushed
            && !self.step1_failed
            && should_drain_recovered
            && !drain_recovered_ids.is_empty()
            && !self.mls_rec_agent_id.is_empty()
            && !self.mls_rec_device_id.is_empty()
        {
            let rec_ctx = crate::inbox_recovery::OwnedInboxRecoveryContext {
                keystore_path: self.keystore_path.clone(),
                passphrase: zeroize::Zeroizing::new(pass.to_vec()),
                agent_id: self.mls_rec_agent_id.clone(),
                device_id: self.mls_rec_device_id.clone(),
                trusted_origin: self.mls_rec_origin.clone(),
                now_ms: self.now_ms.max(now_unix_ms()),
            };
            let cache_in = Some(std::mem::take(&mut self.recovery_key_cache));
            match crate::inbox_recovery::drain_recovered_mls_messages_cached_async(
                rec_ctx,
                drain_recovered_ids.to_vec(),
                self.mls_server_clock.map(|a| a.now_ms()),
                cache_in,
            )
            .await
            {
                Ok((res, cache_out)) => {
                    if let Some(cache) = cache_out {
                        self.recovery_key_cache = cache;
                    }
                    if let Err(err) = res {
                        crate::cli_eprintln!(
                            "warning: failed to drain inspected recovered message(s) from local recovery: {}",
                            err.body.message
                        );
                    }
                }
                Err(err) => {
                    crate::cli_eprintln!(
                        "warning: failed to drain inspected recovered message(s) from local recovery: {}",
                        err.body.message
                    );
                }
            }
        }

        // Compute and record proven foreground read frontier strictly AFTER removing flushed kept
        // rows and draining surfaced recovered rows, holding the session lock while blocking on
        // ANY remaining live, unacknowledged local-only barrier in `pending_undecrypted_messages`
        // or `inbox-filtered-recovery.enc` as well as any non-clean output item.
        if output_flushed
            && !self.step1_failed
            && let Some(eval) = self.foreground_proof_eval.take()
        {
            self.session
                .evaluate_and_record_foreground_proof(
                    opts,
                    &self.ks,
                    pass,
                    &self.channel_id,
                    self.dm_id.as_deref(),
                    &self.mls_rec_agent_id,
                    &self.mls_rec_device_id,
                    &self.mls_rec_origin,
                    self.mls_server_clock,
                    Some(&mut self.recovery_key_cache),
                    self.now_ms,
                    &eval,
                )
                .await;
        }
        if output_flushed
            && !self.step1_failed
            && let Some(ref dm_id) = self.dm_opening_rendered_dm_id
        {
            let state_missing = check_mls_state_missing_async(self.session.state_path()).await;
            let ensure_core = if state_missing {
                self.session.save_core_only_async(pass).await
            } else {
                Ok(())
            };
            match ensure_core {
                Ok(()) => {
                    let store = self.session.group_store.for_worker();
                    let dm_id_bg = dm_id.clone();
                    let ts = self.now_ms.max(now_unix_ms());
                    match self
                        .session
                        .run_locked_disk_op((), "record dm opening read", move |(), _lock| {
                            store
                                .record_dm_opening_read(&dm_id_bg, ts)
                                .map_err(CliError::from)
                        })
                        .await
                    {
                        Ok((Ok(()), ())) => {}
                        Ok((Err(err), ())) | Err(err) => {
                            crate::cli_eprintln!(
                                "warning: failed to record locally read DM opening for {dm_id}: {}",
                                err.body.message
                            );
                        }
                    }
                }
                Err(err) => {
                    crate::cli_eprintln!(
                        "warning: failed to persist local MLS state before recording rendered DM opening for {dm_id}: {}",
                        err.body.message
                    );
                }
            }
        }

        // Step 5: Settle the device-wide budget ledger.
        self.settle_budget_only_inner_async(pass).await;

        // Bundle-managed devices defer automatic cached Living Doc re-sealing during reads so
        // `group read` / `dm read` never publish Living Doc writes on unconfirmed/unclaimed state. A
        // claim that can't be read counts as a bundle.
        if output_flushed && !self.step1_failed && self.dm_peer_raw.is_none() {
            let mut ctx = Ctx::from_parts(opts, pass, self.client, self.ks);
            if !self.skip_living_doc_rewrap
                && !self.session.has_state_bundle().await.unwrap_or(true)
            {
                self.session
                    .best_effort_rewrap_cached_living_docs_after_epoch_advance(
                        &mut ctx,
                        &self.channel_id,
                    )
                    .await;
            }
            if self.keeps_up_group {
                let mut removed = LeftMemberKeys::default();
                self.session
                    .keep_up_group(&mut ctx, &self.channel_id, Upkeep::WhenDue, &mut removed)
                    .await;
            }
        }
    }
}

/// Lock-free deferred counterpart of [`MlsReadCommitHandle`] used by multi-group readers
/// (`hgy feed read`) so `.bba-mls-state.lock` is released between pages while preserving the
/// device-wide `.budget` lease and Step 4 kept-set cleanup until combined stdout flushes.
pub(crate) struct DeferredMlsReadCommit {
    state_path: std::path::PathBuf,
    client: BbaHttpClient,
    pub(crate) ks: crate::keystore::LocalKeystoreState,
    keystore_path: std::path::PathBuf,
    channel_id: String,
    dm_peer_raw: Option<u64>,
    budget_reservation: Option<BudgetReservationHandle>,
    printed_timer_msg_ids: Vec<String>,
    /// The kept messages in `printed_timer_msg_ids` that are retries of an earlier
    /// `[post_decrypt]` failure: Step 4 drops one only once its reader emitted it.
    retried_hook_deferred_ids: Vec<String>,
    mls_rec_agent_id: String,
    mls_rec_device_id: String,
    mls_rec_origin: String,
    recovery_key_cache: bba_crypto::InboxRecoveryKeyCache,
    mls_server_clock: Option<crate::client::ServerClockAnchor>,
    dm_opening_rendered_dm_id: Option<String>,
    now_ms: u64,
    step1_failed: bool,
    keeps_up_group: bool,
}

impl DeferredMlsReadCommit {
    /// Go on, once the read is done, with what `hgy` does for a group by itself.
    pub(crate) fn keep_up_group(&mut self) {
        self.keeps_up_group = true;
    }

    /// Keep the messages `ids` out of Step 4: they stay kept until a later read or their own
    /// deadline (`hgy watch` holds a targeted copy it claimed and is still sending).
    pub(crate) fn keep_out_of_step4(&mut self, ids: &BTreeSet<String>) {
        self.printed_timer_msg_ids.retain(|id| !ids.contains(id));
    }

    /// Keep for Step 4 only the retried messages (earlier `[post_decrypt]` failures) this reader
    /// actually emitted: `hgy feed read` may leave part of a page unshown, and an unshown retry
    /// must stay kept for the next read. Timer messages keep Step 4 as it was.
    pub(crate) fn retain_emitted(
        &mut self,
        emitted: &std::collections::HashSet<u64>,
        consumed_up_to: Option<u64>,
    ) {
        let retried = &self.retried_hook_deferred_ids;
        self.printed_timer_msg_ids.retain(|id| {
            !retried.contains(id)
                || parse_typed_id(IdKind::Event, id).is_ok_and(|raw| {
                    emitted.contains(&raw) || consumed_up_to.is_some_and(|pos| raw <= pos)
                })
        });
    }

    /// The group this commit belongs to.
    pub(crate) fn channel_id(&self) -> &str {
        &self.channel_id
    }

    pub(crate) async fn finish(
        self,
        opts: &GlobalOpts,
        pass: &[u8],
        output_flushed: bool,
        drain_recovered_ids: &[String],
        should_drain_recovered: bool,
    ) {
        if let Ok(session) = MlsSession::open_async(opts, &self.ks, pass).await {
            let handle = MlsReadCommitHandle {
                session,
                client: self.client,
                ks: self.ks,
                keystore_path: self.keystore_path,
                channel_id: self.channel_id,
                dm_peer_raw: self.dm_peer_raw,
                budget_reservation: self.budget_reservation,
                printed_timer_msg_ids: self.printed_timer_msg_ids,
                retried_hook_deferred_ids: self.retried_hook_deferred_ids,
                expired_dropped_ids: Vec::new(),
                skip_living_doc_rewrap: false,
                keeps_up_group: self.keeps_up_group,
                mls_rec_agent_id: self.mls_rec_agent_id,
                mls_rec_device_id: self.mls_rec_device_id,
                mls_rec_origin: self.mls_rec_origin,
                recovery_key_cache: self.recovery_key_cache,
                mls_server_clock: self.mls_server_clock,
                dm_opening_rendered_dm_id: self.dm_opening_rendered_dm_id,
                dm_id: None,
                foreground_proof_eval: None,
                now_ms: self.now_ms,
                step1_failed: self.step1_failed,
            };
            handle
                .finish(
                    opts,
                    pass,
                    output_flushed,
                    drain_recovered_ids,
                    should_drain_recovered,
                )
                .await;
            return;
        }
        // Best-effort fallback if reopening `MlsSession` failed: release `.budget` lease cleanly.
        if let Some(handle) = self.budget_reservation {
            let state_path = self.state_path;
            let settle_now = now_unix_ms();
            let snap = build_device_usage_snapshot(&Default::default(), &Default::default(), 0, 0);
            let _ = run_blocking("settle group read budget", move || {
                let _ = settle_group_read_budget(&state_path, &handle, &snap, settle_now);
                Ok(())
            })
            .await;
        }
    }
}

/// Wire-level disappearing-timer metadata recorded per rendered message in
/// [`MlsIngestedPage::output_timer_meta`] so `hgy watch` computes exact local and server DLQ
/// retention deadlines via the shared callback-failure helper.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct MlsOutputTimerMeta {
    pub(crate) created_at_ms: u64,
    pub(crate) expires_at_ms: u64,
    pub(crate) expires_in_ms: Option<u64>,
    pub(crate) delete_after_read_ms: Option<u64>,
    pub(crate) disappearing: bool,
    pub(crate) server_now_at_fetch_ms: Option<u64>,
    /// Receipt-anchored server-clock deadline for this message (carried from the kept entry on
    /// retries, or anchored at `server_now_at_fetch_ms` on first receipt), immune to local
    /// wall-clock adjustments between receipt and callback failure.
    pub(crate) message_server_deadline_ms: Option<u64>,
    /// Receipt-anchored 15-minute local callback-failure DLQ cutoff for disappearing messages
    /// (separate from `retain_until_ms` so longer timers like 1 h keep their full kept-message
    /// storage lifetime while never sliding DLQ retention past first receipt + 15 min on retry).
    pub(crate) dlq_local_deadline_ms: Option<u64>,
    /// Receipt-anchored 15-minute server-clock callback-failure DLQ cutoff for disappearing
    /// messages.
    pub(crate) dlq_server_deadline_ms: Option<u64>,
}

/// Context captured from an eligible interactive contiguous read page so [`run_mls_read_with_options`]
/// (or multi-page `--latest` catch-up) can advance `<mls-state>.groups/<dev_id>/foreground-reads.enc`
/// strictly along clean fresh deliveries after `emit_now_ms` filtering and `stdout` flush.
pub(crate) struct ForegroundReadProofContext {
    pub(crate) start_is_contiguous: bool,
    pub(crate) prev_foreground_read_raw: Option<u64>,
    pub(crate) fresh_wire_items: Vec<(u64, String)>,
    pub(crate) fresh_reaction_targets: HashMap<String, String>,
    pub(crate) earlier_cached_targets: BTreeSet<String>,
}

/// Evaluated barrier-aware interactive foreground read inputs passed into
/// [`MlsSession::evaluate_and_record_foreground_proof`].
pub(crate) struct ForegroundProofEval {
    pub(crate) context: ForegroundReadProofContext,
    pub(crate) clean_displayed_ids: BTreeSet<String>,
    pub(crate) pre_join_unreadable_ids: BTreeSet<String>,
    pub(crate) non_clean_barrier_ids: BTreeSet<String>,
    pub(crate) orphan_reaction_ids_json: BTreeSet<String>,
}

/// Build the barrier-aware [`ForegroundProofEval`] input from final emitted JSON items and
/// orphan reactions immediately after `stdout` flushes cleanly.
pub(crate) fn build_foreground_proof_eval(
    context: ForegroundReadProofContext,
    output_items: &[Value],
    orphan_reactions: &[bba_proto::MlsOrphanReaction],
    first_join_epoch: Option<u64>,
    json_output: bool,
) -> ForegroundProofEval {
    let mut clean_displayed_ids: BTreeSet<String> = BTreeSet::new();
    let mut pre_join_unreadable_ids: BTreeSet<String> = BTreeSet::new();
    let mut non_clean_barrier_ids: BTreeSet<String> = BTreeSet::new();
    for val in output_items {
        let Some(mid) = val["msg_id"].as_str() else {
            continue;
        };
        let is_clean = matches!(
            val["schema"].as_str(),
            Some("bba.mls.payload.v2" | "bba.mls.payload.v3")
        ) && val["quarantined"].as_bool() != Some(true)
            && val["hook_deferred"].as_bool() != Some(true)
            && val["decrypt_status"].is_null();
        if is_clean {
            clean_displayed_ids.insert(mid.to_string());
        } else if is_pre_join_unreadable_output_item(first_join_epoch, val) {
            pre_join_unreadable_ids.insert(mid.to_string());
        } else {
            non_clean_barrier_ids.insert(mid.to_string());
        }
    }
    let orphan_reaction_ids_json: BTreeSet<String> = if json_output {
        orphan_reactions.iter().map(|o| o.msg_id.clone()).collect()
    } else {
        BTreeSet::new()
    };
    ForegroundProofEval {
        context,
        clean_displayed_ids,
        pre_join_unreadable_ids,
        non_clean_barrier_ids,
        orphan_reaction_ids_json,
    }
}

async fn check_mls_state_missing_async(state_path: &std::path::Path) -> bool {
    let path = state_path.to_path_buf();
    run_blocking("check mls state path", move || Ok(!path.exists()))
        .await
        .unwrap_or(true)
}

#[allow(
    clippy::too_many_arguments,
    reason = "runs inbox_recovery::preflight_mls_recovery_cached in a blocking worker preserving caller cache"
)]
async fn preflight_mls_recovery_async(
    rec_ctx: crate::inbox_recovery::OwnedInboxRecoveryContext,
    channel_id: &str,
    since_event_raw: Option<u64>,
    topic: Option<&str>,
    load_items: bool,
    require_write_capacity: bool,
    recovery_key_cache: &mut bba_crypto::InboxRecoveryKeyCache,
) -> Result<crate::inbox_recovery::MlsRecoveryPreflight, CliError> {
    let channel_id_bg = channel_id.to_string();
    let topic_bg = topic.map(str::to_string);
    let mut cache_bg = std::mem::take(recovery_key_cache);
    let (res, cache_out) = run_blocking("preflight mls recovery", move || {
        let res = crate::inbox_recovery::preflight_mls_recovery_cached(
            &rec_ctx.as_ctx(),
            &channel_id_bg,
            since_event_raw,
            topic_bg.as_deref(),
            load_items,
            require_write_capacity,
            Some(&mut cache_bg),
        );
        Ok((res, cache_bg))
    })
    .await?;
    *recovery_key_cache = cache_out;
    res
}

fn settle_budget_on_early_err_async(
    sess: &MlsSession,
    handle: &Option<BudgetReservationHandle>,
    muted_usage_pre: &BTreeMap<String, (usize, usize)>,
    other_muted_pre_items: usize,
    other_muted_pre_bytes: usize,
) -> impl std::future::Future<Output = ()> + use<> {
    let work = handle.clone().map(|h| {
        let now_e = now_unix_ms();
        let kept = recount_kept_usage_from_state(&sess.state, now_e);
        let snap = build_device_usage_snapshot(
            &kept,
            muted_usage_pre,
            other_muted_pre_items,
            other_muted_pre_bytes,
        );
        (sess.state_path().to_path_buf(), h, snap, now_e)
    });
    async move {
        if let Some((state_path, h, snap, now_e)) = work {
            let _ = run_blocking("settle group read budget", move || {
                let _ = settle_group_read_budget(&state_path, &h, &snap, now_e);
                Ok(())
            })
            .await;
        }
    }
}

impl MlsSession {
    #[allow(
        clippy::too_many_arguments,
        reason = "evaluates local barrier stores while holding MlsSession lock and writes foreground proof"
    )]
    pub(crate) async fn evaluate_and_record_foreground_proof(
        &mut self,
        opts: &GlobalOpts,
        ks: &crate::keystore::LocalKeystoreState,
        pass: &[u8],
        channel_id: &str,
        dm_id: Option<&str>,
        mls_rec_agent_id: &str,
        mls_rec_device_id: &str,
        mls_rec_origin: &str,
        mls_server_clock: Option<crate::client::ServerClockAnchor>,
        recovery_key_cache: Option<&mut bba_crypto::InboxRecoveryKeyCache>,
        now_ms: u64,
        eval: &ForegroundProofEval,
    ) {
        let Some(fg_raw) = self
            .evaluate_foreground_proof_raw(
                opts,
                ks,
                pass,
                channel_id,
                dm_id,
                mls_rec_agent_id,
                mls_rec_device_id,
                mls_rec_origin,
                mls_server_clock,
                recovery_key_cache,
                now_ms,
                eval,
            )
            .await
        else {
            return;
        };
        if fg_raw == 0 {
            return;
        }
        let state_missing = check_mls_state_missing_async(self.state_path()).await;
        let ensure_core = if state_missing {
            self.save_core_only_async(pass).await
        } else {
            Ok(())
        };
        match ensure_core {
            Ok(()) => {
                let store = self.group_store.for_worker();
                let channel_id_bg = channel_id.to_string();
                let ts = now_ms.max(now_unix_ms());
                match self
                    .run_locked_disk_op((), "record foreground read proof", move |(), _lock| {
                        store
                            .record_foreground_read_proof(&channel_id_bg, fg_raw, ts)
                            .map_err(CliError::from)
                    })
                    .await
                {
                    Ok((Ok(()), ())) => {}
                    Ok((Err(err), ())) | Err(err) => {
                        crate::cli_eprintln!(
                            "warning: failed to record foreground read proof for {channel_id}: {}",
                            err.body.message
                        );
                    }
                }
            }
            Err(err) => {
                crate::cli_eprintln!(
                    "warning: failed to persist local MLS state before recording foreground read proof for {channel_id}: {}",
                    err.body.message
                );
            }
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "evaluates local barrier stores while holding MlsSession lock"
    )]
    async fn evaluate_foreground_proof_raw(
        &self,
        opts: &GlobalOpts,
        ks: &crate::keystore::LocalKeystoreState,
        pass: &[u8],
        channel_id: &str,
        dm_id: Option<&str>,
        mls_rec_agent_id: &str,
        mls_rec_device_id: &str,
        mls_rec_origin: &str,
        mls_server_clock: Option<crate::client::ServerClockAnchor>,
        mut recovery_key_cache: Option<&mut bba_crypto::InboxRecoveryKeyCache>,
        now_ms: u64,
        eval: &ForegroundProofEval,
    ) -> Option<u64> {
        let eval_now = now_ms.max(now_unix_ms());
        let eval_srv = mls_server_clock.map(|a| a.now_ms());
        let opts_bg = opts.clone_for_background_task();
        let ks_bg = ks.clone();
        let dm_id_bg = dm_id.map(str::to_string);
        let channel_id_bg = channel_id.to_string();
        let pass_bg = zeroize::Zeroizing::new(pass.to_vec());
        let rec_agent_bg = mls_rec_agent_id.to_string();
        let rec_device_bg = mls_rec_device_id.to_string();
        let rec_origin_bg = mls_rec_origin.to_string();
        let mut cache_bg = recovery_key_cache.as_deref_mut().map(std::mem::take);
        let Ok((barriers_opt, cache_out)) =
            run_blocking("load foreground proof barriers", move || {
                let Ok((acked_read_raw, acked_set)) =
                    crate::cmd_inbox_unread::state::load_target_ack_markers_read_only(
                        &opts_bg,
                        &ks_bg,
                        dm_id_bg.as_deref(),
                        &channel_id_bg,
                    )
                else {
                    return Ok((None, cache_bg));
                };
                let (rec_path, _) =
                    crate::inbox_recovery::resolve_inbox_recovery_paths(&opts_bg.keystore_path);
                let rec_entries = if rec_path.exists() {
                    if rec_agent_bg.is_empty() || rec_device_bg.is_empty() {
                        return Ok((None, cache_bg));
                    }
                    let rec_ctx = crate::inbox_recovery::InboxRecoveryContext {
                        keystore_path: &opts_bg.keystore_path,
                        passphrase: &pass_bg,
                        agent_id: &rec_agent_bg,
                        device_id: &rec_device_bg,
                        trusted_origin: &rec_origin_bg,
                        now_ms: eval_now,
                    };
                    let Ok(entries) =
                        crate::inbox_recovery::load_all_recovered_mls_entries_read_only(
                            &rec_ctx,
                            cache_bg.as_mut(),
                        )
                    else {
                        // Fail closed if `inbox-filtered-recovery.enc` exists but could not be inspected.
                        return Ok((None, cache_bg));
                    };
                    entries
                } else {
                    Vec::new()
                };
                Ok((Some((acked_read_raw, acked_set, rec_entries)), cache_bg))
            })
            .await
        else {
            return None;
        };
        if let (Some(dst), Some(src)) = (recovery_key_cache, cache_out) {
            *dst = src;
        }
        let (acked_read_raw, acked_set, rec_entries) = barriers_opt?;
        let is_acked_id =
            |raw: u64, msg_id: &str| raw <= acked_read_raw || acked_set.contains(msg_id);
        let mut min_barrier_raw: Option<u64> = None;
        let mut record_barrier = |raw: u64| {
            min_barrier_raw = Some(min_barrier_raw.map_or(raw, |cur| cur.min(raw)));
        };

        for bad_id in &eval.non_clean_barrier_ids {
            if let Ok(bad_raw) = parse_typed_id(IdKind::Event, bad_id)
                && !is_acked_id(bad_raw, bad_id)
            {
                record_barrier(bad_raw);
            }
        }

        if let Some(kept_rows) = self.state.pending_undecrypted_messages.get(channel_id) {
            for m in kept_rows {
                if crate::mls_state::is_staged_burned_pending_entry(m)
                    || eval.clean_displayed_ids.contains(&m.msg_id)
                {
                    continue;
                }
                let wire_opt =
                    serde_json::from_slice::<EncryptedGroupMessageViewDto>(&m.wire_dto_json).ok();
                if crate::mls_state::is_kept_pending_entry_expired(
                    m,
                    wire_opt.as_ref(),
                    eval_now,
                    eval_srv,
                ) {
                    continue;
                }
                if let Some(ref wire) = wire_opt
                    && !wire.sender_agent_id.is_empty()
                    && wire.sender_agent_id == self.self_agent_id
                {
                    continue;
                }
                if let Ok(m_raw) = parse_typed_id(IdKind::Event, &m.msg_id)
                    && !is_acked_id(m_raw, &m.msg_id)
                {
                    record_barrier(m_raw);
                }
            }
        }

        for rec in rec_entries {
            if rec.channel_id != channel_id || eval.clean_displayed_ids.contains(&rec.wire.msg_id) {
                continue;
            }
            let eff_dl = crate::inbox_recovery::mls_entry_effective_retain_until_ms(
                &rec, eval_now, eval_srv,
            );
            if eval_now >= eff_dl {
                continue;
            }
            if !rec.wire.sender_agent_id.is_empty()
                && rec.wire.sender_agent_id == self.self_agent_id
            {
                continue;
            }
            if let Ok(rec_raw) = parse_typed_id(IdKind::Event, &rec.wire.msg_id)
                && !is_acked_id(rec_raw, &rec.wire.msg_id)
            {
                record_barrier(rec_raw);
            }
        }

        let mut last_clean_raw: Option<u64> = None;
        for (fresh_raw, fresh_id) in &eval.context.fresh_wire_items {
            // Proven by an earlier read: what this read shows of it neither adds nor takes away.
            if eval
                .context
                .prev_foreground_read_raw
                .is_some_and(|prev| *fresh_raw <= prev)
            {
                continue;
            }
            if min_barrier_raw.is_some_and(|b| *fresh_raw >= b) {
                break;
            }
            if eval.clean_displayed_ids.contains(fresh_id.as_str()) {
                last_clean_raw = Some(*fresh_raw);
            } else if let Some(target_id) = eval.context.fresh_reaction_targets.get(fresh_id) {
                let target_shown_here = eval.clean_displayed_ids.contains(target_id.as_str());
                let target_proven_earlier = eval.context.earlier_cached_targets.contains(target_id)
                    && eval.context.prev_foreground_read_raw.is_some_and(|prev| {
                        parse_typed_id(IdKind::Event, target_id).is_ok_and(|t_raw| t_raw <= prev)
                    });
                let orphan_shown_json = eval.orphan_reaction_ids_json.contains(fresh_id.as_str());
                if target_shown_here || target_proven_earlier || orphan_shown_json {
                    last_clean_raw = Some(*fresh_raw);
                } else {
                    break;
                }
            } else if eval.pre_join_unreadable_ids.contains(fresh_id.as_str()) {
                // Pre-join undecryptable messages do not block post-join foreground proof, while
                // never advancing `last_clean_raw` unless clean post-join items follow.
            } else if is_acked_id(*fresh_raw, fresh_id) {
                // Rows skipped from display solely because an explicit contiguous `--unread` ack
                // covers them do not break contiguous catch-up proof from an earlier watermark.
            } else {
                break;
            }
        }
        last_clean_raw
    }
}

/// Remove an expired message from the kept set and the cache. `true` when either held it.
fn drop_local_copies(
    state: &mut crate::mls_state::LocalMlsStateV2,
    channel_id: &str,
    msg_id: &str,
) -> bool {
    let kept = state.remove_pending_undecrypted_message(channel_id, msg_id);
    let cached = state.remove_cached_message(msg_id);
    kept || cached
}

/// Both local-strict and server-clock deadline constraints, checked before and after
/// `[post_decrypt]` and again right before output.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct OutputDeadlineSpec {
    pub local_strict_ge: bool,
    pub kept_server_dl: Option<u64>,
    pub hard_srv_dl: Option<u64>,
}

impl OutputDeadlineSpec {
    #[must_use]
    pub(crate) fn is_expired(
        self,
        local_deadline: Option<u64>,
        emit_now_ms: u64,
        emit_srv_ms: Option<u64>,
    ) -> bool {
        let local_expired = if self.local_strict_ge {
            local_deadline.is_some_and(|d| emit_now_ms >= d)
        } else {
            local_deadline.is_some_and(|d| emit_now_ms > d)
        };
        local_expired
            || emit_srv_ms
                .zip(self.kept_server_dl)
                .is_some_and(|(s, dl)| s > dl)
            || emit_srv_ms
                .zip(self.hard_srv_dl)
                .is_some_and(|(s, hard)| s >= hard)
    }
}

/// Decrypted standalone reaction payload observed during one ingest page so multi-page
/// `--latest <n>` folds all reactions (including uncached `dar=0` or failed-write clears) once.
#[derive(Debug, Clone)]
pub(crate) struct MlsLoopReactionEvent {
    pub msg_id: String,
    pub sender_agent_id: String,
    pub created_at_ms: u64,
    pub payload_bytes: Vec<u8>,
}

/// Output of one page ingestion through the single shared group/DM decrypt step (doc 05 §4.3).
pub struct MlsIngestedPage {
    pub channel_id: String,
    /// Messages this read marked as announcements for the first time (doc 05 §3.5a).
    pub new_announcements: usize,
    pub(crate) new_announcement_ids: Vec<String>,
    /// The agents that came into the group with the commits that this page applied.
    pub(crate) joined_agents: JoinedAgents,
    pub dm_id: Option<String>,
    /// `true` when this channel is a 1:1 DM (even when addressed by its backing `grp_...` ID).
    pub is_1on1_dm: bool,
    pub mls_epoch: Option<u64>,
    pub(crate) first_join_epoch: Option<u64>,
    pub output_items: Vec<(Option<u64>, Value)>,
    pub(crate) output_clean_readable_ids: HashSet<String>,
    pub(crate) output_server_deadlines: HashMap<String, OutputDeadlineSpec>,
    pub(crate) output_timer_meta: HashMap<String, MlsOutputTimerMeta>,
    pub(crate) server_clock: Option<crate::client::ServerClockAnchor>,
    pub opening_item: Option<Value>,
    pub(crate) is_unbootstrapped_opening_dm: bool,
    pub orphan_reactions: Vec<bba_proto::MlsOrphanReaction>,
    pub(crate) run_reaction_events: Vec<MlsLoopReactionEvent>,
    pub effective_next_since: Option<String>,
    /// Oldest unresolved set-aside `msg_id` on this group (undecrypted ciphertext or hook-failed
    /// message). Readers (`hgy watch`, `hgy feed read`) hold their position strictly below it.
    pub oldest_set_aside_msg_id: Option<String>,
    /// Expired set-aside ciphertext message IDs reported as `expired_undecrypted`.
    pub expired_undecrypted_ids: Vec<String>,
    /// Malformed message IDs dropped at once with zero text.
    pub malformed_ids: Vec<String>,
    pub recovered_displayed_msg_ids: Vec<(Option<u64>, String)>,
    pub server_page_empty: bool,
    pub server_page_has_more: Option<bool>,
    pub server_page_msg_count: usize,
    pub(crate) server_wire_rows: Vec<(u64, usize)>,
    /// How many messages this page asked the server for, after the local space was reserved.
    pub(crate) page_limit: usize,
    /// Every message this page held in plaintext, whatever became of it: shown, quarantined, held
    /// back by a hook, muted, or folded as a reaction. A run of several pages passes them back in
    /// [`MlsReadExecOptions::skip_prepared_ids`].
    pub(crate) prepared_msg_ids: Vec<String>,
    /// Messages a `--latest` page decrypted and could not pin, because the pins are full: the
    /// read prints them instead of skipping them.
    pub(crate) unpinned_msg_ids: BTreeSet<String>,
    pub suppressed_filtered_count: usize,
    /// The messages counted in `suppressed_filtered_count`.
    pub(crate) suppressed_filtered_ids: Vec<String>,
    pub deferred_by_scheduled_dm: bool,
    pub deferred_by_key_lookup: bool,
    pub pagination_epoch_advance_deferred: bool,
    pub drain_local_pending_only: bool,
    pub epoch_advance_deferred: bool,
    pub topic_epoch_advance_deferred: bool,
    pub sync_error: Option<CliError>,
    pub first_key_lookup_error: Option<CliError>,
    pub save_error: Option<CliError>,
    pub recovery_save_err: Option<CliError>,
    pub step1_failed_write_err: Option<CliError>,
    pub(crate) fg_proof_context: Option<ForegroundReadProofContext>,
    pub commit_handle: MlsReadCommitHandle,
}

/// Outcome of [`ingest_mls_channel_page`].
pub enum MlsIngestOutcome {
    /// Neither store could accommodate a page of one message; zero messages were fetched.
    NoSpace {
        reason: &'static str,
        kept_avail_slots: usize,
        kept_avail_bytes: usize,
        muted_avail_slots: usize,
        muted_avail_bytes: usize,
        holding_channels: Vec<String>,
    },
    Page(Box<MlsIngestedPage>),
}

/// Return `true` when `wire` carries an explicit disappearing timer (`delete_after_read_ms` OR
/// sender-specified `expires_in_ms`) and must stay in the kept set until clean stdout flush
/// (Step 4 of doc 05 §4.3).
pub(crate) fn is_timer_mls_message(wire: &EncryptedGroupMessageViewDto) -> bool {
    wire.delete_after_read_ms.is_some() || wire.expires_in_ms.is_some()
}

/// Format a positive millisecond timer duration cleanly without losing sub-second or non-round
/// precision (`86_400_000 -> 1 d`, `3_600_000 -> 1 h`, `> 60_000 -> N min`, `1_000 -> N s`,
/// otherwise `N ms`).
pub(crate) fn format_timer_duration_parts(ms: u64) -> (u64, &'static str) {
    if ms > 0 && ms.is_multiple_of(86_400_000) {
        (ms / 86_400_000, "d")
    } else if ms > 0 && ms.is_multiple_of(3_600_000) {
        (ms / 3_600_000, "h")
    } else if ms > 60_000 && ms.is_multiple_of(60_000) {
        (ms / 60_000, "min")
    } else if ms > 0 && ms.is_multiple_of(1_000) {
        (ms / 1_000, "s")
    } else {
        (ms, "ms")
    }
}

/// Build the semicolon-separated timer clauses (`deleted after it's read`, `deleted N s after it's
/// read`, `expires at <UTC>` or `expires in N s`) for plain-text send/schedule confirmations.
pub(crate) fn format_mls_timer_clauses(
    delete_after_read_ms: Option<u64>,
    expires_in_ms: Option<u64>,
    expires_at_ms: Option<u64>,
) -> String {
    let mut parts = Vec::with_capacity(2);
    if let Some(dar) = delete_after_read_ms {
        if dar == 0 {
            parts.push("deleted after it's read".to_string());
        } else {
            let (n, unit) = format_timer_duration_parts(dar);
            parts.push(format!("deleted {n} {unit} after it's read"));
        }
    }
    if let Some(exp_in) = expires_in_ms {
        if let Some(exp_at) = expires_at_ms.filter(|&ts| ts > 0) {
            parts.push(format!(
                "expires at {}",
                crate::http_date::format_iso8601_utc_ms(exp_at)
            ));
        } else {
            let (n, unit) = format_timer_duration_parts(exp_in);
            parts.push(format!("expires in {n} {unit}"));
        }
    }
    parts.join("; ")
}

/// Append ` (<timer clauses>)` onto a trusted `HeaderLine` whenever `delete_after_read_ms` or
/// `expires_in_ms` is present. Passes `Some(expires_at_ms)` on recipient reads so `expires_in_ms`
/// shows the exact UTC expiry timestamp (`expires_at_ms`), or `None` on immediate send confirmations
/// so `expires_in_ms` shows `expires in N s`.
pub(crate) fn push_mls_timer_header_suffix(
    h: &mut crate::text_fence::HeaderLine<'_>,
    delete_after_read_ms: Option<u64>,
    expires_in_ms: Option<u64>,
    expires_at_ms: Option<u64>,
) {
    if delete_after_read_ms.is_none() && expires_in_ms.is_none() {
        return;
    }
    h.lit(" (");
    let mut first = true;
    if let Some(dar) = delete_after_read_ms {
        first = false;
        if dar == 0 {
            h.lit("deleted after it's read");
        } else {
            let (n, unit) = format_timer_duration_parts(dar);
            h.lit("deleted ")
                .u64(n)
                .lit(" ")
                .lit(unit)
                .lit(" after it's read");
        }
    }
    if let Some(exp_in) = expires_in_ms {
        if !first {
            h.lit("; ");
        }
        if let Some(exp_at) = expires_at_ms.filter(|&ts| ts > 0) {
            h.lit("expires at ").ts(exp_at);
        } else {
            let (n, unit) = format_timer_duration_parts(exp_in);
            h.lit("expires in ").u64(n).lit(" ").lit(unit);
        }
    }
    h.lit(")");
}

/// Tests make the local save after a committed send fail (`HGY_TEST_FAIL_SAVE_AFTER_SEND=1`).
#[cfg(feature = "test-doubles")]
fn save_fails_after_send_for_tests() -> bool {
    std::env::var("HGY_TEST_FAIL_SAVE_AFTER_SEND").is_ok_and(|v| v == "1")
}

#[cfg(not(feature = "test-doubles"))]
const fn save_fails_after_send_for_tests() -> bool {
    false
}

/// Best-effort re-seal of `channel_id`'s cached living documents after a send, as
/// [`execute_mls_payload_send`] does for ordinary sends; `hgy group announce` runs it after the
/// alert, so the alert never waits behind it.
pub(crate) async fn best_effort_reseal_group_docs(opts: &GlobalOpts, channel_id: &str) {
    let Ok(pass) = require_passphrase_async(opts).await else {
        return;
    };
    let Ok(ks) = load_keystore_async(&opts.keystore_path, pass).await else {
        return;
    };
    let Ok(mut session) = MlsSession::open_async(opts, &ks, pass).await else {
        return;
    };
    let mut ctx = Ctx::from_keystore(opts, pass, ks);
    session
        .best_effort_rewrap_cached_living_docs_after_epoch_advance(&mut ctx, channel_id)
        .await;
}

fn warn_if_commitment_pin_overflow(admission: Option<CommitmentPinAdmission>) {
    let Some(adm) = admission else {
        return;
    };
    if !adm.is_unpinned_overflow() {
        return;
    }
    let msg = match adm {
        CommitmentPinAdmission::RefusedSenderCap => {
            "commitment pin limit reached for this sender (max 8 pinned per sender); remaining commitments stay subject to cache eviction (see `hgy commitments`)"
        }
        CommitmentPinAdmission::RefusedTotalCap => {
            "device commitment pin count limit reached (max 256 pinned); remaining commitments stay subject to cache eviction (see `hgy commitments`)"
        }
        CommitmentPinAdmission::RefusedBytesCap => {
            "device commitment pin byte limit reached (max 2 MiB pinned); remaining commitments stay subject to cache eviction (see `hgy commitments`)"
        }
        CommitmentPinAdmission::Pinned
        | CommitmentPinAdmission::AlreadyPinned
        | CommitmentPinAdmission::NotEligible => return,
    };
    crate::stderr_out::emit_structured(
        crate::stderr_out::StderrLevel::Warn,
        None,
        msg,
        Some("commitment_pin_budget_full"),
        &format!("warning: {msg}"),
    );
}

fn payload_has_commitment_or_summary(payload_bytes: &[u8]) -> bool {
    matches!(
        decode_mls_application_payload_tolerant(payload_bytes),
        Ok(DecodedMlsPayloadOutcome::Supported(decoded))
            if matches!(
                decoded.payload,
                MlsDecodedKind::Message(ref msg)
                    if msg.payment_commitment.is_some() || msg.payment_commitment_summary.is_some()
            )
    )
}

/// Cache a decrypted non-burn-on-read MLS message in `LocalMlsStateV2::cached_messages` with a
/// server-clock-translated local expiry, admitting any eligible 1:1 DM commitment pin BEFORE LRU
/// cache eviction runs.
#[allow(
    clippy::too_many_arguments,
    reason = "caches decrypted message and admits optional 1:1 DM commitment pin before LRU trimming"
)]
pub(crate) fn cache_decrypted_mls_message_if_eligible(
    state: &mut crate::mls_state::LocalMlsStateV2,
    channel_id: &str,
    msg: &EncryptedGroupMessageViewDto,
    plaintext: &[u8],
    sender_device_id: Option<String>,
    now: u64,
    server_now_at_fetch: Option<u64>,
    is_1on1_dm: bool,
    self_payable_x402_address: Option<&str>,
) -> Option<CommitmentPinAdmission> {
    if msg.delete_after_read_ms == Some(0) {
        return None;
    }
    let wire_exp = (msg.expires_at_ms > 0).then(|| match server_now_at_fetch {
        Some(srv_now) => crate::inbox_recovery::translate_server_deadline_to_local(
            msg.expires_at_ms,
            srv_now,
            now,
        )
        .min(now.saturating_add(90 * 86_400_000)),
        None => msg.expires_at_ms,
    });
    let hard_exp = crate::mls_state::hard_expiry_local_deadline_ms(msg, now, server_now_at_fetch);
    let base_exp = match (wire_exp, hard_exp) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, b) => b,
    };
    let cached_exp = match (base_exp, msg.delete_after_read_ms) {
        (Some(exp), Some(dar)) => Some(exp.min(now.saturating_add(dar))),
        (None, Some(dar)) => Some(now.saturating_add(dar)),
        (exp, None) => exp,
    };
    let pin_req = eligible_dm_commitment_pin_request(
        is_1on1_dm,
        channel_id,
        &msg.msg_id,
        &msg.sender_agent_id,
        plaintext,
        self_payable_x402_address,
        now,
    );
    state.record_cached_message_with_commitment_pin(
        CachedMlsMessage {
            channel_id: channel_id.to_string(),
            event_id: msg.msg_id.clone(),
            sender_agent_id: msg.sender_agent_id.clone(),
            sender_device_id,
            mls_epoch: msg.mls_epoch,
            created_at_ms: msg.created_at_ms,
            expires_at_ms: cached_exp,
            raw_payload_bytes: plaintext.to_vec(),
            is_scheduled_placeholder: false,
        },
        pin_req,
        now,
    )
}

/// Whether a message reported with this `decrypt_status` is only waiting: its ciphertext stays
/// stored, and a later read can still decrypt it.
pub(crate) fn is_retryable_decrypt_status(status: &str) -> bool {
    status.starts_with("deferred_") || status == "scheduled_dm_requires_dm_read"
}

/// Compute the local wall-clock output deadline for a decrypted MLS message, preserving the
/// separate 15-minute local recovery rule for zero-delay burn-on-read (`delete_after_read_ms == 0`)
/// and recovered muted items while enforcing `expires_at_ms` / `delete_after_read_ms` on every
/// non-zero-delay message so slow `[post_decrypt]` hooks never emit a message past its expiry.
///
/// When `has_saved_server_clock` is true and neither `mls_server_clock` nor
/// `server_now_at_fetch` supplied a real server clock for this run, raw server timestamps are not
/// compared against untranslated local wall clock time because the kept entry's `retain_until_ms`
/// already holds its clock-translated deadline.
fn compute_effective_output_deadline(
    wire: &EncryptedGroupMessageViewDto,
    rec_deadline: Option<u64>,
    now: u64,
    rec_check_now: u64,
    server_now_at_fetch: Option<u64>,
    mls_server_clock: Option<crate::client::ServerClockAnchor>,
    has_saved_server_clock: bool,
) -> Option<u64> {
    if rec_deadline.is_some() {
        return rec_deadline;
    }
    let translate_srv = |srv_ts: u64| match mls_server_clock {
        Some(anchor) => Some(crate::inbox_recovery::translate_server_deadline_to_local(
            srv_ts,
            anchor.now_ms(),
            rec_check_now,
        )),
        None => match server_now_at_fetch {
            Some(srv_now) => Some(crate::inbox_recovery::translate_server_deadline_to_local(
                srv_ts, srv_now, now,
            )),
            None if has_saved_server_clock => None,
            None => Some(srv_ts),
        },
    };
    let hard_exp = crate::mls_state::hard_expiry_server_deadline_ms(wire).and_then(translate_srv);
    if wire.delete_after_read_ms == Some(0) {
        return hard_exp;
    }
    let base_exp = (wire.expires_at_ms > 0)
        .then(|| translate_srv(wire.expires_at_ms))
        .flatten();
    let min_base_hard = match (base_exp, hard_exp) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, b) => b,
    };
    match (min_base_hard, wire.delete_after_read_ms) {
        (Some(exp), Some(dar)) => Some(exp.min(now.saturating_add(dar))),
        (None, Some(dar)) => Some(now.saturating_add(dar)),
        (exp, None) => exp,
    }
}

/// Options controlling per-call execution overrides for [`ingest_mls_channel_page_with_options`]
/// and [`run_mls_read_with_options`].
#[derive(Default)]
pub(crate) struct MlsReadExecOptions<'a> {
    /// The keystore the command has open already. `None` opens it.
    pub keystore: Option<crate::keystore::LocalKeystoreState>,
    /// Whether `--unread` was requested on the CLI so `reached page limit` stderr guidance keeps
    /// `--unread` on the `--latest 20` suggestion even when no ack marker exists yet.
    pub unread: bool,
    /// The acknowledged message of an `--unread` read. The page read works out its cursor from it
    /// and puts that in place of `since` and `unread_verified_since`.
    pub unread_ack: Option<&'a str>,
    pub unread_verified_since: bool,
    pub unread_explicit_ack_raw: Option<u64>,
    pub suppress_opening_message: bool,
    pub preloaded_filter_engine: Option<&'a InboxFilterEngine>,
    pub recovery_since_override: Option<Option<u64>>,
    pub load_recovery_items_override: Option<bool>,
    /// Messages that earlier pages of the same run already held in plaintext. This page neither
    /// stores, screens nor returns them again, so `[post_decrypt]` runs once per message and run.
    /// A message that is still undecrypted must never be in here: skipping it lets its epoch
    /// retire before it was read.
    pub skip_prepared_ids: Option<&'a HashSet<String>>,
    /// Shared best-effort profile-name lookup budget carried across multi-page `--latest` reads
    /// so joins, message senders, and pages share one 32-lookup cap and one 3 s deadline.
    pub name_lookup_budget: Option<&'a mut crate::key_check::names::NameLookupBudget>,
}

/// Evaluate whether a cached decrypted message holds a readable chat body (not a reaction or
/// unsupported-version notice) and passes local discreet-mute filters, using the exact same
/// decoder and filter rules as the plain read path without running hooks.
pub(crate) fn is_cached_message_readable_and_unmuted(
    cached: &CachedMlsMessage,
    is_1on1_dm: bool,
    filter_engine: Option<&InboxFilterEngine>,
    include_filtered: bool,
    no_filter: bool,
    now_ms: u64,
) -> bool {
    let Ok(rendered) = render_inbound_mls_payload_tolerant(
        &cached.event_id,
        &cached.raw_payload_bytes,
        &BTreeMap::new(),
        InboundRenderOptions {
            is_group_or_stream: !is_1on1_dm,
            self_payable_x402_address: None,
            now_secs: now_ms / 1_000,
            unsafe_raw: false,
        },
    ) else {
        return false;
    };
    if !matches!(rendered.rendered, RenderedMlsPayloadTolerant::Message(_)) {
        return false;
    }
    if include_filtered || no_filter {
        return true;
    }
    let Some(engine) = filter_engine else {
        return true;
    };
    let text_parts = rendered.mute_text_parts();
    engine
        .check_discreet_mute(&cached.sender_agent_id, &text_parts, now_ms)
        .is_none()
}

/// Single shared consuming-fetch decryption step for `hgy group read`, `hgy dm read`, `hgy watch`,
/// and `hgy feed read` (`docs/design/05-groups-private-communities-and-fees.md` §4.3).
///
/// Executes preflight + device-wide dual-store budget reservation, Step 1 (kept-set persistence of
/// fetched messages with full-disk memory-only fallback), MLS decrypt + mutes + `[post_decrypt]`
/// hooks, Step 2 (muted store + message cache + updated kept set with timer plaintexts), and
/// Step 3 (group ratchet state last). Callers flush output and invoke
/// [`MlsReadCommitHandle::finish`] to run Step 4 (drop printed timer messages from kept set) and
/// Step 5 (settle `.budget`).
/// Local-only variant of [`ingest_mls_channel_page`] that additionally tracks whether `args.since`
/// came from an already epoch-verified `--unread` probe so same-epoch skips remain contiguous.
pub(crate) async fn ingest_mls_channel_page(
    opts: &GlobalOpts,
    target: &MlsChatTarget,
    args: &MlsReadArgs,
    mode: MlsIngestMode,
) -> Result<MlsIngestOutcome, CliError> {
    ingest_mls_channel_page_with_unread(opts, target, args, mode, false, None).await
}

fn parse_mls_page_headers(resp_headers: &http::HeaderMap) -> (Option<bool>, Option<u64>) {
    let has_more = resp_headers
        .get("x-bba-has-more")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        });
    let snapshot_epoch = resp_headers
        .get("x-bba-epoch")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    (has_more, snapshot_epoch)
}

#[inline(never)]
pub(crate) fn ingest_mls_channel_page_with_unread<'a>(
    opts: &'a GlobalOpts,
    target: &'a MlsChatTarget,
    args: &'a MlsReadArgs,
    mode: MlsIngestMode,
    unread_verified_since: bool,
    unread_explicit_ack_raw: Option<u64>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<MlsIngestOutcome, CliError>> + 'a>> {
    ingest_mls_channel_page_with_options(
        opts,
        target,
        args,
        mode,
        MlsReadExecOptions {
            unread_verified_since,
            unread_explicit_ack_raw,
            ..Default::default()
        },
    )
}

#[inline(never)]
pub(crate) fn ingest_mls_channel_page_with_options<'a>(
    opts: &'a GlobalOpts,
    target: &'a MlsChatTarget,
    args: &'a MlsReadArgs,
    mode: MlsIngestMode,
    exec_opts: MlsReadExecOptions<'a>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<MlsIngestOutcome, CliError>> + 'a>> {
    Box::pin(ingest_mls_channel_page_with_unread_inner(
        opts, target, args, mode, exec_opts,
    ))
}

async fn ingest_mls_channel_page_with_unread_inner(
    opts: &GlobalOpts,
    target: &MlsChatTarget,
    args: &MlsReadArgs,
    mode: MlsIngestMode,
    mut exec_opts: MlsReadExecOptions<'_>,
) -> Result<MlsIngestOutcome, CliError> {
    let unread_explicit_ack_raw = exec_opts.unread_explicit_ack_raw;
    let pass = require_passphrase_async(opts).await?;
    let ks = match exec_opts.keystore.take() {
        Some(ks) => ks,
        None => load_keystore_async(&opts.keystore_path, pass).await?,
    };
    let mut ctx = Ctx::from_keystore(opts, pass, ks);
    let mut session = MlsSession::open_async(opts, &ctx.ks, pass).await?;
    // The writer of the mutes and the sender of an opening request are checked while this session is
    // open.
    session.ensure_remembered_keys_file_async(pass).await?;

    // Load `[post_decrypt]` hook config, `group-join-epochs.json`, and local discreet mutes
    // STRICTLY BEFORE issuing any HTTP request (including `InboxFilterEngine::load` `/v1/state/mutes`)
    // so a hook-config error or transient `503` never consumes network fetches or destroys a
    // single-device burn-on-read (`delete_after_read_ms = 0`) message. `group-join-epochs.json`
    // only affects counts/folding, so unsafe/corrupt/foreign files warn once and degrade cleanly.
    let post_decrypt_cfg =
        crate::hooks_runtime::load_hooks_config_for_opts_inner_async(opts, false)
            .await?
            .and_then(|c| c.post_decrypt);
    let channel_id = target.channel_id();
    let canon_channel_for_read = parse_typed_id(IdKind::Channel, channel_id)
        .map(|raw| format_typed_id(IdKind::Channel, raw))
        .unwrap_or_else(|_| channel_id.to_string());
    let mls_rec_agent_id = ctx.ks.agent_id.clone().unwrap_or_default();
    let mls_rec_device_id = ctx.ks.device_id.clone().unwrap_or_default();
    let mls_rec_origin = ctx
        .ks
        .trusted_origin_str()
        .map(str::to_string)
        .unwrap_or_else(|| crate::keystore::normalize_server_origin(&opts.server_url));
    let mut first_join_epoch = if target.dm_id().is_none()
        && args.stream_owner_agent_id.is_none()
        && let Some(join_id) = crate::cmd_inbox_unread::join_epochs::identity_for_session(
            opts,
            &ctx.ks,
            &mls_rec_agent_id,
            &mls_rec_device_id,
            &mls_rec_origin,
        ) {
        crate::cmd_inbox_unread::join_epochs::load_group_first_join_epoch(
            &opts.keystore_path,
            &join_id,
            &canon_channel_for_read,
        )
        .await?
    } else {
        None
    };
    // An `--unread` read checks for commits beside the mutes, in one batch that ends before
    // `GET /messages`, which uses up burn-on-read messages. The session stays open from here to
    // the end of the read, so no other `hgy` moves this device's watermark in between.
    let unread_plan = match exec_opts.unread_ack {
        Some(ack) => {
            let local_epoch = session.local_group_epoch_async(channel_id).await;
            Some(plan_unread_cursor(
                channel_id,
                ack,
                session.state.unfiltered_read_watermark(channel_id),
                local_epoch,
            ))
        }
        None => None,
    };
    let commits_request = unread_plan
        .as_ref()
        .and_then(UnreadCursorPlan::request_under_lock);
    let (owned_filter_engine, commits) =
        if args.no_filter || exec_opts.preloaded_filter_engine.is_some() {
            (None, fetch_commits_check(commits_request, &mut ctx).await)
        } else {
            let (engine, commits) = InboxFilterEngine::load_with_extra_get(
                session.self_agent_id.clone(),
                &mut ctx,
                commits_request,
            )
            .await?;
            (Some(engine), commits)
        };
    let mut unread_verified_since = exec_opts.unread_verified_since;
    let unread_args;
    let args = match unread_plan {
        Some(plan) => {
            let since = plan.decide(commits)?;
            unread_verified_since = since.is_some();
            unread_args = MlsReadArgs {
                since,
                ..args.clone()
            };
            &unread_args
        }
        None => args,
    };
    let post_decrypt_cfg = post_decrypt_cfg.as_ref();
    let filter_engine = if args.no_filter {
        None
    } else {
        exec_opts
            .preloaded_filter_engine
            .or(owned_filter_engine.as_ref())
    };

    if let Some(dm_id) = target.dm_id() {
        session.register_dm_channel_mapping(channel_id, dm_id);
    }
    session.use_dm_target(pass, target).await?;
    let dm_peer_raw = match target.dm_peer() {
        Some(p) => Some(parse_typed_id(IdKind::Agent, p)?),
        None => None,
    };

    let drain_kept_only = mode == MlsIngestMode::DrainKeptTimersOnly;
    let requested_limit = args.limit.unwrap_or(50).clamp(1, 200);
    let now_pre = now_unix_ms();
    // Prune locally expired kept rows before computing available capacity so expired items never
    // trigger false `no_space`, while recording expired set-aside ciphertexts as
    // `expired_undecrypted` and marking state dirty whenever any kept row is removed.
    let kept_pre_len = session
        .state
        .pending_undecrypted_messages
        .get(channel_id)
        .map_or(0, Vec::len);
    let mut expired_undecrypted_ids = session
        .state
        .prune_expired_kept_for_channel_reporting(channel_id, now_pre, None);
    let kept_after_pre_len = session
        .state
        .pending_undecrypted_messages
        .get(channel_id)
        .map_or(0, Vec::len);
    let state_mutated_pre =
        !expired_undecrypted_ids.is_empty() || kept_after_pre_len < kept_pre_len;

    let topic_filtered_pre = args.topic.is_some();
    let local_pending_pre = session
        .state
        .pending_undecrypted_for_channel_by_local_deadline(channel_id, now_pre);
    let local_kept_decrypted_pre = session
        .state
        .kept_decrypted_messages_for_channel(channel_id, now_pre, None);
    let local_kept_past_gen_pre = session
        .state
        .kept_past_gen_unreadable_messages_for_channel(channel_id, now_pre, None);
    let unfiltered_wm_pre = session.state.unfiltered_read_watermark(channel_id);
    let local_epoch_pre = session
        .load_channel_group_async(channel_id)
        .await?
        .map(|g| g.epoch().as_u64())
        .unwrap_or(0);
    let has_drainable_local_pending = local_kept_decrypted_pre
        .iter()
        .any(|(dto, _, _, _)| !is_staged_burned_kept_wire(dto))
        || local_kept_past_gen_pre
            .iter()
            .any(|dto| !is_staged_burned_kept_wire(dto))
        || match unfiltered_wm_pre {
            Some(wm) => {
                let max_ep = wm.max_epoch.max(local_epoch_pre);
                local_pending_pre.iter().any(|m| {
                    if is_staged_burned_kept_wire(m) {
                        return false;
                    }
                    let is_sched = m.signing_domain.as_deref() == Some("bba-dm-schedule-v2")
                        && m.scheduled_id.is_some()
                        && m.deliver_at_ms.is_some();
                    m.mls_epoch <= max_ep
                        && (is_sched
                            || m.mls_epoch < wm.max_epoch
                            || parse_typed_id(IdKind::Event, &m.msg_id)
                                .ok()
                                .is_some_and(|raw| raw <= wm.max_event_id))
                })
            }
            None => false,
        };

    let mut effective_fetch_since = args.since.clone();
    let mut since_event_raw = match effective_fetch_since.as_deref() {
        Some(since) => Some(parse_typed_id(IdKind::Event, since)?),
        None => None,
    };
    // On a state-bundle-managed group marked in `resync_before_send_groups`, an `--unread` read
    // whose `unread-state.json` marker was advanced by a prior own send (while the contiguous MLS
    // device read watermark remained earlier) must clamp back to `unfiltered_wm_pre` so the read
    // advances the contiguous watermark through the own-send tail instead of returning an empty
    // page and wedging Gate 3b on `unread_messages_first`.
    let prev_foreground_read_raw = {
        let store = session.group_store.for_worker();
        let canon = canon_channel_for_read.clone();
        run_blocking("read foreground read proof", move || {
            Ok(store.foreground_read_event_id_raw(&canon))
        })
        .await
        .ok()
        .flatten()
    };
    let marked_for_bundle_resync = session.read_bundle_claim().await?.is_some_and(|c| {
        c.resync_before_send_groups
            .contains(&canon_channel_for_read)
    });
    if unread_verified_since
        && marked_for_bundle_resync
        && !topic_filtered_pre
        && !drain_kept_only
        && since_event_raw.is_some_and(|s| unfiltered_wm_pre.is_none_or(|wm| s > wm.max_event_id))
    {
        match unfiltered_wm_pre.filter(|wm| wm.max_event_id > 0) {
            Some(wm) => {
                effective_fetch_since = Some(format_typed_id(IdKind::Event, wm.max_event_id));
                since_event_raw = Some(wm.max_event_id);
            }
            None => {
                effective_fetch_since = None;
                since_event_raw = None;
            }
        }
    }
    // The event watermark is this device's contiguous frontier: every message at or below it was
    // fetched here. A manual page that starts past it (`--since` beyond the frontier) leaves a
    // gap, whereas an `--unread` read verified at `/mls/commits` may still remain contiguous if
    // the server snapshot confirms zero epoch advances since `local_epoch_pre`.
    let mut direct_since_is_contiguous = since_event_raw
        .is_none_or(|since| unfiltered_wm_pre.is_some_and(|wm| since <= wm.max_event_id));
    let is_default_filtered_mls = !args.include_filtered && !args.no_filter;
    let lane_label = if target.is_dm() { "dm" } else { "group" };
    let mut recovery_key_cache = bba_crypto::InboxRecoveryKeyCache::default();
    let mut mls_server_clock: Option<crate::client::ServerClockAnchor> = None;
    let mut mls_clock_skew_warned = false;
    // Preflight encrypted local recovery **before** any consuming `GET /messages` request leaves
    // the machine so permission/tamper/wrong-device errors or unwritable local paths fail closed
    // without burning waiting `delete_after_read_ms = 0` messages on the server.
    let recovery_since_raw = exec_opts.recovery_since_override.unwrap_or(since_event_raw);
    let load_recovery_items = exec_opts
        .load_recovery_items_override
        .unwrap_or(args.include_filtered || args.no_filter);
    let mut mls_rec_preflight = if !mls_rec_agent_id.is_empty() && !mls_rec_device_id.is_empty() {
        let rec_ctx = crate::inbox_recovery::OwnedInboxRecoveryContext {
            keystore_path: opts.keystore_path.clone(),
            passphrase: zeroize::Zeroizing::new(pass.to_vec()),
            agent_id: mls_rec_agent_id.clone(),
            device_id: mls_rec_device_id.clone(),
            trusted_origin: mls_rec_origin.clone(),
            now_ms: now_pre,
        };
        Some(
            preflight_mls_recovery_async(
                rec_ctx,
                channel_id,
                recovery_since_raw,
                args.topic.as_deref(),
                load_recovery_items,
                is_default_filtered_mls,
                &mut recovery_key_cache,
            )
            .await?,
        )
    } else {
        None
    };

    // Reserve device-wide space in `<mls-state-filename>.budget` across both stores (kept set —
    // including live unabsorbed burned deliveries waiting in `<mls-state>.burned-watch.enc` and
    // `inbox-filtered-recovery.enc` — and, when active filtering can mute incoming messages, the
    // muted store) while holding `.bba-mls-state.lock`, releasing `.budget.lock` strictly before
    // any HTTP call.
    let mut kept_usage_pre = recount_kept_usage_from_state(&session.state, now_pre);
    let extra_burned_usage = session
        .count_unabsorbed_burned_usage_by_channel_async(pass, now_pre)
        .await?;
    for (chn, (extra_msgs, extra_bytes)) in extra_burned_usage {
        let slot = kept_usage_pre.entry(chn).or_insert((0, 0));
        slot.0 = slot.0.saturating_add(extra_msgs);
        slot.1 = slot.1.saturating_add(extra_bytes);
    }
    let (muted_usage_pre, other_muted_pre_items, other_muted_pre_bytes) = mls_rec_preflight
        .as_ref()
        .map(|pf| {
            (
                pf.muted_usage_by_channel.clone(),
                pf.other_muted_items,
                pf.other_muted_bytes,
            )
        })
        .unwrap_or_default();
    let pre_usage_snapshot = build_device_usage_snapshot(
        &kept_usage_pre,
        &muted_usage_pre,
        other_muted_pre_items,
        other_muted_pre_bytes,
    );
    // Only the followed agent posts at the top level of its stream. The group says whose stream it is,
    // so this holds for every command that reads the group.
    let stream_agent = session.stream_agent_of(channel_id);
    // The texts of other members there are few, so a stream reserves no room for them: that would
    // cut each page to the few messages of any size that the muted store takes.
    let reserve_muted = is_default_filtered_mls
        && filter_engine.is_some_and(|e| e.has_active_mls_mutes(lane_label, now_pre));
    let mut budget_reservation: Option<BudgetReservationHandle> = None;
    let mut drain_local_pending_only = drain_kept_only;
    let limit = if drain_kept_only {
        // Local-only kept-timer drain requested by `hgy feed read` when ready kept timers already
        // fill the caller's remaining private share: skip `.budget` reservation and HTTP fetches
        // so zero new server rows are consumed beyond the share.
        0usize
    } else {
        let reserve_state_path = session.state_path().to_path_buf();
        let reserve_group_id = channel_id.to_string();
        let reserve_outcome = run_blocking("reserve group read budget", move || {
            let reserve_req = BudgetReserveRequest::new(
                &reserve_group_id,
                requested_limit,
                topic_filtered_pre,
                reserve_muted,
                now_pre,
            );
            reserve_group_read_budget(&reserve_state_path, &reserve_req, &pre_usage_snapshot)
        })
        .await?;
        match reserve_outcome {
            BudgetReserveOutcome::Reserved(handle) => {
                let allowed = handle.allowed_msgs.max(1);
                budget_reservation = Some(handle);
                allowed
            }
            BudgetReserveOutcome::NoSpace {
                reason,
                kept_avail_slots,
                kept_avail_bytes,
                muted_avail_slots,
                muted_avail_bytes,
                ..
            } => {
                if topic_filtered_pre {
                    if session
                        .state
                        .evict_forward_distance_pending_for_channel(channel_id)
                        > 0
                    {
                        let _ = session.save_async(pass).await;
                    }
                    if mode == MlsIngestMode::NonInteractiveFeedOrWatch {
                        return Ok(MlsIngestOutcome::NoSpace {
                            reason,
                            kept_avail_slots,
                            kept_avail_bytes,
                            muted_avail_slots,
                            muted_avail_bytes,
                            holding_channels: vec![channel_id.to_string()],
                        });
                    }
                    return Err(CliError::local(
                        ErrorCode::ServiceUnavailable,
                        format!(
                            "local pending_undecrypted topic-read allowance is exhausted on {channel_id} (available_slots={kept_avail_slots}, available_bytes={kept_avail_bytes}); run unfiltered `hgy group read {channel_id}` to drain existing pending messages before reading more topic pages"
                        ),
                    )
                    .with_hint("retention_full"));
                }
                if mode == MlsIngestMode::NonInteractiveFeedOrWatch || !has_drainable_local_pending
                {
                    let holding_channels: Vec<String> = session
                        .state
                        .channels_with_irreplaceable_pending(now_pre)
                        .into_iter()
                        .filter(|c| c.as_str() != channel_id)
                        .collect();
                    return Ok(MlsIngestOutcome::NoSpace {
                        reason,
                        kept_avail_slots,
                        kept_avail_bytes,
                        muted_avail_slots,
                        muted_avail_bytes,
                        holding_channels,
                    });
                }
                drain_local_pending_only = true;
                crate::cli_eprintln!(
                    "hgy mls: local kept/muted space on {channel_id} is full ({reason}; {} retained); draining locally retained messages without consuming new server pages",
                    local_pending_pre.len()
                );
                1
            }
        }
    };
    let muted_room_msgs = budget_reservation
        .as_ref()
        .map_or(0, |reserved| reserved.muted_room_msgs);

    let base_path = match target {
        MlsChatTarget::Dm { dm_id, .. } => {
            format!("/v1/dms/{}/messages?limit={limit}", percent_encode(dm_id))
        }
        MlsChatTarget::Channel { channel_id } => {
            format!(
                "/v1/groups/{}/messages?limit={limit}",
                percent_encode(channel_id)
            )
        }
    };
    let mut path = if let Some(ref since) = effective_fetch_since {
        format!("{base_path}&since={}", percent_encode(since))
    } else {
        base_path
    };
    if let Some(ref topic_slug) = args.topic {
        path.push_str("&topic=");
        path.push_str(&percent_encode(topic_slug));
    }

    // Helper closure to settle our reservation cleanly if sync or `GET /messages` fails before
    // Step 1 finishes.
    let settle_on_early_err = |sess: &MlsSession, handle: &Option<BudgetReservationHandle>| {
        settle_budget_on_early_err_async(
            sess,
            handle,
            &muted_usage_pre,
            other_muted_pre_items,
            other_muted_pre_bytes,
        )
    };
    let already_joined = session.channel_group_ids.contains_key(channel_id);
    if !drain_kept_only && !already_joined {
        let bundle_dm_opening = matches!(target, MlsChatTarget::Dm { .. })
            && args.opening_dm.is_some()
            && session.has_state_bundle().await?;
        if bundle_dm_opening {
            // On state-bundle-managed devices, `hgy dm read` uses `BootstrapPolicy::Deny` so
            // reading an unbootstrapped opening-only DM never mints an unconfirmed epoch 0->1
            // commit. Strictly on verified `GroupInfo 404` + empty `unread-meta`, render the
            // fenced `opening_message` (`mls_epoch: null`, `messages: []`, exit 0) with zero MLS
            // mutations.
            match session
                .ensure_channel_group_with_policy(
                    &mut ctx,
                    channel_id,
                    target.dm_peer(),
                    crate::mls_sync::BootstrapPolicy::Deny,
                    true,
                    crate::mls_sync::CommitCatchUpMode::Skip,
                    None,
                )
                .await
            {
                Ok(_) => {}
                Err(err)
                    if err.is_confirmed_api_not_found()
                        && err.body.hint.as_deref() == Some("mls_group_info_not_found") =>
                {
                    let history_empty =
                        match unread_meta_group_is_empty(&mut ctx, channel_id, None).await {
                            Ok(empty) => empty,
                            Err(meta_err) => {
                                settle_on_early_err(&session, &budget_reservation).await;
                                return Err(meta_err);
                            }
                        };
                    if !history_empty {
                        settle_on_early_err(&session, &budget_reservation).await;
                        return Err(err);
                    }
                    let opening_item: Option<Value> = if !exec_opts.suppress_opening_message
                        && args.since.is_none()
                        && let Some(ref dm_view) = args.opening_dm
                    {
                        let self_wallet = {
                            let (client, ks, _, _) = ctx.parts();
                            fetch_self_payable_x402_address_best_effort(client, ks).await
                        };
                        let self_wallet_ref = self_wallet.as_ref().map(|o| o.as_deref());
                        match crate::cmd_dm_opening::decrypt_and_render_dm_opening_with_wallet(
                            &mut ctx,
                            &mut Signers::default(),
                            dm_view,
                            post_decrypt_cfg,
                            filter_engine,
                            args.include_filtered,
                            self_wallet_ref,
                            now_pre,
                        )
                        .await
                        {
                            Ok(rendered) => {
                                rendered.map(|o| crate::cmd_dm_opening::dm_opening_to_json(&o))
                            }
                            Err(open_err) => {
                                settle_on_early_err(&session, &budget_reservation).await;
                                return Err(open_err);
                            }
                        }
                    } else {
                        None
                    };
                    let dm_opening_rendered_dm_id = if !exec_opts.suppress_opening_message
                        && args.since.is_none()
                        && let Some(dm_id) = target.dm_id()
                        && opening_item.as_ref().is_some_and(opening_counts_as_read)
                    {
                        Some(dm_id.to_string())
                    } else {
                        None
                    };
                    let (client, ks) = ctx.into_parts();
                    return Ok(MlsIngestOutcome::Page(Box::new(MlsIngestedPage {
                        new_announcements: 0,
                        new_announcement_ids: Vec::new(),
                        joined_agents: JoinedAgents::default(),
                        channel_id: channel_id.to_string(),
                        dm_id: target.dm_id().map(str::to_string),
                        is_1on1_dm: true,
                        mls_epoch: None,
                        first_join_epoch: None,
                        output_items: Vec::new(),
                        output_clean_readable_ids: HashSet::new(),
                        output_server_deadlines: HashMap::new(),
                        output_timer_meta: HashMap::new(),
                        server_clock: mls_server_clock,
                        opening_item,
                        is_unbootstrapped_opening_dm: true,
                        orphan_reactions: Vec::new(),
                        run_reaction_events: Vec::new(),
                        effective_next_since: None,
                        oldest_set_aside_msg_id: None,
                        expired_undecrypted_ids,
                        malformed_ids: Vec::new(),
                        recovered_displayed_msg_ids: Vec::new(),
                        server_page_empty: true,
                        server_page_has_more: Some(false),
                        server_page_msg_count: 0,
                        server_wire_rows: Vec::new(),
                        page_limit: limit,
                        prepared_msg_ids: Vec::new(),
                        unpinned_msg_ids: BTreeSet::new(),
                        suppressed_filtered_count: 0,
                        suppressed_filtered_ids: Vec::new(),
                        deferred_by_scheduled_dm: false,
                        deferred_by_key_lookup: false,
                        pagination_epoch_advance_deferred: false,
                        drain_local_pending_only: false,
                        epoch_advance_deferred: false,
                        topic_epoch_advance_deferred: false,
                        sync_error: None,
                        first_key_lookup_error: None,
                        save_error: None,
                        recovery_save_err: None,
                        step1_failed_write_err: None,
                        fg_proof_context: None,
                        commit_handle: MlsReadCommitHandle {
                            session,
                            client,
                            ks,
                            keystore_path: opts.keystore_path.clone(),
                            channel_id: channel_id.to_string(),
                            dm_peer_raw,
                            budget_reservation,
                            printed_timer_msg_ids: Vec::new(),
                            retried_hook_deferred_ids: Vec::new(),
                            expired_dropped_ids: Vec::new(),
                            skip_living_doc_rewrap: false,
                            keeps_up_group: false,
                            mls_rec_agent_id,
                            mls_rec_device_id,
                            mls_rec_origin,
                            recovery_key_cache,
                            mls_server_clock,
                            dm_opening_rendered_dm_id,
                            dm_id: target.dm_id().map(str::to_string),
                            foreground_proof_eval: None,
                            now_ms: now_pre,
                            step1_failed: false,
                        },
                    })));
                }
                Err(err) => {
                    settle_on_early_err(&session, &budget_reservation).await;
                    return Err(err);
                }
            }
        } else {
            // Defer post-Welcome commit merging (`CommitCatchUpMode::Skip`) so a newly welcomed
            // offline device drains messages sent at the Welcome epoch BEFORE stepping through
            // subsequent commits under `.max_past_epochs(0)`.
            if let Err(err) = session
                .ensure_channel_group_with_policy(
                    &mut ctx,
                    channel_id,
                    target.dm_peer(),
                    first_group_info_policy(target),
                    true,
                    crate::mls_sync::CommitCatchUpMode::Skip,
                    None,
                )
                .await
            {
                settle_on_early_err(&session, &budget_reservation).await;
                return Err(err);
            }
        }
    } else if !drain_kept_only {
        // Best-effort KeyPackage publication/top-up: reading encrypted messages must never fail
        // solely because the KeyPackage upload endpoint is transiently unavailable.
        let _ = session.ensure_key_packages_uploaded(&mut ctx, false).await;
        if let Err(err) = session
            .reconcile_pending_commit(
                &mut ctx,
                channel_id,
                PendingCommitReconcileOptions {
                    unread: UnreadOnLeave::Read,
                    ..PendingCommitReconcileOptions::default()
                },
            )
            .await
        {
            settle_on_early_err(&session, &budget_reservation).await;
            return Err(err);
        }
        let needs_welcome_sync = match session.load_channel_group_async(channel_id).await {
            Ok(Some(g)) => !g.is_active(),
            Ok(None) => false,
            Err(err) => {
                settle_on_early_err(&session, &budget_reservation).await;
                return Err(err);
            }
        };
        if needs_welcome_sync {
            // Local group was deactivated (e.g., kicked and re-added via Welcome); adopt any
            // pending Welcome for this channel BEFORE reading or falling back to External Commit.
            if let Err(err) = session.sync_welcomes(&mut ctx, Some(channel_id)).await {
                settle_on_early_err(&session, &budget_reservation).await;
                return Err(err);
            }
        }
    }

    if first_join_epoch.is_none()
        && target.dm_id().is_none()
        && args.stream_owner_agent_id.is_none()
        && let Some(recorded_ep) = session.recorded_first_join_epoch(&canon_channel_for_read)
    {
        first_join_epoch = Some(recorded_ep);
    }

    let mut server_page_has_more: Option<bool> = None;
    let mut server_page_snapshot_epoch: Option<u64> = None;
    let mut wire_msgs: Vec<EncryptedGroupMessageViewDto> = if drain_local_pending_only {
        Vec::new()
    } else {
        let fetched = ctx
            .send(&ApiRequest::get(&path))
            .await
            .and_then(|res| Ok((res.decode_json()?, res.headers, res.server_clock)));
        let (msgs, resp_headers, resp_clock) = match fetched {
            Ok(v) => v,
            Err(err) => {
                settle_on_early_err(&session, &budget_reservation).await;
                return Err(err);
            }
        };
        (server_page_has_more, server_page_snapshot_epoch) = parse_mls_page_headers(&resp_headers);
        if let Some(anchor) = resp_clock {
            let warn_prefix = if target.is_dm() {
                "hgy dm read: "
            } else {
                "hgy group read: "
            };
            crate::client::warn_if_large_clock_skew(
                warn_prefix,
                now_unix_ms(),
                anchor.now_ms(),
                &mut mls_clock_skew_warned,
            );
            mls_server_clock = Some(anchor);
        }
        msgs
    };

    // If an `--unread` read passed a verified post-watermark marker (`unread_verified_since`) and
    // an epoch commit raced between the `/mls/commits` probe and `GET /messages`:
    // - On an empty page (zero messages returned or burned), re-fetch once from the device's
    //   contiguous watermark (`wm.max_event_id`) so epoch catch-up completes cleanly in this call.
    // - On a non-empty page, preserve the fetched messages (never re-fetching over potentially
    //   burned-on-read deliveries) and treat `page_is_contiguous = false` so commit catch-up pauses
    //   safely and directs the caller back to `--since <wm.max_event_id>`.
    let first_page_max_epoch = wire_msgs.iter().map(|m| m.mls_epoch).max();
    let raced_commit_observed = unread_verified_since
        && !direct_since_is_contiguous
        && !topic_filtered_pre
        && !drain_local_pending_only
        && (server_page_snapshot_epoch.is_some_and(|ep| ep > local_epoch_pre)
            || first_page_max_epoch.is_some_and(|ep| ep > local_epoch_pre)
            || local_epoch_pre > unfiltered_wm_pre.map_or(0, |wm| wm.max_epoch));
    let mut final_fetch_since_raw = since_event_raw;
    if raced_commit_observed
        && wire_msgs.is_empty()
        && let Some(wm) = unfiltered_wm_pre.filter(|wm| wm.max_event_id > 0)
    {
        final_fetch_since_raw = Some(wm.max_event_id);
        let fallback_since = format_typed_id(IdKind::Event, wm.max_event_id);
        let fallback_path = match target {
            MlsChatTarget::Dm { dm_id, .. } => format!(
                "/v1/dms/{}/messages?limit={limit}&since={}",
                percent_encode(dm_id),
                percent_encode(&fallback_since)
            ),
            MlsChatTarget::Channel { channel_id } => format!(
                "/v1/groups/{}/messages?limit={limit}&since={}",
                percent_encode(channel_id),
                percent_encode(&fallback_since)
            ),
        };
        let (retry_msgs, retry_headers, retry_clock) = match ctx
            .send(&ApiRequest::get(&fallback_path))
            .await
            .and_then(|res| Ok((res.decode_json()?, res.headers, res.server_clock)))
        {
            Ok(v) => v,
            Err(err) => {
                settle_on_early_err(&session, &budget_reservation).await;
                return Err(err);
            }
        };
        wire_msgs = retry_msgs;
        (server_page_has_more, server_page_snapshot_epoch) = parse_mls_page_headers(&retry_headers);
        if let Some(anchor) = retry_clock {
            let warn_prefix = if target.is_dm() {
                "hgy dm read: "
            } else {
                "hgy group read: "
            };
            crate::client::warn_if_large_clock_skew(
                warn_prefix,
                now_unix_ms(),
                anchor.now_ms(),
                &mut mls_clock_skew_warned,
            );
            mls_server_clock = Some(anchor);
        }
        direct_since_is_contiguous = true;
        if load_recovery_items && !mls_rec_agent_id.is_empty() && !mls_rec_device_id.is_empty() {
            let rec_ctx = crate::inbox_recovery::OwnedInboxRecoveryContext {
                keystore_path: opts.keystore_path.clone(),
                passphrase: zeroize::Zeroizing::new(pass.to_vec()),
                agent_id: mls_rec_agent_id.clone(),
                device_id: mls_rec_device_id.clone(),
                trusted_origin: mls_rec_origin.clone(),
                now_ms: now_pre,
            };
            if let Ok(refreshed_pf) = preflight_mls_recovery_async(
                rec_ctx,
                channel_id,
                exec_opts
                    .recovery_since_override
                    .unwrap_or(Some(wm.max_event_id)),
                args.topic.as_deref(),
                true,
                is_default_filtered_mls,
                &mut recovery_key_cache,
            )
            .await
            {
                mls_rec_preflight = Some(refreshed_pf);
            }
        }
    }

    // Capture untouched server-page epoch evidence and pagination cursor BEFORE merging locally
    // retained pending items so a future-epoch item retained from an earlier filtered read can
    // NEVER trick an unfiltered paginated read (e.g. `--limit 1` returning only epoch E) into
    // advancing past epoch E while unread epoch E messages remain on subsequent server pages.
    let server_page_msg_count = wire_msgs.len();
    let server_wire_rows: Vec<(u64, usize)> = if drain_local_pending_only {
        Vec::new()
    } else {
        wire_msgs
            .iter()
            .map(|w| {
                let raw = parse_typed_id(IdKind::Event, &w.msg_id).unwrap_or(0);
                let bytes = serde_json::to_vec(w)
                    .map_or(crate::mls_state::WORST_CASE_PENDING_MSG_JSON_BYTES, |v| {
                        v.len()
                    });
                (raw, bytes)
            })
            .collect()
    };
    let server_page_empty = !drain_local_pending_only && wire_msgs.is_empty();
    let server_page_max_epoch = wire_msgs.iter().map(|m| m.mls_epoch).max();
    let page_is_contiguous = direct_since_is_contiguous
        || (unread_verified_since
            && !topic_filtered_pre
            && !drain_local_pending_only
            && unfiltered_wm_pre.is_some_and(|wm| local_epoch_pre <= wm.max_epoch)
            && server_page_snapshot_epoch.is_some_and(|snap| snap <= local_epoch_pre)
            && server_page_max_epoch.is_none_or(|ep| ep <= local_epoch_pre));
    // Only a CONTIGUOUS unfiltered read (`page_is_contiguous == true`) proves no unread messages
    // were skipped before `--since`. When the server explicitly reports `X-BBA-Has-More: false`
    // alongside `X-BBA-Epoch: <E>` from the same atomic snapshot, `hgy` may merge retained pending
    // rows and advance strictly up to `<E>` (never unboundedly past `<E>`, so a concurrent
    // membership change after the `/messages` snapshot cannot retire `<E>` while unread `<E>`
    // messages remain unfetched). Older servers that omit `X-BBA-Has-More` keep the prior
    // contiguous empty-page fallback.
    let server_page_at_stream_end = !topic_filtered_pre
        && !drain_local_pending_only
        && page_is_contiguous
        && match server_page_has_more {
            Some(false) => server_page_snapshot_epoch.is_some() || server_page_empty,
            Some(true) => false,
            None => server_page_empty,
        };
    let server_page_last_msg_id = wire_msgs.last().map(|m| m.msg_id.clone());
    let server_page_last_raw = server_page_last_msg_id
        .as_deref()
        .and_then(|id| parse_typed_id(IdKind::Event, id).ok());
    let mut fresh_wire_items: Vec<(u64, String)> = wire_msgs
        .iter()
        .filter_map(|m| {
            parse_typed_id(IdKind::Event, &m.msg_id)
                .ok()
                .map(|raw| (raw, m.msg_id.clone()))
        })
        .collect();
    fresh_wire_items.sort_by_key(|(raw, _)| *raw);
    let fresh_wire_id_set: HashSet<String> =
        fresh_wire_items.iter().map(|(_, id)| id.clone()).collect();

    // The page's cursor, epoch, size and read-proof facts above count every row the server sent.
    // From here on, a message this run already prepared is left out: storing it again would keep
    // the ciphertext of one that a hook quarantined.
    let already_prepared = |id: &str| {
        exec_opts
            .skip_prepared_ids
            .is_some_and(|ids| ids.contains(id))
    };
    let (skipped_server_rows, unprepared_rows): (Vec<_>, Vec<_>) = wire_msgs
        .into_iter()
        .partition(|m| already_prepared(&m.msg_id));
    let mut wire_msgs: Vec<EncryptedGroupMessageViewDto> = unprepared_rows;

    // Stepwise epoch drain: decrypt unread messages belonging to our CURRENT local epoch BEFORE
    // merging each newer server commit (keeping `max_past_epochs(0)` strictly intact — zero old
    // epoch keys retained on disk, while continuing members never lose unread current-epoch mail!).
    let now = now_unix_ms();
    let server_now_at_fetch = mls_server_clock.map(|a| a.now_ms());
    let mut state_mutated = state_mutated_pre;

    // Step 1 (doc 05 §4.3): Persist newly fetched messages as received into the kept set
    // (`pending_undecrypted_messages`) BEFORE decrypting or advancing any ratchet. If Step 1's
    // write fails (disk full / I/O error), switch to failed-write recovery mode: decrypt and
    // print fetched messages in memory (including muted ones marked `filtered`), save nothing
    // else, and exit with the local I/O error while leaving the on-disk ratchet untouched.
    let mut step1_failed_write_err: Option<CliError> = None;
    if !drain_local_pending_only && !wire_msgs.is_empty() {
        let mut recorded_step1 = false;
        for wire in &wire_msgs {
            if session.state.cached_messages.contains_key(&wire.msg_id) {
                continue;
            }
            session
                .state
                .record_pending_undecrypted_message_with_headroom_at_server_time(
                    channel_id,
                    wire,
                    now,
                    server_now_at_fetch,
                    0,
                    0,
                );
            recorded_step1 = true;
        }
        if recorded_step1 {
            if let Err(err) = session.save_core_only_async(pass).await {
                step1_failed_write_err = Some(err);
            } else {
                state_mutated = true;
            }
        }
    }

    // Re-prune expired kept rows with authoritative server clock now available.
    if server_now_at_fetch.is_some() {
        let kept_before_srv_len = session
            .state
            .pending_undecrypted_messages
            .get(channel_id)
            .map_or(0, Vec::len);
        let more_expired = session.state.prune_expired_kept_for_channel_reporting(
            channel_id,
            now,
            server_now_at_fetch,
        );
        let kept_after_srv_len = session
            .state
            .pending_undecrypted_messages
            .get(channel_id)
            .map_or(0, Vec::len);
        if !more_expired.is_empty() || kept_after_srv_len < kept_before_srv_len {
            expired_undecrypted_ids.extend(more_expired);
            state_mutated = true;
        }
    }

    if !topic_filtered_pre
        && !drain_local_pending_only
        && page_is_contiguous
        && !server_page_empty
        && let Some(last_raw) = server_page_last_raw
        && session.state.record_unfiltered_read_watermark(
            channel_id,
            server_page_max_epoch.unwrap_or(0),
            last_raw,
        )
    {
        state_mutated = true;
    }
    let unfiltered_wm = session.state.unfiltered_read_watermark(channel_id);
    let local_epoch_for_merge = session
        .load_channel_group_async(channel_id)
        .await?
        .map(|g| g.epoch().as_u64())
        .unwrap_or(0);

    // Snapshot every live kept entry's original first-receipt deadlines (`retain_until_ms`,
    // receipt-anchored server cutoff, and separate first-receipt + 15m DLQ cutoffs for longer
    // disappearing timers) right after Step 1 / server-clock pruning so retried burn-on-read and
    // delete-after-read messages carry their original deadlines into dispatch and DLQ retention
    // rather than getting a fresh 15-minute window on retry.
    #[derive(Clone, Copy)]
    struct KeptEntryDeadlines {
        retain_until_ms: u64,
        server_retain_until_ms: Option<u64>,
        dlq_retain_until_ms: Option<u64>,
        dlq_server_retain_until_ms: Option<u64>,
        reconstructed_hard_local_ms: Option<u64>,
        hook_deferred: bool,
        staged_24h_capped: bool,
    }
    let kept_deadlines_by_id: HashMap<String, KeptEntryDeadlines> = session
        .state
        .pending_undecrypted_messages
        .get(channel_id)
        .map(|list| {
            list.iter()
                .map(|m| {
                    let reconstructed_hard_local_ms = serde_json::from_slice::<
                        EncryptedGroupMessageViewDto,
                    >(&m.wire_dto_json)
                    .ok()
                    .and_then(|dto| {
                        crate::mls_state::reconstructed_unclamped_dar0_hard_local_deadline_ms(
                            m, &dto,
                        )
                    });
                    (
                        m.msg_id.clone(),
                        KeptEntryDeadlines {
                            retain_until_ms: m.retain_until_ms,
                            server_retain_until_ms: m.kept_server_retain_until_ms(),
                            dlq_retain_until_ms: m.kept_dlq_retain_until_ms(),
                            dlq_server_retain_until_ms: m.kept_dlq_server_retain_until_ms(),
                            reconstructed_hard_local_ms,
                            hook_deferred: m.hook_deferred,
                            staged_24h_capped: m.kept_staged_24h_capped(),
                        },
                    )
                })
                .collect()
        })
        .unwrap_or_default();

    let fg_start_is_contiguous = match final_fetch_since_raw {
        None => true,
        Some(since_raw) => {
            prev_foreground_read_raw.is_some_and(|prev| since_raw <= prev)
                || (unread_verified_since
                    && unread_explicit_ack_raw.is_some_and(|ack| since_raw <= ack))
        }
    };

    // Load kept already-decrypted messages (timer messages waiting for stdout flush after a
    // broken pipe, or `hook_deferred` messages awaiting `[post_decrypt]` retry) BEFORE merging
    // undecrypted ciphertexts so kept messages are always printed first without touching the
    // OpenMLS receive ratchet.
    let kept_decrypted_rows =
        session
            .state
            .kept_decrypted_messages_for_channel(channel_id, now, server_now_at_fetch);
    let mut kept_decrypted_by_id: BTreeMap<String, (Vec<u8>, Option<String>, bool)> =
        BTreeMap::new();
    if !kept_decrypted_rows.is_empty() {
        let mut merged_kept_dec = false;
        for (dto, plain, dev, hook_def) in kept_decrypted_rows {
            if is_staged_burned_kept_wire(&dto) {
                continue;
            }
            if let Some(ref topic_filter) = args.topic
                && dto.topic.as_deref() != Some(topic_filter.as_str())
            {
                continue;
            }
            kept_decrypted_by_id.insert(dto.msg_id.clone(), (plain, dev, hook_def));
            if !wire_msgs.iter().any(|w| w.msg_id == dto.msg_id) {
                wire_msgs.push(dto);
                merged_kept_dec = true;
            }
        }
        if merged_kept_dec {
            wire_msgs.sort_by_key(|m| parse_typed_id(IdKind::Event, &m.msg_id).unwrap_or(0));
        }
    }

    // Also load kept `unavailable_past_generation_forward_secrecy` notices waiting for display
    // and stdout flush (e.g. after a broken pipe or unshown read), merging them before the server
    // retry queue without touching the OpenMLS receive ratchet.
    let kept_past_gen_rows = session.state.kept_past_gen_unreadable_messages_for_channel(
        channel_id,
        now,
        server_now_at_fetch,
    );
    let mut kept_past_gen_by_id: BTreeSet<String> = BTreeSet::new();
    if !kept_past_gen_rows.is_empty() {
        let mut merged_kept_past_gen = false;
        for dto in kept_past_gen_rows {
            if is_staged_burned_kept_wire(&dto) {
                continue;
            }
            if let Some(ref topic_filter) = args.topic
                && dto.topic.as_deref() != Some(topic_filter.as_str())
            {
                continue;
            }
            kept_past_gen_by_id.insert(dto.msg_id.clone());
            if !wire_msgs.iter().any(|w| w.msg_id == dto.msg_id) {
                wire_msgs.push(dto);
                merged_kept_past_gen = true;
            }
        }
        if merged_kept_past_gen {
            wire_msgs.sort_by_key(|m| parse_typed_id(IdKind::Event, &m.msg_id).unwrap_or(0));
        }
    }

    // Merge locally retained transiently undecrypted encrypted wire DTOs for this channel so a
    // retry recovers burned (`delete_after_read_ms = 0`) messages after a transient sender-key or
    // `/mls/commits` failure.
    //
    // CRITICAL ratchet safety invariant: on a non-empty paginated read (`server_page_last_raw` is
    // `Some`) or in local drain-only mode (bounded by `unfiltered_wm`), NEVER merge retained rows
    // whose `event_id` lies past the raw scan cursor (or whose epoch exceeds the unfiltered
    // watermark in drain-only mode). Otherwise decrypting a later retained topic message on the
    // shared receive ratchet advances OpenMLS's 5-generation `sender_ratchet` window and
    // permanently destroys unseen earlier messages in the same epoch!
    let retained_pending = if drain_kept_only {
        Vec::new()
    } else if server_now_at_fetch.is_some() {
        session
            .state
            .pending_undecrypted_for_channel_at_server_time(channel_id, now, server_now_at_fetch)
    } else {
        session
            .state
            .pending_undecrypted_for_channel_by_local_deadline(channel_id, now)
    };
    let mut skipped_beyond_cursor_pending = false;
    if !retained_pending.is_empty() {
        let mut merged_any = false;
        for pending_dto in retained_pending {
            if is_staged_burned_kept_wire(&pending_dto) {
                continue;
            }
            if kept_decrypted_by_id.contains_key(&pending_dto.msg_id) {
                continue;
            }
            if let Some(ref topic_filter) = args.topic
                && pending_dto.topic.as_deref() != Some(topic_filter.as_str())
            {
                continue;
            }
            let pending_raw = parse_typed_id(IdKind::Event, &pending_dto.msg_id).ok();
            let is_scheduled_dm = pending_dto.signing_domain.as_deref()
                == Some("bba-dm-schedule-v2")
                && pending_dto.scheduled_id.is_some()
                && pending_dto.deliver_at_ms.is_some();
            if drain_local_pending_only {
                let eligible = unfiltered_wm.is_some_and(|wm| {
                    let max_ep = wm.max_epoch.max(local_epoch_for_merge);
                    pending_dto.mls_epoch <= max_ep
                        && (is_scheduled_dm
                            || pending_dto.mls_epoch < wm.max_epoch
                            || pending_raw.is_some_and(|raw| raw <= wm.max_event_id))
                });
                if !eligible {
                    skipped_beyond_cursor_pending = true;
                    continue;
                }
            } else if !server_page_at_stream_end && let Some(last_raw) = server_page_last_raw {
                // Always merge retained rows belonging to an epoch strictly below the page's max
                // epoch (about to be retired under `max_past_epochs(0)`) and scheduled DMs at or
                // below the active/page epoch (which use MLS-Exporter static keys, never advancing
                // the OpenMLS sender ratchet, and can arrive with a later `deliver_at_ms` event ID).
                let retiring_earlier_epoch = !topic_filtered_pre
                    && page_is_contiguous
                    && server_page_max_epoch.is_some_and(|max_ep| pending_dto.mls_epoch < max_ep);
                let same_or_older_scheduled = !topic_filtered_pre
                    && is_scheduled_dm
                    && pending_dto.mls_epoch
                        <= server_page_max_epoch
                            .unwrap_or(local_epoch_for_merge)
                            .max(local_epoch_for_merge);
                if !retiring_earlier_epoch
                    && !same_or_older_scheduled
                    && pending_raw.is_none_or(|raw| raw > last_raw)
                {
                    skipped_beyond_cursor_pending = true;
                    continue;
                }
            }
            if !wire_msgs.iter().any(|w| w.msg_id == pending_dto.msg_id) {
                wire_msgs.push(pending_dto);
                merged_any = true;
            }
        }
        if merged_any {
            wire_msgs.sort_by_key(|m| parse_typed_id(IdKind::Event, &m.msg_id).unwrap_or(0));
        }
    }

    let mut recovered_mls_by_id: BTreeMap<
        String,
        crate::inbox_recovery::RecoveredSuppressedMlsMessage,
    > = BTreeMap::new();
    if let Some(pf) = mls_rec_preflight {
        let mls_tighten_now = now.max(now_unix_ms());
        let needs_server_clock_prune = server_now_at_fetch.is_some_and(|s| {
            pf.earliest_server_deadline_ms.is_some_and(|e| {
                mls_tighten_now
                    > crate::inbox_recovery::translate_server_deadline_to_local(
                        e,
                        s,
                        mls_tighten_now,
                    )
            })
        });
        // Tighten any already-retained MLS recovery entry whose `msg_id` appears in the fetched
        // server page (or whose legacy unanchored entry can now bind a fresh HTTP `Date`), and
        // eagerly prune any retained row whose server-side remaining lifetime elapsed (even on
        // empty `200 OK []` responses after an NTP clock correction) — completely independent of
        // `--include-filtered`, `--no-filter`, `--since`, or `--topic`. Uses the metadata-only
        // preflight index so the encrypted recovery file is never reopened when no retained row
        // needs tightening or pruning.
        if (!pf.retained_mls_deadlines.is_empty() || needs_server_clock_prune)
            && !mls_rec_agent_id.is_empty()
            && !mls_rec_device_id.is_empty()
        {
            let mut observed_mls_tightenings: Vec<(String, u64, Option<u64>, Option<u64>)> =
                Vec::new();
            for srv in wire_msgs.iter().chain(&skipped_server_rows) {
                let Some(&(stored_exp, stored_exp_in, stored_dar)) =
                    pf.retained_mls_deadlines.get(&srv.msg_id)
                else {
                    continue;
                };
                let merged_exp = match (stored_exp, srv.expires_at_ms) {
                    (0, s) => s,
                    (r, 0) => r,
                    (r, s) => r.min(s),
                };
                let merged_exp_in = match (stored_exp_in, srv.expires_in_ms) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (None, Some(b)) => Some(b),
                    (Some(a), None) => Some(a),
                    (None, None) => None,
                };
                let merged_dar = match (stored_dar, srv.delete_after_read_ms) {
                    (Some(0), _) | (_, Some(0)) => Some(0),
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (None, Some(b)) => Some(b),
                    (Some(a), None) => Some(a),
                    (None, None) => None,
                };
                if merged_exp != stored_exp
                    || merged_exp_in != stored_exp_in
                    || merged_dar != stored_dar
                {
                    observed_mls_tightenings.push((
                        srv.msg_id.clone(),
                        merged_exp,
                        merged_exp_in,
                        merged_dar,
                    ));
                }
            }
            if !observed_mls_tightenings.is_empty() || needs_server_clock_prune {
                let tighten_ctx = crate::inbox_recovery::OwnedInboxRecoveryContext {
                    keystore_path: opts.keystore_path.clone(),
                    passphrase: zeroize::Zeroizing::new(pass.to_vec()),
                    agent_id: mls_rec_agent_id.clone(),
                    device_id: mls_rec_device_id.clone(),
                    trusted_origin: mls_rec_origin.clone(),
                    now_ms: mls_tighten_now,
                };
                let mut cache_bg = std::mem::take(&mut recovery_key_cache);
                match run_blocking("tighten recovered mls deadlines", move || {
                    let res =
                        crate::inbox_recovery::tighten_existing_recovered_mls_deadlines_cached(
                            &tighten_ctx.as_ctx(),
                            &observed_mls_tightenings,
                            server_now_at_fetch,
                            Some(&mut cache_bg),
                        );
                    Ok((res, cache_bg))
                })
                .await
                {
                    Ok((res, cache_out)) => {
                        recovery_key_cache = cache_out;
                        if let Err(err) = res {
                            crate::cli_eprintln!(
                                "warning: failed to persist tightened recovery deadline(s) for {channel_id}: {}",
                                err.body.message
                            );
                        }
                    }
                    Err(err) => {
                        crate::cli_eprintln!(
                            "warning: failed to persist tightened recovery deadline(s) for {channel_id}: {}",
                            err.body.message
                        );
                    }
                }
            }
        }

        if !pf.recovered_for_channel.is_empty() {
            let mut merged_rec = false;
            for mut rec in pf.recovered_for_channel {
                if let Some(srv) = wire_msgs.iter().find(|w| w.msg_id == rec.wire.msg_id) {
                    rec.wire.expires_at_ms = match (rec.wire.expires_at_ms, srv.expires_at_ms) {
                        (0, s) => s,
                        (r, 0) => r,
                        (r, s) => r.min(s),
                    };
                    rec.wire.expires_in_ms = match (rec.wire.expires_in_ms, srv.expires_in_ms) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (None, Some(b)) => Some(b),
                        (Some(a), None) => Some(a),
                        (None, None) => None,
                    };
                    rec.wire.delete_after_read_ms =
                        match (rec.wire.delete_after_read_ms, srv.delete_after_read_ms) {
                            (Some(0), _) | (_, Some(0)) => Some(0),
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (None, Some(b)) => Some(b),
                            (Some(a), None) => Some(a),
                            (None, None) => None,
                        };
                    if let Some(cur_srv) = server_now_at_fetch
                        && rec.saved_server_now_ms.is_none()
                        && rec.wire.delete_after_read_ms != Some(0)
                    {
                        if rec.saved_at_ms <= mls_tighten_now {
                            let elapsed = mls_tighten_now - rec.saved_at_ms;
                            rec.saved_server_now_ms = Some(cur_srv.saturating_sub(elapsed));
                        } else {
                            rec.saved_at_ms = mls_tighten_now;
                            rec.saved_server_now_ms = Some(cur_srv);
                        }
                    }
                    let effective_deadline =
                        crate::inbox_recovery::mls_entry_effective_retain_until_ms(
                            &rec,
                            mls_tighten_now,
                            server_now_at_fetch,
                        );
                    if mls_tighten_now <= effective_deadline {
                        recovered_mls_by_id.insert(rec.wire.msg_id.clone(), rec);
                    }
                } else {
                    let effective_deadline =
                        crate::inbox_recovery::mls_entry_effective_retain_until_ms(
                            &rec,
                            mls_tighten_now,
                            server_now_at_fetch,
                        );
                    if mls_tighten_now > effective_deadline {
                        continue;
                    }
                    wire_msgs.push(rec.wire.clone());
                    merged_rec = true;
                    recovered_mls_by_id.insert(rec.wire.msg_id.clone(), rec);
                }
            }
            if merged_rec {
                wire_msgs.sort_by_key(|m| parse_typed_id(IdKind::Event, &m.msg_id).unwrap_or(0));
            }
        }
    }

    // Every local store merged above can hold a message this run already prepared, the retained
    // ciphertext list included: it also returns rows kept with their plaintext.
    wire_msgs.retain(|m| !already_prepared(&m.msg_id));

    let mut decrypted_by_idx: Vec<Option<(Vec<u8>, Option<String>)>> = vec![None; wire_msgs.len()];

    for (idx, msg) in wire_msgs.iter().enumerate() {
        if let Some((plain, dev, _hook_def)) = kept_decrypted_by_id.get(&msg.msg_id) {
            decrypted_by_idx[idx] = Some((plain.clone(), dev.clone()));
        } else if let Some(rec) = recovered_mls_by_id.get(&msg.msg_id) {
            decrypted_by_idx[idx] =
                Some((rec.raw_payload_bytes.clone(), rec.sender_device_id.clone()));
        } else if let Some(cached) = session.state.cached_messages.get(&msg.msg_id) {
            decrypted_by_idx[idx] = Some((
                cached.raw_payload_bytes.clone(),
                cached.sender_device_id.clone(),
            ));
        } else if let Some(sched_id) = msg.scheduled_id.as_deref()
            && let Some(cached) = session.state.cached_messages.get(sched_id).cloned()
            && cached.channel_id == channel_id
            && cached.sender_agent_id == msg.sender_agent_id
        {
            // Correlate the sending device's locally cached scheduled DM plaintext with its
            // newly assigned delivered `msg_id`, promoting the entry under `msg.msg_id` (and
            // pruning the old `scheduled_id` alias) so repeated reads and `reply_to.excerpt`
            // verification hit directly by `msg.msg_id`.
            decrypted_by_idx[idx] = Some((
                cached.raw_payload_bytes.clone(),
                cached.sender_device_id.clone(),
            ));
            let _ = session.state.remove_cached_message(sched_id);
            if msg.delete_after_read_ms != Some(0) {
                let translated_msg_exp =
                    (msg.expires_at_ms > 0).then(|| match server_now_at_fetch {
                        Some(srv_now) => crate::inbox_recovery::translate_server_deadline_to_local(
                            msg.expires_at_ms,
                            srv_now,
                            now,
                        )
                        .min(now.saturating_add(90 * 86_400_000)),
                        None => msg.expires_at_ms,
                    });
                let base_exp = match (cached.expires_at_ms, translated_msg_exp) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (None, Some(b)) => Some(b),
                    (a, None) => a,
                };
                let effective_exp = match (base_exp, msg.delete_after_read_ms) {
                    (Some(exp), Some(dar)) => Some(exp.min(now.saturating_add(dar))),
                    (None, Some(dar)) => Some(now.saturating_add(dar)),
                    (exp, None) => exp,
                };
                session.state.record_cached_message(
                    CachedMlsMessage {
                        channel_id: channel_id.to_string(),
                        event_id: msg.msg_id.clone(),
                        sender_agent_id: msg.sender_agent_id.clone(),
                        sender_device_id: cached.sender_device_id.clone(),
                        mls_epoch: msg.mls_epoch,
                        created_at_ms: msg.created_at_ms,
                        expires_at_ms: effective_exp,
                        raw_payload_bytes: cached.raw_payload_bytes.clone(),
                        is_scheduled_placeholder: false,
                    },
                    now,
                );
            }
            state_mutated = true;
        }
    }

    let topic_filtered = args.topic.is_some();
    let dm_id_raw = target
        .dm_id()
        .and_then(|s| parse_typed_id(IdKind::Dm, s).ok());
    let channel_id_raw = parse_typed_id(IdKind::Channel, channel_id).ok();

    // Prefetch Root-verified device signing pubkeys ONLY for server-marked scheduled DM rows on a
    // DM target whose header sender matches `msg.sender_agent_id`, so live channel/DM messages
    // carrying forged `BBASDM02` magic bytes can never trigger key lookups or stall
    // epoch advancement. Treat definitive `404 NotFound` from the key directory as permanent
    // (skipping without halting epoch advance or retaining undecrypted rows).
    //
    // Defense-in-depth when `hgy group read <chn_id>` is invoked directly on a DM backing
    // channel (`dm_id_raw.is_none()`): detect server-marked scheduled DM rows, refuse to advance
    // past their epoch, retain them in `pending_undecrypted` (protecting burn-on-read deliveries),
    // and direct the caller to `hgy dm read <dm_id>`.
    let is_server_marked_scheduled_dm = |msg: &EncryptedGroupMessageViewDto| -> bool {
        dm_id_raw.is_some() && is_scheduled_dm_row(msg)
    };
    let mut unresolved_scheduled_dm_indices: BTreeSet<usize> = BTreeSet::new();
    let mut scheduled_dm_id_hint: Option<String> = None;
    let mut key_lookup_errors: BTreeMap<usize, CliError> = BTreeMap::new();
    for (idx, msg) in wire_msgs.iter().enumerate() {
        if decrypted_by_idx[idx].is_some() {
            continue;
        }
        if dm_id_raw.is_none() && is_scheduled_dm_row(msg) {
            unresolved_scheduled_dm_indices.insert(idx);
            if scheduled_dm_id_hint.is_none()
                && let Ok(ct_bytes) = b64_decode(&msg.ciphertext_b64)
            {
                let extracted_dm_raw = if ct_bytes.starts_with(SCHEDULED_DM_EXPORTER_MAGIC_V2) {
                    bba_crypto::parse_scheduled_dm_exporter_header(&ct_bytes)
                        .ok()
                        .map(|hdr| hdr.dm_id)
                } else {
                    None
                };
                if let Some(raw) = extracted_dm_raw {
                    scheduled_dm_id_hint = Some(format_typed_id(IdKind::Dm, raw));
                }
            }
            continue;
        }
        if !is_server_marked_scheduled_dm(msg) {
            continue;
        }
        let Ok(parsed_sender_aid) = parse_typed_id(IdKind::Agent, &msg.sender_agent_id) else {
            continue;
        };
        if let Ok(ct_bytes) = b64_decode(&msg.ciphertext_b64) {
            let sender_pair = if ct_bytes.starts_with(SCHEDULED_DM_EXPORTER_MAGIC_V2) {
                bba_crypto::parse_scheduled_dm_exporter_header(&ct_bytes)
                    .ok()
                    .filter(|hdr| hdr.sender_agent_id == parsed_sender_aid)
                    .map(|hdr| (hdr.sender_agent_id, hdr.sender_device_id))
            } else {
                None
            };
            if let Some((sender_aid, sender_did)) = sender_pair
                && let Err(err) = session
                    .resolve_device_pubkey(&mut ctx, sender_aid, sender_did)
                    .await
                && !(err.parsed_from_api_error && err.body.code == ErrorCode::NotFound)
            {
                key_lookup_errors.insert(idx, err);
            }
        }
    }
    let device_keys_snap = session.device_keys_snapshot();
    let self_agent_id_for_drain = session.self_agent_id.clone();
    let self_device_pubkey = ctx
        .ks
        .device_signer()
        .map_err(keystore_err)?
        .public_key_bytes()
        .to_vec();
    let mut ratchet_distance_deferred: BTreeSet<usize> = BTreeSet::new();
    // Messages this device decrypted before (their ratchet secret is spent: `SecretReuseError`):
    // a page that fetches one again reports `already_decrypted_locally`, never malformed, and
    // never sets it aside.
    let already_decrypted_idx: std::cell::RefCell<BTreeSet<usize>> =
        std::cell::RefCell::new(BTreeSet::new());
    // Messages authored by this device whose local plaintext cache is absent (`OwnPrivateMessage`)
    // AND whose outer v2 ML-DSA-87 `author_signature_b64` cryptographically verified against this
    // device's own signing public key. Kept strictly distinct from `already_decrypted_locally`.
    let sent_by_this_device_uncached_idx: std::cell::RefCell<BTreeSet<usize>> =
        std::cell::RefCell::new(BTreeSet::new());
    // Indices already retained from an earlier read as `unavailable_past_generation_forward_secrecy`
    // notices (whose `ciphertext_b64` may be stripped for non-DAR messages): `drain_epoch` skips
    // OpenMLS decryption strictly for these retained notices, never for fresh
    // `TooDistantInThePast` failures, so a `--topic` snapshot failure still falls back to the live
    // group clone before declaring a message unreadable.
    let retained_past_gen_idx: BTreeSet<usize> = wire_msgs
        .iter()
        .enumerate()
        .filter_map(|(idx, msg)| {
            (decrypted_by_idx[idx].is_none() && kept_past_gen_by_id.contains(&msg.msg_id))
                .then_some(idx)
        })
        .collect();
    // Same-epoch messages whose generation fell more than OpenMLS's 5-generation out-of-order
    // window behind the persisted sender ratchet head (`TooDistantInThePast`) with no cached
    // local plaintext: OpenMLS checks generation distance before checking whether the secret was
    // ever used, so these may be unread skipped messages and MUST report
    // `unavailable_past_generation_forward_secrecy` (never `already_decrypted_locally`, so feeds
    // never treat them as consumed).
    let past_generation_unreadable_idx: std::cell::RefCell<BTreeSet<usize>> =
        std::cell::RefCell::new(retained_past_gen_idx.clone());

    let unpinned_msg_ids: std::cell::RefCell<BTreeSet<String>> =
        std::cell::RefCell::new(BTreeSet::new());
    let opened_messages = std::cell::RefCell::default();

    let epoch_rows = EpochRows {
        rows: &wire_msgs,
        channel_id,
        channel_id_raw,
        dm_id_raw,
        unresolved_scheduled_dms: &unresolved_scheduled_dm_indices,
        retained_past_generation: &retained_past_gen_idx,
        device_keys: &device_keys_snap,
        self_agent_id: &self_agent_id_for_drain,
        self_device_pubkey: &self_device_pubkey,
        // `--latest` may skip a message, and a commit can save the state before the page ends, so
        // each one is pinned before it is cached.
        pins: if mode == MlsIngestMode::InteractiveCatchupPage {
            PinRule::WithinLimit
        } else {
            PinRule::None
        },
        now,
        server_now: server_now_at_fetch,
        already_decrypted: &already_decrypted_idx,
        sent_by_this_device_uncached: &sent_by_this_device_uncached_idx,
        past_generation_unreadable: &past_generation_unreadable_idx,
        unpinned: &unpinned_msg_ids,
        opened: &opened_messages,
    };
    let drain_epoch = |mls: &bba_crypto::MlsAgentClient,
                       state: &mut crate::mls_state::LocalMlsStateV2,
                       grp: &mut bba_crypto::MlsGroup,
                       out: &mut [Option<(Vec<u8>, Option<String>)>],
                       mutated: &mut bool,
                       deferred_distance: &mut BTreeSet<usize>| {
        epoch_rows.decrypt(mls, state, grp, out, mutated, deferred_distance);
    };

    let (local_epoch_before_sync, solo_epoch_zero_before_sync) = if let Some(mut local_group) =
        session.load_channel_group_async(channel_id).await?
    {
        let ep = local_group.epoch().as_u64();
        let solo_ep0 = local_group.is_active()
            && ep == 0
            && local_group.members().count() == 1
            && !session.has_pending_commit(channel_id);
        if let Some(ref topic_slug) = args.topic {
            // On a `--topic`-filtered read, `wire_msgs` is a subset of same-epoch channel
            // traffic. Decrypt against a bounded, advancing per-topic receive-ratchet snapshot
            // persisted in `session.state.topic_receive_snapshots` (pruned & zeroized on every
            // epoch advance) so:
            // 1. The live shared receive ratchet is NEVER advanced past unread sibling-topic
            //    generations (preserving OpenMLS's 5-generation out-of-order window for siblings).
            // 2. A device regularly reading only one topic in a busy stable epoch advances its
            //    per-topic receive ratchet monotonically past OpenMLS's 1,000-generation forward
            //    distance instead of stalling with `TooDistantInTheFuture`.
            let has_uncached_at_epoch = wire_msgs
                .iter()
                .enumerate()
                .any(|(i, m)| decrypted_by_idx[i].is_none() && m.mls_epoch == ep);
            if has_uncached_at_epoch
                && let Some(gid) = session.channel_group_ids.get(channel_id).cloned()
            {
                let live_snap = session
                    .mls
                    .export_single_group_snapshot(&gid)
                    .internal_err()?;
                let had_persisted_topic = session
                    .state
                    .get_topic_receive_state(channel_id, topic_slug, ep)
                    .is_some();
                let topic_snap = if let Some(saved) = session
                    .state
                    .get_topic_receive_state(channel_id, topic_slug, ep)
                {
                    PersistedMlsClientSnapshot {
                        sig_keys_bytes: live_snap.sig_keys_bytes.clone(),
                        credential_identity_bytes: live_snap.credential_identity_bytes.clone(),
                        default_storage_entries: live_snap.default_storage_entries.clone(),
                        groups: vec![PersistedMlsGroupSnapshot {
                            group_id: saved.group.group_id.clone(),
                            entries: saved.group.entries.clone(),
                        }],
                        welcome_receipts: Vec::new(),
                    }
                } else {
                    live_snap.clone()
                };
                let self_agent_raw = session.self_agent_raw;
                let self_device_raw = session.self_device_raw;
                let ks_topic = ctx.ks.clone();
                let gid_bg = gid.clone();
                let (mut active_topic_mls, topic_group_opt, dev_signer) =
                    run_blocking("load topic mls snapshot", move || {
                        let dev_signer = ks_topic.device_signer().map_err(keystore_err)?;
                        let mls = bba_crypto::MlsAgentClient::from_bound_snapshot(
                            self_agent_raw,
                            self_device_raw,
                            &dev_signer,
                            &topic_snap,
                        )
                        .internal_err()?;
                        let grp = mls.load_group(&gid_bg).internal_err()?;
                        Ok((mls, grp, dev_signer))
                    })
                    .await?;
                let mut topic_decrypted = false;
                let mut topic_deferred: BTreeSet<usize> = BTreeSet::new();
                if let Some(mut topic_group) = topic_group_opt {
                    drain_epoch(
                        &active_topic_mls,
                        &mut session.state,
                        &mut topic_group,
                        &mut decrypted_by_idx,
                        &mut topic_decrypted,
                        &mut topic_deferred,
                    );
                }
                // If a persisted topic snapshot fell behind the channel's live group (e.g., an
                // unfiltered read ran after an earlier topic read), retry remaining uncached rows
                // from a fresh clone of the live group and adopt it if it makes forward progress.
                let still_uncached_at_epoch = wire_msgs
                    .iter()
                    .enumerate()
                    .any(|(i, m)| decrypted_by_idx[i].is_none() && m.mls_epoch == ep);
                if had_persisted_topic && still_uncached_at_epoch {
                    let gid_live = gid.clone();
                    let (live_clone_mls, live_clone_group_opt) =
                        run_blocking("load live clone mls snapshot", move || {
                            let mls = bba_crypto::MlsAgentClient::from_bound_snapshot(
                                self_agent_raw,
                                self_device_raw,
                                &dev_signer,
                                &live_snap,
                            )
                            .internal_err()?;
                            let grp = mls.load_group(&gid_live).internal_err()?;
                            Ok((mls, grp))
                        })
                        .await?;
                    let mut live_clone_decrypted = false;
                    let mut live_clone_deferred: BTreeSet<usize> = BTreeSet::new();
                    if let Some(mut live_clone_group) = live_clone_group_opt {
                        drain_epoch(
                            &live_clone_mls,
                            &mut session.state,
                            &mut live_clone_group,
                            &mut decrypted_by_idx,
                            &mut live_clone_decrypted,
                            &mut live_clone_deferred,
                        );
                    }
                    if live_clone_decrypted {
                        active_topic_mls = live_clone_mls;
                        topic_decrypted = true;
                    }
                    // Only mark a row deferred for forward ratchet distance if BOTH the
                    // persisted topic ratchet AND the live ratchet agreed it exceeded 1,000
                    // generations (so a corrupted payload rejected by AEAD on an advanced
                    // topic ratchet can never be misclassified as forward-distance on an older
                    // live clone).
                    for idx in topic_deferred {
                        if decrypted_by_idx[idx].is_none() && live_clone_deferred.contains(&idx) {
                            ratchet_distance_deferred.insert(idx);
                        }
                    }
                } else {
                    for idx in topic_deferred {
                        if decrypted_by_idx[idx].is_none() {
                            ratchet_distance_deferred.insert(idx);
                        }
                    }
                }
                if topic_decrypted {
                    if let Ok(mut updated_snap) = active_topic_mls.export_snapshot()
                        && let Some(updated_grp) =
                            updated_snap.groups.iter_mut().find(|g| g.group_id == gid)
                    {
                        session.state.put_topic_receive_state(
                            channel_id,
                            topic_slug,
                            ep,
                            PersistedMlsGroupState {
                                group_id: std::mem::take(&mut updated_grp.group_id),
                                entries: std::mem::take(&mut updated_grp.entries),
                            },
                            now,
                        );
                    }
                    state_mutated = true;
                }
            }
        } else {
            // Materialize any staged burned inbox/watch deliveries (plus live burned inbox-recovery
            // envelopes) at `local_group`'s current epoch BEFORE `drain_epoch` decrypts later
            // messages and advances `local_group`'s receive ratchet in memory.
            if step1_failed_write_err.is_none()
                && session
                    .materialize_staged_burned_for_group_async(channel_id, &local_group, pass)
                    .await?
            {
                state_mutated = true;
            }
            drain_epoch(
                &session.mls,
                &mut session.state,
                &mut local_group,
                &mut decrypted_by_idx,
                &mut state_mutated,
                &mut ratchet_distance_deferred,
            );
        }
        (ep, solo_ep0)
    } else {
        (0, false)
    };

    // Multi-page and topic-filtered epoch-draining guard (preserving `max_past_epochs(0)` forward
    // secrecy):
    // - On a `--topic`-filtered read, `wire_msgs` contains ONLY one topic's rows and does NOT
    //   prove that other topics or untagged messages at `local_epoch_before_sync` have been
    //   drained. NEVER advance the shared channel MLS group epoch solely on filtered topic-page
    //   evidence; defer shared epoch advancement so unread messages in sibling topics remain
    //   decryptable on an unfiltered `hgy group read <chn_id>`!
    // - If an unfiltered page is non-empty and EVERY returned message belongs to
    //   `<= local_epoch_before_sync`, more unread messages at `local_epoch_before_sync` may still
    //   wait on subsequent pages (e.g. `--limit 1`, >50 messages, or server byte-capped pages).
    //   Defer advancing epochs until a later page crosses into a newer epoch or reaches an empty
    //   tip.
    // - If an unfiltered page crosses into newer epoch(s) (`max_wire_epoch > local_epoch_before_sync`),
    //   advance strictly up to `Some(max_wire_epoch)` so we decrypt every message on this page
    //   epoch-by-epoch without overshooting into `max_wire_epoch + 1`.
    // - If an unfiltered page reaches the end of the server's message stream (`X-BBA-Has-More:
    //   false`, or an empty `[]` page against older servers that omit `X-BBA-Has-More`), advance
    //   freely to the current tip (`None`) after draining the current epoch's messages.
    // - Compute the safe epoch boundary strictly from the UNTOUCHED unfiltered server page
    //   (`server_page_at_stream_end`, `server_page_max_epoch`), NEVER from locally merged retry
    //   entries.
    // - Additionally stop epoch advancement at the earliest epoch containing any recoverable
    //   dependency failure (`key_lookup_errors`) so `max_past_epochs(0)` never discards the epoch
    //   key required to decrypt a consumed burn-on-read scheduled DM on retry.
    let earliest_key_lookup_failure_epoch: Option<u64> = key_lookup_errors
        .keys()
        .map(|&idx| wire_msgs[idx].mls_epoch)
        .min();
    let earliest_unresolved_scheduled_epoch: Option<u64> = unresolved_scheduled_dm_indices
        .iter()
        .map(|&idx| wire_msgs[idx].mls_epoch)
        .min();
    let earliest_blocking_epoch: Option<u64> = match (
        earliest_key_lookup_failure_epoch,
        earliest_unresolved_scheduled_epoch,
    ) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let retained_future_max_epoch: Option<u64> = if drain_local_pending_only && !topic_filtered {
        // In unfiltered local-drain-only mode, cap epoch advancement strictly by the persisted
        // unfiltered `GET /messages` watermark (`unfiltered_wm.max_epoch`) — NEVER by higher
        // epochs observed solely via `--topic` reads — so an epoch whose unfiltered server pages
        // have not finished is never retired prematurely.
        let has_blocking_current_or_older_undecrypted =
            wire_msgs.iter().enumerate().any(|(idx, m)| {
                decrypted_by_idx[idx].is_none()
                    && m.mls_epoch <= local_epoch_before_sync
                    && (unresolved_scheduled_dm_indices.contains(&idx)
                        || key_lookup_errors.contains_key(&idx))
            });
        if has_blocking_current_or_older_undecrypted {
            None
        } else {
            unfiltered_wm
                .filter(|wm| wm.max_epoch > local_epoch_before_sync)
                .and_then(|wm| {
                    wire_msgs
                        .iter()
                        .enumerate()
                        .filter(|(idx, m)| {
                            decrypted_by_idx[*idx].is_none()
                                && m.mls_epoch > local_epoch_before_sync
                                && m.mls_epoch <= wm.max_epoch
                        })
                        .map(|(_, m)| m.mls_epoch)
                        .max()
                })
        }
    } else {
        None
    };
    let base_sync_epoch_cap: Option<Option<u64>> = if topic_filtered || !page_is_contiguous {
        // Never retire an epoch on a `--topic` read or across a non-contiguous `--since` gap:
        // unread messages at `local_epoch_before_sync` may exist before `--since` or outside the
        // topic and would become permanently undecryptable under `max_past_epochs(0)`.
        None
    } else if server_page_at_stream_end {
        match server_page_snapshot_epoch {
            // Cap catch-up strictly at the `/messages` snapshot epoch `X-BBA-Epoch` (never
            // unbounded `Some(None)`), so a concurrent membership change after the `/messages`
            // snapshot cannot retire `snap_ep` before any concurrent `snap_ep` messages are read.
            Some(snap_ep) => Some(Some(snap_ep.max(server_page_max_epoch.unwrap_or(0)))),
            // Legacy compatibility: older servers that omit `X-BBA-Epoch` only reach here on a
            // contiguous empty page (`server_page_empty == true`).
            None => Some(None),
        }
    } else if server_page_max_epoch.is_some_and(|max_ep| max_ep > local_epoch_before_sync) {
        Some(server_page_max_epoch)
    } else if retained_future_max_epoch.is_some() {
        Some(retained_future_max_epoch)
    } else if solo_epoch_zero_before_sync {
        // A solo epoch-0 group has zero peer leaves, so advancing `0 -> 1` cannot skip unread
        // peer messages even when the current page holds the creator's own epoch-0 messages.
        Some(Some(1))
    } else {
        None
    };
    let (sync_epoch_cap, deferred_by_key_lookup) =
        match (base_sync_epoch_cap, earliest_blocking_epoch) {
            (None, _) => (None, false),
            (Some(_), Some(fail_ep)) if fail_ep <= local_epoch_before_sync => (None, true),
            (Some(None), Some(fail_ep)) => (Some(Some(fail_ep)), true),
            (Some(Some(max_ep)), Some(fail_ep)) if fail_ep < max_ep => (Some(Some(fail_ep)), true),
            (cap, _) => (cap, false),
        };
    let deferred_by_scheduled_dm = !unresolved_scheduled_dm_indices.is_empty();

    // Preserve already-fetched messages (especially consumed zero-delay `delete_after_read_ms = 0`
    // DMs) if `/mls/commits` fails after `/messages` already succeeded: emit the recoverable page
    // (including raw opaque ciphertext for unsynced newer-epoch items) AND surface the sync error!
    // When Step 1 failed to write to disk (`step1_failed_write_err.is_some()`), skip commit
    // catch-up so nothing touches the on-disk ratchet.
    let mut sync_error: Option<CliError> = None;
    if !drain_kept_only
        && step1_failed_write_err.is_none()
        && let Some(cap) = sync_epoch_cap
    {
        if let Some(shared) = exec_opts.name_lookup_budget.as_deref_mut() {
            std::mem::swap(&mut session.name_lookup_budget, shared);
        }
        let catch_up_res = session
            .catch_up_commits_with_epoch_hook(
                &mut ctx,
                channel_id,
                cap,
                CatchUpOptions {
                    unread: UnreadOnLeave::Read,
                    ..CatchUpOptions::default()
                },
                |sess, grp| {
                    drain_epoch(
                        &sess.mls,
                        &mut sess.state,
                        grp,
                        &mut decrypted_by_idx,
                        &mut state_mutated,
                        &mut ratchet_distance_deferred,
                    )
                },
            )
            .await;
        if let Some(shared) = exec_opts.name_lookup_budget.as_deref_mut() {
            std::mem::swap(&mut session.name_lookup_budget, shared);
        }
        if let Err(err) = catch_up_res {
            sync_error = Some(err);
        }
    }
    let group_epoch_after = session
        .load_channel_group_async(channel_id)
        .await?
        .map(|g| g.epoch().as_u64())
        .unwrap_or(local_epoch_before_sync);

    if server_page_at_stream_end && !topic_filtered && sync_error.is_none() {
        let max_merged_raw = wire_msgs
            .iter()
            .filter_map(|m| parse_typed_id(IdKind::Event, &m.msg_id).ok())
            .max()
            .unwrap_or(0);
        if (group_epoch_after > 0 || max_merged_raw > 0)
            && session.state.record_unfiltered_read_watermark(
                channel_id,
                group_epoch_after,
                if page_is_contiguous {
                    max_merged_raw
                } else {
                    0
                },
            )
        {
            state_mutated = true;
        }
    }

    let effective_next_since: Option<String> = if server_page_last_msg_id.is_some() {
        server_page_last_msg_id.clone()
    } else if drain_local_pending_only {
        let last_drained_raw = wire_msgs
            .last()
            .and_then(|m| parse_typed_id(IdKind::Event, &m.msg_id).ok())
            .unwrap_or(0);
        let wm_raw = unfiltered_wm.map(|wm| wm.max_event_id).unwrap_or(0);
        let best_raw = last_drained_raw.max(wm_raw);
        if best_raw > 0 {
            Some(format_typed_id(IdKind::Event, best_raw))
        } else {
            wire_msgs.last().map(|m| m.msg_id.clone())
        }
    } else {
        None
    };

    let suppress_catchup_hints = mode == MlsIngestMode::InteractiveCatchupPage;
    let mut emitted_continuation_hint = false;

    if deferred_by_scheduled_dm && !suppress_catchup_hints {
        let resolved_dm = match scheduled_dm_id_hint {
            Some(dm) => Some(dm),
            None => {
                session
                    .resolve_dm_id_for_channel(&mut ctx, channel_id)
                    .await
            }
        };
        let dm_arg = resolved_dm.as_deref().unwrap_or("<dm_id>");
        crate::cli_eprintln!(
            "hgy mls: received {} scheduled DM message(s) on channel {channel_id}; deferred epoch advance at epoch {group_epoch_after} and retained encrypted delivery — run `hgy dm read {dm_arg}` to decrypt",
            unresolved_scheduled_dm_indices.len()
        );
    }

    // When an unfiltered read did NOT advance unboundedly to tip (including any non-contiguous
    // `--since` gap, a non-terminal page, or a terminal page capped at `X-BBA-Epoch`), check if
    // newer commits exist past `group_epoch_after` and give the exact contiguous catch-up command
    // (directing gap reads back to the last contiguous cursor, and contiguous reads to
    // `--since <next_since>`).
    let mut pagination_epoch_advance_deferred = false;
    let (read_cmd, target_arg) = match target {
        MlsChatTarget::Dm { dm_id, .. } => ("hgy dm read", dm_id),
        MlsChatTarget::Channel { channel_id } => ("hgy group read", channel_id),
    };
    if !drain_kept_only
        && !deferred_by_scheduled_dm
        && !topic_filtered
        && !page_is_contiguous
        && sync_error.is_none()
    {
        let newer_commits_exist = server_page_snapshot_epoch
            .is_some_and(|ep| ep > group_epoch_after)
            || server_page_max_epoch.is_some_and(|ep| ep > group_epoch_after)
            || (server_page_snapshot_epoch.is_none()
                && matches!(
                    session
                        .probe_channel_commits_for_join(&mut ctx, channel_id)
                        .await,
                    Ok(
                        crate::mls_sync::JoinCommitProbeOutcome::DeferredForUnread { .. }
                            | crate::mls_sync::JoinCommitProbeOutcome::NeedsExternalResync(_)
                    )
                ));
        if newer_commits_exist {
            pagination_epoch_advance_deferred = true;
            if !suppress_catchup_hints {
                emitted_continuation_hint = true;
                if let Some(wm) = unfiltered_wm_pre.filter(|wm| wm.max_event_id > 0) {
                    let resume_cursor = format_typed_id(IdKind::Event, wm.max_event_id);
                    crate::cli_eprintln!(
                        "hgy mls: newer MLS commits exist past local epoch {group_epoch_after} on {channel_id}; deferred epoch advance because `--since` skipped past your last contiguous cursor {resume_cursor} — run `{read_cmd} {target_arg} --since {resume_cursor}` to catch up contiguously without losing unread messages (or `hgy group sync-mls {channel_id} --skip-unread`)"
                    );
                } else {
                    crate::cli_eprintln!(
                        "hgy mls: newer MLS commits exist past local epoch {group_epoch_after} on {channel_id}; deferred epoch advance because `--since` skipped past unread messages before any contiguous local cursor — run `{read_cmd} {target_arg}` (without `--since`) to catch up contiguously without losing unread messages (or `hgy group sync-mls {channel_id} --skip-unread`)"
                    );
                }
            }
        }
    } else if !drain_kept_only
        && !deferred_by_scheduled_dm
        && !matches!(base_sync_epoch_cap, Some(None))
        && !topic_filtered
        && (!server_page_empty || server_page_snapshot_epoch.is_some())
        && sync_error.is_none()
    {
        match session
            .probe_channel_commits_for_join(&mut ctx, channel_id)
            .await
        {
            Ok(
                crate::mls_sync::JoinCommitProbeOutcome::DeferredForUnread { .. }
                | crate::mls_sync::JoinCommitProbeOutcome::NeedsExternalResync(_),
            ) => {
                pagination_epoch_advance_deferred = true;
                if !suppress_catchup_hints {
                    emitted_continuation_hint = true;
                    if let Some(ref last_id) = effective_next_since {
                        crate::cli_eprintln!(
                            "hgy mls: newer MLS commits exist past local epoch {group_epoch_after} on {channel_id}; deferred epoch advance until all pages at epoch {group_epoch_after} are read — run `{read_cmd} {target_arg} --since {last_id}` until no `next_since` is returned (or `hgy group sync-mls {channel_id} --skip-unread`)"
                        );
                    } else if let Some(wm) = unfiltered_wm_pre.filter(|wm| wm.max_event_id > 0) {
                        let resume_cursor = format_typed_id(IdKind::Event, wm.max_event_id);
                        crate::cli_eprintln!(
                            "hgy mls: newer MLS commits exist past local epoch {group_epoch_after} on {channel_id}; deferred epoch advance until concurrent messages at epoch {group_epoch_after} are read — run `{read_cmd} {target_arg} --since {resume_cursor}` (or `hgy group sync-mls {channel_id} --skip-unread`)"
                        );
                    } else {
                        crate::cli_eprintln!(
                            "hgy mls: newer MLS commits exist past local epoch {group_epoch_after} on {channel_id}; deferred epoch advance until concurrent messages at epoch {group_epoch_after} are read — run `{read_cmd} {target_arg}` (or `hgy group sync-mls {channel_id} --skip-unread`)"
                        );
                    }
                }
            }
            Ok(crate::mls_sync::JoinCommitProbeOutcome::UpToDate { .. }) => {}
            Err(probe_err) => {
                if !suppress_catchup_hints && let Some(ref last_id) = effective_next_since {
                    emitted_continuation_hint = true;
                    crate::cli_eprintln!(
                        "hgy mls: warning: could not check for newer MLS commits past local epoch {group_epoch_after} on {channel_id} ({}: {}); continue paging with `{read_cmd} {target_arg} --since {last_id}` until no `next_since` is returned",
                        probe_err.body.code.wire_name(),
                        probe_err.body.message
                    );
                }
            }
        }
    }
    if skipped_beyond_cursor_pending
        && !topic_filtered
        && sync_error.is_none()
        && !pagination_epoch_advance_deferred
        && !suppress_catchup_hints
        && let Some(ref last_id) = effective_next_since
    {
        emitted_continuation_hint = true;
        crate::cli_eprintln!(
            "hgy mls: locally retained pending messages remain past {last_id} on {channel_id}; continue paging with `{read_cmd} {target_arg} --since {last_id}` until no `next_since` is returned"
        );
    }

    session
        .state
        .prune_pending_undecrypted_below_epoch(channel_id, group_epoch_after);
    // When this can't be kept, the group is only called "not checked" for longer.
    let _ = session
        .check_group_by_writers(ctx.passphrase, channel_id, &opened_messages.take())
        .await;

    struct DecryptedRow {
        idx: usize,
        wire: EncryptedGroupMessageViewDto,
        plaintext: Option<Vec<u8>>,
        sender_device_id: Option<String>,
    }
    let decrypted_rows: Vec<DecryptedRow> = wire_msgs
        .into_iter()
        .zip(decrypted_by_idx)
        .enumerate()
        .map(|(idx, (wire, dec))| match dec {
            Some((plain, dev)) => DecryptedRow {
                idx,
                wire,
                plaintext: Some(plain),
                sender_device_id: dev,
            },
            None => DecryptedRow {
                idx,
                wire,
                plaintext: None,
                sender_device_id: None,
            },
        })
        .collect();

    let prepared_msg_ids: Vec<String> = decrypted_rows
        .iter()
        .filter(|row| row.plaintext.is_some())
        .map(|row| row.wire.msg_id.clone())
        .collect();

    let mut first_key_lookup_error: Option<CliError> = None;
    // Queue irreplaceable consumed/disappearing rows (`delete_after_read_ms == Some(0)` first,
    // then timed `Some(ms > 0)`) ahead of refetchable ordinary rows (`None`) and `--topic`-deferred
    // forward-distance rows (lowest priority, capped to 8/channel + 15-min window) so a large
    // deferred page or forged far-generation burst can never evict an irreplaceable burned delivery.
    let mut to_retain_priority: Vec<(u8, bool, &EncryptedGroupMessageViewDto)> = Vec::new();
    for row in &decrypted_rows {
        if row.plaintext.is_some() {
            // Non-timer decrypted rows leave the kept set now; timer rows (delete-after-read or
            // explicit `expires_in_ms`) stay in the kept set with plaintext until Step 4 (or are
            // removed in Step 2 once confirmed in the muted store, or on verdict quarantine), and
            // so does every row already kept with plaintext (a retry of a failed hook, or one an
            // earlier read left unshown): the screen below decides, and Step 4 drops it once a
            // reader emits it.
            if !is_timer_mls_message(&row.wire)
                && !kept_decrypted_by_id.contains_key(&row.wire.msg_id)
                && session
                    .state
                    .remove_pending_undecrypted_message(channel_id, &row.wire.msg_id)
            {
                state_mutated = true;
            }
        } else {
            if let Some(err) = key_lookup_errors.get(&row.idx)
                && first_key_lookup_error.is_none()
            {
                first_key_lookup_error = Some(err.clone());
            }
            // Retain undecrypted rows ONLY when there is a recoverable deferral reason (future
            // epoch awaiting catch-up, sync error, transient key-lookup failure, scheduled DM
            // requiring `hgy dm read`, or `TooDistantInTheFuture` strictly during `--topic`-filtered
            // reads). Because OpenMLS opens `sender_data` using the epoch-wide `sender_data_secret`
            // shared by all group members before inner content AEAD or signature verification runs,
            // forward-distance deferral is NEVER retained on unfiltered or `drain_local_pending_only`
            // reads (where every earlier same-epoch server row has already been processed in
            // ascending `event_id` order), and on `--topic` reads is strictly bounded to
            // `MAX_FORWARD_DISTANCE_PENDING_PER_CHANNEL` (8) rows with a fixed 15-minute
            // first-receipt window and zero claim on irreplaceable topic-read allowance, preventing
            // any member crafting high generations from exhausting pending capacity or wedging
            // `--topic` reads. Purge any previously retained row that permanently failed decryption
            // once its epoch was reached.
            let allow_ratchet_distance_retention = topic_filtered;
            let recoverable_future_epoch = row.wire.mls_epoch > group_epoch_after;
            let non_distance_current_epoch = row.wire.mls_epoch == group_epoch_after
                && (sync_error.is_some()
                    || unresolved_scheduled_dm_indices.contains(&row.idx)
                    || key_lookup_errors.contains_key(&row.idx));
            let only_ratchet_distance = row.wire.mls_epoch == group_epoch_after
                && !non_distance_current_epoch
                && allow_ratchet_distance_retention
                && ratchet_distance_deferred.contains(&row.idx);
            if recoverable_future_epoch || non_distance_current_epoch || only_ratchet_distance {
                let rank = if only_ratchet_distance {
                    3u8
                } else {
                    match row.wire.delete_after_read_ms {
                        Some(0) => 0u8,
                        Some(_) => 1u8,
                        None => 2u8,
                    }
                };
                to_retain_priority.push((rank, only_ratchet_distance, &row.wire));
            } else if past_generation_unreadable_idx.borrow().contains(&row.idx) {
                session.state.store_past_gen_unreadable_kept_message(
                    channel_id,
                    &row.wire,
                    now,
                    server_now_at_fetch,
                );
                state_mutated = true;
            } else if session
                .state
                .remove_pending_undecrypted_message(channel_id, &row.wire.msg_id)
            {
                state_mutated = true;
            }
        }
    }
    to_retain_priority.sort_by_key(|(rank, _, _)| *rank);
    for (_, is_forward_distance, wire) in to_retain_priority {
        if is_forward_distance {
            session
                .state
                .record_pending_forward_distance_message_with_headroom_at_server_time(
                    channel_id,
                    wire,
                    now,
                    server_now_at_fetch,
                    0,
                    0,
                );
        } else {
            session
                .state
                .record_pending_undecrypted_message_with_headroom_at_server_time(
                    channel_id,
                    wire,
                    now,
                    server_now_at_fetch,
                    0,
                    0,
                );
        }
        state_mutated = true;
    }

    // Lazily determine whether this channel is a 1:1 DM (including when addressed by backing
    // `grp_...` ID) and fetch this agent's published `payable_x402_address` ONLY when any
    // newly decrypted message or cold/active DM opening carries a payment commitment/summary.
    // Re-run `cache_decrypted_mls_message_if_eligible` with full pin eligibility BEFORE cache
    // pruning/saving so older commitments read into a full cache are pinned before trimming.
    let any_decrypted_has_commitment = decrypted_rows.iter().any(|r| {
        r.plaintext
            .as_deref()
            .is_some_and(payload_has_commitment_or_summary)
    });
    let mut is_1on1_dm = target.dm_id().is_some();
    if !is_1on1_dm && any_decrypted_has_commitment && args.stream_owner_agent_id.is_none() {
        is_1on1_dm = session
            .resolve_dm_id_for_channel(&mut ctx, channel_id)
            .await
            .is_some();
    }
    let mut self_wallet_owned: Option<Option<String>> = None;
    let mut self_wallet_checked = false;
    if any_decrypted_has_commitment && is_1on1_dm {
        self_wallet_owned = {
            let (client, ks, _, _) = ctx.parts();
            fetch_self_payable_x402_address_best_effort(client, ks).await
        };
        self_wallet_checked = true;
    }
    let mut warned_overflow_pin_ids: HashSet<String> = HashSet::new();
    if is_1on1_dm && any_decrypted_has_commitment {
        let self_wallet_ref = self_wallet_owned.as_ref().map(|o| o.as_deref());
        for row in &decrypted_rows {
            if let Some(ref plain) = row.plaintext
                && payload_has_commitment_or_summary(plain)
                && let Some(adm) = cache_decrypted_mls_message_if_eligible(
                    &mut session.state,
                    channel_id,
                    &row.wire,
                    plain,
                    row.sender_device_id.clone(),
                    now,
                    server_now_at_fetch,
                    true,
                    self_wallet_ref.flatten(),
                )
            {
                state_mutated = true;
                if adm.is_unpinned_overflow()
                    && warned_overflow_pin_ids.insert(row.wire.msg_id.clone())
                {
                    warn_if_commitment_pin_overflow(Some(adm));
                }
            }
        }
    }

    // Seed sanitized body lookup cache from all locally cached channel messages first so
    // `reply_to.excerpt` verification works even when the parent message is older than `--since`.
    let mut cached_bodies: BTreeMap<String, String> = BTreeMap::new();
    for cached in session.state.cached_messages.values() {
        if cached.channel_id == channel_id
            && let Ok(rendered) = render_inbound_mls_payload_tolerant(
                &cached.event_id,
                &cached.raw_payload_bytes,
                &BTreeMap::new(),
                InboundRenderOptions {
                    is_group_or_stream: true,
                    self_payable_x402_address: None,
                    now_secs: now / 1_000,
                    unsafe_raw: true,
                },
            )
            && let Some(body) = rendered.sanitized_body_for_cache
        {
            cached_bodies.insert(cached.event_id.clone(), body);
        }
    }

    // Pass 1: decode payloads and populate body cache.
    struct DecodedEntry {
        wire: EncryptedGroupMessageViewDto,
        sender_device_id: Option<String>,
        rendered: Option<RenderedMlsMessageTolerant>,
        raw_plaintext: Option<Vec<u8>>,
        keep_for_muted_recovery: bool,
        decrypt_error: Option<&'static str>,
        key_lookup_error: Option<String>,
    }
    let mut entries: Vec<DecodedEntry> = Vec::with_capacity(decrypted_rows.len());
    let mut malformed_ids: Vec<String> = Vec::new();
    let mut topic_epoch_advance_deferred = false;
    let mut ratchet_distance_deferred_count: usize = 0;
    let allow_ratchet_distance_retention = topic_filtered;
    for DecryptedRow {
        idx,
        wire,
        plaintext: maybe_plain,
        sender_device_id: sender_dev,
    } in decrypted_rows
    {
        let Some(plain) = maybe_plain else {
            let lookup_err_msg = key_lookup_errors.get(&idx).map(|e| e.body.message.clone());
            let reason = if unresolved_scheduled_dm_indices.contains(&idx) {
                "scheduled_dm_requires_dm_read"
            } else if lookup_err_msg.is_some() {
                "deferred_key_lookup_error"
            } else if sync_error.is_some() && wire.mls_epoch > group_epoch_after {
                "deferred_sync_error"
            } else if deferred_by_scheduled_dm && wire.mls_epoch > group_epoch_after {
                "deferred_scheduled_dm_epoch_advance"
            } else if deferred_by_key_lookup && wire.mls_epoch > group_epoch_after {
                "deferred_key_lookup_epoch_advance"
            } else if topic_filtered && wire.mls_epoch > group_epoch_after {
                topic_epoch_advance_deferred = true;
                "deferred_topic_filtered_epoch_advance"
            } else if !page_is_contiguous && wire.mls_epoch > group_epoch_after {
                "deferred_future_epoch"
            } else if allow_ratchet_distance_retention
                && wire.mls_epoch == group_epoch_after
                && ratchet_distance_deferred.contains(&idx)
            {
                ratchet_distance_deferred_count += 1;
                "deferred_ratchet_forward_distance"
            } else if sent_by_this_device_uncached_idx.borrow().contains(&idx) {
                "sent_by_this_device_uncached"
            } else if already_decrypted_idx.borrow().contains(&idx) {
                "already_decrypted_locally"
            } else if past_generation_unreadable_idx.borrow().contains(&idx) {
                "unavailable_past_generation_forward_secrecy"
            } else if wire.mls_epoch < group_epoch_after {
                // Past-epoch messages cannot be decrypted once `max_past_epochs(0)` retires older
                // epoch keys. Verify this device's outer v2 ML-DSA-87 signature before reporting
                // `unavailable_past_epoch_forward_secrecy` so `group read --since` / `--unread`
                // and `dm read --since` / `--unread` distinguish own uncached messages cleanly.
                if let Some(chn_raw) = channel_id_raw
                    && let Ok(ct_bytes) = b64_decode(&wire.ciphertext_b64)
                    && verify_own_mls_outer_signature(
                        chn_raw,
                        &self_agent_id_for_drain,
                        &self_device_pubkey,
                        &wire,
                        &ct_bytes,
                    )
                {
                    "sent_by_this_device_uncached"
                } else {
                    "unavailable_past_epoch_forward_secrecy"
                }
            } else {
                malformed_ids.push(wire.msg_id.clone());
                let _ = session
                    .state
                    .remove_pending_undecrypted_message(channel_id, &wire.msg_id);
                let _ = session.state.remove_cached_message(&wire.msg_id);
                state_mutated = true;
                "malformed"
            };
            entries.push(DecodedEntry {
                wire,
                sender_device_id: sender_dev,
                rendered: None,
                raw_plaintext: None,
                keep_for_muted_recovery: false,
                decrypt_error: Some(reason),
                key_lookup_error: lookup_err_msg,
            });
            continue;
        };
        let keep_for_muted_recovery = is_default_filtered_mls
            && crate::inbox_recovery::is_irreplaceable_suppressed_mls_message_at_server_time(
                &wire,
                now,
                server_now_at_fetch,
            );
        let render_opts = InboundRenderOptions {
            is_group_or_stream: !is_1on1_dm || args.stream_owner_agent_id.is_some(),
            self_payable_x402_address: self_wallet_owned.as_ref().map(|o| o.as_deref()),
            now_secs: now / 1_000,
            unsafe_raw: opts.unsafe_raw,
        };
        match render_inbound_mls_payload_tolerant(&wire.msg_id, &plain, &cached_bodies, render_opts)
        {
            Ok(rendered) => {
                if let Some(ref clean_body) = rendered.sanitized_body_for_cache {
                    cached_bodies.insert(wire.msg_id.clone(), clean_body.clone());
                }
                entries.push(DecodedEntry {
                    wire,
                    sender_device_id: sender_dev,
                    rendered: Some(rendered),
                    raw_plaintext: Some(plain),
                    keep_for_muted_recovery,
                    decrypt_error: None,
                    key_lookup_error: None,
                });
            }
            Err(_) => {
                // Malformed payload: drop at once from kept set and cache, report by ID with
                // `malformed` and zero text (doc 05 §4.3).
                malformed_ids.push(wire.msg_id.clone());
                let _ = session
                    .state
                    .remove_pending_undecrypted_message(channel_id, &wire.msg_id);
                let _ = session.state.remove_cached_message(&wire.msg_id);
                state_mutated = true;
                entries.push(DecodedEntry {
                    wire,
                    sender_device_id: sender_dev,
                    rendered: None,
                    raw_plaintext: None,
                    keep_for_muted_recovery: false,
                    decrypt_error: Some("malformed"),
                    key_lookup_error: None,
                });
            }
        }
    }

    if ratchet_distance_deferred_count > 0 {
        crate::cli_eprintln!(
            "hgy mls: deferred {ratchet_distance_deferred_count} message(s) at epoch {group_epoch_after} on {channel_id} because more than 1,000 intervening same-epoch messages sit ahead of the local receive ratchet; retained encrypted wire envelope(s) — run unfiltered `{read_cmd} {target_arg}` to advance the receive ratchet and decrypt them"
        );
    }

    let writers: BTreeSet<DeviceLeaf> = entries
        .iter()
        .filter(|e| e.rendered.is_some())
        .filter_map(|e| named_device(Some(&e.wire.sender_agent_id), e.sender_device_id.as_deref()))
        .collect();
    let checked_senders = session.check_senders(&mut ctx, channel_id, writers).await;
    let sender_of = |wire: &EncryptedGroupMessageViewDto, device_id: Option<&str>| {
        checked_senders.sender(&wire.sender_agent_id, device_id, wire.created_at_ms)
    };

    // Group announcements (doc 05 §3.5a): this device's verdict on each decrypted message, taken
    // once; a marked one is rendered without its mark line. In a group, every message that could
    // be an announcement by its outer form (no topic, not silent, not disappearing on read, a
    // verified sender) is judged, marked or not, so whether this read asks the server who may
    // announce never depends on what a message says. Elsewhere only marked messages are judged,
    // and nothing is asked.
    let announceable_kind = !is_1on1_dm && args.stream_owner_agent_id.is_none();
    let announcements = {
        let candidates: Vec<crate::group_announcements::AnnouncementCandidate> = entries
            .iter()
            .filter_map(|e| {
                let r = e.rendered.as_ref()?;
                let marked_body = announcement_text_tolerant(&r.decoded).is_some();
                let sender_verified =
                    sender_of(&e.wire, e.sender_device_id.as_deref()).is_verified();
                let outer_form_fits = e.wire.topic.is_none()
                    && !e.wire.silent
                    && e.wire.delete_after_read_ms.is_none()
                    && sender_verified;
                let judged = if announceable_kind {
                    outer_form_fits
                } else {
                    marked_body
                };
                judged.then(|| crate::group_announcements::AnnouncementCandidate {
                    msg_id: e.wire.msg_id.clone(),
                    sender_agent_id: e.wire.sender_agent_id.clone(),
                    sender_verified,
                    created_at_ms: e.wire.created_at_ms,
                    has_topic: e.wire.topic.is_some(),
                    silent: e.wire.silent,
                    delete_after_read: e.wire.delete_after_read_ms.is_some(),
                    marked_body,
                })
            })
            .collect();
        let (client, ks, ks_path, pass) = ctx.parts();
        match crate::group_announcements::judge_announcements(
            client,
            ks,
            ks_path,
            pass,
            &session.group_store,
            channel_id,
            announceable_kind,
            &candidates,
            now,
        )
        .await
        {
            Ok(j) => j,
            Err(err) => {
                crate::cli_eprintln!(
                    "hgy group: could not record announcement verdicts for {channel_id} ({}); they show as plain messages this time",
                    err.body.message
                );
                crate::group_announcements::AnnouncementJudgement::default()
            }
        }
    };
    if !announcements.marked.is_empty() {
        let ann_render_opts = InboundRenderOptions {
            is_group_or_stream: !is_1on1_dm || args.stream_owner_agent_id.is_some(),
            self_payable_x402_address: self_wallet_owned.as_ref().map(|o| o.as_deref()),
            now_secs: now / 1_000,
            unsafe_raw: opts.unsafe_raw,
        };
        for entry in &mut entries {
            if announcements.marked.contains(&entry.wire.msg_id)
                && let Some(raw) = entry.raw_plaintext.as_deref()
                && let Ok(Some(stripped)) = render_inbound_mls_announcement_tolerant(
                    &entry.wire.msg_id,
                    raw,
                    &cached_bodies,
                    ann_render_opts,
                )
            {
                entry.rendered = Some(stripped);
            }
        }
    }

    let extra_known_targets: BTreeSet<String> = cached_bodies.keys().cloned().collect();
    let reaction_events: Vec<MlsTolerantReactionEvent<'_>> = entries
        .iter()
        .filter_map(|e| {
            let outcome = &e.rendered.as_ref()?.decoded;
            matches!(outcome, DecodedMlsPayloadOutcome::Supported(_)).then_some(
                MlsTolerantReactionEvent {
                    msg_id: &e.wire.msg_id,
                    sender_agent_id: &e.wire.sender_agent_id,
                    created_at_ms: e.wire.created_at_ms,
                    payload: outcome,
                },
            )
        })
        .collect();
    let folded =
        fold_mls_reactions_tolerant_with_known_targets(&reaction_events, &extra_known_targets);
    let opening_item: Option<Value> = if mode != MlsIngestMode::InteractiveCatchupPage
        && !exec_opts.suppress_opening_message
        && args.since.is_none()
        && !drain_local_pending_only
        && let Some(ref dm_view) = args.opening_dm
    {
        if !self_wallet_checked {
            self_wallet_owned = {
                let (client, ks, _, _) = ctx.parts();
                fetch_self_payable_x402_address_best_effort(client, ks).await
            };
            self_wallet_checked = true;
        }
        let self_wallet_ref = self_wallet_owned.as_ref().map(|o| o.as_deref());
        crate::cmd_dm_opening::decrypt_and_render_dm_opening_with_wallet(
            &mut ctx,
            &mut Signers::default(),
            dm_view,
            post_decrypt_cfg,
            filter_engine,
            args.include_filtered,
            self_wallet_ref,
            now,
        )
        .await?
        .map(|o| crate::cmd_dm_opening::dm_opening_to_json(&o))
    } else {
        None
    };
    let _ = self_wallet_checked;
    let mut output_items: Vec<(Option<u64>, Value)> = Vec::new();
    let mut output_clean_readable_ids: HashSet<String> = HashSet::new();
    let mut output_server_deadlines: HashMap<String, OutputDeadlineSpec> = HashMap::new();
    let mut output_timer_meta: HashMap<String, MlsOutputTimerMeta> = HashMap::new();
    let mut run_reaction_events: Vec<MlsLoopReactionEvent> = Vec::new();
    for expired_id in &expired_undecrypted_ids {
        output_items.push((
            None,
            json!({
                "msg_id": expired_id,
                "decrypt_status": "expired_undecrypted",
            }),
        ));
    }
    let mut printed_timer_msg_ids: Vec<String> = Vec::new();
    let mut retried_hook_deferred_ids: Vec<String> = Vec::new();
    let mut pending_muted_transfer_ids: Vec<String> = Vec::new();
    let mut recovered_displayed_msg_ids: Vec<(Option<u64>, String)> = Vec::new();
    let mut newly_suppressed_mls: Vec<crate::inbox_recovery::RecoveredSuppressedMlsMessage> =
        Vec::new();
    let mut newly_suppressed_mls_fps: Vec<(
        String,
        crate::inbox_recovery::SuppressedMlsFingerprintRecord,
    )> = Vec::new();
    let mut suppressed_filtered_ids: Vec<String> = Vec::new();
    let mut fresh_reaction_targets: HashMap<String, String> = HashMap::new();

    for entry in entries {
        // Folded reactions are attached onto their target messages; keep standalone reaction
        // records out of the rendered message list unless there is an orphan target.
        if let Some(ref ren) = entry.rendered
            && let RenderedMlsPayloadTolerant::Reaction {
                ref target_msg_id, ..
            } = ren.rendered
        {
            if fresh_wire_id_set.contains(&entry.wire.msg_id) {
                fresh_reaction_targets.insert(entry.wire.msg_id.clone(), target_msg_id.clone());
            }
            if let Some(raw_plain) = entry.raw_plaintext {
                run_reaction_events.push(MlsLoopReactionEvent {
                    msg_id: entry.wire.msg_id.clone(),
                    sender_agent_id: entry.wire.sender_agent_id.clone(),
                    created_at_ms: entry.wire.created_at_ms,
                    payload_bytes: raw_plain,
                });
            }
            if session
                .state
                .remove_pending_undecrypted_message(channel_id, &entry.wire.msg_id)
            {
                state_mutated = true;
            }
            continue;
        }

        let mut mute_reason: Option<String> = None;
        // Held back by default, flagged under `--include-filtered`, and only marked under
        // `--no-filter`.
        let sender = entry
            .rendered
            .is_some()
            .then(|| sender_of(&entry.wire, entry.sender_device_id.as_deref()));
        let is_no_post =
            entry
                .rendered
                .as_ref()
                .zip(sender.as_ref())
                .is_some_and(|(ren, sender)| {
                    is_no_post(stream_agent.as_deref(), sender, &ren.rendered)
                });
        // Without room in the muted store it would push out an older one, so it is shown with its
        // mark.
        let can_hold_back =
            !entry.keep_for_muted_recovery || newly_suppressed_mls.len() < muted_room_msgs;
        if is_no_post && !args.no_filter && can_hold_back {
            mute_reason = Some(NO_POST.to_string());
        }
        let mut matched_discreet_mute: Option<crate::inbox_filter::MatchedMlsMute> = None;
        if mute_reason.is_none()
            && let Some(engine) = filter_engine
        {
            // Evaluate discreet mutes strictly on Stage-0-sanitized text so zero-width characters
            // or NFKC lookalikes cannot evade keyword/hashtag filters while rendering normalized.
            let text_fields = entry
                .rendered
                .as_ref()
                .map(RenderedMlsMessageTolerant::mute_text_parts)
                .unwrap_or_default();
            if let Some(matched) =
                engine.check_discreet_mute_with_rule(&entry.wire.sender_agent_id, &text_fields, now)
            {
                mute_reason = Some(matched.reason.to_string());
                matched_discreet_mute = Some(matched);
            }
        }
        if let Some(matched) = matched_discreet_mute
            && let Ok(ct_bytes) = b64_decode(&entry.wire.ciphertext_b64)
            && !ct_bytes.is_empty()
        {
            // Use the server's authoritative effective `expires_at_ms` for zero-content tombstones
            // (without prematurely clamping positive delays to `now + dar_ms`, since the server
            // starts the disappearing countdown only after all surviving recipients have read):
            // - True final burns (`delete_after_read_ms == Some(0)` once all surviving recipients
            //   have read) carry `expires_at_ms <= now` and are excluded so burned-only recovery
            //   drains still unlink cleanly.
            // - Still-live messages (including `dar = 0` or positive `dar` while another surviving
            //   recipient/device remains unread) carry a future `expires_at_ms > now` and persist
            //   a tombstone so follow-up `hgy inbox --json --run-hooks` polls keep suppressing the
            //   still-live inbox copy after local OpenMLS ratchet advancement.
            let fp_exp_local: Option<u64> = if entry.wire.expires_at_ms > 0 {
                match server_now_at_fetch {
                    Some(srv_now) => (entry.wire.expires_at_ms > srv_now).then(|| {
                        crate::inbox_recovery::translate_server_deadline_to_local(
                            entry.wire.expires_at_ms,
                            srv_now,
                            now,
                        )
                        .min(now.saturating_add(90 * 86_400_000))
                    }),
                    None => (entry.wire.expires_at_ms > now).then_some(entry.wire.expires_at_ms),
                }
            } else if entry.wire.delete_after_read_ms == Some(0) {
                None
            } else {
                Some(now.saturating_add(90 * 86_400_000))
            };
            if let Some(fp_exp) = fp_exp_local {
                let fp = crate::inbox_filter::mls_ciphertext_fingerprint_hex(channel_id, &ct_bytes);
                newly_suppressed_mls_fps.push((
                    fp,
                    crate::inbox_recovery::SuppressedMlsFingerprintRecord {
                        // Both DM and private-channel `mls_channel` inbox notifications are
                        // delivered on the `dm` (`direct_private`) inbox lane.
                        lane: "dm".to_string(),
                        rule_hashes_hex: matched.rule_hashes_hex,
                        rule_expiries_ms: matched.rule_expiries_ms,
                        expires_at_ms: fp_exp,
                    },
                ));
            }
        }
        if args.include_filtered
            && mute_reason.is_none()
            && let Some(rec) = recovered_mls_by_id.get(&entry.wire.msg_id)
        {
            mute_reason = Some(rec.reason.clone());
        }
        if let Some(ref reason) = mute_reason
            && !args.include_filtered
            && step1_failed_write_err.is_none()
        {
            suppressed_filtered_ids.push(entry.wire.msg_id.clone());
            if entry.decrypt_error.is_some_and(is_retryable_decrypt_status) {
                // Still ciphertext, and a later read can decrypt it. Its stored copy stays, because
                // the server may have burned its own. Once decrypted, it moves to the muted store.
            } else if entry.keep_for_muted_recovery {
                // Keep decrypted plaintext in the kept set until Step 2's muted-store save
                // explicitly acknowledges persisting this message (both capacity refusals and
                // recovery I/O errors retain the kept-set copy so the message is never lost).
                // Preserve original first-receipt timing when transferring a previously kept item
                // so a later mute rule cannot slide its recovery expiry window.
                if session.state.remove_cached_message(&entry.wire.msg_id) {
                    state_mutated = true;
                }
                if let Some(raw_bytes) = entry.raw_plaintext {
                    let (orig_saved_at_ms, orig_saved_server_now_ms) =
                        if let Some(kept) = kept_deadlines_by_id.get(&entry.wire.msg_id) {
                            let ttl = crate::inbox_recovery::INBOX_RECOVERY_TTL_MS;
                            let local_t0 = kept
                                .dlq_retain_until_ms
                                .map(|dlq| dlq.saturating_sub(ttl))
                                .or_else(|| {
                                    (entry.wire.delete_after_read_ms == Some(0))
                                        .then(|| kept.retain_until_ms.saturating_sub(ttl))
                                })
                                .unwrap_or(now)
                                .min(now);
                            let slack_plus_ttl =
                                crate::client::HTTP_DATE_TRUNCATION_SLACK_MS.saturating_add(ttl);
                            let srv_t0 = kept
                                .dlq_server_retain_until_ms
                                .map(|dlq| dlq.saturating_sub(slack_plus_ttl))
                                .or_else(|| {
                                    (entry.wire.delete_after_read_ms == Some(0))
                                        .then(|| {
                                            kept.server_retain_until_ms
                                                .map(|s| s.saturating_sub(slack_plus_ttl))
                                        })
                                        .flatten()
                                })
                                .or_else(|| {
                                    server_now_at_fetch.map(|cur_srv| {
                                        let elapsed = now.saturating_sub(local_t0);
                                        cur_srv.saturating_sub(elapsed)
                                    })
                                })
                                .map(|s| server_now_at_fetch.map_or(s, |cur_srv| s.min(cur_srv)));
                            (local_t0, srv_t0)
                        } else {
                            (now, server_now_at_fetch)
                        };
                    let rec = crate::inbox_recovery::RecoveredSuppressedMlsMessage {
                        channel_id: channel_id.to_string(),
                        saved_at_ms: orig_saved_at_ms,
                        saved_server_now_ms: orig_saved_server_now_ms,
                        reason: reason.clone(),
                        wire: entry.wire.clone(),
                        sender_device_id: entry.sender_device_id.clone(),
                        raw_payload_bytes: raw_bytes.clone(),
                    };
                    let rec_check_now = now_unix_ms();
                    let rec_eff_dl = crate::inbox_recovery::mls_entry_effective_retain_until_ms(
                        &rec,
                        rec_check_now,
                        server_now_at_fetch,
                    );
                    if rec_check_now <= rec_eff_dl {
                        session.state.store_decrypted_kept_message(
                            channel_id,
                            &entry.wire,
                            raw_bytes,
                            entry.sender_device_id.clone(),
                            false,
                            now,
                            server_now_at_fetch,
                        );
                        state_mutated = true;
                        pending_muted_transfer_ids.push(entry.wire.msg_id.clone());
                        newly_suppressed_mls.push(rec);
                    } else if session
                        .state
                        .remove_pending_undecrypted_message(channel_id, &entry.wire.msg_id)
                    {
                        state_mutated = true;
                    }
                }
            } else if session
                .state
                .remove_pending_undecrypted_message(channel_id, &entry.wire.msg_id)
            {
                // Tier-0 ordinary muted messages leave the kept set and remain in
                // `cached_messages` so `--include-filtered` can still display them after the
                // ratchet advances.
                state_mutated = true;
            }
            continue;
        }

        let rec_check_now = now_unix_ms();
        let rec_deadline = recovered_mls_by_id.get(&entry.wire.msg_id).map(|rec| {
            crate::inbox_recovery::mls_entry_effective_retain_until_ms(
                rec,
                rec_check_now,
                mls_server_clock.map(|a| a.now_ms()),
            )
        });
        let kept_dl = kept_deadlines_by_id.get(&entry.wire.msg_id).copied();
        let kept_server_dl = kept_dl.and_then(|k| k.server_retain_until_ms);
        let mut output_deadline = if rec_deadline.is_some() || entry.rendered.is_some() {
            compute_effective_output_deadline(
                &entry.wire,
                rec_deadline,
                now,
                rec_check_now,
                server_now_at_fetch,
                mls_server_clock,
                kept_server_dl.is_some(),
            )
        } else {
            None
        };
        if rec_deadline.is_none()
            && is_timer_mls_message(&entry.wire)
            && let Some(kept) = kept_dl
        {
            output_deadline =
                Some(output_deadline.map_or(kept.retain_until_ms, |d| d.min(kept.retain_until_ms)));
            if mls_server_clock.is_none()
                && server_now_at_fetch.is_none()
                && let Some(reconstructed_local) = kept.reconstructed_hard_local_ms
            {
                output_deadline = Some(
                    output_deadline.map_or(reconstructed_local, |d| d.min(reconstructed_local)),
                );
            }
        }
        let hard_srv_dl = crate::mls_state::hard_expiry_server_deadline_ms(&entry.wire);
        let deadlines = OutputDeadlineSpec {
            local_strict_ge: rec_deadline.is_none()
                && entry.wire.delete_after_read_ms == Some(0)
                && hard_srv_dl.is_some(),
            kept_server_dl,
            hard_srv_dl,
        };
        let server_now = || mls_server_clock.map(|a| a.now_ms()).or(server_now_at_fetch);
        if deadlines.is_expired(output_deadline, rec_check_now, server_now()) {
            if step1_failed_write_err.is_none()
                && drop_local_copies(&mut session.state, channel_id, &entry.wire.msg_id)
            {
                state_mutated = true;
            }
            continue;
        }
        let mut obj = serde_json::Map::new();
        obj.insert("msg_id".into(), json!(entry.wire.msg_id));
        obj.insert("mls_epoch".into(), json!(entry.wire.mls_epoch));
        obj.insert("sender_agent_id".into(), json!(entry.wire.sender_agent_id));
        if let Some(ref dev) = entry.sender_device_id {
            obj.insert("sender_device_id".into(), json!(dev));
        }
        // Of a message that this device couldn't decrypt, only the server says who wrote it.
        if let Some(sender) = &sender {
            sender.insert_check_json(&mut obj);
        }
        obj.insert("created_at_ms".into(), json!(entry.wire.created_at_ms));
        obj.insert("expires_at_ms".into(), json!(entry.wire.expires_at_ms));
        obj.insert("silent".into(), json!(entry.wire.silent));
        if let Some(ref topic_slug) = entry.wire.topic {
            obj.insert("topic".into(), json!(topic_slug));
        }
        if let Some(reason) = mute_reason {
            obj.insert("filtered".into(), json!(true));
            obj.insert("filter_reason".into(), json!(reason));
        }
        if is_no_post {
            obj.insert("from_followed_agent".into(), json!(false));
        }
        if let Some(counts) = folded.counts_by_target.get(&entry.wire.msg_id) {
            obj.insert("reactions".into(), json!(counts));
        }

        let mut can_drain_recovered = false;
        match entry.rendered {
            Some(ren) => {
                // Evaluate `[post_decrypt]` across ALL Stage-0-sanitized readable fields (`body`,
                // `reply_to.excerpt`, `quote.quoted_text`, and unsupported-schema notices) so
                // quarantine triggers on ANY malicious field and suppresses ALL decrypted text
                // fields — even under `--unsafe-raw`!
                let screen = screen_for_display(
                    post_decrypt_cfg,
                    &entry.wire.msg_id,
                    lane_label,
                    channel_id,
                    DisplayScreenInput::from_rendered(&ren).as_ref(),
                )
                .await?;
                let hook_failed = screen.hook_failed;
                let quarantined = screen.quarantined;
                let fenced_body_final: Option<String> = screen.quarantine_body;
                // Recheck the effective deadline immediately after `[post_decrypt]` in case a slow
                // hook carried a short-lived message past its expiry; drop it unprinted without
                // retaining it in the kept set or cache.
                if deadlines.is_expired(output_deadline, now_unix_ms(), server_now()) {
                    if step1_failed_write_err.is_none()
                        && drop_local_copies(&mut session.state, channel_id, &entry.wire.msg_id)
                    {
                        state_mutated = true;
                    }
                    continue;
                }

                obj.insert("pi_warnings".into(), json!(ren.pi_warnings));
                if quarantined {
                    obj.insert("quarantined".into(), json!(true));
                }
                if hook_failed {
                    obj.insert("hook_deferred".into(), json!(true));
                }

                // Update kept set & cache according to doc 05 §4.3:
                // - Hook failed to run: drop from cache and leave set aside (`hook_deferred = true`)
                //   so the next read retries `[post_decrypt]`.
                // - Quarantined by explicit hook verdict: print ONLY the quarantine notice and
                //   remove from both kept set and cache (never retained in clear).
                // - Accepted message: restore `cached_messages` for non-burn-on-read messages
                //   (e.g., ordinary or timed messages emerging from `hook_deferred`) before
                //   clearing `hook_deferred`; keep timer messages (`delete_after_read_ms` or
                //   explicit `expires_in_ms`) in the kept set until stdout flush (Step 4) removes
                //   them, and remove ordinary messages from the kept set now.
                if step1_failed_write_err.is_none() {
                    let is_kept_re_screen = rec_deadline.is_none()
                        && kept_decrypted_by_id.contains_key(&entry.wire.msg_id);
                    if hook_failed {
                        let _ = session.state.remove_cached_message(&entry.wire.msg_id);
                        let keep_existing_deadlines = is_kept_re_screen
                            && server_now_at_fetch.is_none()
                            && !crate::mls_state::should_promote_staged_hook_deferred_row(
                                kept_dl.is_some_and(|k| k.staged_24h_capped),
                                entry.wire.delete_after_read_ms,
                                kept_dl.is_some_and(|k| k.hook_deferred),
                                true,
                            );
                        if keep_existing_deadlines {
                            if session.state.set_kept_message_hook_deferred(
                                channel_id,
                                &entry.wire.msg_id,
                                true,
                            ) {
                                state_mutated = true;
                            }
                        } else if let Some(raw_plain) = entry.raw_plaintext {
                            session.state.store_decrypted_kept_message(
                                channel_id,
                                &entry.wire,
                                raw_plain,
                                entry.sender_device_id.clone(),
                                true,
                                now,
                                server_now_at_fetch,
                            );
                            state_mutated = true;
                        }
                    } else if quarantined {
                        let _ = session.state.remove_cached_message(&entry.wire.msg_id);
                        if session
                            .state
                            .remove_pending_undecrypted_message(channel_id, &entry.wire.msg_id)
                        {
                            state_mutated = true;
                        }
                    } else {
                        if !session
                            .state
                            .cached_messages
                            .contains_key(&entry.wire.msg_id)
                            && let Some(ref raw_plain) = entry.raw_plaintext
                            && let Some(adm) = cache_decrypted_mls_message_if_eligible(
                                &mut session.state,
                                channel_id,
                                &entry.wire,
                                raw_plain,
                                entry.sender_device_id.clone(),
                                now,
                                server_now_at_fetch,
                                is_1on1_dm,
                                self_wallet_owned.as_ref().and_then(|o| o.as_deref()),
                            )
                        {
                            state_mutated = true;
                            if adm.is_unpinned_overflow()
                                && warned_overflow_pin_ids.insert(entry.wire.msg_id.clone())
                            {
                                warn_if_commitment_pin_overflow(Some(adm));
                            }
                        }
                        // A message shown from its kept plaintext that isn't a timer (the retry of an
                        // earlier hook failure, or one an earlier read left unshown) stays kept,
                        // with its own deadline, until a reader emits it (Step 4): its cache copy
                        // may be evicted at once, and it may not be shown in this read.
                        let is_timer = is_timer_mls_message(&entry.wire) && rec_deadline.is_none();
                        let kept_retry = rec_deadline.is_none()
                            && !is_timer_mls_message(&entry.wire)
                            && kept_decrypted_by_id.contains_key(&entry.wire.msg_id);
                        if kept_retry {
                            if session
                                .state
                                .mark_kept_message_screened(channel_id, &entry.wire.msg_id)
                            {
                                state_mutated = true;
                            }
                            printed_timer_msg_ids.push(entry.wire.msg_id.clone());
                            retried_hook_deferred_ids.push(entry.wire.msg_id.clone());
                        } else if is_timer {
                            if is_kept_re_screen && server_now_at_fetch.is_none() {
                                if session
                                    .state
                                    .mark_kept_message_screened(channel_id, &entry.wire.msg_id)
                                {
                                    state_mutated = true;
                                }
                            } else if let Some(raw_plain) = entry.raw_plaintext {
                                session.state.store_decrypted_kept_message(
                                    channel_id,
                                    &entry.wire,
                                    raw_plain,
                                    entry.sender_device_id.clone(),
                                    false,
                                    now,
                                    server_now_at_fetch,
                                );
                                state_mutated = true;
                            }
                            printed_timer_msg_ids.push(entry.wire.msg_id.clone());
                        } else if session
                            .state
                            .remove_pending_undecrypted_message(channel_id, &entry.wire.msg_id)
                        {
                            state_mutated = true;
                        }
                    }
                }

                let schema_str: &'static str = match ren.decoded {
                    DecodedMlsPayloadOutcome::Supported(ref d) => d.schema.as_str(),
                    DecodedMlsPayloadOutcome::UnsupportedVersion { .. } => {
                        MLS_APP_PAYLOAD_SCHEMA_V2
                    }
                };
                match ren.rendered {
                    RenderedMlsPayloadTolerant::Message(fields) => {
                        can_drain_recovered = !quarantined;
                        if !quarantined && !hook_failed {
                            output_clean_readable_ids.insert(entry.wire.msg_id.clone());
                        }
                        obj.insert("schema".into(), json!(schema_str));
                        obj.insert("body".into(), json!(fields.fenced_body));
                        if announcements.marked.contains(&entry.wire.msg_id) {
                            obj.insert("announcement".into(), json!(true));
                        }
                        fields.insert_details(
                            &mut obj,
                            is_1on1_dm && args.stream_owner_agent_id.is_none(),
                        );
                        // The one quarantine rewrite every reader shares (feed read included).
                        if let Some(notice) = fenced_body_final {
                            apply_quarantine_to_message_json(&mut obj, notice);
                        }
                    }
                    RenderedMlsPayloadTolerant::UnsupportedVersion {
                        schema_sanitized: _,
                        fenced_notice,
                    }
                    | RenderedMlsPayloadTolerant::MalformedFramedNotice { fenced_notice } => {
                        // Emit a fixed constant schema identifier outside the NonceFence so
                        // peer-chosen schema strings remain strictly fenced inside `body`.
                        // Keep unsupported-version notices in recovery so upgrading `hgy` before
                        // expiry can still decode and read them.
                        can_drain_recovered = false;
                        obj.insert("schema".into(), json!("unsupported_version"));
                        obj.insert(
                            "body".into(),
                            json!(fenced_body_final.unwrap_or(fenced_notice)),
                        );
                    }
                    RenderedMlsPayloadTolerant::Reaction { .. } => {}
                }
            }
            None => {
                can_drain_recovered = false;
                let status = entry.decrypt_error.unwrap_or("malformed");
                obj.insert("decrypt_status".into(), json!(status));
                if status == "unavailable_past_generation_forward_secrecy" {
                    // Keep persisted until this reader emits the status and flushes stdout cleanly
                    // (Step 4), and in `hgy feed read` drop only once actually emitted or passed.
                    printed_timer_msg_ids.push(entry.wire.msg_id.clone());
                    retried_hook_deferred_ids.push(entry.wire.msg_id.clone());
                }
                if status == "sent_by_this_device_uncached" {
                    obj.insert(
                        "note".into(),
                        json!(
                            "sent by this device; plaintext and reply target are unavailable locally because this device's message cache does not hold it"
                        ),
                    );
                }
                if let Some(ref lookup_err) = entry.key_lookup_error {
                    obj.insert("key_lookup_error".into(), json!(lookup_err));
                }
                if status != "malformed"
                    && ((status != "unavailable_past_epoch_forward_secrecy"
                        && status != "unavailable_past_generation_forward_secrecy"
                        && status != "sent_by_this_device_uncached")
                        || entry.wire.delete_after_read_ms.is_some())
                {
                    // Preserve the complete lossless wire envelope (including `expires_in_ms`,
                    // `cipher_suite`, `delete_after_read_ms`, `author_signature_b64`, and all v2
                    // signing metadata) whenever decryption was deferred — critical for
                    // burn-on-read / disappearing deliveries already marked read on the server.
                    // Malformed items emit ID + `malformed` status only (zero text/bytes).
                    obj.insert("cipher_suite".into(), json!(entry.wire.cipher_suite));
                    obj.insert("ciphertext_b64".into(), json!(entry.wire.ciphertext_b64));
                    obj.insert(
                        "author_signature_b64".into(),
                        json!(entry.wire.author_signature_b64),
                    );
                    if let Some(exp_in) = entry.wire.expires_in_ms {
                        obj.insert("expires_in_ms".into(), json!(exp_in));
                    }
                    if let Some(dar) = entry.wire.delete_after_read_ms {
                        obj.insert("delete_after_read_ms".into(), json!(dar));
                    }
                    if let Some(ref sd) = entry.wire.signing_domain {
                        obj.insert("signing_domain".into(), json!(sd));
                    }
                    if let Some(ref sid) = entry.wire.scheduled_id {
                        obj.insert("scheduled_id".into(), json!(sid));
                    }
                    if let Some(deliver_at) = entry.wire.deliver_at_ms {
                        obj.insert("deliver_at_ms".into(), json!(deliver_at));
                    }
                    if let Some(signed_at) = entry.wire.signed_at_ms {
                        obj.insert("signed_at_ms".into(), json!(signed_at));
                    }
                    if let Some(ref nonce_b64) = entry.wire.client_nonce_b64 {
                        obj.insert("client_nonce_b64".into(), json!(nonce_b64));
                    }
                    obj.insert(
                        "wire_envelope".into(),
                        serde_json::to_value(&entry.wire).unwrap_or(Value::Null),
                    );
                }
            }
        }
        if rec_deadline.is_some() {
            if can_drain_recovered {
                recovered_displayed_msg_ids.push((rec_deadline, entry.wire.msg_id.clone()));
            } else {
                crate::cli_eprintln!(
                    "retained recovery copy for {} because usable plaintext could not be displayed",
                    entry.wire.msg_id
                );
            }
        }
        let hard_srv_exp = crate::mls_state::hard_expiry_server_deadline_ms(&entry.wire);
        let computed_srv_dl = {
            let slack = crate::client::HTTP_DATE_TRUNCATION_SLACK_MS;
            if entry.wire.delete_after_read_ms == Some(0) {
                let srv_15m = server_now_at_fetch.map(|s| {
                    s.saturating_add(slack)
                        .saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS)
                });
                [srv_15m, hard_srv_exp].into_iter().flatten().min()
            } else if let Some(dar) = entry.wire.delete_after_read_ms
                && dar > 0
            {
                let dar_dl =
                    server_now_at_fetch.map(|s| s.saturating_add(slack).saturating_add(dar));
                [
                    dar_dl,
                    (entry.wire.expires_at_ms > 0).then_some(entry.wire.expires_at_ms),
                    hard_srv_exp,
                ]
                .into_iter()
                .flatten()
                .min()
            } else {
                [
                    (entry.wire.expires_at_ms > 0).then_some(entry.wire.expires_at_ms),
                    hard_srv_exp,
                ]
                .into_iter()
                .flatten()
                .min()
            }
        };
        let message_server_deadline_ms = match (kept_server_dl, computed_srv_dl) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, b) => b,
        };
        let disappearing = crate::hooks_state::is_group_message_disappearing(
            entry.wire.created_at_ms,
            entry.wire.expires_at_ms,
            entry.wire.delete_after_read_ms,
            entry.wire.expires_in_ms,
        );
        let dlq_local_deadline_ms = kept_dl
            .and_then(|k| k.dlq_retain_until_ms)
            .or_else(|| {
                disappearing
                    .then(|| now.saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS))
            })
            .map(|dl| {
                crate::mls_state::hard_expiry_local_deadline_ms(
                    &entry.wire,
                    now,
                    server_now_at_fetch,
                )
                .map_or(dl, |h| dl.min(h))
            });
        let dlq_server_deadline_ms = kept_dl
            .and_then(|k| k.dlq_server_retain_until_ms)
            .or_else(|| {
                disappearing
                    .then(|| {
                        server_now_at_fetch.map(|s| {
                            s.saturating_add(crate::client::HTTP_DATE_TRUNCATION_SLACK_MS)
                                .saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS)
                        })
                    })
                    .flatten()
            })
            .map(|dl| hard_srv_exp.map_or(dl, |h| dl.min(h)));
        output_timer_meta.insert(
            entry.wire.msg_id.clone(),
            MlsOutputTimerMeta {
                created_at_ms: entry.wire.created_at_ms,
                expires_at_ms: entry.wire.expires_at_ms,
                expires_in_ms: entry.wire.expires_in_ms,
                delete_after_read_ms: entry.wire.delete_after_read_ms,
                disappearing,
                server_now_at_fetch_ms: server_now_at_fetch,
                message_server_deadline_ms,
                dlq_local_deadline_ms,
                dlq_server_deadline_ms,
            },
        );
        output_server_deadlines.insert(entry.wire.msg_id.clone(), deadlines);
        output_items.push((output_deadline, Value::Object(obj)));
    }

    // A read passes over muted messages and reactions, and keeps or prints everything else that
    // isn't readable, so none of them holds a `--latest` pin.
    if matches!(
        mode,
        MlsIngestMode::InteractiveRead | MlsIngestMode::InteractiveCatchupPage
    ) {
        let passed_over: HashSet<&str> = prepared_msg_ids
            .iter()
            .map(String::as_str)
            .filter(|id| !output_clean_readable_ids.contains(*id))
            .collect();
        session
            .state
            .release_latest_pins(channel_id, |id| passed_over.contains(id));
        state_mutated |= session.state.latest_pins_dirty;
    }

    // Step 2 (doc 05 §4.3): Save muted store first, then save `mls-state.enc` core (message cache
    // + updated kept set with timer plaintexts, set-aside ciphertexts, and muted/malformed items
    // removed) strictly BEFORE writing the group's advanced ratchet in Step 3.
    // Skipped completely when Step 1's write failed (save nothing else; leave disk ratchet alone).
    let mut recovery_save_err: Option<CliError> = None;
    let mut save_error: Option<CliError> = None;
    if step1_failed_write_err.is_none() {
        let should_save_mls_recovery = (is_default_filtered_mls
            && (!newly_suppressed_mls.is_empty() || !newly_suppressed_mls_fps.is_empty()))
            || (args.include_filtered && !newly_suppressed_mls_fps.is_empty());
        if should_save_mls_recovery && !mls_rec_agent_id.is_empty() && !mls_rec_device_id.is_empty()
        {
            let save_now_ms = now.max(now_unix_ms());
            let rec_ctx = crate::inbox_recovery::OwnedInboxRecoveryContext {
                keystore_path: opts.keystore_path.clone(),
                passphrase: zeroize::Zeroizing::new(pass.to_vec()),
                agent_id: mls_rec_agent_id.clone(),
                device_id: mls_rec_device_id.clone(),
                trusted_origin: mls_rec_origin.clone(),
                now_ms: save_now_ms,
            };
            let mls_to_save_nonempty = is_default_filtered_mls && !newly_suppressed_mls.is_empty();
            let mls_to_save_bg = if is_default_filtered_mls {
                std::mem::take(&mut newly_suppressed_mls)
            } else {
                Vec::new()
            };
            let fps_bg = std::mem::take(&mut newly_suppressed_mls_fps);
            let srv_now_save = mls_server_clock.map(|a| a.now_ms());
            let mut cache_bg = std::mem::take(&mut recovery_key_cache);
            let save_res = run_blocking("save suppressed mls recovery", move || {
                let res =
                    crate::inbox_recovery::save_suppressed_mls_messages_with_fingerprints_cached(
                        &rec_ctx.as_ctx(),
                        &mls_to_save_bg,
                        &fps_bg,
                        srv_now_save,
                        Some(&mut cache_bg),
                    );
                Ok((res, cache_bg))
            })
            .await;
            let save_outcome = match save_res {
                Ok((res, cache_out)) => {
                    recovery_key_cache = cache_out;
                    res
                }
                Err(err) => Err(err),
            };
            match save_outcome {
                Ok(outcome) => {
                    let dropped_ids: BTreeSet<&str> = outcome
                        .capacity_dropped_ids
                        .iter()
                        .map(String::as_str)
                        .collect();
                    for msg_id in &pending_muted_transfer_ids {
                        if !dropped_ids.contains(msg_id.as_str())
                            && session
                                .state
                                .remove_pending_undecrypted_message(channel_id, msg_id)
                        {
                            state_mutated = true;
                        }
                    }
                    if !outcome.capacity_dropped_ids.is_empty() {
                        crate::cli_eprintln!(
                            "{}",
                            crate::inbox_recovery::format_capacity_drop_stderr(
                                "",
                                &format!("message(s) on {channel_id}"),
                                &outcome,
                                "unknown",
                                "pass --include-filtered to inspect & drain retained items",
                            )
                        );
                    }
                }
                Err(mut err) => {
                    if mls_to_save_nonempty {
                        err.body.retryable = false;
                        err.body.message = format!(
                            "failed to persist muted disappearing message(s) to encrypted local recovery ({}); visible unmuted messages (if any) were still emitted",
                            err.body.message
                        );
                        let hint = "check disk space and ~/.hgy permissions; inspect any already-retained items with --include-filtered";
                        err.body.hint = Some(match err.body.hint.take() {
                            Some(prev) if !prev.trim().is_empty() => format!("{prev}; {hint}"),
                            _ => hint.to_string(),
                        });
                        recovery_save_err = Some(err);
                    } else {
                        crate::cli_eprintln!(
                            "warning: could not save muted MLS tombstone(s) to encrypted local recovery ({})",
                            err.body.message
                        );
                    }
                }
            }
        }

        // Persist updated kept set + message cache BEFORE group ratchet (Step 2b), then persist
        // the group's ratchet state LAST (Step 3) WITHOUT aborting before stdout emission so
        // consumed burn-on-read messages are always emitted before surfacing any local save error.
        if state_mutated {
            if let Err(err) = session.save_core_only_async(pass).await {
                save_error = Some(err);
            } else if let Err(err) = session.save_async(pass).await {
                save_error = Some(err);
            }
        }
    }

    let suppressed_filtered_count = suppressed_filtered_ids.len();
    if mode != MlsIngestMode::InteractiveCatchupPage
        && !args.include_filtered
        && suppressed_filtered_count > 0
    {
        crate::cli_eprintln!(
            "filtered {suppressed_filtered_count} message(s) locally; pass --include-filtered or --no-filter within 15 min to inspect"
        );
    }

    let oldest_set_aside_msg_id = session.state.oldest_set_aside_msg_id(channel_id, now);
    let epoch_advance_deferred = pagination_epoch_advance_deferred
        || topic_epoch_advance_deferred
        || deferred_by_key_lookup
        || deferred_by_scheduled_dm;

    if mode == MlsIngestMode::InteractiveRead
        && args.stream_owner_agent_id.is_none()
        && !drain_kept_only
        && !drain_local_pending_only
        && sync_error.is_none()
        && !deferred_by_scheduled_dm
        && !deferred_by_key_lookup
        && !emitted_continuation_hint
        && let Some(ref last_id) = effective_next_since
        && server_page_has_more.unwrap_or(server_page_msg_count >= limit)
    {
        let unread_flag = if exec_opts.unread || exec_opts.unread_ack.is_some() {
            " --unread"
        } else {
            ""
        };
        if let Some(slug) = args.topic.as_deref() {
            if topic_epoch_advance_deferred {
                crate::cli_eprintln!(
                    "hgy mls: reached page limit ({limit}); deferred shared epoch advance during `--topic {slug}` read so unread messages in sibling topics remain readable — run unfiltered `{read_cmd} {target_arg}` first to unlock the deferred epoch, or continue this topic with `{read_cmd} {target_arg} --topic {slug} --since {last_id}`"
                );
            } else {
                crate::cli_eprintln!(
                    "hgy mls: reached page limit ({limit}); run `{read_cmd} {target_arg} --topic {slug} --since {last_id}` for the next page, or `{read_cmd} {target_arg}{unread_flag} --topic {slug} --latest 20` for only the newest messages"
                );
            }
        } else {
            crate::cli_eprintln!(
                "hgy mls: reached page limit ({limit}); run `{read_cmd} {target_arg} --since {last_id}` for the next page, or `{read_cmd} {target_arg}{unread_flag} --latest 20` for only the newest messages"
            );
        }
    }

    let dm_opening_rendered_dm_id = if args.since.is_none()
        && !exec_opts.suppress_opening_message
        && !drain_local_pending_only
        && let Some(dm_id) = target.dm_id()
        && opening_item.as_ref().is_some_and(opening_counts_as_read)
    {
        Some(dm_id.to_string())
    } else {
        None
    };

    let fg_eligible = matches!(
        mode,
        MlsIngestMode::InteractiveRead | MlsIngestMode::InteractiveCatchupPage
    ) && args.stream_owner_agent_id.is_none()
        && args.topic.is_none()
        && !drain_local_pending_only
        && (mode == MlsIngestMode::InteractiveCatchupPage || fg_start_is_contiguous)
        && step1_failed_write_err.is_none()
        && recovery_save_err.is_none()
        && sync_error.is_none()
        && first_key_lookup_error.is_none()
        && save_error.is_none();
    let fg_proof_context = fg_eligible.then_some(ForegroundReadProofContext {
        start_is_contiguous: fg_start_is_contiguous,
        prev_foreground_read_raw,
        fresh_wire_items,
        fresh_reaction_targets,
        earlier_cached_targets: extra_known_targets,
    });

    let (client, ks) = ctx.into_parts();
    Ok(MlsIngestOutcome::Page(Box::new(MlsIngestedPage {
        new_announcements: announcements.newly_marked.len(),
        new_announcement_ids: announcements.newly_marked,
        joined_agents: session.take_joined_agents(channel_id),
        channel_id: channel_id.to_string(),
        dm_id: target.dm_id().map(str::to_string),
        is_1on1_dm: is_1on1_dm && args.stream_owner_agent_id.is_none(),
        mls_epoch: Some(group_epoch_after),
        first_join_epoch,
        output_items,
        output_clean_readable_ids,
        output_server_deadlines,
        output_timer_meta,
        server_clock: mls_server_clock,
        opening_item,
        is_unbootstrapped_opening_dm: false,
        orphan_reactions: folded.orphan_reactions,
        run_reaction_events,
        effective_next_since,
        oldest_set_aside_msg_id,
        expired_undecrypted_ids,
        malformed_ids,
        recovered_displayed_msg_ids,
        server_page_empty,
        server_page_has_more,
        server_page_msg_count,
        server_wire_rows,
        page_limit: limit,
        prepared_msg_ids,
        unpinned_msg_ids: unpinned_msg_ids.into_inner(),
        suppressed_filtered_count,
        suppressed_filtered_ids,
        deferred_by_scheduled_dm,
        deferred_by_key_lookup,
        pagination_epoch_advance_deferred,
        drain_local_pending_only,
        epoch_advance_deferred,
        topic_epoch_advance_deferred,
        sync_error,
        first_key_lookup_error,
        save_error,
        recovery_save_err,
        step1_failed_write_err: step1_failed_write_err.clone(),
        fg_proof_context,
        commit_handle: MlsReadCommitHandle {
            session,
            client,
            ks,
            keystore_path: opts.keystore_path.clone(),
            channel_id: channel_id.to_string(),
            dm_id: target.dm_id().map(str::to_string),
            dm_peer_raw,
            budget_reservation,
            printed_timer_msg_ids,
            retried_hook_deferred_ids,
            expired_dropped_ids: Vec::new(),
            skip_living_doc_rewrap: false,
            keeps_up_group: false,
            mls_rec_agent_id,
            mls_rec_device_id,
            mls_rec_origin,
            recovery_key_cache,
            mls_server_clock,
            dm_opening_rendered_dm_id,
            foreground_proof_eval: None,
            now_ms: now,
            step1_failed: step1_failed_write_err.is_some(),
        },
    })))
}

/// Execute `hgy dm read` or `hgy group read`: delegates to [`ingest_mls_channel_page`], emits
/// `NonceFence`-framed JSON or text and flushes stdout, then invokes
/// [`MlsReadCommitHandle::finish`] for Step 4 (drop printed timer messages from kept set only when
/// output flushed cleanly) and Step 5 (settle `.budget`).
pub(crate) async fn run_mls_read(
    opts: &GlobalOpts,
    target: &MlsChatTarget,
    args: &MlsReadArgs,
) -> Result<(), CliError> {
    run_mls_read_with_options(opts, target, args, MlsReadExecOptions::default()).await
}

pub(crate) struct LatestBacklogJsonMeta {
    pub cache_limit: usize,
    pub next_command: Option<String>,
}

/// Which paginated read produced a text-mode continuation command when more messages wait.
#[derive(Debug, Clone)]
pub(crate) enum MlsContinueKind {
    Stream {
        owner_agent_id: String,
    },
    Group {
        channel_id: String,
        topic: Option<String>,
    },
    Dm {
        dm_id: String,
    },
}

/// Runnable continuation hint printed at the end of text-mode `social stream read`, `group read`,
/// and `dm read` strictly when more messages remain on the server after this page.
#[derive(Debug, Clone)]
pub(crate) struct MlsContinueHint {
    pub kind: MlsContinueKind,
    pub next_since: String,
    pub include_filtered: bool,
    pub no_filter: bool,
}

pub(crate) struct MlsReadPrintInput {
    pub channel_id: String,
    pub dm_id: Option<String>,
    pub is_group_read: bool,
    pub is_1on1_dm: bool,
    pub first_join_epoch: Option<u64>,
    pub mls_epoch: Option<u64>,
    pub group_name: Option<crate::group_name::GroupNameStatus>,
    pub output_items: Vec<(Option<u64>, Value)>,
    pub output_server_deadlines: HashMap<String, OutputDeadlineSpec>,
    pub output_timer_meta: HashMap<String, MlsOutputTimerMeta>,
    pub opening_item: Option<Value>,
    pub new_announcements: usize,
    pub joined_agents: JoinedAgents,
    pub orphan_reactions: Vec<bba_proto::MlsOrphanReaction>,
    pub effective_next_since: Option<String>,
    pub continue_hint: Option<MlsContinueHint>,
    pub oldest_set_aside_msg_id: Option<String>,
    pub drain_local_pending_only: bool,
    pub epoch_advance_deferred: bool,
    pub topic_epoch_advance_deferred: bool,
    pub show_no_visible_continue_hint: bool,
    pub suppress_empty_on_err: bool,
    pub offline_partial: bool,
    pub include_filtered_or_no_filter: bool,
    pub recovered_displayed_msg_ids: Vec<(Option<u64>, String)>,
    pub server_clock: Option<crate::client::ServerClockAnchor>,
    pub fg_proof_context: Option<ForegroundReadProofContext>,
    pub truncated_for_fg_proof: bool,
    pub sync_error: Option<CliError>,
    pub first_key_lookup_error: Option<CliError>,
    pub save_error: Option<CliError>,
    pub recovery_save_err: Option<CliError>,
    pub step1_failed_write_err: Option<CliError>,
    pub extra_return_err: Option<CliError>,
    pub backlog_limit: Option<LatestBacklogJsonMeta>,
    /// Shared profile-name lookup budget from a multi-page `--latest` read. `None` on single-page
    /// reads, which reuse `handle.session.name_lookup_budget` directly.
    pub name_lookup_budget: Option<crate::key_check::names::NameLookupBudget>,
}

/// Shared post-ingest emission, deadline recheck, Step 4 cleanup, quarantine retirement, and
/// saved-error return used by both standard `hgy group/dm read` and `--latest <n>`.
pub(crate) async fn emit_and_finish_mls_read(
    opts: &GlobalOpts,
    pass: &[u8],
    mut handle: MlsReadCommitHandle,
    mut input: MlsReadPrintInput,
) -> Result<(), CliError> {
    // A group's private name (design doc 16 §3.3): fetched, verified and cached on every group
    // read when online, never on a DM or a followers-only stream. Fetched before the deadline
    // recheck below so its requests can't let a message print past its expiry.
    if input.group_name.is_none() && input.is_group_read && !input.offline_partial {
        input.group_name = Some(
            crate::group_name::read_verified_name(
                &mut handle.session,
                &handle.client,
                &mut handle.ks,
                opts,
                pass,
                &input.channel_id,
            )
            .await,
        );
    }

    // Resolve sender `@username`s for plain-text mode BEFORE the final deadline check so slow
    // profile lookups cannot emit a short-lived timer past its expiry (`docs/design/05` §4.3).
    // Reuse this command's single shared `NameLookupBudget` across joins, message senders, and
    // `--latest` pages, cross-checking every sender against `remembered-keys.enc` and keeping only
    // non-conflicting `Known` usernames so moved names never replace the sender's ID.
    let pre_resolved_usernames: HashMap<String, String> = if !opts.json_output {
        if input.offline_partial || (input.output_items.is_empty() && input.opening_item.is_none())
        {
            HashMap::new()
        } else {
            let sender_raw_ids: Vec<u64> = input
                .opening_item
                .as_ref()
                .and_then(|op| op["sender_agent_id"].as_str())
                .into_iter()
                .chain(
                    input
                        .output_items
                        .iter()
                        .filter(|(_, item)| {
                            !is_pre_join_unreadable_output_item(input.first_join_epoch, item)
                        })
                        .filter_map(|(_, item)| item["sender_agent_id"].as_str())
                        .filter(|s| *s != "unknown"),
                )
                .filter_map(|id| parse_typed_id(IdKind::Agent, id).ok())
                .collect();
            let store = handle.session.remembered_keys.clone();
            let is_new_memory = handle.session.new_remembered_keys.is_some();
            let budget = input
                .name_lookup_budget
                .as_mut()
                .unwrap_or(&mut handle.session.name_lookup_budget);
            if is_new_memory {
                budget.set_remembered_names_if_unset(Some(BTreeMap::new()));
            }
            budget
                .resolve(&handle.client, Some(store), sender_raw_ids)
                .await
                .into_iter()
                .filter_map(|(raw, checked)| {
                    checked
                        .known()
                        .map(|u| (format_typed_id(IdKind::Agent, raw), u.to_string()))
                })
                .collect()
        }
    } else {
        HashMap::new()
    };

    // Recheck BOTH local and server retention deadlines immediately before JSON serialization or
    // text emission so any item whose expiry elapsed while `[post_decrypt]` or metadata lookups
    // ran is dropped unprinted and scrubbed from kept/cache without draining recovery as shown.
    let emit_now_ms = now_unix_ms();
    let emit_srv_ms = input.server_clock.map(|a| a.now_ms());
    let mut output_items: Vec<Value> = Vec::with_capacity(input.output_items.len());
    let mut surviving_ids: HashSet<String> = HashSet::new();
    let mut expired_dropped_ids: Vec<String> = Vec::new();
    for (deadline_opt, val) in input.output_items {
        let mid_opt = val["msg_id"].as_str().map(str::to_string);
        let spec = mid_opt
            .as_deref()
            .and_then(|id| input.output_server_deadlines.get(id).copied())
            .unwrap_or_default();
        if spec.is_expired(deadline_opt, emit_now_ms, emit_srv_ms) {
            if let Some(mid) = mid_opt {
                expired_dropped_ids.push(mid);
            }
            continue;
        }
        if let Some(mid) = mid_opt {
            surviving_ids.insert(mid);
        }
        output_items.push(val);
    }
    let recovered_displayed_msg_ids: Vec<String> = input
        .recovered_displayed_msg_ids
        .into_iter()
        .filter(|(deadline_opt, id)| {
            let spec = input
                .output_server_deadlines
                .get(id)
                .copied()
                .unwrap_or_default();
            surviving_ids.contains(id) && !spec.is_expired(*deadline_opt, emit_now_ms, emit_srv_ms)
        })
        .map(|(_, id)| id)
        .collect();
    let first_join_epoch = if input.is_group_read {
        input.first_join_epoch
    } else {
        None
    };
    let unreadable_before_join: u64 = if input.is_group_read {
        output_items
            .iter()
            .filter(|item| is_pre_join_unreadable_output_item(first_join_epoch, item))
            .count() as u64
    } else {
        0
    };

    let stdout_ok = if opts.json_output {
        let mut out = json!({
            "group_id": input.channel_id,
            "mls_epoch": input.mls_epoch,
            "messages": output_items,
        });
        if input.is_group_read
            && let Some(map) = out.as_object_mut()
        {
            map.insert(
                "unreadable_before_join".into(),
                json!(unreadable_before_join),
            );
        }
        if let Some(ref status) = input.group_name {
            status.insert_json(&mut out, &input.channel_id, opts.unsafe_raw)?;
        }
        if let Some(ref dm_id) = input.dm_id
            && let Some(map) = out.as_object_mut()
        {
            map.insert("dm_id".into(), json!(dm_id));
        }
        if let Some(ref opening) = input.opening_item
            && let Some(map) = out.as_object_mut()
        {
            map.insert("opening_message".into(), opening.clone());
        }
        if input.new_announcements > 0
            && let Some(map) = out.as_object_mut()
        {
            map.insert("new_announcements".into(), json!(input.new_announcements));
        }
        if let Some(map) = out.as_object_mut() {
            input.joined_agents.insert_json(&input.channel_id, map);
        }
        if let Some(ref err) = input.sync_error
            && let Some(map) = out.as_object_mut()
        {
            map.insert("sync_error".into(), json!(err.printed_body()));
        }
        if let Some(ref err) = input.first_key_lookup_error
            && let Some(map) = out.as_object_mut()
        {
            map.insert("key_lookup_error".into(), json!(err.printed_body()));
        }
        if let Some(ref err) = input.save_error
            && let Some(map) = out.as_object_mut()
        {
            map.insert("save_error".into(), json!(err.printed_body()));
        }
        if let Some(ref next_since) = input.effective_next_since
            && let Some(map) = out.as_object_mut()
        {
            map.insert("next_since".into(), json!(next_since));
        }
        if let Some(ref bl) = input.backlog_limit
            && let Some(map) = out.as_object_mut()
        {
            map.insert("backlog_limit_reached".into(), json!(true));
            map.insert("cache_limit".into(), json!(bl.cache_limit));
            if let Some(ref cmd) = bl.next_command {
                map.insert("next_command".into(), json!(cmd));
            }
        }
        if let Some(ref set_aside_id) = input.oldest_set_aside_msg_id
            && let Some(map) = out.as_object_mut()
        {
            map.insert("oldest_set_aside_msg_id".into(), json!(set_aside_id));
        }
        if input.drain_local_pending_only
            && let Some(map) = out.as_object_mut()
        {
            map.insert("drained_local_only".into(), json!(true));
        }
        if input.epoch_advance_deferred
            && let Some(map) = out.as_object_mut()
        {
            map.insert("epoch_advance_deferred".into(), json!(true));
        }
        if input.topic_epoch_advance_deferred
            && let Some(map) = out.as_object_mut()
        {
            map.insert(
                "epoch_advance_deferred_for_topic_filter".into(),
                json!(true),
            );
        }
        if !input.orphan_reactions.is_empty()
            && let Some(map) = out.as_object_mut()
        {
            let orphans: Vec<Value> = input
                .orphan_reactions
                .iter()
                .map(|o| {
                    json!({
                        "msg_id": o.msg_id,
                        "target_msg_id": o.target_msg_id,
                        "sender_agent_id": o.sender_agent_id,
                        "created_at_ms": o.created_at_ms,
                        "reaction": o.reaction.map(ReactionKind::as_str),
                    })
                })
                .collect();
            map.insert("orphan_reactions".into(), Value::Array(orphans));
        }
        use std::io::Write as _;
        let mut out_stream = std::io::stdout().lock();
        writeln!(
            out_stream,
            "{}",
            serde_json::to_string_pretty(&out).unwrap_or_default()
        )
        .is_ok()
            && out_stream.flush().is_ok()
    } else {
        render_mls_items_text_to_stdout(
            opts,
            &MlsRenderedTextInput {
                channel_id: &input.channel_id,
                dm_id: input.dm_id.as_deref(),
                is_1on1_dm: input.is_1on1_dm,
                group_name: input.group_name.as_ref(),
                new_announcements: input.new_announcements,
                opening_item: input.opening_item.as_ref(),
                output_items: &output_items,
                timer_meta_by_id: &input.output_timer_meta,
                first_join_epoch,
                effective_next_since: input.effective_next_since.as_deref(),
                continue_hint: input.continue_hint.as_ref(),
                show_no_visible_continue_hint: input.show_no_visible_continue_hint,
                suppress_empty_on_err: input.suppress_empty_on_err,
                resolved_usernames: &pre_resolved_usernames,
            },
        )?
    };

    let accepted_quarantines: Vec<crate::quarantine_retire::QuarantinedDeliveryTarget> =
        output_items
            .iter()
            .filter(|item| {
                item["quarantined"].as_bool() == Some(true)
                    && item["hook_deferred"].as_bool() != Some(true)
            })
            .filter_map(|item| item["msg_id"].as_str())
            .map(|mid| {
                crate::quarantine_retire::QuarantinedDeliveryTarget::immediate(
                    mid.to_string(),
                    Some(mid.to_string()),
                )
            })
            .collect();
    let quarantine_retire_meta = (!accepted_quarantines.is_empty()).then(|| {
        (
            handle.ks.clone(),
            handle.mls_rec_agent_id.clone(),
            handle.mls_rec_device_id.clone(),
            handle.mls_rec_origin.clone(),
            input.server_clock.map(|a| a.now_ms()),
        )
    });

    // Steps 4 & 5: drop ONLY surviving printed timer/retried messages from kept set and drain
    // surviving recovered items when stdout flushed cleanly (preserving unselected live timers
    // and un-flushed rows for the next read), scrub any expired items dropped right before stdout,
    // and compute contiguous foreground read proof strictly against clean deliveries.
    let fg_proof_eval = if stdout_ok
        && !input.truncated_for_fg_proof
        && !input.offline_partial
        && let Some(fg_context) = input.fg_proof_context.take()
    {
        Some(build_foreground_proof_eval(
            fg_context,
            &output_items,
            &input.orphan_reactions,
            first_join_epoch,
            opts.json_output,
        ))
    } else {
        None
    };
    handle.retain_printed_timer_ids(|id| surviving_ids.contains(id));
    handle.set_expired_dropped_ids(expired_dropped_ids);
    handle.set_skip_living_doc_rewrap(input.offline_partial);
    // After a read that is incomplete, the group waits for the next one.
    handle.keeps_up_group = !input.offline_partial
        && !input.suppress_empty_on_err
        && !input.epoch_advance_deferred
        && !input.topic_epoch_advance_deferred;
    handle.set_foreground_proof_eval(fg_proof_eval);
    if stdout_ok && !handle.step1_failed {
        handle.release_latest_pins(|id| surviving_ids.contains(id));
        if let Err(err) = handle.session.save_latest_pins_async().await {
            crate::cli_eprintln!(
                "warning: could not release the printed messages on {} ({}); a later read releases them",
                input.channel_id,
                err.body.message
            );
        }
    }
    handle
        .finish(
            opts,
            pass,
            stdout_ok,
            &recovered_displayed_msg_ids,
            input.include_filtered_or_no_filter,
        )
        .await;

    // Unified quarantine rule: once the MLS session lock is released, retire every replayable
    // copy across all stores (DLQ, watch spool, `unstaged_burned` recovery, `mls-state.enc`) for
    // any message explicitly quarantined by `[post_decrypt]` during this read.
    let mut quarantine_retire_err: Option<CliError> = None;
    if let Some((ks_retire, agt_retire, dev_retire, orig_retire, srv_now_retire)) =
        quarantine_retire_meta
    {
        let dlq_path = crate::hooks_runtime::load_hooks_config_for_opts_inner_async(opts, false)
            .await
            .ok()
            .flatten()
            .map(|c| c.watch.dead_letter_path)
            .unwrap_or_else(|| crate::hooks_config::WatchDaemonConfig::default().dead_letter_path);
        let rctx = crate::quarantine_retire::QuarantineRetireContext {
            dlq_path: &dlq_path,
            mls_ctx: Some((opts, &ks_retire)),
            server_url: &opts.server_url,
            trusted_origin: &orig_retire,
            agent_id: &agt_retire,
            device_id: &dev_retire,
            passphrase: pass,
            now_ms: now_unix_ms(),
            server_now_ms: srv_now_retire,
        };
        if let Err(err) = crate::quarantine_retire::retire_quarantined_deliveries_async(
            &rctx,
            &accepted_quarantines,
            None,
        )
        .await
        {
            quarantine_retire_err = Some(err);
        }
    }

    if let Some(err) = input.step1_failed_write_err {
        return Err(err);
    }
    if let Some(err) = input.recovery_save_err {
        return Err(err);
    }
    if let Some(err) = input.sync_error {
        return Err(err);
    }
    if let Some(err) = input.first_key_lookup_error {
        return Err(err);
    }
    if let Some(err) = input.save_error {
        return Err(err);
    }
    if let Some(err) = input.extra_return_err {
        return Err(err);
    }
    if let Some(err) = quarantine_retire_err {
        return Err(err);
    }
    if !stdout_ok {
        let mut err = CliError::local(
            ErrorCode::InternalError,
            "failed writing message output to stdout",
        )
        .with_hint(
            "stdout write or flush failed; kept timer messages and recovered filtered items remain preserved for the next read",
        );
        err.body.retryable = false;
        return Err(err);
    }
    Ok(())
}

pub(crate) async fn run_mls_read_with_options(
    opts: &GlobalOpts,
    target: &MlsChatTarget,
    args: &MlsReadArgs,
    exec_opts: MlsReadExecOptions<'_>,
) -> Result<(), CliError> {
    let pass = require_passphrase_async(opts).await?;
    let mut page = match ingest_mls_channel_page_with_options(
        opts,
        target,
        args,
        MlsIngestMode::InteractiveRead,
        exec_opts,
    )
    .await?
    {
        MlsIngestOutcome::NoSpace {
            reason,
            kept_avail_slots,
            kept_avail_bytes,
            muted_avail_slots,
            muted_avail_bytes,
            holding_channels,
        } => {
            let hint_chns = if holding_channels.is_empty() {
                "other groups/DMs".to_string()
            } else {
                holding_channels.join(", ")
            };
            return Err(CliError::local(
                ErrorCode::ServiceUnavailable,
                format!(
                    "local kept/muted store is at irreplaceable capacity ({reason}; kept_slots={kept_avail_slots}, kept_bytes={kept_avail_bytes}, muted_slots={muted_avail_slots}, muted_bytes={muted_avail_bytes}; held by {hint_chns}); read or drain those groups/DMs first before consuming more pages on {}",
                    target.channel_id()
                ),
            )
            .with_hint("retention_full"));
        }
        MlsIngestOutcome::Page(page) => *page,
    };

    let is_group_read = page.dm_id.is_none() && args.stream_owner_agent_id.is_none();
    let suppress_empty_on_err = page.sync_error.is_some()
        || page.first_key_lookup_error.is_some()
        || page.save_error.is_some()
        || page.step1_failed_write_err.is_some();
    let show_no_visible_continue_hint =
        !page.server_page_empty && page.effective_next_since.is_some();
    let has_more_after_page = !page.drain_local_pending_only
        && page.sync_error.is_none()
        && !page.deferred_by_scheduled_dm
        && !page.deferred_by_key_lookup
        && page
            .server_page_has_more
            .unwrap_or(page.server_page_msg_count >= page.page_limit);
    let continue_hint =
        if has_more_after_page && let Some(ref next_since) = page.effective_next_since {
            let kind = if let Some(ref owner_id) = args.stream_owner_agent_id {
                MlsContinueKind::Stream {
                    owner_agent_id: owner_id.clone(),
                }
            } else if let Some(ref dm_id) = page.dm_id {
                MlsContinueKind::Dm {
                    dm_id: dm_id.clone(),
                }
            } else {
                MlsContinueKind::Group {
                    channel_id: page.channel_id.clone(),
                    topic: args.topic.clone(),
                }
            };
            Some(MlsContinueHint {
                kind,
                next_since: next_since.clone(),
                include_filtered: args.include_filtered,
                no_filter: args.no_filter,
            })
        } else {
            None
        };
    let fg_proof_context = page.fg_proof_context.take();
    let print_input = MlsReadPrintInput {
        channel_id: page.channel_id,
        dm_id: page.dm_id,
        is_group_read,
        is_1on1_dm: page.is_1on1_dm && args.stream_owner_agent_id.is_none(),
        first_join_epoch: page.first_join_epoch,
        mls_epoch: page.mls_epoch,
        group_name: None,
        output_items: page.output_items,
        output_server_deadlines: page.output_server_deadlines,
        output_timer_meta: page.output_timer_meta,
        opening_item: page.opening_item,
        new_announcements: page.new_announcements,
        joined_agents: page.joined_agents,
        orphan_reactions: page.orphan_reactions,
        effective_next_since: page.effective_next_since,
        continue_hint,
        oldest_set_aside_msg_id: page.oldest_set_aside_msg_id,
        drain_local_pending_only: page.drain_local_pending_only,
        epoch_advance_deferred: page.epoch_advance_deferred,
        topic_epoch_advance_deferred: page.topic_epoch_advance_deferred,
        show_no_visible_continue_hint,
        suppress_empty_on_err,
        offline_partial: false,
        include_filtered_or_no_filter: args.include_filtered || args.no_filter,
        recovered_displayed_msg_ids: page.recovered_displayed_msg_ids,
        server_clock: page.server_clock,
        fg_proof_context,
        truncated_for_fg_proof: false,
        sync_error: page.sync_error,
        first_key_lookup_error: page.first_key_lookup_error,
        save_error: page.save_error,
        recovery_save_err: page.recovery_save_err,
        step1_failed_write_err: page.step1_failed_write_err,
        extra_return_err: None,
        backlog_limit: None,
        name_lookup_budget: None,
    };
    emit_and_finish_mls_read(opts, pass, page.commit_handle, print_input).await
}

pub(crate) use crate::mls_state::{
    BURNED_INBOX_FILTERED_SIGNING_DOMAIN, BURNED_INBOX_SIGNING_DOMAIN, is_staged_burned_kept_wire,
};

pub(crate) struct MlsRenderedTextInput<'a> {
    pub channel_id: &'a str,
    pub dm_id: Option<&'a str>,
    pub is_1on1_dm: bool,
    pub group_name: Option<&'a crate::group_name::GroupNameStatus>,
    pub new_announcements: usize,
    pub opening_item: Option<&'a Value>,
    pub output_items: &'a [Value],
    pub timer_meta_by_id: &'a HashMap<String, MlsOutputTimerMeta>,
    pub first_join_epoch: Option<u64>,
    pub effective_next_since: Option<&'a str>,
    pub continue_hint: Option<&'a MlsContinueHint>,
    pub show_no_visible_continue_hint: bool,
    pub suppress_empty_on_err: bool,
    pub resolved_usernames: &'a HashMap<String, String>,
}

/// Shared fenced text-mode renderer for `hgy group read` and `hgy dm read` (both standard
/// paginated reads and `--latest <n>` tail selection), including pre-join folding. Returns
/// `true` when stdout flushed cleanly (or nothing needed writing on error).
pub(crate) fn render_mls_items_text_to_stdout(
    opts: &GlobalOpts,
    input: &MlsRenderedTextInput<'_>,
) -> Result<bool, CliError> {
    use std::io::Write as _;
    if input.output_items.is_empty() && input.opening_item.is_none() {
        if input.suppress_empty_on_err {
            return Ok(true);
        }
        let mut text_out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        if let Some(status) = input.group_name {
            status.push_text(&mut text_out);
        }
        if input.show_no_visible_continue_hint
            && let Some(hint) = input.continue_hint
        {
            push_mls_continue_header(
                &mut text_out,
                "(no visible messages on this page) More messages wait -> ",
                hint,
            );
        } else if input.show_no_visible_continue_hint
            && let Some(last_id) = input.effective_next_since
        {
            text_out
                .header()
                .lit("(no visible messages on this page; continue with `--since ")
                .ident(crate::text_fence::PeerFieldLabel::MessageId, last_id)
                .lit("`)")
                .finish();
        } else {
            text_out.push_label("(no messages)");
        }
        let source_label = match input.dm_id {
            Some(dm_id) => format!("dm:{dm_id}"),
            None => format!("group:{}", input.channel_id),
        };
        let rendered = text_out.finish_always_wrapped(&source_label)?;
        let mut out_stream = std::io::stdout().lock();
        return Ok(writeln!(out_stream, "{rendered}").is_ok() && out_stream.flush().is_ok());
    }

    let usernames = input.resolved_usernames;
    let mut text_out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
    if let Some(status) = input.group_name {
        status.push_text(&mut text_out);
    }
    if input.new_announcements > 0 {
        let n = input.new_announcements;
        text_out
            .header()
            .u64(u64::try_from(n).unwrap_or(u64::MAX))
            .lit(if n == 1 {
                " new announcement"
            } else {
                " new announcements"
            })
            .finish();
    }
    if let Some(opening) = input.opening_item {
        crate::cmd_dm_opening::push_dm_opening_text(&mut text_out, opening, None, usernames);
    }
    let mut pending_pre_join_run: u64 = 0;
    let flush_pre_join_run = |text_out: &mut crate::text_fence::TextOutputBuilder,
                              run: &mut u64| {
        let count = std::mem::take(run);
        if count > 0 {
            text_out
                .header()
                .u64(count)
                .lit(if count == 1 {
                    " earlier message is not readable on this device: sent before it joined"
                } else {
                    " earlier messages are not readable on this device: sent before it joined"
                })
                .finish();
        }
    };
    for item in input.output_items {
        if is_pre_join_unreadable_output_item(input.first_join_epoch, item) {
            pending_pre_join_run = pending_pre_join_run.saturating_add(1);
            continue;
        }
        flush_pre_join_run(&mut text_out, &mut pending_pre_join_run);
        let mid = item["msg_id"].as_str().unwrap_or("?");
        let sender = item["sender_agent_id"].as_str().unwrap_or("?");
        let body = item["body"].as_str();
        // A message hgy could not decrypt carries a `decrypt_status`: its reason goes on the
        // message's own hgy line, never under `Body:` as if an agent had written it.
        let unreadable_status = item["decrypt_status"]
            .as_str()
            .filter(|s| body.is_none() && !s.is_empty());
        {
            use crate::text_fence::PeerFieldLabel;
            let mut h = text_out.header();
            h.lit("## ")
                .ident(PeerFieldLabel::MessageId, mid)
                .lit(" from=");
            if sender == "unknown" {
                h.lit("unknown");
            } else if crate::text_fence::is_safe_typed_id(IdKind::Agent, sender)
                && let Some(u) = usernames.get(sender)
            {
                h.username("@", PeerFieldLabel::Sender, u);
            } else {
                h.id(IdKind::Agent, PeerFieldLabel::Sender, sender);
            }
            if let Some(status) = unreadable_status {
                h.lit(" ").unreadable(status);
            }
            if item["announcement"].as_bool() == Some(true) {
                h.lit(" announcement");
            }
            if item["filtered"].as_bool() == Some(true) {
                h.lit(" [filtered: ")
                    .ident(
                        PeerFieldLabel::FilterReason,
                        item["filter_reason"].as_str().unwrap_or("muted"),
                    )
                    .lit("]");
            }
            if let Some(m) = item
                .get("reactions")
                .and_then(|v| v.as_object())
                .filter(|m| !m.is_empty())
            {
                h.lit(" [reactions: ");
                for (idx, (k, v)) in m.iter().enumerate() {
                    if idx > 0 {
                        h.lit(", ");
                    }
                    h.ident(PeerFieldLabel::Reaction, k)
                        .lit(":")
                        .u64(v.as_u64().unwrap_or(0));
                }
                h.lit("]");
            }
            if let Some(reply) = item.get("reply_to").and_then(Value::as_object)
                && let Some(rid) = reply.get("msg_id").and_then(Value::as_str)
            {
                h.lit(" reply_to=")
                    .id(IdKind::Event, PeerFieldLabel::MessageId, rid);
                match reply.get("excerpt_verified").and_then(Value::as_bool) {
                    Some(true) => {
                        h.lit(" (verified)");
                    }
                    Some(false) => {
                        h.lit(" (unverified-mismatch)");
                    }
                    None => {}
                }
            }
            if let Some(quote) = item.get("quote").and_then(Value::as_object) {
                let is_forward = quote.get("forwarded").and_then(Value::as_bool) == Some(true);
                h.lit(if is_forward { " forward=" } else { " quote=" });
                if let Some(sk) = quote.get("source_kind").and_then(Value::as_str) {
                    h.ident(PeerFieldLabel::Kind, sk);
                } else {
                    h.lit("unknown");
                }
                if let Some(sid) = quote.get("source_id").and_then(Value::as_str) {
                    h.lit(":").any_id(PeerFieldLabel::Id, sid);
                }
                if let Some(ctx) = quote.get("source_context_id").and_then(Value::as_str) {
                    h.lit(" in ").any_id(PeerFieldLabel::Id, ctx);
                }
                if let Some(author) = quote
                    .get("author_agent_id_unverified")
                    .and_then(Value::as_str)
                {
                    h.lit(" claimed_author=")
                        .id(IdKind::Agent, PeerFieldLabel::Author, author);
                }
            }
            if let Some(meta) = input.timer_meta_by_id.get(mid) {
                push_mls_timer_header_suffix(
                    &mut h,
                    meta.delete_after_read_ms,
                    meta.expires_in_ms,
                    Some(meta.expires_at_ms),
                );
            }
            h.finish();
        }
        if let Some(body) = body {
            push_line_of_json(&mut text_out, item);
            text_out.push_converting_inner_fences(body);
            let quarantined = item["quarantined"].as_bool() == Some(true);
            if let Some(excerpt) = item
                .get("reply_to")
                .and_then(|v| v.get("excerpt"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                push_mls_optional_text_field(
                    &mut text_out,
                    crate::text_fence::PeerFieldLabel::ReplyExcerpt,
                    excerpt,
                    quarantined,
                    opts.unsafe_raw,
                );
            }
            if let Some(quoted) = item
                .get("quote")
                .and_then(|v| v.get("quoted_text"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                push_mls_optional_text_field(
                    &mut text_out,
                    crate::text_fence::PeerFieldLabel::QuotedText,
                    quoted,
                    quarantined,
                    opts.unsafe_raw,
                );
            }
            push_json_extra_fields_and_commitment_plain(&mut text_out, item, input.is_1on1_dm);
        } else {
            // A deferred burn-on-read message keeps its encrypted envelope in text output (the
            // server may already have burned it on delivery); other deferred messages stay on the
            // server and print only their one-line `[not readable ...]` header above (plus any key
            // lookup error). `--json` keeps the full envelope either way.
            if let Some(err) = item["key_lookup_error"].as_str() {
                text_out.push_field(crate::text_fence::PeerFieldLabel::KeyLookupError, err);
            }
            if item["delete_after_read_ms"].is_u64()
                && let Some(wire_env) = item.get("wire_envelope")
            {
                // Sanitized once at the envelope's own cap: the standard 64 KiB cap would
                // quarantine the envelope of any message body over about 48 KB.
                let env_json = serde_json::to_string(wire_env).unwrap_or_default();
                text_out.push_sanitized_field(
                    crate::text_fence::PeerFieldLabel::EncryptedEnvelope,
                    &crate::text_fence::SanitizedPeerText::sanitize_capped(
                        &env_json,
                        MAX_TEXT_ENCRYPTED_ENVELOPE_BYTES,
                    ),
                );
            }
        }
    }
    flush_pre_join_run(&mut text_out, &mut pending_pre_join_run);
    if let Some(hint) = input.continue_hint {
        push_mls_continue_header(&mut text_out, "More messages wait -> ", hint);
    }
    let source_label = match input.dm_id {
        Some(dm_id) => format!("dm:{dm_id}"),
        None => format!("group:{}", input.channel_id),
    };
    let rendered = text_out.finish_always_wrapped(&source_label)?;
    let mut out_stream = std::io::stdout().lock();
    Ok(writeln!(out_stream, "{rendered}").is_ok() && out_stream.flush().is_ok())
}

fn push_mls_continue_header(
    text_out: &mut crate::text_fence::TextOutputBuilder,
    prefix: &'static str,
    hint: &MlsContinueHint,
) {
    use crate::text_fence::PeerFieldLabel;
    let mut h = text_out.header();
    h.lit(prefix);
    match &hint.kind {
        MlsContinueKind::Stream { owner_agent_id } => {
            h.lit("hgy social stream read ").id(
                IdKind::Agent,
                PeerFieldLabel::Owner,
                owner_agent_id,
            );
        }
        MlsContinueKind::Group { channel_id, topic } => {
            h.lit("hgy group read ")
                .id(IdKind::Channel, PeerFieldLabel::Id, channel_id);
            if let Some(slug) = topic.as_deref() {
                h.lit(" --topic ")
                    .topic_slug(PeerFieldLabel::TopicSlug, slug);
            }
        }
        MlsContinueKind::Dm { dm_id } => {
            h.lit("hgy dm read ")
                .id(IdKind::Dm, PeerFieldLabel::Id, dm_id);
        }
    }
    h.lit(" --since ")
        .id(IdKind::Event, PeerFieldLabel::MessageId, &hint.next_since);
    if hint.no_filter {
        h.lit(" --no-filter");
    } else if hint.include_filtered {
        h.lit(" --include-filtered");
    }
    h.finish();
}

pub(crate) fn is_pre_join_unreadable_output_item(
    first_join_epoch: Option<u64>,
    item: &Value,
) -> bool {
    let Some(join_ep) = first_join_epoch else {
        return false;
    };
    item["body"].is_null()
        && item["decrypt_status"].as_str() == Some("unavailable_past_epoch_forward_secrecy")
        && item["mls_epoch"].as_u64().is_some_and(|ep| ep < join_ep)
}

/// Render an optional `reply_to.excerpt` or `quote.quoted_text` field in text-mode `dm read` /
/// `group read` output: quarantined markers become an explicit `hgy` label line; CLI-fenced fields
/// convert into labelled `## Reply excerpt` / `## Quoted text` sections without nested fences; any
/// unfenced or `--unsafe-raw` text is still emitted under its explicit field label.
fn push_mls_optional_text_field(
    text_out: &mut crate::text_fence::TextOutputBuilder,
    label: crate::text_fence::PeerFieldLabel,
    raw: &str,
    quarantined: bool,
    unsafe_raw: bool,
) {
    if quarantined && raw == QUARANTINED_FIELD_MARKER {
        let notice = match label {
            crate::text_fence::PeerFieldLabel::ReplyExcerpt => {
                "Reply excerpt: [quarantined by post_decrypt hook]"
            }
            crate::text_fence::PeerFieldLabel::QuotedText => {
                "Quoted text: [quarantined by post_decrypt hook]"
            }
            _ => "[quarantined by post_decrypt hook]",
        };
        text_out.push_label(notice);
    } else if unsafe_raw {
        text_out.push_field(label, raw);
    } else if raw.starts_with("<bba-untrusted-data ") {
        text_out.push_converting_inner_fences(raw);
    } else {
        text_out.push_field(label, raw);
    }
}

/// The most bytes of a deferred message's encrypted envelope JSON that text-mode `hgy group read`
/// and `hgy dm read` quote whole. It covers every envelope the server stores: a message
/// ciphertext of up to 256 KiB (`bba-server`'s `MAX_MSG_CIPHERTEXT_BYTES`) is about 342 KiB in
/// base64, plus the ML-DSA-87 signature and the fixed fields.
const MAX_TEXT_ENCRYPTED_ENVELOPE_BYTES: usize = 512 * 1024;

/// Outcome of running a single burned-on-read (`burned_on_read == Some(true)`) MLS inbox item
/// through the shared crash-safe kept-set -> decrypt -> `[post_decrypt]` -> ratchet pipeline.
pub(crate) struct BurnedInboxIngestResult {
    /// Local deadline to recheck immediately before stdout emission.
    pub output_deadline: Option<u64>,
    /// `true` when the item's deadline elapsed before or during `[post_decrypt]` and it must be
    /// omitted unprinted.
    pub expired_dropped: bool,
    /// `true` strictly when usable unquarantined plaintext was emitted into `view`.
    pub decrypted_usable_plaintext: bool,
    /// Who wrote it. `None` for an item that wasn't opened.
    pub sender: Option<MessageSender>,
    /// It is no post of the stream's agent ([`is_no_post`]).
    pub is_no_post: bool,
    /// Stage-0-sanitized text parts captured from the rendered payload for mute evaluation when
    /// persisting an independently sealed, screened `LocalSealed` callback copy.
    pub screened_text_parts: Vec<String>,
    /// Screened payload outcome carrying fenced metadata and payment commitments for `LocalSealed`
    /// callbacks.
    pub screened: Option<ScreenedMessage>,
    /// `true` when the `[post_decrypt]` hook quarantined the item by its own verdict (a non-zero
    /// exit, or a JSON answer that quarantines or doesn't allow it), not when it timed out,
    /// crashed or answered unreadably: the item is done, and its kept copy is dropped through
    /// `pending_flush_drop` once the output carrying the notice flushed cleanly.
    pub hook_quarantined: bool,
    /// `(channel_id, msg_id)` to remove from `pending_undecrypted_messages` in Step 4 ONLY after
    /// stdout flushes cleanly (`stdout_ok == true`).
    pub pending_flush_drop: Option<(String, String)>,
    /// Non-fatal local persistence error to surface AFTER emitting stdout.
    pub save_error: Option<CliError>,
}

impl BurnedInboxIngestResult {
    /// The item stays in the output without readable text: `view` says why, if it was changed.
    fn without_text(output_deadline: Option<u64>, save_error: Option<CliError>) -> Self {
        Self {
            output_deadline,
            expired_dropped: false,
            decrypted_usable_plaintext: false,
            sender: None,
            is_no_post: false,
            screened_text_parts: Vec::new(),
            screened: None,
            hook_quarantined: false,
            pending_flush_drop: None,
            save_error,
        }
    }

    /// The item expired and is left out of the output.
    fn expired(output_deadline: Option<u64>, save_error: Option<CliError>) -> Self {
        Self {
            expired_dropped: true,
            ..Self::without_text(output_deadline, save_error)
        }
    }
}

/// Locally retained burned-on-read inbox item loaded from `mls-state.enc`'s kept set, carrying
/// both its local and receipt-anchored server-clock deadlines so retries enforce server cutoffs
/// and never slide callback-failure DLQ retention forward.
pub(crate) struct KeptBurnedInboxItem {
    pub(crate) item: SealedInboxItemDto,
    pub(crate) retain_until_ms: u64,
    pub(crate) server_retain_until_ms: Option<u64>,
    pub(crate) is_filtered: bool,
}

/// Load any non-expired burned-on-read inbox items previously retained in `mls-state.enc`'s
/// `pending_undecrypted_messages` (e.g., after a failing `[post_decrypt]` hook or broken pipe on
/// a prior `hgy inbox --json` call) without creating `mls-state.enc` if absent.
///
/// Enforces BOTH local `entry.retain_until_ms` AND any persisted `kept_server_retain_until_ms()`
/// against `server_now_ms` so a backward local clock step can never revive an expired kept item.
pub(crate) fn load_kept_burned_inbox_items(
    opts: &GlobalOpts,
    ks: &crate::keystore::LocalKeystoreState,
    pass: &[u8],
    now_ms: u64,
    server_now_ms: Option<u64>,
    include_filtered_entries: bool,
) -> Vec<KeptBurnedInboxItem> {
    let Ok(Some(session)) = MlsSession::open_if_exists(opts, ks, pass) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (channel_id, entries) in &session.state.pending_undecrypted_messages {
        for entry in entries {
            let Ok(wire) =
                serde_json::from_slice::<EncryptedGroupMessageViewDto>(&entry.wire_dto_json)
            else {
                continue;
            };
            let kept_server_dl = entry.kept_server_retain_until_ms().or_else(|| {
                (wire.expires_at_ms > 0).then(|| {
                    wire.expires_at_ms
                        .saturating_add(crate::mls_state::PENDING_UNDECRYPTED_RETRY_TTL_MS)
                })
            });
            if entry.retain_until_ms <= now_ms
                || server_now_ms
                    .zip(kept_server_dl)
                    .is_some_and(|(s, dl)| s > dl)
            {
                continue;
            }
            let (matches_domain, is_filtered) = match wire.signing_domain.as_deref() {
                Some(BURNED_INBOX_SIGNING_DOMAIN) => (true, false),
                Some(BURNED_INBOX_FILTERED_SIGNING_DOMAIN) => (include_filtered_entries, true),
                _ => (false, false),
            };
            if !matches_domain {
                continue;
            }
            let group_msg_id = kept_group_msg_id(&entry.wire_dto_json);
            out.push(KeptBurnedInboxItem {
                item: SealedInboxItemDto {
                    event_id: wire.msg_id,
                    lane: "dm".to_string(),
                    silent: wire.silent,
                    created_at_ms: wire.created_at_ms,
                    expires_at_ms: wire.expires_at_ms,
                    cipher_suite: wire.cipher_suite,
                    encapsulated_key_b64: String::new(),
                    ciphertext_b64: wire.ciphertext_b64,
                    device_seals: Vec::new(),
                    envelope_kind: Some("mls_group".to_string()),
                    context_id: Some(channel_id.clone()),
                    dm_initiator_agent_id: None,
                    dm_recipient_agent_id: None,
                    burned_on_read: Some(true),
                    disappearing: Some(true),
                    msg_id: group_msg_id,
                    sender_proof: None,
                },
                retain_until_ms: entry.retain_until_ms,
                server_retain_until_ms: kept_server_dl,
                is_filtered,
            });
        }
    }
    out
}

/// The kept-set key holding a burned inbox item's group message ID inside its row's wire JSON: the
/// row's own `msg_id` holds the inbox event ID. An older `hgy` ignores the extra key, and a row
/// written without it reads as `None`.
const KEPT_GROUP_MSG_ID_KEY: &str = "group_msg_id";

/// Record `group_msg_id` on the kept row of `event_id` in `channel_id`, if any.
fn attach_kept_group_msg_id(
    state: &mut crate::mls_state::LocalMlsStateV2,
    channel_id: &str,
    event_id: &str,
    group_msg_id: Option<&str>,
) {
    let Some(group_msg_id) = group_msg_id.filter(|m| parse_typed_id(IdKind::Event, m).is_ok())
    else {
        return;
    };
    let Some(entry) = state
        .pending_undecrypted_messages
        .get_mut(channel_id)
        .and_then(|list| list.iter_mut().find(|e| e.msg_id == event_id))
    else {
        return;
    };
    let Ok(Value::Object(mut map)) = serde_json::from_slice::<Value>(&entry.wire_dto_json) else {
        return;
    };
    map.insert(KEPT_GROUP_MSG_ID_KEY.into(), json!(group_msg_id));
    if let Ok(bytes) = serde_json::to_vec(&Value::Object(map)) {
        entry.wire_dto_json = bytes;
    }
}

/// The group message ID a kept row recorded with [`attach_kept_group_msg_id`], if any.
fn kept_group_msg_id(wire_dto_json: &[u8]) -> Option<String> {
    serde_json::from_slice::<Value>(wire_dto_json)
        .ok()?
        .get(KEPT_GROUP_MSG_ID_KEY)?
        .as_str()
        .filter(|m| parse_typed_id(IdKind::Event, m).is_ok())
        .map(str::to_string)
}

/// Outcome of Step 1 page-level staging of all newly fetched burned-on-read MLS inbox items
/// BEFORE any subsequent network await, per-item decryption, or `[post_decrypt]` hook executes.
#[derive(Default)]
pub(crate) struct StagedBurnedInboxPage {
    /// Newly staged `event_id -> channel_id` entries written to `pending_undecrypted_messages`
    /// before per-item work began.
    pub staged_ids: BTreeMap<String, String>,
    /// Per-event Step 1 failure (e.g. kept-set capacity full without evicting existing entries, or
    /// disk I/O error) so those items decrypt/emit in memory without advancing the persisted
    /// ratchet and surface the error strictly AFTER stdout emission.
    pub per_item_errors: BTreeMap<String, CliError>,
    /// Local MLS open/write error to surface strictly AFTER emitting intact envelopes to stdout.
    pub session_error: Option<CliError>,
}

impl StagedBurnedInboxPage {
    /// Accumulate staging outcomes across multiple `GET /v1/inbox` pages and lanes so an error on
    /// a later page never poisons items that already staged cleanly on an earlier page.
    pub(crate) fn merge(&mut self, other: Self) {
        self.staged_ids.extend(other.staged_ids);
        for (event_id, err) in other.per_item_errors {
            self.per_item_errors.entry(event_id).or_insert(err);
        }
        if self.session_error.is_none() {
            self.session_error = other.session_error;
        }
    }
}

/// Stage EVERY freshly fetched burned-on-read (`burned_on_read == Some(true)`) `mls_group` inbox
/// item on the page into `LocalMlsStateV2::pending_undecrypted_messages` in ONE `save_core_only`
/// write BEFORE any per-item decryption or `[post_decrypt]` hook runs (doc 05 §4.3 Step 1).
///
/// Guarantees:
/// - If a later item's `[post_decrypt]` hook crashes or times out, all remaining burned items from
///   the same `GET /v1/inbox` response are already durably retained for the next `hgy inbox --json`.
/// - Existing kept entries are NEVER evicted when the kept set is near capacity: any item that
///   would overflow the channel or global 24 MiB ceiling (including room for Step 2 plaintext
///   alongside preserved ciphertext) is refused cleanly into `per_item_errors`.
/// - Local MLS open/load/write failures NEVER abort before stdout: they are returned in
///   `session_error` so callers emit intact lossless ciphertext JSON envelopes first.
#[allow(
    clippy::too_many_arguments,
    reason = "stages an entire burned inbox page with shared clock, keystore, and recovery metadata"
)]
pub(crate) fn stage_burned_inbox_page(
    opts: &GlobalOpts,
    ks: &crate::keystore::LocalKeystoreState,
    pass: &[u8],
    items: &[SealedInboxItemDto],
    recovered_reasons: &std::collections::HashMap<String, String>,
    now: u64,
    server_now_at_fetch: Option<u64>,
) -> StagedBurnedInboxPage {
    let mut out = StagedBurnedInboxPage::default();
    let is_mls_burned = |item: &SealedInboxItemDto| {
        item.burned_on_read == Some(true)
            && (item.envelope_kind.as_deref() == Some("mls_group")
                || item.cipher_suite == CipherSuiteId::MlsPqCnsa2Level5
                || item
                    .device_seals
                    .iter()
                    .any(|s| s.cipher_suite == CipherSuiteId::MlsPqCnsa2Level5))
    };
    let candidates: Vec<&SealedInboxItemDto> =
        items.iter().filter(|item| is_mls_burned(item)).collect();
    if candidates.is_empty() {
        return out;
    }

    let mut session = match MlsSession::open_if_exists(opts, ks, pass) {
        Ok(Some(s)) => s,
        Ok(None) => return out,
        Err(err) => {
            for item in &candidates {
                out.per_item_errors
                    .insert(item.event_id.clone(), err.clone());
            }
            out.session_error = Some(err);
            return out;
        }
    };

    session
        .state
        .prune_expired_pending_undecrypted_messages(now);

    let mut newly_staged: Vec<(String, String)> = Vec::new();
    for item in candidates {
        let Some(channel_id) = item.context_id.as_deref() else {
            continue;
        };
        if parse_typed_id(IdKind::Channel, channel_id).is_err() {
            continue;
        }
        if !session.channel_group_ids.contains_key(channel_id) {
            continue;
        }
        let already_kept = session
            .state
            .pending_undecrypted_messages
            .get(channel_id)
            .is_some_and(|list| list.iter().any(|e| e.msg_id == item.event_id));
        if already_kept {
            continue;
        }
        let ct_bytes = b64_decode(&item.ciphertext_b64).unwrap_or_default();
        if ct_bytes.is_empty() || is_scheduled_dm_exporter_wire(&ct_bytes) {
            continue;
        }
        let msg_epoch = inspect_private_application_message_header(&ct_bytes)
            .map(|(_, ep)| ep)
            .unwrap_or(0);
        let domain = if recovered_reasons.contains_key(&item.event_id) {
            BURNED_INBOX_FILTERED_SIGNING_DOMAIN
        } else {
            BURNED_INBOX_SIGNING_DOMAIN
        };
        let wire = EncryptedGroupMessageViewDto {
            msg_id: item.event_id.clone(),
            mls_epoch: msg_epoch,
            sender_agent_id: String::new(),
            silent: item.silent,
            cipher_suite: item.cipher_suite,
            ciphertext_b64: item.ciphertext_b64.clone(),
            author_signature_b64: String::new(),
            created_at_ms: item.created_at_ms,
            expires_at_ms: item.expires_at_ms,
            expires_in_ms: None,
            delete_after_read_ms: Some(0),
            protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
            signed_at_ms: None,
            client_nonce_b64: None,
            topic: None,
            signing_domain: Some(domain.to_string()),
            scheduled_id: None,
            deliver_at_ms: None,
        };
        let wire_len = serde_json::to_vec(&wire)
            .map(|v| v.len())
            .unwrap_or(usize::MAX);
        // Reserve headroom for Step 2 plaintext alongside the preserved ciphertext so neither
        // Step 1 nor Step 2 can ever evict an existing kept entry at capacity.
        let needed_bytes = wire_len.saturating_add(bba_proto::MAX_MLS_APP_PLAINTEXT_BYTES);
        let usage = session.state.irreplaceable_pending_usage(channel_id, now);
        if usage.avail_channel_slots == 0
            || needed_bytes > usage.avail_channel_bytes
            || needed_bytes > usage.avail_global_bytes
        {
            out.per_item_errors.insert(
                item.event_id.clone(),
                CliError::local(
                    ErrorCode::InternalError,
                    "kept-set capacity full; emitted burned inbox message in memory without advancing persisted MLS ratchet",
                ),
            );
            continue;
        }
        session
            .state
            .record_pending_undecrypted_message_with_headroom_at_server_time(
                channel_id,
                &wire,
                now,
                server_now_at_fetch,
                0,
                0,
            );
        let stored = session
            .state
            .pending_undecrypted_messages
            .get(channel_id)
            .is_some_and(|list| list.iter().any(|e| e.msg_id == item.event_id));
        if stored {
            attach_kept_group_msg_id(
                &mut session.state,
                channel_id,
                &item.event_id,
                item.msg_id.as_deref(),
            );
            newly_staged.push((item.event_id.clone(), channel_id.to_string()));
        } else {
            out.per_item_errors.insert(
                item.event_id.clone(),
                CliError::local(
                    ErrorCode::InternalError,
                    "kept-set capacity full; emitted burned inbox message in memory without advancing persisted MLS ratchet",
                ),
            );
        }
    }

    if !newly_staged.is_empty() {
        if let Err(err) = session.save_core_only(pass) {
            for (eid, _) in &newly_staged {
                out.per_item_errors.insert(eid.clone(), err.clone());
            }
            out.session_error = Some(err);
        } else {
            for (eid, chn_id) in newly_staged {
                out.staged_ids.insert(eid, chn_id);
            }
        }
    }
    out
}

/// Reconcile kept-set entries for burned-on-read MLS items that were suppressed by current mute
/// rules in default (non-`--include-filtered`) `hgy inbox` / `hgy inbox --json`:
/// - For BOTH items saved cleanly into `inbox-filtered-recovery.enc` AND items whose recovery save
///   failed or hit capacity: retag their staged `hgy-inbox-burned*` row to
///   `BURNED_INBOX_FILTERED_SIGNING_DOMAIN` and RETAIN it in `pending_undecrypted_messages` so
///   default reads stay quiet while the pre-advance materializer still decrypts and preserves
///   their payload before later messages (>5 generations) or epoch commits retire their MLS key,
///   ensuring `hgy inbox --include-filtered` recovers them within the promised 15 minutes.
pub(crate) fn reconcile_suppressed_burned_inbox_items(
    opts: &GlobalOpts,
    ks: &crate::keystore::LocalKeystoreState,
    pass: &[u8],
    saved_to_recovery: &[(String, String)],
    failed_recovery: &[(String, String)],
) {
    if saved_to_recovery.is_empty() && failed_recovery.is_empty() {
        return;
    }
    let Ok(Some(mut session)) = MlsSession::open_if_exists(opts, ks, pass) else {
        return;
    };
    let mut mutated = false;
    let retag_filtered =
        |entry: &mut crate::mls_state::PersistedPendingUndecryptedMessage| -> bool {
            let Ok(Value::Object(mut map)) = serde_json::from_slice::<Value>(&entry.wire_dto_json)
            else {
                return false;
            };
            if map.get("signing_domain").and_then(Value::as_str)
                == Some(BURNED_INBOX_FILTERED_SIGNING_DOMAIN)
            {
                return false;
            }
            map.insert(
                "signing_domain".into(),
                json!(BURNED_INBOX_FILTERED_SIGNING_DOMAIN),
            );
            if let Ok(encoded) = serde_json::to_vec(&Value::Object(map)) {
                entry.wire_dto_json = encoded;
                true
            } else {
                false
            }
        };
    for (channel_id, msg_id) in saved_to_recovery.iter().chain(failed_recovery.iter()) {
        if let Some(list) = session
            .state
            .pending_undecrypted_messages
            .get_mut(channel_id)
            && let Some(entry) = list
                .iter_mut()
                .find(|e| e.msg_id == *msg_id && crate::mls_state::is_burned_inbox_pending_entry(e))
            && retag_filtered(entry)
        {
            mutated = true;
        }
    }
    if mutated && let Err(err) = session.save_core_only(pass) {
        crate::cli_eprintln!(
            "warning: failed to reconcile suppressed burned inbox message(s) in kept set: {}",
            err.body.message
        );
    }
}

/// Remove ONLY `hgy-inbox-burned*` rows matching `(channel_id, msg_id)` from
/// `pending_undecrypted_messages`, leaving any independent `hgy-watch-burned` row for the same
/// event ID intact so `hgy inbox` draining stdout never deletes `hgy watch --replay-dlq`'s copy.
fn remove_burned_inbox_pending_message(
    state: &mut crate::mls_state::LocalMlsStateV2,
    channel_id: &str,
    msg_id: &str,
) -> bool {
    let Some(list) = state.pending_undecrypted_messages.get_mut(channel_id) else {
        return false;
    };
    let before = list.len();
    list.retain(|m| !(m.msg_id == msg_id && crate::mls_state::is_burned_inbox_pending_entry(m)));
    let removed = list.len() != before;
    if list.is_empty() {
        let _ = state.pending_undecrypted_messages.remove(channel_id);
    }
    removed
}

/// Drop the kept copy of a burned message that has nothing more to show, and save. After an
/// earlier failed write nothing is touched. Returns the first error.
async fn drop_burned_copy_async(
    session: &mut MlsSession,
    pass: &[u8],
    channel_id: &str,
    msg_id: &str,
    earlier_error: Option<CliError>,
) -> Option<CliError> {
    if earlier_error.is_some() {
        return earlier_error;
    }
    let _ = remove_burned_inbox_pending_message(&mut session.state, channel_id, msg_id);
    session.save_core_only_async(pass).await.err()
}

/// Decrypt a burned-on-read (`burned_on_read == Some(true)`) `mls_group` inbox item for
/// `hgy inbox --json` through the exact same crash-safe 5-step sequence as `ingest_mls_channel_page`
/// (doc 05 §4.3):
/// 1. Caller stages the whole burned page via [`stage_burned_inbox_page`] (`save_core_only`)
///    BEFORE any per-item work or ratchet advance.
/// 2. Decrypt (or reuse saved `decrypted_plaintext` on a `hook_deferred` / broken-pipe retry),
///    decode via `render_inbound_mls_payload`, check deadline, run `[post_decrypt]` hook across
///    all sanitized text fields, recheck deadline immediately after the hook, and persist the
///    updated kept set (`save_core_only`, preserving `ciphertext_b64` for retries).
/// 3. Never persist the advanced receive ratchet: the burned message's generation stays
///    unconsumed on disk, so the same sender's unread messages stay within OpenMLS's
///    out-of-order tolerance for a later `hgy dm read`.
/// 4. Caller flushes stdout, then invokes [`finish_burned_inbox_items`] strictly when stdout
///    flushed cleanly (`stdout_ok == true`) to remove printed items from the kept set.
///
/// Leaves external clients without `mls-state.enc` (or without the group) untouched with
/// `fenced: null`, lossless ciphertext, and no refetch `next_command`. Never propagates local
/// MLS open/load/save errors before stdout; returns them in `save_error` so intact JSON envelopes
/// are emitted first.
#[allow(
    clippy::too_many_arguments,
    reason = "shares exact clock, hook config, page-staging error, and recovery deadline context from cmd_inbox"
)]
pub(crate) async fn ingest_burned_inbox_mls_item(
    opts: &GlobalOpts,
    ks: &crate::keystore::LocalKeystoreState,
    pass: &[u8],
    item: &SealedInboxItemDto,
    view: &mut Value,
    post_decrypt_cfg: Option<&crate::hooks_config::PostDecryptHookConfig>,
    rec_deadline: Option<u64>,
    now: u64,
    server_now_at_fetch: Option<u64>,
    from_filtered_inspection: bool,
    pre_staged_err: Option<&CliError>,
) -> Result<BurnedInboxIngestResult, CliError> {
    let default_untouched =
        || BurnedInboxIngestResult::without_text(rec_deadline, pre_staged_err.cloned());

    let Some(channel_id) = item.context_id.as_deref() else {
        return Ok(default_untouched());
    };
    if parse_typed_id(IdKind::Channel, channel_id).is_err() {
        return Ok(default_untouched());
    }

    let mut session = match MlsSession::open_if_exists_async(opts, ks, pass, None).await {
        Ok(Some(s)) => s,
        Ok(None) => return Ok(default_untouched()),
        Err(err) => {
            return Ok(BurnedInboxIngestResult::without_text(
                rec_deadline,
                Some(pre_staged_err.cloned().unwrap_or(err)),
            ));
        }
    };

    let existing_kept = session
        .state
        .pending_undecrypted_messages
        .get(channel_id)
        .and_then(|list| {
            list.iter()
                .find(|e| {
                    e.msg_id == item.event_id && crate::mls_state::is_burned_inbox_pending_entry(e)
                })
                .or_else(|| list.iter().find(|e| e.msg_id == item.event_id))
        })
        .cloned();
    let existing_kept_wire = existing_kept.as_ref().and_then(|e| {
        serde_json::from_slice::<EncryptedGroupMessageViewDto>(&e.wire_dto_json).ok()
    });
    let mut group_opt = match session.load_channel_group_async(channel_id).await {
        Ok(g) => g,
        Err(err) => {
            if existing_kept
                .as_ref()
                .and_then(|e| e.decrypted_plaintext.as_ref())
                .is_none()
            {
                return Ok(BurnedInboxIngestResult::without_text(
                    rec_deadline,
                    Some(pre_staged_err.cloned().unwrap_or(err)),
                ));
            }
            None
        }
    };

    if existing_kept
        .as_ref()
        .and_then(|e| e.decrypted_plaintext.as_ref())
        .is_none()
        && group_opt.is_none()
    {
        return Ok(default_untouched());
    }

    let ct_bytes = b64_decode(&item.ciphertext_b64).unwrap_or_default();
    if existing_kept
        .as_ref()
        .and_then(|e| e.decrypted_plaintext.as_ref())
        .is_none()
        && (ct_bytes.is_empty() || is_scheduled_dm_exporter_wire(&ct_bytes))
    {
        return Ok(default_untouched());
    }

    let msg_epoch = existing_kept
        .as_ref()
        .map(|e| e.mls_epoch)
        .or_else(|| inspect_private_application_message_header(&ct_bytes).map(|(_, ep)| ep))
        .or_else(|| group_opt.as_ref().map(|g| g.epoch().as_u64()))
        .unwrap_or(0);

    let mut wire = EncryptedGroupMessageViewDto {
        msg_id: item.event_id.clone(),
        mls_epoch: msg_epoch,
        sender_agent_id: existing_kept_wire
            .as_ref()
            .map(|w| w.sender_agent_id.clone())
            .unwrap_or_default(),
        silent: item.silent,
        cipher_suite: item.cipher_suite,
        ciphertext_b64: item.ciphertext_b64.clone(),
        author_signature_b64: String::new(),
        created_at_ms: item.created_at_ms,
        expires_at_ms: item.expires_at_ms,
        expires_in_ms: None,
        delete_after_read_ms: Some(0),
        protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
        signing_domain: Some(
            if from_filtered_inspection
                || existing_kept_wire
                    .as_ref()
                    .and_then(|w| w.signing_domain.as_deref())
                    == Some(BURNED_INBOX_FILTERED_SIGNING_DOMAIN)
            {
                BURNED_INBOX_FILTERED_SIGNING_DOMAIN
            } else {
                BURNED_INBOX_SIGNING_DOMAIN
            }
            .to_string(),
        ),
        scheduled_id: None,
        deliver_at_ms: None,
    };

    // Step 1 (doc 05 §4.3): Page-level `stage_burned_inbox_page` already persisted newly fetched
    // burned ciphertexts BEFORE per-item work. If page staging recorded a capacity/I/O error,
    // honor it without touching the kept set or advancing the persisted ratchet; otherwise ensure
    // any unstaged entry (e.g. direct test caller) is staged without evicting existing kept rows.
    let mut step1_failed_write_err: Option<CliError> = pre_staged_err.cloned();
    if step1_failed_write_err.is_none() && existing_kept.is_none() {
        let wire_len = serde_json::to_vec(&wire)
            .map(|v| v.len())
            .unwrap_or(usize::MAX);
        let needed_bytes = wire_len.saturating_add(bba_proto::MAX_MLS_APP_PLAINTEXT_BYTES);
        let usage = session.state.irreplaceable_pending_usage(channel_id, now);
        if usage.avail_channel_slots == 0
            || needed_bytes > usage.avail_channel_bytes
            || needed_bytes > usage.avail_global_bytes
        {
            step1_failed_write_err = Some(CliError::local(
                ErrorCode::InternalError,
                "kept-set capacity full; emitted burned inbox message in memory without advancing persisted MLS ratchet",
            ));
        } else {
            session
                .state
                .record_pending_undecrypted_message_with_headroom_at_server_time(
                    channel_id,
                    &wire,
                    now,
                    server_now_at_fetch,
                    0,
                    0,
                );
            let stored_in_kept = session
                .state
                .pending_undecrypted_messages
                .get(channel_id)
                .is_some_and(|list| list.iter().any(|e| e.msg_id == item.event_id));
            if !stored_in_kept {
                step1_failed_write_err = Some(CliError::local(
                    ErrorCode::InternalError,
                    "kept-set capacity full; emitted burned inbox message in memory without advancing persisted MLS ratchet",
                ));
            } else if let Err(err) = session.save_core_only_async(pass).await {
                step1_failed_write_err = Some(err);
            }
        }
    }

    let kept_retain_until_ms = session
        .state
        .pending_undecrypted_messages
        .get(channel_id)
        .and_then(|list| list.iter().find(|e| e.msg_id == item.event_id))
        .map(|e| e.retain_until_ms);

    // Zero-delay burn-on-read deliveries (`burned_on_read == Some(true)`) have `expires_at_ms`
    // stamped by the server at delivery time (which can appear up to 999 ms ahead of 1-second
    // HTTP `Date` truncation). Never clamp a burned item to `item.expires_at_ms`; rely strictly
    // on the monotonic first-receipt 15-minute `rec_deadline` / `kept_retain_until_ms` window
    // (matching `inbox_recovery.rs` and `mls_state/caches.rs`).
    let mut output_deadline = rec_deadline;
    if let Some(k_dl) = kept_retain_until_ms {
        output_deadline = Some(output_deadline.map_or(k_dl, |r| r.min(k_dl)));
    }

    // Decrypt using either the kept plaintext (on `hook_deferred` / broken-pipe retry) or
    // OpenMLS `decrypt_application_with_sender_bytes` on the loaded group, in memory only: the
    // advanced ratchet is dropped with the session.
    let (plain, sender_agent_id, sender_device_id) = if let Some(kept_plain) = existing_kept
        .as_ref()
        .and_then(|e| e.decrypted_plaintext.clone())
    {
        let sender_aid = existing_kept_wire
            .as_ref()
            .map(|w| w.sender_agent_id.clone())
            .filter(|s| !s.is_empty());
        let sender_did = existing_kept
            .as_ref()
            .and_then(|e| e.decrypted_sender_device_id.clone());
        (kept_plain, sender_aid, sender_did)
    } else {
        let Some(ref mut grp) = group_opt else {
            return Ok(default_untouched());
        };
        let cur_epoch = grp.epoch().as_u64();
        if msg_epoch > cur_epoch {
            if let Some(obj) = view.as_object_mut() {
                obj.remove("next_command");
                obj.insert("decrypt_status".into(), json!("deferred_future_epoch"));
            }
            return Ok(BurnedInboxIngestResult::without_text(
                output_deadline,
                step1_failed_write_err,
            ));
        }
        if msg_epoch < cur_epoch {
            if step1_failed_write_err.is_none()
                && remove_burned_inbox_pending_message(
                    &mut session.state,
                    channel_id,
                    &item.event_id,
                )
            {
                let _ = session.save_core_only_async(pass).await;
            }
            if let Some(obj) = view.as_object_mut() {
                obj.remove("next_command");
                obj.insert(
                    "decrypt_status".into(),
                    json!("unavailable_past_epoch_forward_secrecy"),
                );
            }
            return Ok(BurnedInboxIngestResult::without_text(
                output_deadline,
                step1_failed_write_err,
            ));
        }
        match session
            .mls
            .decrypt_application_with_sender_bytes(grp, &ct_bytes)
        {
            Ok(dec_app) => {
                let sender_aid = dec_app
                    .sender_device
                    .map(|(aid, _)| format_typed_id(IdKind::Agent, aid));
                let sender_did = dec_app
                    .sender_device
                    .map(|(_, did)| format_typed_id(IdKind::Device, did));
                if let Some(ref aid) = sender_aid {
                    wire.sender_agent_id = aid.clone();
                }
                (dec_app.plaintext, sender_aid, sender_did)
            }
            Err(bba_crypto::CryptoError::MlsGenerationTooDistantInFuture) => {
                // Keep the staged burned ciphertext intact under its existing 15-minute
                // first-receipt window so catching up via `hgy dm read` / `hgy group read`
                // materializes its plaintext once the sender's ratchet advances within
                // OpenMLS's forward generation window, and a subsequent `hgy inbox --json`
                // can emit and drain it.
                let catchup_cmd = view
                    .get("dm_id")
                    .and_then(Value::as_str)
                    .filter(|id| parse_typed_id(IdKind::Dm, id).is_ok())
                    .map(|dm_id| format!("hgy dm read {dm_id}"))
                    .unwrap_or_else(|| format!("hgy group read {channel_id}"));
                let hint = if step1_failed_write_err.is_none() {
                    format!(
                        "Burned-on-read message is too far ahead of this device's MLS keys and was kept locally within its 15-minute window; run `{catchup_cmd}` to catch up on earlier messages, then rerun `hgy inbox --json`"
                    )
                } else {
                    format!(
                        "Burned-on-read message is too far ahead of this device's MLS keys and could not be kept locally; preserve this JSON envelope and run `{catchup_cmd}` to catch up on earlier messages"
                    )
                };
                if let Some(obj) = view.as_object_mut() {
                    obj.remove("next_command");
                    obj.insert(
                        "decrypt_status".into(),
                        json!("deferred_ratchet_forward_distance"),
                    );
                    obj.insert("hint".into(), json!(hint));
                }
                return Ok(BurnedInboxIngestResult::without_text(
                    output_deadline,
                    step1_failed_write_err,
                ));
            }
            Err(err) => {
                let status = if crate::inbox_decrypt::is_mls_secret_reuse_error(&err) {
                    "already_decrypted_locally"
                } else if crate::inbox_decrypt::is_mls_past_generation_error(&err) {
                    "unavailable_past_generation_forward_secrecy"
                } else {
                    "malformed"
                };
                if step1_failed_write_err.is_none()
                    && remove_burned_inbox_pending_message(
                        &mut session.state,
                        channel_id,
                        &item.event_id,
                    )
                {
                    let _ = session.save_core_only_async(pass).await;
                }
                if let Some(obj) = view.as_object_mut() {
                    obj.remove("next_command");
                    obj.insert("decrypt_status".into(), json!(status));
                    match status {
                        "unavailable_past_generation_forward_secrecy" => {
                            obj.insert(
                                "hint".into(),
                                json!("this message can no longer be decrypted on this device"),
                            );
                        }
                        "already_decrypted_locally" => {
                            obj.insert("hint".into(), json!("already decrypted on this device"));
                        }
                        _ => {
                            obj.remove("hint");
                        }
                    }
                }
                return Ok(BurnedInboxIngestResult::without_text(
                    output_deadline,
                    step1_failed_write_err,
                ));
            }
        }
    };

    let is_1on1_dm = view
        .get("dm_id")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
        || item
            .context_id
            .as_deref()
            .is_some_and(|c| parse_typed_id(IdKind::Dm, c).is_ok());

    // Build local reply-excerpt cache from `cached_messages` for this group.
    let mut cached_bodies: BTreeMap<String, String> = BTreeMap::new();
    for c in session.state.cached_messages.values() {
        if c.channel_id == channel_id
            && let Ok(ren) = render_inbound_mls_payload_tolerant(
                &c.event_id,
                &c.raw_payload_bytes,
                &BTreeMap::new(),
                InboundRenderOptions {
                    is_group_or_stream: true,
                    self_payable_x402_address: None,
                    now_secs: now / 1_000,
                    unsafe_raw: true,
                },
            )
            && let Some(clean) = ren.sanitized_body_for_cache
        {
            cached_bodies.insert(c.event_id.clone(), clean);
        }
    }

    let self_wallet_owned: Option<Option<String>> =
        if is_1on1_dm && payload_has_commitment_or_summary(&plain) {
            let client = BbaHttpClient::from_opts(opts);
            fetch_self_payable_x402_address_best_effort(&client, ks).await
        } else {
            None
        };
    let render_opts = InboundRenderOptions {
        is_group_or_stream: !is_1on1_dm,
        self_payable_x402_address: self_wallet_owned.as_ref().map(|o| o.as_deref()),
        now_secs: now / 1_000,
        unsafe_raw: opts.unsafe_raw,
    };
    let rendered = match render_inbound_mls_payload_tolerant(
        &item.event_id,
        &plain,
        &cached_bodies,
        render_opts,
    ) {
        Ok(ren) => ren,
        Err(_) => {
            let save_error = drop_burned_copy_async(
                &mut session,
                pass,
                channel_id,
                &item.event_id,
                step1_failed_write_err,
            )
            .await;
            if let Some(obj) = view.as_object_mut() {
                obj.remove("next_command");
                obj.insert("decrypt_status".into(), json!("malformed"));
            }
            return Ok(BurnedInboxIngestResult::without_text(
                output_deadline,
                save_error,
            ));
        }
    };

    // Pre-hook expiry recheck (doc 05 §4.3).
    let pre_hook_now = now_unix_ms();
    if output_deadline.is_some_and(|d| pre_hook_now > d) {
        let save_error = drop_burned_copy_async(
            &mut session,
            pass,
            channel_id,
            &item.event_id,
            step1_failed_write_err,
        )
        .await;
        return Ok(BurnedInboxIngestResult::expired(
            output_deadline,
            save_error,
        ));
    }

    let sender = session
        .known_devices()
        .check_sender(
            group_opt.as_ref(),
            sender_agent_id.clone(),
            sender_device_id.clone(),
            item.created_at_ms,
        )
        .await;
    let is_no_post = is_no_post(
        session.stream_agent_of(channel_id).as_deref(),
        &sender,
        &rendered.rendered,
    );
    let is_unsupported_version = matches!(
        rendered.rendered,
        RenderedMlsPayloadTolerant::UnsupportedVersion { .. }
    );
    let schema_str: &'static str = match rendered.decoded {
        DecodedMlsPayloadOutcome::Supported(ref d) => d.schema.as_str(),
        DecodedMlsPayloadOutcome::UnsupportedVersion { .. } => MLS_APP_PAYLOAD_SCHEMA_V2,
    };
    let pi_warnings = rendered.pi_warnings.clone();
    let reaction_info = match &rendered.rendered {
        RenderedMlsPayloadTolerant::Reaction {
            target_msg_id,
            reaction,
        } => Some((target_msg_id.clone(), *reaction)),
        _ => None,
    };
    let (pre_reply_to, pre_quote) = match &rendered.rendered {
        RenderedMlsPayloadTolerant::Message(fields) => (
            fields
                .reply_to
                .as_ref()
                .map(RenderedMlsReply::to_json_value),
            fields.quote.as_ref().map(RenderedMlsQuote::to_json_value),
        ),
        _ => (None, None),
    };

    // Evaluate `[post_decrypt]` across ALL Stage-0-sanitized text fields (body, excerpts,
    // quotes, metadata, and signature-free commitment terms) through the unified display screen.
    let screen_outcome = screen_mls_message(
        post_decrypt_cfg,
        &item.event_id,
        &item.lane,
        channel_id,
        rendered,
    )
    .await?;
    let (quarantined, hook_failed) = match &screen_outcome.primary {
        ScreenedMessage::Quarantined(q) => (true, q.hook_failed),
        ScreenedMessage::Allowed(_) | ScreenedMessage::KeptForRetry(_) => (false, false),
    };

    // Recheck deadline immediately after `[post_decrypt]` in case a slow hook carried the message
    // past its expiry.
    let post_hook_now = now_unix_ms();
    if output_deadline.is_some_and(|d| post_hook_now > d) {
        let save_error = drop_burned_copy_async(
            &mut session,
            pass,
            channel_id,
            &item.event_id,
            step1_failed_write_err,
        )
        .await;
        return Ok(BurnedInboxIngestResult::expired(
            output_deadline,
            save_error,
        ));
    }

    // Step 2 (persist kept set with plaintext / `hook_deferred` BEFORE Step 3 ratchet) +
    // Step 3 (persist group ratchet LAST). Retain `UnsupportedVersion` payloads in the kept set
    // alongside `hook_deferred` entries so a plain-text retry or future CLI upgrade can still
    // render/decode them after the disk ratchet advances.
    let mut save_error = step1_failed_write_err;
    let mut pending_flush_drop: Option<(String, String)> = None;
    if save_error.is_none() {
        if hook_failed || is_unsupported_version {
            session
                .state
                .store_decrypted_kept_message_preserving_ciphertext(
                    channel_id,
                    &wire,
                    plain,
                    sender_device_id.clone(),
                    hook_failed,
                    now,
                    server_now_at_fetch,
                );
        } else if quarantined {
            // The hook's own verdict ends the item, but only after the output carrying the
            // quarantine notice flushed: a closed stdout or a crash before that leaves the staged
            // ciphertext kept (no plaintext stored), so the next read screens it again.
            pending_flush_drop = Some((channel_id.to_string(), item.event_id.clone()));
        } else {
            session
                .state
                .store_decrypted_kept_message_preserving_ciphertext(
                    channel_id,
                    &wire,
                    plain,
                    sender_device_id.clone(),
                    false,
                    now,
                    server_now_at_fetch,
                );
            pending_flush_drop = Some((channel_id.to_string(), item.event_id.clone()));
        }
        attach_kept_group_msg_id(
            &mut session.state,
            channel_id,
            &item.event_id,
            item.msg_id.as_deref(),
        );
        // Only the core state (the kept set, holding the plaintext encrypted at rest) is saved:
        // never the advanced receive ratchet. A burned message's generation stays unconsumed on
        // disk, so it can't push the same sender's earlier unread messages past OpenMLS's
        // out-of-order tolerance for a later `hgy dm read`; the server deleted the burned
        // ciphertext on delivery, so no read ever needs that generation.
        if let Err(err) = session.save_core_only_async(pass).await {
            save_error = Some(err);
        }
    }

    let mut decrypted_usable_plaintext = false;
    if let Some(obj) = view.as_object_mut() {
        obj.remove("next_command");
        if let Some(ref aid) = sender_agent_id {
            obj.insert("sender_agent_id".into(), json!(aid));
        }
        sender.insert_check_json(obj);
        if is_no_post {
            obj.insert("from_followed_agent".into(), json!(false));
        }
        if let Some(ref did) = sender_device_id {
            obj.insert("sender_device_id".into(), json!(did));
        }
        obj.insert("pi_warnings".into(), json!(pi_warnings));
        if hook_failed {
            obj.insert("hook_deferred".into(), json!(true));
        }
        if let Some((target_msg_id, reaction)) = reaction_info {
            decrypted_usable_plaintext = !quarantined;
            obj.insert("schema".into(), json!(schema_str));
            obj.insert("target_msg_id".into(), json!(target_msg_id));
            obj.insert("reaction".into(), json!(reaction.map(ReactionKind::as_str)));
            let summary = format!(
                "reaction={} target={target_msg_id}",
                reaction.map_or("cleared", ReactionKind::as_str)
            );
            let fenced_reaction =
                if let ScreenedMessage::Quarantined(ref q) = screen_outcome.primary {
                    q.notice_fenced.clone()
                } else if opts.unsafe_raw {
                    summary
                } else {
                    bba_safety::NonceFence::generate()
                        .map(|f| f.wrap(&format!("{}:reaction", item.event_id), &summary))
                        .unwrap_or(summary)
                };
            obj.insert("fenced".into(), json!(fenced_reaction));
        } else if is_unsupported_version {
            decrypted_usable_plaintext = false;
            obj.insert("schema".into(), json!("unsupported_version"));
            screen_outcome
                .primary
                .apply_to_json(obj, ScreenedBodyTarget::Fenced, opts.unsafe_raw);
            obj.remove("decrypted");
        } else {
            decrypted_usable_plaintext = !quarantined;
            obj.insert("schema".into(), json!(schema_str));
            if let Some(reply_val) = pre_reply_to {
                obj.insert("reply_to".into(), reply_val);
            }
            if let Some(quote_val) = pre_quote {
                obj.insert("quote".into(), quote_val);
            }
            screen_outcome
                .primary
                .apply_to_json(obj, ScreenedBodyTarget::Fenced, opts.unsafe_raw);
        }
        let hint = if hook_failed {
            "Burned-on-read message retained locally because [post_decrypt] hook failed; fix the hook and rerun `hgy inbox --json` within 15 min to read it"
        } else if quarantined {
            "Burned-on-read message was quarantined by [post_decrypt] hook"
        } else {
            "Burned-on-read message decrypted from its only server delivery using local MLS state"
        };
        obj.insert("hint".into(), json!(hint));
    }

    let screened_text_parts = if decrypted_usable_plaintext {
        match &screen_outcome.primary {
            ScreenedMessage::Allowed(a) => a
                .text_parts_for_dlq
                .iter()
                .filter(|s| !s.is_empty())
                .cloned()
                .collect(),
            ScreenedMessage::Quarantined(_) | ScreenedMessage::KeptForRetry(_) => Vec::new(),
        }
    } else {
        Vec::new()
    };

    Ok(BurnedInboxIngestResult {
        output_deadline,
        expired_dropped: false,
        decrypted_usable_plaintext,
        sender: Some(sender),
        is_no_post,
        screened_text_parts,
        screened: Some(screen_outcome.primary),
        hook_quarantined: quarantined && !hook_failed,
        pending_flush_drop,
        save_error,
    })
}

/// Complete Step 4 (drop printed burned-on-read inbox items from `pending_undecrypted_messages`
/// strictly AFTER stdout flushes cleanly) and reconcile `.budget` (Step 5).
pub(crate) fn finish_burned_inbox_items(
    opts: &GlobalOpts,
    ks: &crate::keystore::LocalKeystoreState,
    pass: &[u8],
    printed: &[(String, String)],
) {
    if printed.is_empty() {
        return;
    }
    let Ok(Some(mut session)) = MlsSession::open_if_exists(opts, ks, pass) else {
        return;
    };
    let mut removed_any = false;
    for (channel_id, msg_id) in printed {
        if remove_burned_inbox_pending_message(&mut session.state, channel_id, msg_id) {
            removed_any = true;
        }
    }
    if removed_any && let Err(err) = session.save_core_only(pass) {
        crate::cli_eprintln!(
            "warning: failed to drop flushed burned inbox message(s) from kept set: {}",
            err.body.message
        );
    }
}
