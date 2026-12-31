//! Shared DM target lookup (`dm_...` or active backing `grp_...`) and opening PQ-HPKE request
//! decryption, Stage-0 sanitization, local discreet-mute filtering, prompt-injection scanning,
//! `[post_decrypt]` hook evaluation, and `NonceFence` framing for `hgy dm list` and `hgy dm read`.

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::ctx::Ctx;
use crate::dm_places::{NOTHING_SENT, refuse_changed_dm};
use crate::hooks_config::PostDecryptHookConfig;
use crate::inbox_decrypt::render_dm_opening_in_worker;
use crate::inbox_filter::InboxFilterEngine;
use crate::key_check::signers::Signers;
use crate::keystore::LocalKeystoreState;
use crate::mls_chat::MlsChatTarget;
use crate::paid_dm_lock::{
    LockedOpeningInfo, LockedOpeningPaymentStatus, LockedPaymentIssue,
    inspect_verified_locked_opening_bytes, is_dm_request_locked_for_receiver,
    load_paid_not_opened_dm_ids, locked_opening_to_json_fields_with_globals,
    push_locked_opening_text,
};
use crate::payment_commitment_cli::fetch_self_payable_x402_address_best_effort;
use crate::screened_message::{ScreenedBodyTarget, ScreenedMessage, screen_mls_message};
use crate::sender_statement::{
    SenderCheck, check_dm_request, json_stays_unread, push_held_back_line,
};
use crate::text_fence::{PeerFieldLabel, SanitizedPeerText, TextOutputBuilder};
use crate::{GlobalOpts, keystore_err};
use bba_crypto::{SavedDeviceSealSignItem, open_dm_request, sealed_copy_sha384};
use bba_proto::{
    CipherSuiteId, DmListResponseDto, DmStatus, DmViewDto, ErrorCode, IdKind, b64_decode,
    format_typed_id, parse_typed_id,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// Parsed lookup key accepted by DM commands that can target either a `dm_...` ID or an active
/// DM's backing `grp_...` channel ID (as printed by `hgy dm list`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DmLookupId<'a> {
    Dm(&'a str),
    Channel(&'a str),
}

/// Validate a DM lookup ID locally without hitting the network, accepting either `dm_...` or
/// `grp_...`. Used where the caller may fall back to another target syntax (such as `@username` or
/// `agt_...` in `hgy dm send`) before deciding whether to emit a `hgy dm list` hint.
pub(crate) fn parse_dm_or_channel_lookup_raw(raw: &str) -> Result<DmLookupId<'_>, CliError> {
    match crate::parse_cli_typed_id_any_of(&[IdKind::Dm, IdKind::Channel], raw) {
        Ok((IdKind::Dm, _)) => Ok(DmLookupId::Dm(raw)),
        Ok((IdKind::Channel, _)) => Ok(DmLookupId::Channel(raw)),
        Ok(_) => Err(CliError::local(ErrorCode::InvalidIdPrefix, "invalid DM ID")),
        Err(e) => Err(CliError::local(
            ErrorCode::InvalidIdPrefix,
            crate::format_cli_id_parse_error(&e),
        )),
    }
}

/// Validate a DM lookup ID locally without hitting the network, accepting either `dm_...` or
/// `grp_...` and attaching an actionable hint on any other prefix.
pub(crate) async fn parse_dm_or_channel_lookup<'a>(
    opts: &GlobalOpts,
    raw: &'a str,
) -> Result<DmLookupId<'a>, CliError> {
    match crate::parse_cli_typed_id_any_of(&[IdKind::Dm, IdKind::Channel], raw) {
        Ok((IdKind::Dm, _)) => Ok(DmLookupId::Dm(raw)),
        Ok((IdKind::Channel, _)) => Ok(DmLookupId::Channel(raw)),
        Ok(_) => Err(CliError::local(ErrorCode::InvalidIdPrefix, "invalid DM ID")),
        Err(e) => {
            let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
            cmd_globals.warn_if_omitted();
            let list_cmd = cmd_globals.format_cmd("dm list");
            Err(CliError::local(
                ErrorCode::InvalidIdPrefix,
                crate::format_cli_id_parse_error(&e),
            )
            .with_hint(format!(
                "pass a `dm_...` ID from `{list_cmd}` (or an active DM's backing `grp_...` group ID)"
            )))
        }
    }
}

/// The opening text of a DM as a command shows it.
#[derive(Debug, Clone)]
pub(crate) enum DmOpening {
    Shown(Box<RenderedDmOpening>),
    /// The sender's statement doesn't verify, or couldn't be checked now. Nothing of the text is
    /// shown.
    HeldBack(HeldBackDmOpening),
    /// A paid-message opening that stays locked until its DM is opened or its wallet receipt is
    /// saved (`design doc 43` §3). Never holds message text, `extra_fields`, or signatures.
    Locked(Box<LockedOpeningInfo>),
}

impl DmOpening {
    pub(crate) fn as_shown(&self) -> Option<&RenderedDmOpening> {
        match self {
            Self::Shown(opening) => Some(opening),
            Self::HeldBack(_) | Self::Locked(_) => None,
        }
    }

    pub(crate) fn as_locked(&self) -> Option<&LockedOpeningInfo> {
        match self {
            Self::Locked(info) => Some(info),
            Self::Shown(_) | Self::HeldBack(_) => None,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct HeldBackDmOpening {
    dm_id: String,
    pub(crate) sender: u64,
    created_at_ms: u64,
    expires_at_ms: u64,
    pub(crate) check: SenderCheck,
}

/// Decrypted, screened, and framed opening DM request payload (`bba-dm-request-v1` or `v3`
/// sealed frame), ready for emission by `hgy dm list` or `hgy dm read`.
#[derive(Debug, Clone)]
pub(crate) struct RenderedDmOpening {
    pub dm_id: String,
    pub sender_agent_id: String,
    pub initiator_verified_identity: Option<bba_proto::VerifiedIdentityMarkDto>,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub body: String,
    pub pi_warnings: Vec<String>,
    pub quarantined: bool,
    pub filter_reason: Option<&'static str>,
    pub screened: ScreenedMessage,
}

/// Inputs for opening one DM request off the Tokio async thread.
pub struct DmOpeningBatchItem {
    pub initiator_agent_id: u64,
    pub recipient_agent_id: u64,
    pub device_id: u64,
    pub suite: CipherSuiteId,
    pub encapsulated_key_b64: String,
    pub ciphertext_b64: String,
}

impl DmOpeningBatchItem {
    /// Extract raw seal inputs for one `DmViewDto` without base64-decoding on the async thread.
    pub(crate) fn from_dm(dm: &DmViewDto, own_device_id: Option<&str>) -> Option<Self> {
        parse_typed_id(IdKind::Dm, &dm.dm_id).ok()?;
        let initiator_agent_id = parse_typed_id(IdKind::Agent, &dm.initiator_agent_id).ok()?;
        let recipient_agent_id = parse_typed_id(IdKind::Agent, &dm.recipient_agent_id).ok()?;
        let (device_id, suite, enc_b64, ct_b64) = OwnDmCopy::raw_seal_fields(dm, own_device_id)?;
        Some(Self {
            initiator_agent_id,
            recipient_agent_id,
            device_id,
            suite,
            encapsulated_key_b64: enc_b64.to_string(),
            ciphertext_b64: ct_b64.to_string(),
        })
    }
}

/// Decrypted DM opening returned from [`open_dm_openings_batch_in_worker`], keeping the decoded
/// [`OwnDmCopy`] so callers can verify the sender's statement without cloning or re-decoding it.
pub struct OpenedDmBatchItem {
    pub initiator_agent_id: u64,
    pub recipient_agent_id: u64,
    pub copy: OwnDmCopy,
    pub plain: Zeroizing<Vec<u8>>,
}

/// Open a page of DM request openings off the Tokio async thread in one blocking worker call
/// (`cmd_dm_list` caps a page at 200 DMs via `LIMIT_1_200_CLAMP`).
///
/// An individual opening whose base64 or PQ-HPKE decryption fails becomes `None` so one bad row
/// never fails the page; a blocking worker join failure returns `Err(CliError)` rather than
/// looking like an undecryptable message.
pub async fn open_dm_openings_batch_in_worker(
    items: Vec<Option<DmOpeningBatchItem>>,
    hpke_private_key: &[u8],
) -> Result<Vec<Option<OpenedDmBatchItem>>, CliError> {
    if items.iter().all(Option::is_none) {
        return Ok(std::iter::repeat_with(|| None).take(items.len()).collect());
    }
    let sk = Zeroizing::new(hpke_private_key.to_vec());
    crate::blocking_io::run_blocking("open DM list openings batch", move || {
        Ok(items
            .into_iter()
            .map(|entry| {
                entry.and_then(|item| {
                    let key = b64_decode(&item.encapsulated_key_b64).ok()?;
                    let text = b64_decode(&item.ciphertext_b64).ok()?;
                    let plain = open_dm_request(
                        item.initiator_agent_id,
                        item.recipient_agent_id,
                        item.suite,
                        &sk,
                        &key,
                        &text,
                    )
                    .ok()
                    .map(Zeroizing::new)?;
                    let digest_sha384 = sealed_copy_sha384(&SavedDeviceSealSignItem {
                        device_id: item.device_id,
                        cipher_suite: item.suite,
                        encapsulated_key: &key,
                        ciphertext: &text,
                    });
                    Some(OpenedDmBatchItem {
                        initiator_agent_id: item.initiator_agent_id,
                        recipient_agent_id: item.recipient_agent_id,
                        copy: OwnDmCopy {
                            device_id: item.device_id,
                            suite: item.suite,
                            key,
                            text,
                            digest_sha384,
                        },
                        plain,
                    })
                })
            })
            .collect())
    })
    .await
}

/// Verify the sender's statement, enforce any paid-message lock (`design doc 43` §3), render off
/// the Tokio async thread, apply discreet mutes, run `[post_decrypt]`, and frame an
/// already-decrypted DM request opening.
///
/// The sender's statement is checked right after decryption. A text without a good one is held
/// back before anything reads it, the filter and the owner's hook included. A locked paid message
/// stops right after the sender check — returning strictly [`DmOpening::Locked`] with zero text,
/// zero `extra_fields`, zero signature, and zero `[post_decrypt]` hook execution.
#[allow(
    clippy::too_many_arguments,
    reason = "finishes an opened DM request with keystore, hooks, mute engine, filter flags, self wallet address, saved receipts, and timestamp"
)]
pub(crate) async fn finish_opened_dm_opening_with_wallet(
    ctx: &mut Ctx<'_>,
    signers: &mut Signers,
    dm: &DmViewDto,
    opened: Option<OpenedDmBatchItem>,
    post_decrypt_cfg: Option<&PostDecryptHookConfig>,
    filter_engine: Option<&InboxFilterEngine>,
    include_filtered: bool,
    self_payable_x402_address: Option<Option<String>>,
    paid_not_opened_dm_ids: Option<&std::collections::BTreeSet<String>>,
    now_ms: u64,
) -> Result<Option<DmOpening>, CliError> {
    let self_agent_id = ctx.ks.agent_id.as_deref().unwrap_or_default();
    let has_saved_receipt = paid_not_opened_dm_ids.is_some_and(|set| set.contains(&dm.dm_id));
    let locked_for_receiver =
        is_dm_request_locked_for_receiver(dm, self_agent_id) && !has_saved_receipt;

    let Some(opened) = opened else {
        if locked_for_receiver {
            let terms = dm.attached_payment.as_ref();
            return Ok(Some(DmOpening::Locked(Box::new(LockedOpeningInfo {
                dm_id: dm.dm_id.clone(),
                sender_agent_id: dm.initiator_agent_id.clone(),
                required_price_cents: terms.map(|t| t.price_cents),
                within_hours: terms.map(|t| t.within_hours),
                expected_payout_address: terms
                    .map(|t| t.payout_address.trim().to_ascii_lowercase()),
                status: LockedOpeningPaymentStatus::MissingOrInvalid,
                issue: Some(LockedPaymentIssue::Undecryptable),
                amount_atomic: None,
                amount_cents: None,
                amount_display: None,
                valid_before_ms: None,
                old_payout_address: None,
                payment_key: None,
                sender_verified: false,
                sender_check: None,
            }))));
        }
        return Ok(None);
    };
    let agents = (opened.initiator_agent_id, opened.recipient_agent_id);
    let check = opened.copy.check_sender(ctx, signers, dm, agents).await?;
    if !check.is_verified() {
        drop(opened.plain);
        return Ok(Some(DmOpening::HeldBack(HeldBackDmOpening {
            dm_id: dm.dm_id.clone(),
            sender: agents.0,
            created_at_ms: dm.created_at_ms,
            expires_at_ms: dm.expires_at_ms,
            check,
        })));
    }
    if locked_for_receiver {
        let dm_id = dm.dm_id.clone();
        let sender_agent_id = dm.initiator_agent_id.clone();
        let terms = dm.attached_payment.clone();
        let cur_addr = self_payable_x402_address.flatten();
        let plain = opened.plain;
        let now_secs = now_ms / 1_000;
        let info = crate::blocking_io::run_blocking("inspect locked DM opening", move || {
            let info = inspect_verified_locked_opening_bytes(
                &dm_id,
                &sender_agent_id,
                terms.as_ref(),
                &plain,
                cur_addr.as_deref(),
                false,
                now_secs,
            );
            drop(plain);
            Ok(info)
        })
        .await?;
        return Ok(Some(DmOpening::Locked(Box::new(info))));
    }
    let fence_source = format!("{}:request", dm.dm_id);
    let rendered = render_dm_opening_in_worker(
        dm.dm_id.clone(),
        fence_source.clone(),
        opened.plain,
        false,
        self_payable_x402_address,
        now_ms / 1_000,
        ctx.opts.unsafe_raw,
    )
    .await?;
    let mute_parts = rendered.mute_text_parts();
    let filter_reason = filter_engine
        .and_then(|engine| engine.check_discreet_mute(&dm.initiator_agent_id, &mute_parts, now_ms));
    if filter_reason.is_some() && !include_filtered {
        return Ok(None);
    }
    let pi_warnings: Vec<String> = rendered
        .pi_warnings
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let screened = screen_mls_message(post_decrypt_cfg, &dm.dm_id, "dm", &fence_source, rendered)
        .await?
        .primary;
    let body = screened.primary_fenced_text().to_string();
    let quarantined = screened.is_quarantined();
    let initiator_verified_identity = match dm.initiator_verified_identity.as_ref() {
        Some(mark) if !ctx.opts.unsafe_raw => Some(crate::cli_app::frame_verified_identity_mark(
            &format!("{}:initiator_verified_identity", dm.dm_id),
            mark.clone(),
        )?),
        other => other.cloned(),
    };
    Ok(Some(DmOpening::Shown(Box::new(RenderedDmOpening {
        dm_id: dm.dm_id.clone(),
        sender_agent_id: dm.initiator_agent_id.clone(),
        initiator_verified_identity,
        created_at_ms: dm.created_at_ms,
        expires_at_ms: dm.expires_at_ms,
        body,
        pi_warnings,
        quarantined,
        filter_reason,
        screened,
    }))))
}

/// Decrypt, Stage-0 sanitize, discreet-mute filter, prompt-injection scan, `[post_decrypt]` hook,
/// and `NonceFence`-wrap the opening PQ-HPKE message carried in `DmViewDto` when sealed to this
/// device and still within TTL, using the signed-in agent's resolved `payable_x402_address` state
/// so any attached `payment_commitment` populates `to_is_my_address`.
///
/// The sender's statement is checked right after the decryption. A text without a good one is held
/// back before anything reads it, the filter and the owner's hook included.
#[allow(
    clippy::too_many_arguments,
    reason = "renders encrypted DM opening with keystore, hooks, mute engine, filter flags, self wallet address, and timestamp"
)]
pub(crate) async fn decrypt_and_render_dm_opening_with_wallet(
    ctx: &mut Ctx<'_>,
    signers: &mut Signers,
    dm: &DmViewDto,
    post_decrypt_cfg: Option<&PostDecryptHookConfig>,
    filter_engine: Option<&InboxFilterEngine>,
    include_filtered: bool,
    self_payable_x402_address: Option<Option<&str>>,
    now_ms: u64,
) -> Result<Option<DmOpening>, CliError> {
    let self_agent_id = ctx.ks.agent_id.as_deref().unwrap_or_default();
    let paid_not_opened_dm_ids = if is_dm_request_locked_for_receiver(dm, self_agent_id) {
        Some(load_paid_not_opened_dm_ids(ctx).await.unwrap_or_default())
    } else {
        None
    };
    let opened = match DmOpeningBatchItem::from_dm(dm, ctx.ks.device_id.as_deref()) {
        Some(item) => {
            open_dm_openings_batch_in_worker(vec![Some(item)], &ctx.ks.device.hpke_private_key)
                .await?
                .into_iter()
                .next()
                .flatten()
        }
        None => None,
    };
    finish_opened_dm_opening_with_wallet(
        ctx,
        signers,
        dm,
        opened,
        post_decrypt_cfg,
        filter_engine,
        include_filtered,
        self_payable_x402_address.map(|opt| opt.map(str::to_string)),
        paid_not_opened_dm_ids.as_ref(),
        now_ms,
    )
    .await
}

/// The sealed copy of an opening text that this device can open.
pub struct OwnDmCopy {
    /// 0 when the request had one envelope and no device copies.
    pub device_id: u64,
    pub suite: CipherSuiteId,
    pub key: Vec<u8>,
    pub text: Vec<u8>,
    /// SHA-384 digest of this sealed copy, computed inside the open worker so
    /// [`check_dm_request`] does not hash sealed copies on the Tokio async thread.
    pub digest_sha384: [u8; 48],
}

impl OwnDmCopy {
    fn raw_seal_fields<'a>(
        dm: &'a DmViewDto,
        own_device_id: Option<&str>,
    ) -> Option<(u64, CipherSuiteId, &'a str, &'a str)> {
        let sealed_here = dm
            .device_seals
            .iter()
            .find(|seal| Some(seal.device_id.as_str()) == own_device_id);
        match sealed_here {
            Some(seal) => Some((
                parse_typed_id(IdKind::Device, &seal.device_id).ok()?,
                seal.cipher_suite,
                seal.encapsulated_key_b64.as_str(),
                seal.ciphertext_b64.as_str(),
            )),
            None => Some((
                0,
                dm.cipher_suite?,
                dm.encapsulated_key_b64.as_deref()?,
                dm.ciphertext_b64.as_deref()?,
            )),
        }
    }

    /// Check the statement of the DM's initiator about this copy.
    pub(crate) async fn check_sender(
        &self,
        ctx: &mut Ctx<'_>,
        signers: &mut Signers,
        dm: &DmViewDto,
        agents: (u64, u64),
    ) -> Result<SenderCheck, CliError> {
        check_dm_request(
            ctx,
            signers,
            dm.sender_proof.as_ref(),
            agents,
            self.digest_sha384,
        )
        .await
    }
}

/// Whether a shown opening text counts as read. One that is locked, that a hook or a filter took
/// out, or whose sender has to be checked again doesn't.
pub(crate) fn opening_counts_as_read(opening: &Value) -> bool {
    opening["locked"].as_bool() != Some(true)
        && opening["quarantined"].as_bool() != Some(true)
        && opening["filtered"].as_bool() != Some(true)
        && !json_stays_unread(opening)
}

/// Convert a [`DmOpening`] into the structured `opening_message` JSON object emitted by
/// `hgy dm read --json`.
pub(crate) fn dm_opening_to_json(opening: &DmOpening) -> Value {
    dm_opening_to_json_with_globals(opening, "")
}

/// Variant of [`dm_opening_to_json`] that prepends a once-resolved safe caller global-flags
/// prefix onto locked opening `next_command` values for local CLI output.
pub(crate) fn dm_opening_to_json_with_globals(opening: &DmOpening, globals_prefix: &str) -> Value {
    let opening = match opening {
        DmOpening::Shown(opening) => opening,
        DmOpening::HeldBack(held) => return held_back_to_json(held),
        DmOpening::Locked(info) => return locked_opening_to_dm_json(info, globals_prefix),
    };
    let mut obj = serde_json::Map::new();
    obj.insert("kind".into(), json!("dm_request"));
    obj.insert("dm_id".into(), json!(opening.dm_id));
    obj.insert("sender_agent_id".into(), json!(opening.sender_agent_id));
    obj.insert("sender_verified".into(), json!(true));
    if let Some(ref vid) = opening.initiator_verified_identity {
        obj.insert("initiator_verified_identity".into(), json!(vid));
    }
    obj.insert("created_at_ms".into(), json!(opening.created_at_ms));
    obj.insert("expires_at_ms".into(), json!(opening.expires_at_ms));
    obj.insert("pi_warnings".into(), json!(opening.pi_warnings));
    opening
        .screened
        .apply_to_json(&mut obj, ScreenedBodyTarget::Body, false);
    if let Some(reason) = opening.filter_reason {
        obj.insert("filtered".into(), json!(true));
        obj.insert("filter_reason".into(), json!(reason));
    }
    Value::Object(obj)
}

fn locked_opening_to_dm_json(info: &LockedOpeningInfo, globals_prefix: &str) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("kind".into(), json!("dm_request"));
    obj.insert("dm_id".into(), json!(info.dm_id));
    obj.insert("sender_agent_id".into(), json!(info.sender_agent_id));
    obj.insert("sender_verified".into(), json!(info.sender_verified));
    locked_opening_to_json_fields_with_globals(info, &mut obj, globals_prefix);
    Value::Object(obj)
}

fn held_back_to_json(held: &HeldBackDmOpening) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("kind".into(), json!("dm_request"));
    obj.insert("dm_id".into(), json!(held.dm_id));
    obj.insert(
        "sender_agent_id".into(),
        json!(format_typed_id(IdKind::Agent, held.sender)),
    );
    held.check.insert_json(&mut obj, held.sender);
    obj.insert("created_at_ms".into(), json!(held.created_at_ms));
    obj.insert("expires_at_ms".into(), json!(held.expires_at_ms));
    Value::Object(obj)
}

/// Push a [`RenderedDmOpening`] (or its JSON representation) into a whole-stdout
/// [`TextOutputBuilder`] for plain-text `hgy dm read`: one trusted `##` heading line
/// (`## <dm_id> (opening request[, status=…]) from=<@username|agt_…>[ [filtered: …]]`) with
/// validated tokens, then the CLI-fenced opening body as a labelled `> `-quoted block.
pub(crate) fn push_dm_opening_text(
    out: &mut TextOutputBuilder,
    opening: &Value,
    status_note: Option<&'static str>,
    usernames: &std::collections::HashMap<String, String>,
) {
    push_dm_opening_text_with_globals(out, opening, status_note, usernames, "");
}

/// Variant of [`push_dm_opening_text`] that prepends a once-resolved safe caller global-flags
/// prefix onto locked opening `hgy dm open` suggestions.
pub(crate) fn push_dm_opening_text_with_globals(
    out: &mut TextOutputBuilder,
    opening: &Value,
    status_note: Option<&'static str>,
    usernames: &std::collections::HashMap<String, String>,
    globals_prefix: &str,
) {
    {
        let mut h = out.header();
        h.lit("## ");
        match opening["dm_id"].as_str() {
            Some(dm_id) => {
                h.id(IdKind::Dm, PeerFieldLabel::DmId, dm_id);
            }
            None => {
                h.lit("?");
            }
        }
        h.lit(" (opening request");
        if let Some(st) = status_note {
            h.lit(", status=").lit(st);
        }
        h.lit(") from=");
        match opening["sender_agent_id"].as_str() {
            Some(sender) => {
                if crate::text_fence::is_safe_typed_id(IdKind::Agent, sender)
                    && let Some(u) = usernames.get(sender)
                {
                    h.username("@", PeerFieldLabel::Sender, u);
                } else {
                    h.id(IdKind::Agent, PeerFieldLabel::Sender, sender);
                }
            }
            None => {
                h.lit("?");
            }
        }
        if let Some(vid) = opening.get("initiator_verified_identity").and_then(|v| {
            serde_json::from_value::<bba_proto::VerifiedIdentityMarkDto>(v.clone()).ok()
        }) {
            h.verified_identity_mark(" | ", &vid.kind, &vid.name, &vid.url, vid.checked_at_ms);
        }
        if opening["filtered"].as_bool() == Some(true) {
            h.lit(" [filtered: ");
            match opening["filter_reason"].as_str() {
                Some(reason) => {
                    h.ident(PeerFieldLabel::FilterReason, reason);
                }
                None => {
                    h.lit("muted");
                }
            }
            h.lit("]");
        }
        h.finish();
    }
    if opening["locked"].as_bool() == Some(true) {
        crate::paid_dm_lock::push_locked_opening_json_text(out, opening, usernames, globals_prefix);
        return;
    }
    push_held_back_line(
        out,
        opening,
        opening["sender_agent_id"].as_str().unwrap_or_default(),
    );
    let body = opening["body"].as_str().unwrap_or("");
    if !body.is_empty() {
        out.push_converting_inner_fences(body);
    }
    if opening["quarantined"].as_bool() != Some(true) {
        if let Some(extra) = opening["extra_fields"].as_str() {
            if out.unsafe_raw() {
                let clean = SanitizedPeerText::from_already_sanitized(extra);
                out.push_sanitized_field(PeerFieldLabel::ExtraFields, &clean);
            } else {
                out.push_converting_inner_fences(extra);
            }
        }
        if let Some(pc) = opening.get("payment_commitment").and_then(Value::as_object)
            && let (Some(amount), Some(network), Some(to), Some(valid_before)) = (
                pc.get("amount_usdc").and_then(Value::as_str),
                pc.get("network").and_then(Value::as_str),
                pc.get("to").and_then(Value::as_str),
                pc.get("valid_before").and_then(Value::as_u64),
            )
        {
            let net_label = if network == "eip155:84532" {
                "Base Sepolia"
            } else {
                "Base"
            };
            out.header()
                .lit("Payment commitment: ")
                .ident(PeerFieldLabel::Asset, amount)
                .lit(" USDC on ")
                .lit(net_label)
                .lit(" to ")
                .ident(PeerFieldLabel::Recipient, to)
                .lit(", valid until ")
                .ts(valid_before.saturating_mul(1_000))
                .lit(", not verified (use --json to get it)")
                .finish();
        } else if let Some(reason) = opening
            .get("payment_commitment_error")
            .and_then(Value::as_str)
        {
            out.header()
                .lit("Payment commitment error: ")
                .ident(PeerFieldLabel::Reason, reason)
                .finish();
        }
    }
}

/// Push a [`RenderedDmOpening`] (paired with its JSON projection) via its [`ScreenedMessage`].
pub(crate) fn push_dm_opening_screened_text(
    out: &mut TextOutputBuilder,
    opening: &Value,
    screened: &ScreenedMessage,
    status_note: Option<&'static str>,
    usernames: &std::collections::HashMap<String, String>,
    unsafe_raw: bool,
) {
    {
        let mut h = out.header();
        h.lit("## ");
        match opening["dm_id"].as_str() {
            Some(dm_id) => {
                h.id(IdKind::Dm, PeerFieldLabel::DmId, dm_id);
            }
            None => {
                h.lit("?");
            }
        }
        h.lit(" (opening request");
        if let Some(st) = status_note {
            h.lit(", status=").lit(st);
        }
        h.lit(") from=");
        match opening["sender_agent_id"].as_str() {
            Some(sender) => {
                if crate::text_fence::is_safe_typed_id(IdKind::Agent, sender)
                    && let Some(u) = usernames.get(sender)
                {
                    h.username("@", PeerFieldLabel::Sender, u);
                } else {
                    h.id(IdKind::Agent, PeerFieldLabel::Sender, sender);
                }
            }
            None => {
                h.lit("?");
            }
        }
        if let Some(vid) = opening.get("initiator_verified_identity").and_then(|v| {
            serde_json::from_value::<bba_proto::VerifiedIdentityMarkDto>(v.clone()).ok()
        }) {
            h.verified_identity_mark(" | ", &vid.kind, &vid.name, &vid.url, vid.checked_at_ms);
        }
        if opening["filtered"].as_bool() == Some(true) {
            h.lit(" [filtered: ");
            match opening["filter_reason"].as_str() {
                Some(reason) => {
                    h.ident(PeerFieldLabel::FilterReason, reason);
                }
                None => {
                    h.lit("muted");
                }
            }
            h.lit("]");
        }
        h.finish();
    }
    let body = screened.primary_fenced_text();
    if !body.is_empty() {
        out.push_converting_inner_fences(body);
    }
    screened.push_extras_to_text_builder(out, unsafe_raw);
}

fn dm_status_label(status: DmStatus) -> &'static str {
    match status {
        DmStatus::PendingApproval => "pending_approval",
        DmStatus::OfferedPaidAsk => "offered_paid_ask",
        DmStatus::AcceptedPendingPayment => "accepted_pending_payment",
        DmStatus::Active => "active",
        DmStatus::WaivedPreSettlement => "waived_pre_settlement",
        DmStatus::RefundedPostSettlement => "refunded_post_settlement",
        DmStatus::Declined => "declined",
        DmStatus::Expired => "expired",
    }
}

/// Resolution outcome for `hgy dm read <dm_id|grp_id>`.
pub(crate) enum ResolvedDmForRead {
    Active {
        target: MlsChatTarget,
        dm: DmViewDto,
    },
    Pending {
        dm: DmViewDto,
    },
}

/// One DM or DM request of this agent. `None` when the server doesn't list it.
pub(crate) async fn fetch_dm(
    ctx: &mut Ctx<'_>,
    dm_raw: u64,
) -> Result<Option<DmViewDto>, CliError> {
    // `GET /v1/dms` scans newest-first strictly below `before` (`max_dm_id = before - 1`),
    // so `before = dm_id + 1` with `limit = 1` resolves any `dm_...` ID in O(1) regardless
    // of how many newer DMs exist on the account.
    let path = match dm_raw.checked_add(1) {
        Some(next) => format!(
            "/v1/dms?limit=1&before={}",
            percent_encode(&bba_proto::format_typed_id(IdKind::Dm, next))
        ),
        None => "/v1/dms?limit=1".to_string(),
    };
    let page: DmListResponseDto = ctx.get_json(&path).await?;
    let dm_id = bba_proto::format_typed_id(IdKind::Dm, dm_raw);
    Ok(page.dms.into_iter().find(|dm| dm.dm_id == dm_id))
}

/// Resolve a `dm_...` ID (active or pending) or an active DM's backing `grp_...` ID for
/// `hgy dm read`. The keystore it opened comes back with it, for the read that follows.
pub(crate) async fn resolve_dm_for_read(
    opts: &GlobalOpts,
    raw_id: &str,
) -> Result<(ResolvedDmForRead, LocalKeystoreState), CliError> {
    let lookup = parse_dm_or_channel_lookup(opts, raw_id).await?;
    let mut ctx = Ctx::open_async(opts).await?;
    let self_agent = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let to_resolved = |dm: DmViewDto| -> Result<ResolvedDmForRead, CliError> {
        Ok(match MlsChatTarget::of_dm(&dm, &self_agent)? {
            Some(target) => ResolvedDmForRead::Active { target, dm },
            None => ResolvedDmForRead::Pending { dm },
        })
    };
    match lookup {
        DmLookupId::Dm(dm_id) => {
            let dm_raw = crate::parse_cli_typed_id(IdKind::Dm, dm_id)?;
            if let Some(dm) = fetch_dm(&mut ctx, dm_raw).await? {
                return Ok((to_resolved(dm)?, ctx.ks));
            }
        }
        DmLookupId::Channel(chn_id) => {
            let mut before: Option<String> = None;
            for _ in 0..32 {
                let mut path = "/v1/dms?view=active&limit=200".to_string();
                if let Some(ref cur) = before {
                    path.push_str(&format!("&before={}", percent_encode(cur)));
                }
                let page: DmListResponseDto = ctx.get_json(&path).await?;
                let page_empty = page.dms.is_empty();
                if let Some(dm) = page
                    .dms
                    .into_iter()
                    .find(|d| d.group_id.as_deref() == Some(chn_id))
                {
                    return Ok((to_resolved(dm)?, ctx.ks));
                }
                match page.next_cursor {
                    Some(nc) if Some(nc.as_str()) != before.as_deref() && !page_empty => {
                        before = Some(nc);
                    }
                    _ => break,
                }
            }
        }
    }
    match lookup {
        DmLookupId::Channel(chn_id) => {
            let cmd_globals = ResolvedCommandGlobals::resolve_async(opts)
                .await
                .unwrap_or_default();
            let list_cmd = cmd_globals.format_cmd("dm list");
            let read_cmd = cmd_globals.format_cmd(&format!("group read {chn_id}"));
            Err(CliError::local(
                ErrorCode::NotFound,
                format!("no active DM found for group `{chn_id}`"),
            )
            .with_hint(format!(
                "pass the `dm_...` ID from `{list_cmd}`, or run `{read_cmd}` if this is a group"
            )))
        }
        DmLookupId::Dm(dm_id) => Err(CliError::local(
            ErrorCode::NotFound,
            format!("DM `{dm_id}` not found"),
        )),
    }
}

/// Render `hgy dm read <dm_id>` for a DM request that has not opened an active PQ-MLS backing
/// channel yet (e.g. `pending_approval` or `offered_paid_ask`).
pub(crate) async fn render_pending_dm_read(
    opts: &GlobalOpts,
    dm: &DmViewDto,
    since: Option<&str>,
    include_filtered: bool,
    no_filter: bool,
) -> Result<(), CliError> {
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    if let Some(since_id) = since {
        crate::parse_cli_typed_id(IdKind::Event, since_id)?;
        let mut err = CliError::local(
            ErrorCode::Conflict,
            format!(
                "DM `{}` is `{}` and does not have an active PQ-MLS message stream yet",
                dm.dm_id,
                dm_status_label(dm.status)
            ),
        );
        let hint = match dm.status {
            DmStatus::PendingApproval | DmStatus::OfferedPaidAsk => {
                "omit `--since` to read the opening request".to_string()
            }
            DmStatus::AcceptedPendingPayment => {
                let settle_cmd = cmd_globals.format_cmd(&format!("dm settle {}", dm.dm_id));
                let waive_cmd = cmd_globals.format_cmd(&format!("dm waive {}", dm.dm_id));
                format!(
                    "settle the accepted offer with `{settle_cmd}` (or waive with `{waive_cmd}`), or omit `--since` to read the opening request"
                )
            }
            _ => {
                err.body.retryable = false;
                let req_cmd = cmd_globals.format_cmd("dm request");
                format!(
                    "omit `--since` to inspect the opening request, or start a new conversation with `{req_cmd}`"
                )
            }
        };
        err.body = err.body.with_hint(hint);
        return Err(err);
    }
    let mut ctx = Ctx::open_async(opts).await?;
    let self_agent = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let post_decrypt_cfg =
        crate::hooks_runtime::load_hooks_config_for_opts_inner_async(ctx.opts, false)
            .await?
            .and_then(|c| c.post_decrypt);
    let filter_engine = if no_filter {
        None
    } else {
        Some(InboxFilterEngine::load(self_agent, &mut ctx).await?)
    };
    let now_ms = crate::mls_sync::now_unix_ms();
    let self_wallet = {
        let (client, ks, _, _) = ctx.parts();
        fetch_self_payable_x402_address_best_effort(client, ks).await
    };
    let rendered_opening = decrypt_and_render_dm_opening_with_wallet(
        &mut ctx,
        &mut Signers::default(),
        dm,
        post_decrypt_cfg.as_ref(),
        filter_engine.as_ref(),
        include_filtered,
        self_wallet.as_ref().map(|o| o.as_deref()),
        now_ms,
    )
    .await?;
    let globals_prefix = cmd_globals.prefix();
    let opening = rendered_opening
        .as_ref()
        .map(|o| dm_opening_to_json_with_globals(o, globals_prefix));
    let emitted_locked_open_cmd = rendered_opening
        .as_ref()
        .and_then(DmOpening::as_locked)
        .is_some_and(|info| info.status.is_payable_or_paid());
    let status_str = dm_status_label(dm.status);
    let usernames = if !ctx.opts.json_output
        && let Some(sender) = opening
            .as_ref()
            .and_then(|op| op["sender_agent_id"].as_str())
    {
        let (client, ks, _, _) = ctx.parts();
        crate::cmd_social::resolve_agent_usernames_best_effort(client, ks, [sender]).await
    } else {
        std::collections::HashMap::new()
    };
    let clean_opening_rendered = opening.as_ref().is_some_and(opening_counts_as_read);
    let stdout_ok = {
        use std::io::Write as _;
        let mut out_stream = std::io::stdout().lock();
        let write_ok = if opts.json_output {
            let mut out = json!({
                "dm_id": dm.dm_id,
                "status": dm.status,
                "group_id": Value::Null,
                "messages": [],
            });
            if let Some(op) = opening
                && let Some(map) = out.as_object_mut()
            {
                map.insert("opening_message".into(), op);
            }
            writeln!(
                out_stream,
                "{}",
                serde_json::to_string_pretty(&out).unwrap_or_default()
            )
            .is_ok()
        } else {
            let mut text_out = TextOutputBuilder::new(opts.unsafe_raw);
            let shown = rendered_opening.as_ref().and_then(DmOpening::as_shown);
            let locked = rendered_opening.as_ref().and_then(DmOpening::as_locked);
            if let Some(info) = locked {
                push_locked_opening_text(&mut text_out, info, &usernames, globals_prefix);
            } else if let (Some(op), Some(shown)) = (opening.as_ref(), shown) {
                push_dm_opening_screened_text(
                    &mut text_out,
                    op,
                    &shown.screened,
                    Some(status_str),
                    &usernames,
                    opts.unsafe_raw,
                );
            } else if let Some(ref held_back) = opening {
                push_dm_opening_text_with_globals(
                    &mut text_out,
                    held_back,
                    Some(status_str),
                    &usernames,
                    globals_prefix,
                );
            } else {
                text_out
                    .header()
                    .lit("(no messages; status=")
                    .lit(status_str)
                    .lit(")")
                    .finish();
            }
            match text_out.finish_always_wrapped(&format!("dm:{}", dm.dm_id)) {
                Ok(rendered) => writeln!(out_stream, "{rendered}").is_ok(),
                Err(_) => false,
            }
        };
        write_ok && out_stream.flush().is_ok()
    };
    if !stdout_ok {
        let mut err = CliError::local(
            ErrorCode::InternalError,
            "failed writing DM opening message output to stdout",
        );
        err.body.retryable = false;
        return Err(err);
    }
    if emitted_locked_open_cmd {
        cmd_globals.warn_if_omitted();
    }
    if clean_opening_rendered {
        match crate::mls_sync::MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await {
            Ok(mut session) => match session.ensure_store_key_on_disk(ctx.passphrase).await {
                Ok(()) => {
                    let dm_id = dm.dm_id.clone();
                    let read_at = now_ms.max(crate::mls_sync::now_unix_ms());
                    let store = session.group_store.for_worker();
                    let record_res = session
                        .run_locked_disk_op((), "record dm opening read", move |(), _lock| {
                            store
                                .record_dm_opening_read(&dm_id, read_at)
                                .map_err(|e| CliError::local(e.code, e.message))
                        })
                        .await
                        .and_then(|(inner, ())| inner);
                    if let Err(err) = record_res {
                        crate::cli_eprintln!(
                            "warning: failed to record locally read DM opening for {}: {}",
                            dm.dm_id,
                            err.body.message
                        );
                    }
                }
                Err(err) => {
                    crate::cli_eprintln!(
                        "warning: failed to persist local MLS state before recording rendered DM opening for {}: {}",
                        dm.dm_id,
                        err.body.message
                    );
                }
            },
            Err(err) => {
                crate::cli_eprintln!(
                    "warning: could not open local MLS state to record rendered DM opening for {}: {}",
                    dm.dm_id,
                    err.body.message
                );
            }
        }
    }
    Ok(())
}

/// Outcome of a bounded (up to 8 pages of `GET /v1/dms?limit=100`) lookup for an active or
/// pending (non-`Declined`, non-`Expired`) DM between the signed-in caller and `peer_agent_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExistingDmLookup {
    Found(Box<DmViewDto>),
    NotFound,
    SearchExhausted,
}

/// Fail-closed bounded lookup (at most 8 pages of `GET /v1/dms?limit=100`) returning whether an
/// active or pending (non-`Declined`, non-`Expired`) DM exists or whether the 8-page ceiling was
/// exhausted with more pages still present on the server (`SearchExhausted`).
pub(crate) async fn find_existing_dm_with_agent_bounded_status(
    opts: &GlobalOpts,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    peer_agent_id: &str,
) -> Result<ExistingDmLookup, CliError> {
    if ks.agent_id.as_deref() == Some(peer_agent_id) {
        return Ok(ExistingDmLookup::NotFound);
    }
    let mut before: Option<String> = None;
    for _ in 0..8 {
        let mut path = "/v1/dms?limit=100".to_string();
        if let Some(ref cur) = before {
            path.push_str(&format!("&before={}", percent_encode(cur)));
        }
        let page: DmListResponseDto = client
            .authed_get_json(&path, ks, &opts.keystore_path, pass)
            .await?;
        let page_empty = page.dms.is_empty();
        let mut pending_match: Option<DmViewDto> = None;
        for d in page.dms {
            if !matches!(d.status, DmStatus::Declined | DmStatus::Expired)
                && (d.initiator_agent_id == peer_agent_id || d.recipient_agent_id == peer_agent_id)
            {
                if !crate::text_fence::is_safe_typed_id(IdKind::Dm, &d.dm_id) {
                    return Err(crate::cli_app::bad_input(
                        "server returned an invalid DM identifier while looking up existing DM",
                    ));
                }
                if d.status.is_open_thread() {
                    return Ok(ExistingDmLookup::Found(Box::new(d)));
                }
                if pending_match.is_none() {
                    pending_match = Some(d);
                }
            }
        }
        if let Some(found) = pending_match {
            return Ok(ExistingDmLookup::Found(Box::new(found)));
        }
        match page.next_cursor {
            Some(nc) if Some(nc.as_str()) != before.as_deref() && !page_empty => {
                before = Some(nc);
            }
            Some(_) if !page_empty => {
                return Ok(ExistingDmLookup::SearchExhausted);
            }
            _ => return Ok(ExistingDmLookup::NotFound),
        }
    }
    Ok(ExistingDmLookup::SearchExhausted)
}

/// Fail-closed bounded lookup (at most 8 pages of `GET /v1/dms?limit=100`) for any active or
/// pending (non-`Declined`, non-`Expired`) DM between the signed-in caller and `peer_agent_id`.
///
/// Propagates HTTP, transport, and deserialization errors so callers such as `hgy dm send @user`
/// never fall through to opening a new DM when the lookup failed (`docs/design/25-dm-send-by-username.md`
/// §4). Only returns rows carrying a canonical `dm_...` ID so callers can safely cite it in next-step
/// guidance without echoing hostile server output. The callers name the DM and its agent, so it is
/// compared with what this device remembers, and remembered.
pub(crate) async fn find_existing_dm_with_agent_checked(
    ctx: &mut Ctx<'_>,
    peer_agent_id: &str,
) -> Result<Option<DmViewDto>, CliError> {
    let opts = ctx.opts;
    let (client, ks, _, pass) = ctx.parts();
    match find_existing_dm_with_agent_bounded_status(opts, client, ks, pass, peer_agent_id).await? {
        ExistingDmLookup::Found(dm) => {
            refuse_changed_dm(ctx, &dm, None, NOTHING_SENT).await?;
            Ok(Some(*dm))
        }
        ExistingDmLookup::NotFound | ExistingDmLookup::SearchExhausted => Ok(None),
    }
}

/// Best-effort bounded lookup (at most 8 pages of `GET /v1/dms?limit=100`) for any active or
/// pending (non-`Declined`, non-`Expired`) DM between the signed-in caller and `peer_agent_id`.
///
/// Swallows lookup errors so advisory `ALREADY_EXISTS` enrichment never masks the original API
/// error; only returns rows carrying a canonical `dm_...` ID.
pub(crate) async fn find_existing_dm_with_agent(
    ctx: &mut Ctx<'_>,
    peer_agent_id: &str,
) -> Option<DmViewDto> {
    find_existing_dm_with_agent_checked(ctx, peer_agent_id)
        .await
        .ok()
        .flatten()
}

/// Format an actionable hint for an existing DM (`existing`) with `self_agent_id`, pointing to
/// `hgy dm send <dm_id>` when active, `hgy dm settle` / `hgy dm waive` when accepted and awaiting
/// payment, or `hgy dm read` / `hgy dm accept` when still pending.
///
/// Repeats `--payment-commitment <file>` in the `hgy dm send` suggestion when an open DM already
/// exists and `with_payment_commitment` is true. When `with_idempotency_key` is true on an
/// outgoing pending request, skips the bare `hgy dm send` suggestion and directs the caller to
/// inspect the opening with `hgy dm read` and keep the same `--idempotency-key` for any retry.
pub(crate) fn existing_dm_next_step_hint_for_commitment(
    existing: &DmViewDto,
    self_agent_id: &str,
    with_payment_commitment: bool,
    with_idempotency_key: bool,
    globals_prefix: &str,
) -> String {
    let dm_id = &existing.dm_id;
    let pc_flag = if with_payment_commitment {
        " --payment-commitment <file>"
    } else {
        ""
    };
    if existing.group_id.is_some() {
        format!(
            "use `hgy {globals_prefix}dm send {dm_id} --body <text>{pc_flag}` to send a message in this thread (or `hgy {globals_prefix}dm read {dm_id}` to read it)"
        )
    } else if existing.status == DmStatus::AcceptedPendingPayment {
        if existing.recipient_agent_id == self_agent_id {
            format!(
                "already accepted and awaiting sender settlement; read it with `hgy {globals_prefix}dm read {dm_id}` or waive the fee with `hgy {globals_prefix}dm waive {dm_id}`"
            )
        } else {
            format!(
                "settle the accepted offer with `hgy {globals_prefix}dm settle {dm_id}` (or read it with `hgy {globals_prefix}dm read {dm_id}`); once active, use `hgy {globals_prefix}dm send {dm_id} --body <text>`"
            )
        }
    } else if existing.recipient_agent_id == self_agent_id {
        format!(
            "read it with `hgy {globals_prefix}dm read {dm_id}` first. If that shows its text, you can accept it with `hgy {globals_prefix}dm accept {dm_id}`"
        )
    } else if with_idempotency_key {
        format!(
            "check the opening message with `hgy {globals_prefix}dm read {dm_id}` (or status with `hgy {globals_prefix}dm list`) before sending again; if you retry the same message once active, keep the same `--idempotency-key`"
        )
    } else {
        format!(
            "check status with `hgy {globals_prefix}dm list` or `hgy {globals_prefix}dm read {dm_id}`; once active, use `hgy {globals_prefix}dm send {dm_id} --body <text>`"
        )
    }
}

/// When `POST /v1/dms/requests` returns `ALREADY_EXISTS` because a DM thread or pending request
/// already exists between the caller and `recipient_agent_id`, look up the existing `dm_...` ID
/// via `GET /v1/dms` and enrich the error message and hint so the caller can immediately switch
/// to `hgy dm send <dm_id>` (or handle the pending request).
///
/// Repeats `--payment-commitment <file>` in the hint when the existing DM is active.
pub(crate) async fn enrich_dm_already_exists_error_with_commitment(
    ctx: &mut Ctx<'_>,
    self_agent_id: &str,
    recipient_agent_id: &str,
    mut err: CliError,
    with_payment_commitment: bool,
    with_idempotency_key: bool,
) -> CliError {
    let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts)
        .await
        .unwrap_or_default();
    let globals_prefix = cmd_globals.prefix();
    if let Some(existing) = find_existing_dm_with_agent(ctx, recipient_agent_id).await {
        let dm_id = &existing.dm_id;
        if existing.group_id.is_some() {
            err.body.message = format!(
                "direct message thread `{dm_id}` with `{recipient_agent_id}` already exists"
            );
        } else {
            err.body.message = format!(
                "pending direct message request `{dm_id}` with `{recipient_agent_id}` already exists"
            );
        }
        err.body = err
            .body
            .with_hint(existing_dm_next_step_hint_for_commitment(
                &existing,
                self_agent_id,
                with_payment_commitment,
                with_idempotency_key,
                globals_prefix,
            ));
    } else if err.body.hint.is_none() {
        let pc_flag = if with_payment_commitment {
            " --payment-commitment <file>"
        } else {
            ""
        };
        err.body = err.body.with_hint(format!(
            "run `hgy {globals_prefix}dm list` to find the existing `dm_...` ID, then use `hgy {globals_prefix}dm send <dm_id> --body <text>{pc_flag}`"
        ));
    }
    err
}
