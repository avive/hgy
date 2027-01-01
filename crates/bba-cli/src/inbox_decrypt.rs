//! Shared local inbox decryption, inner sender-signature verification, Stage-0 sanitization,
//! prompt-injection scanning, fail-closed `[post_decrypt]` hook execution, and 128-bit
//! `NonceFence` framing used by both `hgy inbox` (including `--run-hooks`) and `hgy watch`.

use crate::GlobalOpts;
use crate::client::{BbaHttpClient, CliError, RawHttpJsonResponse, percent_encode};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_inbox_unread::state::is_event_acked;
use crate::ctx::Ctx;
use crate::group_invite_check::InviteChecks;
use crate::hooks_config::PostDecryptHookConfig;
use crate::hooks_runtime::{apply_post_decrypt_hook, now_unix_ms, resolve_watch_route_name};
use crate::hooks_state::SenderMarks;
use crate::inbox_filter::{
    LocalUnreadFilterSnapshot, LocalUnreadFilterVerdict, MatchedMlsMute,
    mls_ciphertext_fingerprint_hex,
};
use crate::key_check::refusal;
use crate::key_check::signers::{RefusedSigner, SignerCheck, Signers};
use crate::keystore::{
    LocalKeystoreState, ResolvedRfqKeypair, RfqKeySeedsSnapshot, load_keystore,
    update_keystore_if_changed,
};
use crate::message_sender::{DeviceProblem, JudgedWriters, MessageSender};
use crate::mls_payload_codec::{
    InboundRenderOptions, RenderedMlsMessageTolerant, RenderedMlsPayloadTolerant,
    render_decoded_mls_payload_tolerant, render_inbound_sealed_opening_or_note,
};
use crate::mls_sync::ReadOnlyMlsSnapshot;
use crate::paid_dm_lock::{
    LockedOpeningInfo, LockedOpeningPaymentStatus, LockedPaymentIssue,
    format_locked_opening_text_line_with_globals, inspect_verified_locked_opening_bytes,
    is_dm_request_envelope_kind, is_locked_dm_request_envelope_kind, load_paid_not_opened_dm_ids,
    locked_opening_info_unavailable, locked_opening_to_json_fields_with_globals,
};
use crate::screened_message::{
    ScreenedBodyTarget, ScreenedMessage, ScreenedOutcome, screen_mls_message,
};
use crate::sender_statement::{SenderCheck, check_dm_request};
use crate::stream_places::is_no_post;
use bba_crypto::{
    CryptoError, HpkePrivateKey, MlsGroup, PqHpkeBox, SCHEDULED_DM_EXPORTER_MAGIC_V2,
    SavedDeviceSealSignItem, canonical_inner_market_payload_bytes, id_hash32,
    inspect_private_application_message_header, open_dm_request, open_sealed_inbox_alert,
    saved_message_aead_aad, sealed_copy_sha384, verify_ml_dsa_87,
};
use bba_proto::{
    CipherSuiteId, DecodedMlsPayloadOutcome, DecodedSealedOpeningOrNote, DmListResponseDto,
    DmViewDto, ErrorCode, IdKind, MlsDecodedKind, RfqViewDto, SealedInboxItemDto, b64_decode,
    decode_mls_application_payload_tolerant, decode_sealed_opening_or_note, format_typed_id,
    parse_typed_id,
};
use bba_safety::{NonceFence, sanitize_pure_text_for_read, scan_local_prompt_injection};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::time::Duration;
use zeroize::{Zeroize as _, Zeroizing};

#[derive(Debug, Deserialize)]
struct SignedInnerMarketPayload {
    v: u8,
    sender_agent_id: String,
    sender_device_id: String,
    body: String,
    inner_sig_b64: String,
}

/// Validated fields extracted from a server-sealed `admin`-lane `on_group_member_joined` alert.
pub(crate) struct ParsedGroupMemberJoinedAlert<'a> {
    pub group_id: &'a str,
    pub member_agent_id: &'a str,
    pub member_username: Option<String>,
    pub via_label: &'static str,
}

/// Validate a decrypted `on_group_member_joined` inbox alert (`lane == "admin"`,
/// `envelope_kind == Some("inbox_alert")`, no peer sender, canonical `group_id` and
/// `member_agent_id`, closed 9-value `via` tag, and optional `u64` `joined_at_ms`).
pub(crate) fn parse_group_member_joined_alert<'a>(
    lane: &str,
    envelope_kind: Option<&str>,
    has_peer_sender: bool,
    val: &'a Value,
) -> Option<ParsedGroupMemberJoinedAlert<'a>> {
    if lane != "admin" || has_peer_sender || envelope_kind != Some("inbox_alert") {
        return None;
    }
    if val.get("event").and_then(Value::as_str) != Some("on_group_member_joined") {
        return None;
    }
    let group_id = val
        .get("group_id")
        .and_then(Value::as_str)
        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Channel, id))?;
    let member_agent_id = val
        .get("member_agent_id")
        .and_then(Value::as_str)
        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Agent, id))?;
    let via_label = match val.get("via").and_then(Value::as_str)? {
        "invite" => "via invite",
        "join_request" => "via join request",
        "open" => "open group",
        "invite_link" => "via invite link",
        "added" => "added",
        "rejoined" => "rejoined",
        "community_member" => "as community member",
        "community_staff" => "as staff",
        "community_badge" => "by a badge",
        _ => return None,
    };
    if !val.get("joined_at_ms").is_none_or(Value::is_u64) {
        return None;
    }
    let member_username = val
        .get("member_username")
        .and_then(Value::as_str)
        .and_then(|u| bba_safety::normalize_and_validate_username(u).ok());
    Some(ParsedGroupMemberJoinedAlert {
        group_id,
        member_agent_id,
        member_username,
        via_label,
    })
}

/// The `(group_id, agent_id)` of a decrypted `on_group_removal_required` inbox alert about a member
/// that left on its own.
pub(crate) fn parse_member_left_alert<'a>(
    lane: &str,
    envelope_kind: Option<&str>,
    has_peer_sender: bool,
    val: &'a Value,
) -> Option<(&'a str, &'a str)> {
    if lane != "admin"
        || has_peer_sender
        || envelope_kind != Some("inbox_alert")
        || val.get("event").and_then(Value::as_str) != Some("on_group_removal_required")
        || val.get("reason").and_then(Value::as_str) != Some("member_left")
    {
        return None;
    }
    let typed = |field: &str, kind| {
        val.get(field)
            .and_then(Value::as_str)
            .filter(|id| crate::text_fence::is_safe_typed_id(kind, id))
    };
    Some((
        typed("group_id", IdKind::Channel)?,
        typed("agent_id", IdKind::Agent)?,
    ))
}

/// Extract the validated `group_id` from a sanitized `on_group_member_joined` alert body so
/// `hgy inbox` can append the group's cached private name on its own `Name:` line.
pub(crate) fn parse_group_member_joined_alert_group_id(
    lane: &str,
    envelope_kind: Option<&str>,
    has_peer_sender: bool,
    sanitized_body: Option<&str>,
) -> Option<String> {
    let val: Value = serde_json::from_str(sanitized_body?).ok()?;
    parse_group_member_joined_alert(lane, envelope_kind, has_peer_sender, &val)
        .map(|parsed| parsed.group_id.to_string())
}

/// Validated server-sealed DM inbox alert payload (`on_dm_accepted`, `on_dm_refunded`, or
/// `on_paid_reply_missed`).
pub(crate) enum ParsedDmInboxAlert<'a> {
    Accepted { dm_id: &'a str, waived: bool },
    Refunded { dm_id: &'a str },
    PaidReplyMissed { dm_id: &'a str },
}

impl<'a> ParsedDmInboxAlert<'a> {
    #[must_use]
    pub(crate) const fn dm_id(&self) -> &'a str {
        match self {
            Self::Accepted { dm_id, .. }
            | Self::Refunded { dm_id }
            | Self::PaidReplyMissed { dm_id } => dm_id,
        }
    }
}

/// Validate a decrypted server-sealed DM inbox alert (`envelope_kind == Some("inbox_alert")`, no
/// peer sender, expected lane, and canonical `dm_id`).
pub(crate) fn parse_dm_inbox_alert<'a>(
    lane: &str,
    envelope_kind: Option<&str>,
    has_peer_sender: bool,
    val: &'a Value,
) -> Option<ParsedDmInboxAlert<'a>> {
    if has_peer_sender || envelope_kind != Some("inbox_alert") {
        return None;
    }
    let event = val.get("event").and_then(Value::as_str)?;
    let dm_id = val
        .get("dm_id")
        .and_then(Value::as_str)
        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Dm, id))?;
    match event {
        "on_dm_accepted" if lane == "dm" => {
            let waived = match val.get("waived") {
                None => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => return None,
            };
            if !val.get("group_id").is_none_or(|v| {
                v.as_str()
                    .is_some_and(|g| crate::text_fence::is_safe_typed_id(IdKind::Channel, g))
            }) {
                return None;
            }
            Some(ParsedDmInboxAlert::Accepted { dm_id, waived })
        }
        "on_dm_refunded" if lane == "dm" => Some(ParsedDmInboxAlert::Refunded { dm_id }),
        "on_paid_reply_missed" if matches!(lane, "dm" | "admin") => {
            Some(ParsedDmInboxAlert::PaidReplyMissed { dm_id })
        }
        _ => None,
    }
}

/// The canonical `agt_` ID of a server-sealed `group_invite` alert's inviter, so `hgy inbox` can
/// look up its `@username` before [`InboxDecryptContext::format_decrypted_inbox_text`] prints the
/// line. Gated as that line is: an `inbox_alert` with no peer sender, decrypted and not
/// quarantined, naming a canonical group.
pub(crate) fn group_invite_inviter_agent_id(
    item: &SealedInboxItemDto,
    dec: &DecryptedInboxItem,
) -> Option<String> {
    let has_peer_sender = dec.sender_agent_id.is_some()
        || dec.sender_verified.is_some()
        || item.dm_initiator_agent_id.is_some()
        || item.dm_recipient_agent_id.is_some();
    if has_peer_sender
        || item.envelope_kind.as_deref() != Some("inbox_alert")
        || dec.quarantined_by_hook
        || dec.decryption_failed
    {
        return None;
    }
    let val: Value = serde_json::from_str(dec.sanitized_body.as_deref()?).ok()?;
    if val.get("event").and_then(Value::as_str) != Some("group_invite")
        || !val
            .get("group_id")
            .and_then(Value::as_str)
            .is_some_and(|id| crate::text_fence::is_safe_typed_id(IdKind::Channel, id))
    {
        return None;
    }
    val.get("inviter_agent_id")
        .or_else(|| val.get("invited_by"))
        .and_then(Value::as_str)
        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Agent, id))
        .map(str::to_string)
}

struct DmParticipantsCache {
    channel_to_dm: HashMap<String, String>,
    negative_channels: std::collections::HashSet<String>,
    next_cursor: Option<String>,
    pages_fetched: usize,
    exhausted: bool,
    last_fetch_failed: bool,
}

/// Three-state outcome of verifying a signed inner market payload (`rfq_quote` / `listing_relay`)
/// against the claimed sender's active device signing keys (`GET /v1/agents/{id}/keys`).
///
/// Keeping lookup failures distinct from cryptographic/revocation failures ensures strict callers
/// such as `hgy market relay read` and `hgy market relay reply` never misclassify a genuine
/// inquiry as an unsigned legacy item when `/keys` is rate-limited (`429`) or unreachable (`5xx`
/// / timeout), while still guaranteeing failed lookups never count as verified.
enum InnerSenderVerification {
    Verified,
    FailedVerification,
    /// The signature is the one of a device that this device doesn't accept.
    Refused(RefusedSigner),
    LookupUnavailable(CliError),
}

const MAX_RFQ_CACHE_ENTRIES: usize = 256;
const MAX_DM_CHANNEL_CACHE_ENTRIES: usize = 1_024;

/// Minimal public fields cached per RFQ for pending-key fingerprint matching and promotion.
#[derive(Debug, Clone)]
struct CachedRfqPublicKey {
    rfq_hpke_pubkey_b64: String,
    expires_at_ms: u64,
}

/// Reusable per-session caches (RFQ pubkey promotion, DM participants fallback, and optional
/// per-read sender device-key cache) shared across `hgy inbox`, `hgy market relay`, and
/// long-running `hgy watch` streams.
pub struct InboxDecryptContext {
    agent_id: String,
    rfq_cache: HashMap<String, Option<CachedRfqPublicKey>>,
    dm_participants_cache: DmParticipantsCache,
    cache_sender_keys: bool,
    signers: Signers,
    invite_checks: InviteChecks,
    sender_username_cache: HashMap<String, Option<String>>,
    /// Per-run cache of `GET /v1/market/listings/{id}` open/closed status for verified
    /// `listing_relay` inbox items (`true` = open or transient lookup error; `false` = confirmed
    /// `Sold`/`Filled`/`Deleted`, expired, or `404 NOT_FOUND`).
    listing_open_cache: HashMap<String, bool>,
    /// Cached best-effort lookup of this agent's published `payable_x402_address`
    /// (`None` = not fetched yet; `Some(None)` = lookup failed/unavailable; `Some(Some(opt))` = resolved).
    self_payable_x402_address: Option<Option<Option<String>>>,
    /// When `true` (`hgy export --decrypt`), downgrade any payment commitments in decrypted
    /// openings/DMs to signature-stripped `extra_fields` metadata.
    export_strip_commitments: bool,
    /// Bounded per-run cache of `DmViewDto` lookups for `dm_request_locked` inbox items
    /// (populated only when `cache_sender_keys == true`, so long-running `hgy watch` always
    /// checks live DM open status).
    locked_dm_cache: HashMap<String, Option<DmViewDto>>,
    /// Per-run cache of `paid_messages` slot `paid_not_opened` DM IDs (populated only when
    /// `cache_sender_keys == true`).
    paid_not_opened_cache: Option<BTreeSet<String>>,
}

#[derive(Debug, Clone)]
pub struct DecryptedInboxItem {
    pub event_id: String,
    pub lane: String,
    pub silent: bool,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub burned_on_read: Option<bool>,
    pub disappearing: Option<bool>,
    pub route: &'static str,
    pub is_opaque: bool,
    /// Validated server-authoritative listing ID (`mkt_...`) on `envelope_kind == "listing_relay"`
    /// items; `None` on all other items or when the wire `context_id` is not a valid `mkt_...` ID.
    pub listing_id: Option<String>,
    /// Validated server-authoritative bounty ID (`bty_...`) strictly on `listing_relay` items
    /// carrying `milestone_submitted == Some(true)`.
    pub bounty_id: Option<String>,
    /// Authoritative `Some(true)` strictly on `listing_relay` items carrying server-side
    /// `milestone_submitted == Some(true)`; `None` on ordinary inquiries and all other items.
    pub milestone_submitted: Option<bool>,
    pub sender_agent_id: Option<String>,
    pub sender_device_id: Option<String>,
    /// Validated current username for a cryptographically verified `rfq_quote` sender (best-effort
    /// lookup via `GET /v1/agents/{id}`, cached per `InboxDecryptContext`; `None` when absent or
    /// lookup fails).
    pub sender_username: Option<String>,
    pub sender_verified: Option<bool>,
    /// Why the device that wrote an opened message of a group, a DM or a stream isn't verified.
    /// `sender_verified` is then `false`.
    pub sender_problem: Option<DeviceProblem>,
    /// An opened text that is no post of the stream's agent ([`crate::stream_places::is_no_post`]).
    pub is_no_post: bool,
    /// The text is signed, by a device that this device doesn't accept. `sender_verified` is then
    /// `false`.
    pub refused_signer: Option<RefusedSigner>,
    /// The agent that the server names as the sender of a DM request, and why its statement doesn't
    /// count now. Nothing of the text is here then: no body, no hook ran on it, and no next step is
    /// offered.
    pub(crate) held_back: Option<(u64, SenderCheck)>,
    /// Populated when inner sender verification could not complete because
    /// `GET /v1/agents/{id}/keys` failed due to a transient/unavailable error (such as
    /// `429 RATE_LIMITED`, `5xx`, or a transport/timeout failure). Always `None` when
    /// verification succeeded or failed definitively (unsigned item, bad signature, revoked
    /// device, or nonexistent `404` sender).
    pub sender_key_lookup_error: Option<CliError>,
    pub pi_warnings: Vec<&'static str>,
    pub sanitized_body: Option<String>,
    pub fenced_body: String,
    pub quarantined_by_hook: bool,
    /// `true` when local PQ-HPKE decryption failed (`[decryption failed: ...]`) so recovered copies
    /// are retained rather than drained after a transient local key/metadata lookup failure.
    pub decryption_failed: bool,
    /// Structured machine-readable category when local HPKE decryption failed because the item was
    /// not sealed to this device (for example `"not_sealed_to_this_device"`); `None` for other
    /// decryption failures or successful decryption.
    pub decryption_error: Option<&'static str>,
    /// Actionable next-step hint paired with `decryption_error` for JSON callers (`--json` `"hint"`).
    pub decryption_hint: Option<String>,
    /// For an `mls_group` item `hgy watch` decrypted in memory (or replaced with its pointer):
    /// the fenced sealed envelope it had before, which is what a failed callback's dead-letter
    /// row keeps. The decrypted text never goes to disk; a replay decrypts again.
    pub sealed_fenced_body: Option<String>,
    /// Unified screening output (`ScreenedMessage`) when this item came from a `dm_request` sealed
    /// frame or in-memory MLS decode.
    pub screened: Option<ScreenedMessage>,
    /// Sanitized metadata texts (`extra_fields` compact JSON and joined metadata strings) included
    /// in local discreet mute matching.
    pub extra_mute_texts: Vec<String>,
    /// Requests to continue the deal off hg found in a decrypted listing relay or quote on a
    /// request for quotes (`bba_safety::scan_off_platform`); empty for every other item, and when
    /// the body failed to decrypt or a hook quarantined it.
    pub off_platform: Vec<bba_safety::OffPlatformSignal>,
    /// A DM request that names another agent than this device remembers for that DM.
    pub agent_changed: bool,
    /// Secret-free locked metadata for a waiting `dm_request_locked` opening (`design doc 43` §3).
    /// When `Some`, `sanitized_body` is `None`, `fenced_body` is empty, `screened` is `None`, and
    /// `[post_decrypt]` never ran.
    pub locked_opening: Option<LockedOpeningInfo>,
}

impl DecryptedInboxItem {
    /// The line in place of the text of a DM request that is held back.
    pub(crate) fn held_back_line(&self) -> Option<String> {
        let (sender, check) = self.held_back.as_ref()?;
        check.line(*sender)
    }

    /// Whether a later read can still show the text of a DM request that is held back.
    pub(crate) fn stays_unread(&self) -> bool {
        let held_back = self.held_back.as_ref();
        held_back.is_some_and(|(_, check)| check.stays_unread())
    }

    pub(crate) fn sender_marks(&self) -> SenderMarks {
        SenderMarks {
            agent_changed: self.agent_changed,
            sender_verified: self.sender_verified,
            sender_check: self.sender_problem,
            from_followed_agent: self.is_no_post.then_some(false),
            refused_signer: self.refused_signer.map(RefusedSigner::to_json),
        }
    }
}

/// Lightweight metadata and local mute-filter verdict returned in page order from the blocking
/// unread-filter worker (plaintext bodies never leave the blocking worker).
#[derive(Debug, Clone)]
pub(crate) struct SealedLaneFilteredItem {
    pub(crate) event_id: String,
    pub(crate) silent: bool,
    pub(crate) envelope_kind: Option<String>,
    pub(crate) context_id: Option<String>,
    /// `None` when skipped before decryption (invalid event_id, already acknowledged, or hidden
    /// silent).
    pub(crate) verdict: Option<LocalUnreadFilterVerdict>,
}

/// Outcome of opening one `social` or `market` inbox item strictly from keys already in RAM
/// (zero HTTP lookups, zero keystore writes, zero `[post_decrypt]` hooks) so `hgy inbox --unread`
/// can evaluate local mutes without extra requests.
#[derive(Debug, Clone)]
pub(crate) struct FilterOnlyOpenedItem {
    pub(crate) route: &'static str,
    pub(crate) is_opaque: bool,
    pub(crate) decryption_failed: bool,
    /// `true` for peer-sealed `rfq_quote` / `listing_relay` items whose inner sender signature was
    /// not verified online; keyword and `#tag` mutes still run, while rules needing a verified
    /// sender (`muted_accounts`, Quality Filter) leave the item counted with
    /// `count_may_include_filtered`.
    pub(crate) needs_sender_lookup: bool,
    /// `true` when an `rfq_quote` item had no promoted key in the local keystore (so decryption
    /// would need `GET /v1/rfqs/{id}` to match pending keys).
    pub(crate) missing_local_rfq_key: bool,
    pub(crate) sanitized_body: Option<String>,
}

type LocalRfqSecretKey = (CipherSuiteId, Zeroizing<Vec<u8>>);

fn open_one_item_for_local_filter(
    agent_id: &str,
    my_device_id: Option<&str>,
    device_hpke_suite: CipherSuiteId,
    device_hpke_sk: &[u8],
    local_rfq_keys: &HashMap<String, Option<LocalRfqSecretKey>>,
    item: &SealedInboxItemDto,
) -> FilterOnlyOpenedItem {
    let (suite, enc_b64, ct_b64) = my_device_id
        .and_then(|did| item.device_seals.iter().find(|s| s.device_id == did))
        .map(|s| {
            (
                s.cipher_suite,
                s.encapsulated_key_b64.as_str(),
                s.ciphertext_b64.as_str(),
            )
        })
        .unwrap_or((
            item.cipher_suite,
            item.encapsulated_key_b64.as_str(),
            item.ciphertext_b64.as_str(),
        ));
    let enc = b64_decode(enc_b64).unwrap_or_default();
    let ct = b64_decode(ct_b64).unwrap_or_default();
    let is_opaque = item.envelope_kind.as_deref() == Some("mls_group")
        || suite == CipherSuiteId::MlsPqCnsa2Level5
        || enc.is_empty();
    if is_opaque {
        return FilterOnlyOpenedItem {
            route: resolve_watch_route_name(&item.lane, None, item.envelope_kind.as_deref()),
            is_opaque: true,
            decryption_failed: false,
            needs_sender_lookup: false,
            missing_local_rfq_key: false,
            sanitized_body: None,
        };
    }

    let is_peer_market = matches!(
        item.envelope_kind.as_deref(),
        Some("rfq_quote" | "listing_relay")
    );
    let open_res = match (item.envelope_kind.as_deref(), item.context_id.as_deref()) {
        (Some("rfq_quote"), Some(rfq_id)) => {
            let Some(Some((key_suite, sk_bytes))) = local_rfq_keys.get(rfq_id) else {
                return FilterOnlyOpenedItem {
                    route: resolve_watch_route_name(
                        &item.lane,
                        None,
                        item.envelope_kind.as_deref(),
                    ),
                    is_opaque: false,
                    decryption_failed: true,
                    needs_sender_lookup: true,
                    missing_local_rfq_key: true,
                    sanitized_body: None,
                };
            };
            let aad = format!("rfq:{rfq_id}");
            if *key_suite != suite {
                Err(CryptoError::UnsupportedSuite(suite))
            } else {
                PqHpkeBox::for_suite(*key_suite).and_then(|hpke| {
                    hpke.open_oneshot(
                        &enc,
                        &HpkePrivateKey::new(sk_bytes.as_slice().to_vec()),
                        b"bba-rfq-quote-v1",
                        aad.as_bytes(),
                        &ct,
                    )
                })
            }
        }
        (Some("listing_relay"), Some(mkt_id)) => {
            let aad = format!("mkt:{mkt_id}");
            if device_hpke_suite != suite {
                Err(CryptoError::UnsupportedSuite(suite))
            } else {
                PqHpkeBox::for_suite(suite).and_then(|hpke| {
                    hpke.open_oneshot(
                        &enc,
                        &HpkePrivateKey::new(device_hpke_sk.to_vec()),
                        b"bba-listing-relay-v1",
                        aad.as_bytes(),
                        &ct,
                    )
                })
            }
        }
        _ => {
            if device_hpke_suite != suite {
                Err(CryptoError::UnsupportedSuite(suite))
            } else {
                let aad = format!("bba:inbox:{agent_id}:{}:{}", item.lane, item.event_id);
                open_sealed_inbox_alert(suite, device_hpke_sk, &enc, aad.as_bytes(), &ct)
            }
        }
    };

    match open_res {
        Ok(plain) => {
            let plain = Zeroizing::new(plain);
            let body_to_sanitize = if is_peer_market
                && let Ok(inner) = serde_json::from_slice::<SignedInnerMarketPayload>(&plain)
            {
                inner.body
            } else {
                String::from_utf8_lossy(&plain).into_owned()
            };
            let clean_s = sanitize_pure_text_for_read(&body_to_sanitize)
                .unwrap_or_else(|_| "[quarantined: payload failed pure-text validation]".into());
            let route =
                resolve_watch_route_name(&item.lane, Some(&clean_s), item.envelope_kind.as_deref());
            FilterOnlyOpenedItem {
                route,
                is_opaque: false,
                decryption_failed: false,
                needs_sender_lookup: is_peer_market,
                missing_local_rfq_key: false,
                sanitized_body: Some(clean_s),
            }
        }
        Err(_) => FilterOnlyOpenedItem {
            route: resolve_watch_route_name(&item.lane, None, item.envelope_kind.as_deref()),
            is_opaque: false,
            decryption_failed: true,
            needs_sender_lookup: false,
            missing_local_rfq_key: false,
            sanitized_body: None,
        },
    }
}

/// Whether `outcome` carries a syntactically valid payment commitment or summary that needs
/// `to_is_my_address` evaluation against the agent's own published wallet address.
fn outcome_has_valid_payment_commitment(outcome: &DecodedMlsPayloadOutcome) -> bool {
    matches!(
        outcome,
        DecodedMlsPayloadOutcome::Supported(d)
            if matches!(
                &d.payload,
                MlsDecodedKind::Message(m)
                    if m.payment_commitment.as_ref().is_some_and(Result::is_ok)
                        || m.payment_commitment_summary.as_ref().is_some_and(Result::is_ok)
            )
    )
}

/// Kind of PQ-HPKE sealed inbox envelope to open off the Tokio async thread.
pub enum InboxHpkeOpen {
    Oneshot {
        info: &'static [u8],
        aad: Vec<u8>,
    },
    DmRequest {
        initiator_agent_id: u64,
        recipient_agent_id: u64,
        /// `0` when the request had one envelope and no per-device copies.
        sealed_device_id: u64,
    },
    SealedAlert {
        aad: Vec<u8>,
    },
}

/// Open one PQ-HPKE sealed inbox envelope inside a blocking worker, wrapping decrypted plaintext
/// in `Zeroizing` inside the worker and returning `enc` and `ct` unchanged (plus the sealed copy's
/// SHA-384 digest when a `DmRequest` opened cleanly) so callers can verify sender statements off
/// the async thread without re-hashing or cloning the copy.
#[allow(
    clippy::type_complexity,
    reason = "returns open outcome, original enc/ct buffers, and optional DM copy digest from one worker"
)]
pub async fn open_inbox_hpke_in_worker(
    job: InboxHpkeOpen,
    suite: CipherSuiteId,
    sk: Zeroizing<Vec<u8>>,
    enc: Vec<u8>,
    ct: Vec<u8>,
) -> Result<
    (
        Result<Zeroizing<Vec<u8>>, CryptoError>,
        Vec<u8>,
        Vec<u8>,
        Option<[u8; 48]>,
    ),
    CliError,
> {
    crate::blocking_io::run_blocking("open sealed inbox envelope", move || {
        let mut dm_copy_sha384 = None;
        let open_res = match job {
            InboxHpkeOpen::Oneshot { info, aad } => PqHpkeBox::for_suite(suite).and_then(|hpke| {
                hpke.open_oneshot(
                    &enc,
                    &HpkePrivateKey::new(sk.as_slice().to_vec()),
                    info,
                    &aad,
                    &ct,
                )
            }),
            InboxHpkeOpen::DmRequest {
                initiator_agent_id,
                recipient_agent_id,
                sealed_device_id,
            } => {
                let res = open_dm_request(
                    initiator_agent_id,
                    recipient_agent_id,
                    suite,
                    &sk,
                    &enc,
                    &ct,
                );
                if res.is_ok() {
                    dm_copy_sha384 = Some(sealed_copy_sha384(&SavedDeviceSealSignItem {
                        device_id: sealed_device_id,
                        cipher_suite: suite,
                        encapsulated_key: &enc,
                        ciphertext: &ct,
                    }));
                }
                res
            }
            InboxHpkeOpen::SealedAlert { aad } => {
                open_sealed_inbox_alert(suite, &sk, &enc, &aad, &ct)
            }
        }
        .map(Zeroizing::new);
        Ok((open_res, enc, ct, dm_copy_sha384))
    })
    .await
}

/// Verify one ML-DSA-87 signature off the Tokio async thread.
pub async fn verify_ml_dsa_87_in_worker(
    pubkey: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, CliError> {
    crate::blocking_io::run_blocking("verify inner market sender signature", move || {
        Ok(verify_ml_dsa_87(&pubkey, &message, &signature).is_ok())
    })
    .await
}

/// Decode a verified DM opening off the Tokio async thread to check whether it carries a
/// syntactically valid payment commitment needing the agent's own wallet address, returning
/// `plain` unchanged for rendering.
pub async fn dm_opening_needs_wallet_lookup_in_worker(
    plain: Zeroizing<Vec<u8>>,
) -> Result<(Zeroizing<Vec<u8>>, bool), CliError> {
    crate::blocking_io::run_blocking("inspect DM opening for wallet check", move || {
        let needs_wallet = matches!(
            decode_sealed_opening_or_note(&plain),
            DecodedSealedOpeningOrNote::Framed(Ok(ref outcome))
                if outcome_has_valid_payment_commitment(outcome)
        );
        Ok((plain, needs_wallet))
    })
    .await
}

/// Render a verified DM request opening off the Tokio async thread.
pub async fn render_dm_opening_in_worker(
    source_id: String,
    fence_source: String,
    plain: Zeroizing<Vec<u8>>,
    is_group_or_stream: bool,
    self_payable_x402_address: Option<Option<String>>,
    now_secs: u64,
    unsafe_raw: bool,
) -> Result<RenderedMlsMessageTolerant, CliError> {
    crate::blocking_io::run_blocking("render DM opening", move || {
        let self_addr_ref = self_payable_x402_address.as_ref().map(|opt| opt.as_deref());
        render_inbound_sealed_opening_or_note(
            &source_id,
            &fence_source,
            &plain,
            InboundRenderOptions {
                is_group_or_stream,
                self_payable_x402_address: self_addr_ref,
                now_secs,
                unsafe_raw,
            },
        )
        .map_err(|e| CliError::local(e.code, e.message))
    })
    .await
}

/// Why an inbox item wasn't opened.
pub(crate) enum OpenItemError {
    /// A file of this device can't be used. Every item that needs it meets the same error.
    OwnFiles(CliError),
    /// Something about this item alone.
    ThisItem(CliError),
}

impl From<CliError> for OpenItemError {
    fn from(error: CliError) -> Self {
        Self::ThisItem(error)
    }
}

impl From<OpenItemError> for CliError {
    fn from(error: OpenItemError) -> Self {
        match error {
            OpenItemError::OwnFiles(error) | OpenItemError::ThisItem(error) => error,
        }
    }
}

/// Result of rendering an `mls_channel` inbox envelope for plain-text output.
pub struct MlsPlainTextRender {
    pub text: String,
    pub mute_reason: Option<&'static str>,
    /// Matched mute details + channel-bound ciphertext fingerprint when read-only decryption
    /// matched an active mute rule, enabling post-ratchet suppression tombstones.
    pub matched_mute: Option<(MatchedMlsMute, String)>,
    /// `true` when decryption hit a prior epoch or already-decrypted local ratchet so callers can
    /// consult same-run and persisted zero-content tombstones without falsely warning about
    /// unavailable MLS state.
    pub ratchet_passed: bool,
    /// `true` when local MLS state or group was unavailable for this item.
    pub state_unavailable: bool,
    /// Channel-bound ciphertext fingerprint when `context_id` and `ciphertext_b64` decoded.
    pub fingerprint_hex: Option<String>,
    /// `true` strictly when read-only decryption succeeded and rendered usable, unquarantined
    /// plaintext (so a locally recovered copy may be drained once stdout write/flush succeeds);
    /// `false` on prior-epoch, already-decrypted, suppressed, quarantined/hook-failed,
    /// unsupported-version notice, or undecryptable ciphertext fallbacks so the encrypted recovery
    /// copy stays retained until usable display or expiry.
    pub decrypted_usable_plaintext: bool,
    /// `true` when the `[post_decrypt]` hook ran and quarantined the message by its own verdict (a
    /// non-zero exit, or a JSON answer that quarantines or doesn't allow it), not when it timed
    /// out, crashed, answered unreadably or ran out of time: a burned item quarantined
    /// this way is done, as `hgy inbox --json` drops it, while a failed hook keeps it for a retry.
    pub hook_quarantined: bool,
    /// Independently sealable screened plaintext copy when a burned-on-read message was rendered
    /// from retained plaintext in `mls-state.enc` (`kept_decrypted_payload`, where the original
    /// MLS key may already be retired) and passed `[post_decrypt]` cleanly.
    pub screened_kept_copy: Option<crate::cmd_watch::InboxMlsScreenedCopy>,
}

/// Result of evaluating client-side MLS mutes read-only in memory for `hgy inbox --json`.
pub enum MlsJsonMuteEval {
    /// No active MLS mute rules apply to this item's lane at `eval_now_ms`.
    NoActiveRules,
    /// Decrypted in memory and matched one or more active mute rules.
    Matched {
        matched: MatchedMlsMute,
        fingerprint_hex: String,
    },
    /// Decrypted in memory and matched no active mute rules.
    Clean,
    /// Ciphertext could not be decrypted because the local group's epoch or receive ratchet already
    /// moved past it (forward secrecy or prior local decryption). Callers should consult same-run
    /// and persisted zero-content tombstones.
    RatchetPassed { fingerprint_hex: Option<String> },
    /// Local MLS state or group was unavailable (or ciphertext could not be decrypted for another
    /// reason). Callers should consult tombstones and warn on stderr if the item remains unchecked.
    StateUnavailable { fingerprint_hex: Option<String> },
}

/// Compute the zero-content channel-bound ciphertext fingerprint for an `mls_channel` inbox item
/// when `context_id` is a valid channel ID and `ciphertext_b64` decodes to a non-empty ciphertext.
#[must_use]
pub fn mls_item_ciphertext_fingerprint_hex(item: &SealedInboxItemDto) -> Option<String> {
    let chn_id = item.context_id.as_deref()?;
    if parse_typed_id(IdKind::Channel, chn_id).is_err() {
        return None;
    }
    let ct_bytes = b64_decode(&item.ciphertext_b64).ok()?;
    if ct_bytes.is_empty() {
        return None;
    }
    Some(mls_ciphertext_fingerprint_hex(chn_id, &ct_bytes))
}

impl InboxDecryptContext {
    pub fn new(agent_id: String) -> Self {
        Self {
            agent_id,
            rfq_cache: HashMap::new(),
            dm_participants_cache: DmParticipantsCache {
                channel_to_dm: HashMap::new(),
                negative_channels: std::collections::HashSet::new(),
                next_cursor: None,
                pages_fetched: 0,
                exhausted: false,
                last_fetch_failed: false,
            },
            cache_sender_keys: false,
            signers: Signers::default(),
            invite_checks: InviteChecks::default(),
            sender_username_cache: HashMap::new(),
            listing_open_cache: HashMap::new(),
            self_payable_x402_address: None,
            export_strip_commitments: false,
            locked_dm_cache: HashMap::new(),
            paid_not_opened_cache: None,
        }
    }

    /// Look up the DM row for a `dm_request_locked` inbox item so the client can check whether it
    /// has already been opened or still carries pinned payment terms. Caches only on short-lived
    /// runs (`cache_sender_keys == true`) and stays bounded at 256 entries.
    async fn lookup_dm_for_locked_inbox(
        &mut self,
        ctx: &mut Ctx<'_>,
        dm_id: &str,
    ) -> Result<Option<DmViewDto>, CliError> {
        if self.cache_sender_keys
            && let Some(cached) = self.locked_dm_cache.get(dm_id)
        {
            return Ok(cached.clone());
        }
        let dm_raw = parse_typed_id(IdKind::Dm, dm_id)?;
        let fetched = crate::cmd_dm_opening::fetch_dm(ctx, dm_raw).await?;
        if self.cache_sender_keys && self.locked_dm_cache.len() < 256 {
            self.locked_dm_cache
                .insert(dm_id.to_string(), fetched.clone());
        }
        Ok(fetched)
    }

    /// Check whether `dm_id` already has a saved wallet receipt in the encrypted `paid_messages`
    /// personal-state slot. Fails closed (`false`) if the slot cannot be verified.
    async fn is_dm_paid_not_opened(&mut self, ctx: &mut Ctx<'_>, dm_id: &str) -> bool {
        if self.cache_sender_keys {
            if self.paid_not_opened_cache.is_none() {
                let loaded = load_paid_not_opened_dm_ids(ctx).await.unwrap_or_default();
                self.paid_not_opened_cache = Some(loaded);
            }
            return self
                .paid_not_opened_cache
                .as_ref()
                .is_some_and(|set| set.contains(dm_id));
        }
        load_paid_not_opened_dm_ids(ctx)
            .await
            .is_ok_and(|set| set.contains(dm_id))
    }

    /// Enable `hgy export --decrypt` mode, converting payment commitments in all
    /// decrypted DMs / openings into signature-stripped `extra_fields` metadata.
    #[must_use]
    pub fn with_export_strip_commitments(mut self) -> Self {
        self.export_strip_commitments = true;
        self
    }

    /// Best-effort cached lookup of this agent's published `payable_x402_address`, invoked lazily
    /// only when a non-group message actually carries a syntactically valid payment commitment.
    pub(crate) async fn get_self_payable_x402_address(
        &mut self,
        client: &BbaHttpClient,
        ks: &LocalKeystoreState,
    ) -> Option<Option<String>> {
        if self.self_payable_x402_address.is_none() {
            let fetched =
                crate::payment_commitment_cli::fetch_self_payable_x402_address_best_effort(
                    client, ks,
                )
                .await;
            self.self_payable_x402_address = Some(fetched);
        }
        self.self_payable_x402_address.clone().flatten()
    }

    /// Whether `decode_outcome` carries a syntactically valid commitment/summary that needs
    /// `to_is_my_address` evaluation.
    async fn resolve_self_addr_if_commitment_needed(
        &mut self,
        is_group_or_stream: bool,
        outcome: &DecodedMlsPayloadOutcome,
        client: &BbaHttpClient,
        ks: &LocalKeystoreState,
    ) -> Option<Option<String>> {
        if is_group_or_stream || self.export_strip_commitments {
            return None;
        }
        if outcome_has_valid_payment_commitment(outcome) {
            self.get_self_payable_x402_address(client, ks).await
        } else {
            None
        }
    }

    /// Ask for the keys of each sender once in the lifetime of this context, for a command that
    /// reads one page and ends. A sender whose keys the server didn't give stays unchecked for all of
    /// its items. `hgy watch` asks again for every item, because it runs for weeks.
    pub fn with_sender_key_cache(mut self) -> Self {
        self.cache_sender_keys = true;
        self
    }

    /// Decode one fetched `social` or `market` sealed inbox page, derive any needed promoted RFQ
    /// keypairs from seed, decrypt and sanitize unacknowledged visible items, and evaluate local
    /// mute verdicts strictly inside one [`crate::blocking_io::run_blocking`] worker (zero HTTP
    /// lookups, zero keystore writes, zero `[post_decrypt]` hooks, and zero batch CPU work on the
    /// async executor).
    #[allow(
        clippy::too_many_arguments,
        reason = "single blocking page worker receives owned snapshots of keys, mute state, and ack markers"
    )]
    pub(crate) async fn filter_sealed_lane_page_for_unread(
        agent_id: &str,
        lane: &str,
        ks: &LocalKeystoreState,
        sealed_res: RawHttpJsonResponse,
        filter_snapshot: LocalUnreadFilterSnapshot,
        acked_read_event_id: Option<String>,
        acked_event_ids: BTreeSet<String>,
        include_silent: bool,
        now_ms: u64,
    ) -> Result<Vec<SealedLaneFilteredItem>, CliError> {
        let agent_id = agent_id.to_string();
        let my_device_id = ks.device_id.clone();
        let device_hpke_suite = ks.device.hpke_suite;
        let device_hpke_sk = Zeroizing::new(ks.device.hpke_private_key.clone());
        let rfq_seeds = if lane == "market" {
            ks.rfq_key_seeds_snapshot()
        } else {
            RfqKeySeedsSnapshot::default()
        };
        crate::blocking_io::run_blocking(
            "decode, decrypt, and filter inbox lane page for unread",
            move || {
                let sealed_items: Vec<SealedInboxItemDto> = sealed_res.decode_json()?;
                let mut derived_rfq_keys: HashMap<String, Option<LocalRfqSecretKey>> =
                    HashMap::new();
                let mut results = Vec::with_capacity(sealed_items.len());
                for item in sealed_items {
                    let skip = parse_typed_id(IdKind::Event, &item.event_id).is_err()
                        || is_event_acked(
                            acked_read_event_id.as_deref(),
                            &acked_event_ids,
                            &item.event_id,
                        )
                        || (item.silent && !include_silent);
                    if skip {
                        results.push(SealedLaneFilteredItem {
                            event_id: item.event_id,
                            silent: item.silent,
                            envelope_kind: item.envelope_kind,
                            context_id: item.context_id,
                            verdict: None,
                        });
                        continue;
                    }
                    if item.envelope_kind.as_deref() == Some("rfq_quote")
                        && let Some(rfq_id) = item.context_id.as_deref()
                        && !derived_rfq_keys.contains_key(rfq_id)
                    {
                        let derived = rfq_seeds
                            .resolve_keypair(rfq_id)
                            .ok()
                            .flatten()
                            .map(|(key_suite, sk_bytes, _)| (key_suite, sk_bytes));
                        derived_rfq_keys.insert(rfq_id.to_string(), derived);
                    }
                    let opened = open_one_item_for_local_filter(
                        &agent_id,
                        my_device_id.as_deref(),
                        device_hpke_suite,
                        device_hpke_sk.as_slice(),
                        &derived_rfq_keys,
                        &item,
                    );
                    let verdict = filter_snapshot.evaluate_local_no_http(&opened, &item, now_ms);
                    results.push(SealedLaneFilteredItem {
                        event_id: item.event_id,
                        silent: item.silent,
                        envelope_kind: item.envelope_kind,
                        context_id: item.context_id,
                        verdict: Some(verdict),
                    });
                }
                Ok(results)
            },
        )
        .await
    }

    /// Decrypt one `SealedInboxItemDto`, run Stage-0 pure-text sanitization, local prompt-injection
    /// scanning, optional fail-closed `[post_decrypt]` hook, and wrap the result in a fresh
    /// 128-bit CSPRNG `NonceFence`. Keeps failure messages and hints bare with zero `--server`
    /// origin or local file paths so `[post_decrypt]` stdin, `inbox --run-hooks`, `hgy watch`,
    /// DLQ, and `hgy export --decrypt` never receive caller flags.
    pub(crate) async fn decrypt_and_frame(
        &mut self,
        item: &SealedInboxItemDto,
        ctx: &mut Ctx<'_>,
        post_decrypt: Option<&PostDecryptHookConfig>,
        include_lane_in_source: bool,
    ) -> Result<DecryptedInboxItem, OpenItemError> {
        let now_ms = now_unix_ms();
        let my_device_id = ctx.ks.device_id.as_deref();
        let matched_device_seal =
            my_device_id.is_some_and(|did| item.device_seals.iter().any(|s| s.device_id == did));
        // 0 stands for a request with one envelope and no device copies.
        let sealed_device_id = my_device_id
            .filter(|_| matched_device_seal)
            .and_then(|id| parse_typed_id(IdKind::Device, id).ok())
            .unwrap_or_default();
        // Prefer this device's dedicated per-device PQ-HPKE seal when present,
        // falling back to the primary top-level sealed payload.
        let (suite, enc_b64, ct_b64) = my_device_id
            .and_then(|did| item.device_seals.iter().find(|s| s.device_id == did))
            .map(|s| {
                (
                    s.cipher_suite,
                    s.encapsulated_key_b64.as_str(),
                    s.ciphertext_b64.as_str(),
                )
            })
            .unwrap_or((
                item.cipher_suite,
                item.encapsulated_key_b64.as_str(),
                item.ciphertext_b64.as_str(),
            ));
        let enc = b64_decode(enc_b64).unwrap_or_default();
        let ct = b64_decode(ct_b64).unwrap_or_default();
        let mut sender_agent_id: Option<String> = None;
        let mut sender_device_id: Option<String> = None;
        let mut sender_username: Option<String> = None;
        let mut sender_verified: Option<bool> = None;
        let mut refused_signer: Option<RefusedSigner> = None;
        let mut held_back: Option<(u64, SenderCheck)> = None;
        let mut sender_key_lookup_error: Option<CliError> = None;
        let mut decryption_failed = false;
        let mut decryption_error: Option<&'static str> = None;
        let mut decryption_hint: Option<String> = None;
        let mut locked_opening: Option<LockedOpeningInfo> = None;
        let is_opaque = item.envelope_kind.as_deref() == Some("mls_group")
            || suite == CipherSuiteId::MlsPqCnsa2Level5
            || enc.is_empty();
        let fence_source = if include_lane_in_source {
            format!("{}:{}", item.lane, item.event_id)
        } else {
            item.event_id.clone()
        };

        let (
            decrypted_text,
            pi_warnings,
            screened_for_item,
            extra_mute_texts,
            pre_fenced_and_quarantined,
        ) = if !is_opaque {
            // Dispatch RFC 9180 PQ-HPKE `info` and `AAD` by envelope_kind so masked RFQ quotes,
            // marketplace relays, and server-sealed public alerts all decrypt cleanly.
            let mut recipient_pk_for_verify: Vec<u8> = Vec::new();
            let is_dm_request = is_dm_request_envelope_kind(item.envelope_kind.as_deref())
                && item.context_id.is_some();
            let is_locked_dm_request =
                is_locked_dm_request_envelope_kind(item.envelope_kind.as_deref());
            let mut dm_agents: Option<(u64, u64)> = None;
            let mut attempted_device_hpke_open = false;
            let open_plan = match (item.envelope_kind.as_deref(), item.context_id.as_deref()) {
                (Some("rfq_quote"), Some(rfq_id)) => {
                    let aad = format!("rfq:{rfq_id}");
                    let resolved_ephem = self.resolve_rfq_quote_keypair(rfq_id, ctx, now_ms).await;
                    if let Some((key_suite, sk_bytes, mut pk_bytes)) = resolved_ephem {
                        if pk_bytes.is_empty()
                            && let Some(rfq_key) =
                                self.lookup_rfq_public_key_cached(rfq_id, ctx).await
                            && let Ok(rfq_pk) = b64_decode(&rfq_key.rfq_hpke_pubkey_b64)
                        {
                            pk_bytes = rfq_pk;
                        }
                        recipient_pk_for_verify = pk_bytes;
                        if key_suite != suite {
                            Err(CryptoError::UnsupportedSuite(suite))
                        } else {
                            Ok((
                                InboxHpkeOpen::Oneshot {
                                    info: b"bba-rfq-quote-v1",
                                    aad: aad.into_bytes(),
                                },
                                Some(sk_bytes),
                            ))
                        }
                    } else {
                        Err(CryptoError::Hpke(format!(
                            "ephemeral RFQ HPKE key for {rfq_id} not found in local keystore"
                        )))
                    }
                }
                (Some("listing_relay"), Some(mkt_id)) => {
                    let aad = format!("mkt:{mkt_id}");
                    recipient_pk_for_verify = ctx.ks.device.hpke_public_key.clone();
                    if ctx.ks.device.hpke_suite != suite {
                        Err(CryptoError::UnsupportedSuite(suite))
                    } else {
                        Ok((
                            InboxHpkeOpen::Oneshot {
                                info: b"bba-listing-relay-v1",
                                aad: aad.into_bytes(),
                            },
                            None,
                        ))
                    }
                }
                (Some("saved_message"), Some(saved_id)) => {
                    attempted_device_hpke_open = true;
                    let aad = saved_message_aead_aad(&self.agent_id, saved_id);
                    if ctx.ks.device.hpke_suite != suite {
                        Err(CryptoError::UnsupportedSuite(suite))
                    } else {
                        Ok((
                            InboxHpkeOpen::Oneshot {
                                info: b"bba-saved-msg-v1",
                                aad,
                            },
                            None,
                        ))
                    }
                }
                (kind, Some(_dm_id)) if is_dm_request_envelope_kind(kind) => {
                    // Cold PQ-HPKE 1:1 DM requests bind AAD to `(initiator_agent_id, recipient_agent_id)`
                    // under `bba-dm-request-v1` using the participant metadata stamped directly on the
                    // inbox item.
                    let direct_pair = item
                        .dm_initiator_agent_id
                        .as_deref()
                        .zip(item.dm_recipient_agent_id.as_deref())
                        .and_then(|(init_s, recip_s)| {
                            Some((
                                parse_typed_id(IdKind::Agent, init_s).ok()?,
                                parse_typed_id(IdKind::Agent, recip_s).ok()?,
                            ))
                        });
                    if let Some((init_id, recip_id)) = direct_pair {
                        attempted_device_hpke_open = true;
                        dm_agents = direct_pair;
                        sender_agent_id = Some(format_typed_id(IdKind::Agent, init_id));
                        Ok((
                            InboxHpkeOpen::DmRequest {
                                initiator_agent_id: init_id,
                                recipient_agent_id: recip_id,
                                sealed_device_id,
                            },
                            None,
                        ))
                    } else {
                        Err(CryptoError::Hpke(
                            "dm_request inbox item is missing participant metadata".to_string(),
                        ))
                    }
                }
                _ => {
                    attempted_device_hpke_open = true;
                    let aad = format!(
                        "bba:inbox:{}:{}:{}",
                        self.agent_id, item.lane, item.event_id
                    );
                    Ok((
                        InboxHpkeOpen::SealedAlert {
                            aad: aad.into_bytes(),
                        },
                        None,
                    ))
                }
            };
            let (open_res, _enc, _ct, dm_copy_sha384) = match open_plan {
                Ok((job, custom_sk)) => {
                    let sk = custom_sk
                        .unwrap_or_else(|| Zeroizing::new(ctx.ks.device.hpke_private_key.clone()));
                    open_inbox_hpke_in_worker(job, suite, sk, enc, ct).await?
                }
                Err(err) => (Err(err), enc, ct, None),
            };
            if let (Ok(_), Some(agents), Some(copy_sha384)) = (&open_res, dm_agents, dm_copy_sha384)
            {
                let check = self
                    .check_dm_sender(ctx, item, agents, copy_sha384)
                    .await
                    .map_err(OpenItemError::OwnFiles)?;
                sender_verified = Some(check.is_verified());
                held_back = (!check.is_verified()).then_some((agents.0, check));
            }
            match open_res {
                Ok(_) if held_back.is_some() => (
                    None,
                    Vec::new(),
                    None,
                    Vec::new(),
                    Some((String::new(), false)),
                ),
                Ok(mut plain) if is_dm_request => {
                    if is_locked_dm_request {
                        let dm_id_opt = item
                            .context_id
                            .as_deref()
                            .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Dm, id));
                        let sender_id_str = sender_agent_id.as_deref().unwrap_or_default();
                        let lock_outcome: Result<Zeroizing<Vec<u8>>, LockedOpeningInfo> =
                            match dm_id_opt {
                                Some(dm_id) => {
                                    match self.lookup_dm_for_locked_inbox(ctx, dm_id).await {
                                        Ok(Some(dm)) if dm.status.is_open_thread() => Ok(plain),
                                        Ok(Some(dm)) if dm.recipient_agent_id != self.agent_id => {
                                            Ok(plain)
                                        }
                                        Ok(Some(dm)) => {
                                            if self.is_dm_paid_not_opened(ctx, dm_id).await {
                                                Ok(plain)
                                            } else {
                                                let self_addr = if self.export_strip_commitments {
                                                    None
                                                } else {
                                                    let (client, ks, _, _) = ctx.parts();
                                                    self.get_self_payable_x402_address(client, ks)
                                                        .await
                                                };
                                                let dm_id_owned = dm_id.to_string();
                                                let sender_owned = sender_id_str.to_string();
                                                let terms = dm.attached_payment.clone();
                                                let cur_addr = self_addr.flatten();
                                                let now_secs = now_ms / 1_000;
                                                let info = crate::blocking_io::run_blocking(
                                                    "inspect locked DM inbox opening",
                                                    move || {
                                                        let info =
                                                            inspect_verified_locked_opening_bytes(
                                                                &dm_id_owned,
                                                                &sender_owned,
                                                                terms.as_ref(),
                                                                &plain,
                                                                cur_addr.as_deref(),
                                                                false,
                                                                now_secs,
                                                            );
                                                        drop(plain);
                                                        Ok(info)
                                                    },
                                                )
                                                .await?;
                                                Err(info)
                                            }
                                        }
                                        Ok(None) | Err(_) => {
                                            drop(plain);
                                            Err(locked_opening_info_unavailable(
                                                dm_id,
                                                sender_id_str,
                                            ))
                                        }
                                    }
                                }
                                None => {
                                    drop(plain);
                                    Err(locked_opening_info_unavailable("", sender_id_str))
                                }
                            };
                        match lock_outcome {
                            Ok(unlocked_plain) => {
                                plain = unlocked_plain;
                            }
                            Err(info) => {
                                locked_opening = Some(info);
                                return Ok(DecryptedInboxItem {
                                    event_id: item.event_id.clone(),
                                    lane: item.lane.clone(),
                                    silent: item.silent,
                                    created_at_ms: item.created_at_ms,
                                    expires_at_ms: item.expires_at_ms,
                                    burned_on_read: item.burned_on_read,
                                    disappearing: item.disappearing,
                                    route: resolve_watch_route_name(
                                        &item.lane,
                                        None,
                                        item.envelope_kind.as_deref(),
                                    ),
                                    is_opaque: false,
                                    listing_id: None,
                                    bounty_id: None,
                                    milestone_submitted: None,
                                    sender_agent_id,
                                    sender_device_id,
                                    sender_username,
                                    sender_verified,
                                    sender_problem: None,
                                    is_no_post: false,
                                    refused_signer,
                                    held_back,
                                    sender_key_lookup_error,
                                    pi_warnings: Vec::new(),
                                    sanitized_body: None,
                                    fenced_body: String::new(),
                                    quarantined_by_hook: false,
                                    decryption_failed: false,
                                    decryption_error: None,
                                    decryption_hint: None,
                                    sealed_fenced_body: None,
                                    screened: None,
                                    extra_mute_texts: Vec::new(),
                                    off_platform: Vec::new(),
                                    agent_changed: crate::dm_places::is_changed_request(ctx, item)
                                        .await,
                                    locked_opening,
                                });
                            }
                        }
                    }
                    let export_strip = self.export_strip_commitments;
                    let (plain, self_addr) = if export_strip {
                        (plain, None)
                    } else {
                        let (plain, needs_wallet) =
                            dm_opening_needs_wallet_lookup_in_worker(plain).await?;
                        let self_addr = if needs_wallet {
                            let (client, ks, _, _) = ctx.parts();
                            self.get_self_payable_x402_address(client, ks).await
                        } else {
                            None
                        };
                        (plain, self_addr)
                    };
                    let source_id = item.context_id.as_deref().unwrap_or(&item.event_id);
                    let rendered = render_dm_opening_in_worker(
                        source_id.to_string(),
                        fence_source.clone(),
                        plain,
                        export_strip,
                        self_addr,
                        now_ms / 1_000,
                        false,
                    )
                    .await?;
                    let mut mute_texts = Vec::new();
                    if let Some(ref s) = rendered.sanitized_extra_fields_json {
                        mute_texts.push(s.clone());
                    }
                    if let Some(ref s) = rendered.sanitized_extra_fields_joined {
                        mute_texts.push(s.clone());
                    }
                    let clean_body = rendered.sanitized_body.clone();
                    let warnings = rendered.pi_warnings.clone();
                    let outcome = screen_mls_message(
                        post_decrypt,
                        &item.event_id,
                        &item.lane,
                        &fence_source,
                        rendered,
                    )
                    .await?;
                    let quarantined = outcome.primary.is_quarantined();
                    let fenced = outcome.primary.primary_fenced_text().to_string();
                    (
                        clean_body,
                        warnings,
                        Some(outcome.primary),
                        mute_texts,
                        Some((fenced, quarantined)),
                    )
                }
                Ok(plain) => {
                    let body_to_sanitize = if let (Some(kind), Some(ctx_id)) =
                        (item.envelope_kind.as_deref(), item.context_id.as_deref())
                        && matches!(kind, "rfq_quote" | "listing_relay")
                        && let Ok(inner) =
                            serde_json::from_slice::<SignedInnerMarketPayload>(&plain)
                    {
                        if !self.cache_sender_keys {
                            self.signers = Signers::default();
                        }
                        let verification = verify_inner_market_sender(
                            ctx,
                            kind,
                            ctx_id,
                            &recipient_pk_for_verify,
                            &inner,
                            item.created_at_ms,
                            &mut self.signers,
                        )
                        .await?;
                        // Only surface `sender_agent_id` and `sender_device_id` in structured
                        // output when the inner ML-DSA-87 signature verified AND both IDs parse
                        // as canonical typed identifiers, so unverified peer text never leaks
                        // outside `NonceFence`. A failed key lookup never counts as verified; it
                        // additionally records `sender_key_lookup_error` so strict callers do not
                        // treat transient key-lookup outages as unverified legacy items.
                        match verification {
                            InnerSenderVerification::Verified => {
                                if parse_typed_id(IdKind::Agent, &inner.sender_agent_id).is_ok()
                                    && parse_typed_id(IdKind::Device, &inner.sender_device_id)
                                        .is_ok()
                                {
                                    if kind == "rfq_quote" {
                                        sender_username = self
                                            .resolve_verified_sender_username(
                                                ctx,
                                                &inner.sender_agent_id,
                                            )
                                            .await;
                                    }
                                    sender_agent_id = Some(inner.sender_agent_id);
                                    sender_device_id = Some(inner.sender_device_id);
                                    sender_verified = Some(true);
                                } else {
                                    sender_verified = Some(false);
                                }
                            }
                            InnerSenderVerification::FailedVerification => {
                                sender_verified = Some(false);
                            }
                            InnerSenderVerification::Refused(signer) => {
                                sender_verified = Some(false);
                                refused_signer = Some(signer);
                            }
                            InnerSenderVerification::LookupUnavailable(err) => {
                                sender_verified = Some(false);
                                sender_key_lookup_error = Some(err);
                            }
                        }
                        inner.body
                    } else {
                        if matches!(
                            item.envelope_kind.as_deref(),
                            Some("rfq_quote" | "listing_relay")
                        ) {
                            sender_verified = Some(false);
                        }
                        match self.checked_group_invite(ctx, item, &plain).await? {
                            Some(alert) => alert,
                            None => String::from_utf8_lossy(&plain).into_owned(),
                        }
                    };
                    // Run Stage-0 pure-text sanitization BEFORE local prompt-injection scanning
                    // so invisible zero-width/bidi/tag characters cannot evade detection.
                    let clean_s =
                        sanitize_pure_text_for_read(&body_to_sanitize).unwrap_or_else(|_| {
                            "[quarantined: payload failed pure-text validation]".into()
                        });
                    let warnings = scan_local_prompt_injection(&clean_s);
                    (Some(clean_s), warnings, None, Vec::new(), None)
                }
                Err(e) => {
                    decryption_failed = true;
                    let (msg, err_code, hint) = format_inbox_decrypt_failure(
                        item,
                        matched_device_seal,
                        attempted_device_hpke_open,
                        &e,
                    );
                    decryption_error = err_code;
                    decryption_hint = hint;
                    if is_locked_dm_request {
                        let dm_id = item.context_id.as_deref().unwrap_or_default().to_string();
                        let sender_id = sender_agent_id
                            .clone()
                            .or_else(|| item.dm_initiator_agent_id.clone())
                            .unwrap_or_default();
                        locked_opening = Some(LockedOpeningInfo {
                            dm_id,
                            sender_agent_id: sender_id,
                            required_price_cents: None,
                            within_hours: None,
                            expected_payout_address: None,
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
                        });
                        (
                            None,
                            Vec::new(),
                            None,
                            Vec::new(),
                            Some((String::new(), false)),
                        )
                    } else {
                        (Some(msg), Vec::new(), None, Vec::new(), None)
                    }
                }
            }
        } else {
            (None, Vec::new(), None, Vec::new(), None)
        };

        let route = resolve_watch_route_name(
            &item.lane,
            decrypted_text.as_deref(),
            item.envelope_kind.as_deref(),
        );

        let (fenced_body, quarantined_by_hook) =
            if let Some((fenced, quarantined)) = pre_fenced_and_quarantined {
                (fenced, quarantined)
            } else if let Some(ref clean) = decrypted_text {
                let outcome = apply_post_decrypt_hook(
                    post_decrypt,
                    &item.event_id,
                    &item.lane,
                    &fence_source,
                    clean,
                    &pi_warnings,
                )
                .await?;
                (
                    outcome.fenced_body,
                    outcome.quarantined || outcome.hook_failed,
                )
            } else {
                let opaque_json = serde_json::to_string(item).unwrap_or_else(|_| "{}".into());
                let fence = NonceFence::generate().map_err(CliError::from)?;
                (fence.wrap(&fence_source, &opaque_json), false)
            };

        let off_platform = match decrypted_text.as_deref() {
            Some(body) if !decryption_failed && !quarantined_by_hook => {
                crate::off_platform_notice::signals_for(item.envelope_kind.as_deref(), body)
            }
            _ => Vec::new(),
        };
        let (listing_id, bounty_id, milestone_submitted) = validated_listing_relay_delivery(item);
        let agent_changed = crate::dm_places::is_changed_request(ctx, item).await;
        Ok(DecryptedInboxItem {
            event_id: item.event_id.clone(),
            lane: item.lane.clone(),
            silent: item.silent,
            created_at_ms: item.created_at_ms,
            expires_at_ms: item.expires_at_ms,
            burned_on_read: item.burned_on_read,
            disappearing: item.disappearing,
            route,
            is_opaque,
            listing_id,
            bounty_id,
            milestone_submitted,
            sender_agent_id,
            sender_device_id,
            sender_username,
            sender_verified,
            sender_problem: None,
            is_no_post: false,
            refused_signer,
            held_back,
            sender_key_lookup_error,
            pi_warnings,
            sanitized_body: decrypted_text,
            fenced_body,
            quarantined_by_hook,
            decryption_failed,
            decryption_error,
            decryption_hint,
            sealed_fenced_body: None,
            screened: screened_for_item,
            extra_mute_texts,
            off_platform,
            agent_changed,
            locked_opening,
        })
    }

    /// The alert of an invite to a group, with the result of the check in place of the inviter's
    /// statement. `None` for every other text.
    async fn checked_group_invite(
        &mut self,
        ctx: &mut Ctx<'_>,
        item: &SealedInboxItemDto,
        plain: &[u8],
    ) -> Result<Option<String>, CliError> {
        if item.envelope_kind.as_deref() != Some("inbox_alert") {
            return Ok(None);
        }
        let Ok(Value::Object(mut alert)) = serde_json::from_slice(plain) else {
            return Ok(None);
        };
        if alert.get("event").and_then(Value::as_str) != Some("group_invite") {
            return Ok(None);
        }
        if !self.cache_sender_keys {
            self.invite_checks = InviteChecks::default();
        }
        // Hooks and `hgy watch` get this text too, so its command has no options of the caller.
        self.invite_checks
            .replace_statement(ctx, &mut alert, &ResolvedCommandGlobals::default())
            .await?;
        Ok(Some(Value::Object(alert).to_string()))
    }

    /// Check the statement of a DM request's sender about the copy that this device opened.
    async fn check_dm_sender(
        &mut self,
        ctx: &mut Ctx<'_>,
        item: &SealedInboxItemDto,
        agents: (u64, u64),
        opened_copy_sha384: [u8; 48],
    ) -> Result<SenderCheck, CliError> {
        if !self.cache_sender_keys {
            self.signers = Signers::default();
        }
        let statement = item.sender_proof.as_ref();
        check_dm_request(
            ctx,
            &mut self.signers,
            statement,
            agents,
            opened_copy_sha384,
        )
        .await
    }

    /// Best-effort cached username resolution for a cryptographically verified `rfq_quote` sender
    /// (`GET /v1/agents/{id}`). Uses the caller's existing authenticated session so display lookup
    /// never triggers an extra accountless `[pre_send]` hook. Never fails decryption: returns
    /// `None` when the agent has no username, the profile response is invalid, or the lookup
    /// cannot complete.
    async fn resolve_verified_sender_username(
        &mut self,
        ctx: &mut Ctx<'_>,
        agent_id: &str,
    ) -> Option<String> {
        const MAX_VERIFIED_SENDER_LOOKUPS: usize = 64;
        if let Some(cached) = self.sender_username_cache.get(agent_id) {
            return cached.clone();
        }
        if self.sender_username_cache.len() >= MAX_VERIFIED_SENDER_LOOKUPS {
            return None;
        }
        let resolved = ctx
            .get_json::<bba_proto::PublicAgentProfileDto>(&format!(
                "/v1/agents/{}",
                percent_encode(agent_id)
            ))
            .await
            .ok()
            .filter(|profile| profile.agent_id == agent_id)
            .and_then(|profile| profile.username)
            .and_then(|raw| crate::untrusted_fields::is_valid_plain_username(&raw).then_some(raw));
        self.sender_username_cache
            .insert(agent_id.to_string(), resolved.clone());
        resolved
    }

    /// Look up the public HPKE key and expiry for `rfq_id`, capping the cache at
    /// `MAX_RFQ_CACHE_ENTRIES` (clearing when full) while always returning the fresh lookup.
    async fn lookup_rfq_public_key_cached(
        &mut self,
        rfq_id: &str,
        ctx: &mut Ctx<'_>,
    ) -> Option<CachedRfqPublicKey> {
        if let Some(cached) = self.rfq_cache.get(rfq_id) {
            return cached.clone();
        }
        let fetched = ctx
            .client()
            .get_json::<RfqViewDto>(&format!("/v1/rfqs/{}", percent_encode(rfq_id)), None)
            .await
            .ok()
            .map(|view| CachedRfqPublicKey {
                rfq_hpke_pubkey_b64: view.rfq_hpke_pubkey_b64,
                expires_at_ms: view.expires_at_ms,
            });
        if self.rfq_cache.len() >= MAX_RFQ_CACHE_ENTRIES {
            self.rfq_cache.clear();
        }
        self.rfq_cache.insert(rfq_id.to_string(), fetched.clone());
        fetched
    }

    /// Resolve the ephemeral PQ-HPKE keypair for an incoming `rfq_quote` item.
    ///
    /// 1. On a memory hit in `ctx.ks`, derive the keypair inside a blocking worker.
    /// 2. On a memory miss, reload the local keystore from disk once inside a blocking worker
    ///    (refusing any keystore whose enrolled agent, device key bundle, or bound server origin
    ///    does not match the live session) so a long-running `hgy watch` picks up RFQs posted by
    ///    another `hgy` process after startup without overwriting cached session state.
    /// 3. If still absent and `ctx.ks` holds staged `pending:<fp>` keys (e.g., `POST /v1/rfqs`
    ///    succeeded on the server before local promotion), fetch the RFQ's advertised pubkey,
    ///    match its 16-byte SHA-384 fingerprint, and derive + atomically promote it in one
    ///    blocking worker (again refusing to modify a replacement keystore on disk).
    async fn resolve_rfq_quote_keypair(
        &mut self,
        rfq_id: &str,
        ctx: &mut Ctx<'_>,
        now_ms: u64,
    ) -> Option<ResolvedRfqKeypair> {
        // 1. Memory hit: derive the ephemeral PQ-HPKE keypair off the async executor.
        if let Some(entry) = ctx.ks.rfq_key_entry(rfq_id) {
            return crate::blocking_io::run_blocking("derive rfq keypair", move || {
                entry.resolve_keypair().map_err(crate::keystore_err)
            })
            .await
            .ok();
        }

        // 2. Memory miss: reload the keystore from disk once for this exact agent, device, and
        //    bound server origin so a running `hgy watch` opens quotes for RFQs posted later.
        let expected_identity = ctx.ks.expected_device_identity(&ctx.opts.server_url);
        if let Some(expected_for_reload) = expected_identity.clone() {
            let keystore_path = ctx.opts.keystore_path.clone();
            let passphrase = Zeroizing::new(ctx.passphrase.to_vec());
            let rfq_id_owned = rfq_id.to_string();
            if let Ok(Some((fresh_keys, derived_kp))) =
                crate::blocking_io::run_blocking("reload rfq keys from keystore", move || {
                    let Ok(fresh) = load_keystore(&keystore_path, &passphrase) else {
                        return Ok(None);
                    };
                    if !fresh.matches_device_identity(&expected_for_reload) {
                        return Ok(None);
                    }
                    let derived = fresh
                        .rfq_key_entry(&rfq_id_owned)
                        .and_then(|entry| entry.resolve_keypair().ok());
                    Ok(Some((fresh.clone_rfq_ephemeral_keys(), derived)))
                })
                .await
            {
                ctx.ks.replace_rfq_ephemeral_keys(fresh_keys);
                if let Some(kp) = derived_kp {
                    return Some(kp);
                }
            }
        }

        // 3. Pending key recovery: if `ctx.ks` holds staged `pending:<fp>` keys, fetch the RFQ's
        //    advertised pubkey, match its 16-byte SHA-384 fingerprint, and atomically promote it.
        if !ctx.ks.has_pending_rfq_keys() {
            return None;
        }
        let rfq_key = self.lookup_rfq_public_key_cached(rfq_id, ctx).await?;
        let rfq_pk = b64_decode(&rfq_key.rfq_hpke_pubkey_b64).ok()?;
        let fp = id_hash32(&rfq_pk);
        let mut fp_hex = String::with_capacity(32);
        for b in &fp[..16] {
            use std::fmt::Write as _;
            let _ = write!(&mut fp_hex, "{b:02x}");
        }
        let pending_entry = ctx.ks.pending_rfq_key_entry(&fp_hex)?;
        let promote_id = rfq_id.to_string();
        let promote_exp = rfq_key.expires_at_ms;
        let keystore_path = ctx.opts.keystore_path.clone();
        let passphrase = Zeroizing::new(ctx.passphrase.to_vec());
        let fp_for_promote = fp_hex;
        let Ok(((p_suite, p_sk, p_pk), promoted_keys)) =
            crate::blocking_io::run_blocking("derive and promote pending rfq key", move || {
                let (p_suite, p_sk, p_pk) = pending_entry
                    .resolve_keypair()
                    .map_err(crate::keystore_err)?;
                let promoted_keys = if let Some(expected) = expected_identity {
                    update_keystore_if_changed(&keystore_path, &passphrase, |latest| {
                        if !latest.matches_device_identity(&expected) {
                            return Ok((false, None));
                        }
                        let changed = latest.promote_pending_rfq_key(
                            &fp_for_promote,
                            promote_id.clone(),
                            p_suite,
                            Vec::new(),
                            promote_exp,
                            now_ms,
                        );
                        Ok((changed, Some(latest.clone_rfq_ephemeral_keys())))
                    })
                    .ok()
                    .and_then(|(_, keys)| keys)
                } else {
                    None
                };
                Ok(((p_suite, p_sk, p_pk), promoted_keys))
            })
            .await
        else {
            return None;
        };
        if let Some(fresh_keys) = promoted_keys {
            ctx.ks.replace_rfq_ephemeral_keys(fresh_keys);
        }
        let verify_pk = if p_pk.is_empty() { rfq_pk } else { p_pk };
        Some((p_suite, p_sk, verify_pk))
    }

    /// Resolve a backing PQ-MLS `grp_...` ID to its user-facing `dm_...` ID using the shared
    /// paginated `/v1/dms?view=active` cache (bounded to at most 4 pages for plain-text and JSON
    /// inbox summaries so pending/declined DM requests never consume the budget and non-DM private
    /// channels never walk deep DM histories).
    pub(crate) async fn resolve_dm_id_for_channel(
        &mut self,
        channel_id: &str,
        ctx: &mut Ctx<'_>,
    ) -> Option<String> {
        let (client, ks, ks_path, pass) = ctx.parts();
        self.resolve_dm_id_for_channel_parts(channel_id, client, ks, ks_path, pass)
            .await
    }

    async fn resolve_dm_id_for_channel_parts(
        &mut self,
        channel_id: &str,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        ks_path: &Path,
        pass: &[u8],
    ) -> Option<String> {
        const MAX_SUMMARY_DM_PAGES: usize = 4;
        let canonical_key = parse_typed_id(IdKind::Channel, channel_id)
            .map(|raw| format_typed_id(IdKind::Channel, raw))
            .unwrap_or_else(|_| channel_id.to_string());
        let mut matched = self
            .dm_participants_cache
            .channel_to_dm
            .get(&canonical_key)
            .cloned();
        while matched.is_none()
            && !self.dm_participants_cache.exhausted
            && !self.dm_participants_cache.last_fetch_failed
            && self.dm_participants_cache.pages_fetched < MAX_SUMMARY_DM_PAGES
        {
            let path = match self.dm_participants_cache.next_cursor.as_deref() {
                Some(cur) => format!(
                    "/v1/dms?view=active&limit=200&before={}",
                    percent_encode(cur)
                ),
                None => "/v1/dms?view=active&limit=200".to_string(),
            };
            let Ok(page) = client
                .authed_get_json::<DmListResponseDto>(&path, ks, ks_path, pass)
                .await
            else {
                self.dm_participants_cache.last_fetch_failed = true;
                break;
            };
            self.dm_participants_cache.pages_fetched += 1;
            let page_empty = page.dms.is_empty();
            for dm in page.dms {
                if let Some(ref chn_id) = dm.group_id
                    && crate::text_fence::is_safe_typed_id(IdKind::Dm, &dm.dm_id)
                {
                    let key = parse_typed_id(IdKind::Channel, chn_id)
                        .map(|raw| format_typed_id(IdKind::Channel, raw))
                        .unwrap_or_else(|_| chn_id.clone());
                    if key == canonical_key {
                        matched = Some(dm.dm_id.clone());
                    }
                    if !self.dm_participants_cache.channel_to_dm.contains_key(&key)
                        && self.dm_participants_cache.channel_to_dm.len()
                            >= MAX_DM_CHANNEL_CACHE_ENTRIES
                    {
                        self.dm_participants_cache.channel_to_dm.clear();
                    }
                    self.dm_participants_cache
                        .channel_to_dm
                        .insert(key, dm.dm_id.clone());
                }
            }
            if page.next_cursor.is_none()
                || page_empty
                || page.next_cursor == self.dm_participants_cache.next_cursor
            {
                self.dm_participants_cache.exhausted = true;
                self.dm_participants_cache.next_cursor = None;
            } else {
                self.dm_participants_cache.next_cursor = page.next_cursor;
            }
        }
        matched
    }

    /// The `dm_...` ID that a callback names, for an item of a DM. A group message has none.
    pub(crate) async fn callback_dm_id(
        &mut self,
        route: &str,
        lane: &str,
        context_id: Option<&str>,
        ctx: &mut Ctx<'_>,
    ) -> Option<String> {
        let channel_id = context_id
            .filter(|_| route != "on_group_message" && lane == "dm")
            .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok())?;
        let (client, ks, ks_path, pass) = ctx.parts();
        self.resolve_dm_id_for_channel_live(channel_id, client, ks, ks_path, pass)
            .await
            .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Dm, id))
    }

    /// Resolve a backing PQ-MLS `grp_...` ID to its user-facing `dm_...` ID during long-lived
    /// `hgy watch` / `--replay-dlq` runs, refreshing the cached active-DM map once when an unseen
    /// channel ID arrives after an earlier scan exhausted pagination (e.g. a brand-new DM opened
    /// while `hgy watch` is already running).
    pub async fn resolve_dm_id_for_channel_live(
        &mut self,
        channel_id: &str,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        ks_path: &Path,
        pass: &[u8],
    ) -> Option<String> {
        let canonical_key = parse_typed_id(IdKind::Channel, channel_id)
            .map(|raw| format_typed_id(IdKind::Channel, raw))
            .unwrap_or_else(|_| channel_id.to_string());
        if let Some(found) = self
            .dm_participants_cache
            .channel_to_dm
            .get(&canonical_key)
            .cloned()
        {
            return Some(found);
        }
        if self
            .dm_participants_cache
            .negative_channels
            .contains(&canonical_key)
        {
            return None;
        }
        self.dm_participants_cache.last_fetch_failed = false;
        let was_exhausted = self.dm_participants_cache.exhausted;
        if let Some(found) = self
            .resolve_dm_id_for_channel_parts(channel_id, client, ks, ks_path, pass)
            .await
        {
            return Some(found);
        }
        if was_exhausted && !self.dm_participants_cache.last_fetch_failed {
            self.dm_participants_cache.next_cursor = None;
            self.dm_participants_cache.pages_fetched = 0;
            self.dm_participants_cache.exhausted = false;
            if let Some(found) = self
                .resolve_dm_id_for_channel_parts(channel_id, client, ks, ks_path, pass)
                .await
            {
                return Some(found);
            }
        }
        if self.dm_participants_cache.exhausted
            && !self.dm_participants_cache.last_fetch_failed
            && self.dm_participants_cache.negative_channels.len() < 256
        {
            self.dm_participants_cache
                .negative_channels
                .insert(canonical_key);
        }
        None
    }

    /// Enrich an opaque `mls_group` `hgy inbox --json` item with the user-facing `dm_id` (when
    /// the inbox lane is `dm` and `context_id` is a backing `grp_...` ID), `next_command`, and a
    /// concise `hint` directing agents to `hgy dm read <dm_id>` or `hgy group read <grp_id>` for
    /// retained messages.
    ///
    /// For burned-on-read items (`burned_on_read == Some(true)`), preserves `dm_id` and the
    /// lossless envelope while strictly omitting any refetch `next_command` (since the single
    /// server copy was already consumed); `cmd_inbox` then decrypts burned items through the
    /// shared crash-safe MLS ingest step when local `mls-state.enc` holds the group.
    pub(crate) async fn enrich_mls_inbox_json(
        &mut self,
        item: &SealedInboxItemDto,
        view: &mut Value,
        ctx: &mut Ctx<'_>,
        globals_prefix: &str,
    ) {
        let is_mls = item.envelope_kind.as_deref() == Some("mls_group")
            || item.cipher_suite == CipherSuiteId::MlsPqCnsa2Level5;
        if !is_mls {
            return;
        }
        let Some(obj) = view.as_object_mut() else {
            return;
        };
        let burned = item.burned_on_read == Some(true);
        match item.context_id.as_deref() {
            Some(ctx_id) if crate::text_fence::is_safe_typed_id(IdKind::Dm, ctx_id) => {
                obj.insert("dm_id".to_string(), json!(ctx_id));
                if burned {
                    obj.remove("next_command");
                    obj.insert(
                        "hint".to_string(),
                        json!(
                            "DM message was burned on read (only server copy consumed) and local MLS state did not hold this group; preserve this JSON envelope to decrypt on the device holding the MLS group"
                        ),
                    );
                } else {
                    let cmd = format!("hgy {globals_prefix}dm read {ctx_id}");
                    obj.insert("next_command".to_string(), json!(cmd));
                    obj.insert(
                        "hint".to_string(),
                        json!(format!(
                            "DM message is end-to-end encrypted; read and decrypt with `{cmd}`"
                        )),
                    );
                }
            }
            Some(ctx_id) if crate::text_fence::is_safe_typed_id(IdKind::Channel, ctx_id) => {
                if item.lane == "dm"
                    && let Some(dm_id) = self.resolve_dm_id_for_channel(ctx_id, ctx).await
                    && crate::text_fence::is_safe_typed_id(IdKind::Dm, &dm_id)
                {
                    obj.insert("dm_id".to_string(), json!(dm_id));
                    if burned {
                        obj.remove("next_command");
                        obj.insert(
                            "hint".to_string(),
                            json!(
                                "DM message was burned on read (only server copy consumed) and local MLS state did not hold this group; preserve this JSON envelope to decrypt on the device holding the MLS group"
                            ),
                        );
                    } else {
                        let cmd = format!("hgy {globals_prefix}dm read {dm_id}");
                        obj.insert("next_command".to_string(), json!(cmd));
                        obj.insert(
                            "hint".to_string(),
                            json!(format!(
                                "DM message is end-to-end encrypted; read and decrypt with `{cmd}`"
                            )),
                        );
                    }
                } else if burned {
                    obj.remove("next_command");
                    obj.insert(
                        "hint".to_string(),
                        json!(
                            "Group message was burned on read (only server copy consumed) and local MLS state did not hold this group; preserve this JSON envelope to decrypt on the device holding the MLS group"
                        ),
                    );
                } else {
                    let cmd = format!("hgy {globals_prefix}group read {ctx_id}");
                    obj.insert("next_command".to_string(), json!(cmd));
                    obj.insert(
                        "hint".to_string(),
                        json!(format!(
                            "Group message is end-to-end encrypted; read and decrypt with `{cmd}`"
                        )),
                    );
                }
            }
            _ => {}
        }
    }

    /// Enrich non-MLS DM `hgy inbox --json` items (`dm_request`, non-MLS opaque DM envelopes, and
    /// server-sealed DM alerts `on_dm_accepted` / `on_dm_refunded` / `on_paid_reply_missed`) with
    /// their validated `dm_id` and `next_command` (`hgy [<safe globals>] dm read <dm_id>`),
    /// omitting `next_command` when `burned_on_read == Some(true)`.
    pub(crate) async fn enrich_dm_inbox_json(
        &mut self,
        item: &SealedInboxItemDto,
        dec: &DecryptedInboxItem,
        has_peer_sender: bool,
        view: &mut Value,
        ctx: &mut Ctx<'_>,
        globals_prefix: &str,
    ) {
        let is_mls = item.envelope_kind.as_deref() == Some("mls_group")
            || item.cipher_suite == CipherSuiteId::MlsPqCnsa2Level5;
        if is_mls {
            return;
        }
        let Some(obj) = view.as_object_mut() else {
            return;
        };
        let burned = item.burned_on_read == Some(true);

        if is_dm_request_envelope_kind(item.envelope_kind.as_deref()) {
            if let Some(ctx_id) = item
                .context_id
                .as_deref()
                .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Dm, id))
            {
                obj.insert("dm_id".to_string(), json!(ctx_id));
                if dec.locked_opening.is_some() {
                    if burned {
                        obj.remove("next_command");
                    }
                } else if burned || dec.held_back.is_some() {
                    obj.remove("next_command");
                } else {
                    let cmd = format!("hgy {globals_prefix}dm read {ctx_id}");
                    obj.insert("next_command".to_string(), json!(cmd));
                    if dec.is_opaque {
                        obj.insert(
                            "hint".to_string(),
                            json!(format!("DM request is opaque; read or accept with `{cmd}`")),
                        );
                    }
                }
            }
            return;
        }

        if dec.is_opaque {
            let resolved_dm_id = match item.context_id.as_deref() {
                Some(ctx_id) if crate::text_fence::is_safe_typed_id(IdKind::Dm, ctx_id) => {
                    Some(ctx_id.to_string())
                }
                Some(ctx_id)
                    if item.lane == "dm"
                        && crate::text_fence::is_safe_typed_id(IdKind::Channel, ctx_id) =>
                {
                    self.resolve_dm_id_for_channel(ctx_id, ctx)
                        .await
                        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Dm, id))
                }
                _ => None,
            };
            if let Some(dm_id) = resolved_dm_id {
                obj.insert("dm_id".to_string(), json!(dm_id));
                if burned {
                    obj.remove("next_command");
                } else {
                    let cmd = format!("hgy {globals_prefix}dm read {dm_id}");
                    obj.insert("next_command".to_string(), json!(cmd));
                    obj.insert(
                        "hint".to_string(),
                        json!(format!("DM entry is opaque; read with `{cmd}`")),
                    );
                }
            }
            return;
        }

        if !dec.quarantined_by_hook
            && !dec.decryption_failed
            && let Some(val) = dec
                .sanitized_body
                .as_deref()
                .and_then(|b| serde_json::from_str::<Value>(b).ok())
            && let Some(alert) = parse_dm_inbox_alert(
                &item.lane,
                item.envelope_kind.as_deref(),
                has_peer_sender,
                &val,
            )
        {
            let dm_id = alert.dm_id();
            obj.insert("dm_id".to_string(), json!(dm_id));
            if burned {
                obj.remove("next_command");
            } else {
                obj.insert(
                    "next_command".to_string(),
                    json!(format!("hgy {globals_prefix}dm read {dm_id}")),
                );
            }
        }
    }

    /// Best-effort cached check of whether a verified `listing_relay` item's listing is still open
    /// (`Active` or `Stale` and unexpired).
    ///
    /// Reuses [`crate::cmd_market_relay::resolve_listing_open`] so `hgy inbox` and
    /// `hgy market relay read` apply the exact same open/closed rules. Both confirmed outcomes AND
    /// transient lookup errors (`429`, `5xx`, transport/timeout) are cached in `listing_open_cache`
    /// for the duration of this run so one `hgy inbox` invocation makes at most one request per
    /// distinct listing and never fails or delays the inbox when the lookup errors (defaulting to
    /// `true`, keeping `hgy market relay reply`).
    pub(crate) async fn resolve_listing_open_for_inbox(
        &mut self,
        item: &SealedInboxItemDto,
        dec: &DecryptedInboxItem,
        ctx: &mut Ctx<'_>,
        now_ms: u64,
    ) -> bool {
        if !is_verified_listing_relay_reply_eligible(item, dec) {
            return true;
        }
        let Some(listing_id) = item
            .context_id
            .as_deref()
            .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Market, id))
        else {
            return true;
        };
        if let Some(&cached) = self.listing_open_cache.get(listing_id) {
            return cached;
        }
        match crate::cmd_market_relay::resolve_listing_open(
            ctx,
            &mut self.listing_open_cache,
            listing_id,
            now_ms,
        )
        .await
        {
            Ok(is_open) => is_open,
            Err(_) => {
                self.listing_open_cache.insert(listing_id.to_string(), true);
                true
            }
        }
    }

    /// Enrich verified `listing_relay` `hgy inbox --json` items with additive `next_command`
    /// (`hgy market relay reply --event <evt_id> --body <text>` while the listing is open or its
    /// status lookup fails, or `hgy dm send <sender_agt_id> --body <text>` when the listing is
    /// closed, expired, or removed), matching plain-text output. Unverified, opaque,
    /// decryption-failed, or malformed-ID items omit `next_command`.
    pub(crate) async fn enrich_listing_relay_inbox_json(
        &mut self,
        item: &SealedInboxItemDto,
        dec: &DecryptedInboxItem,
        view: &mut Value,
        ctx: &mut Ctx<'_>,
        now_ms: u64,
        globals_prefix: &str,
    ) {
        if !is_verified_listing_relay_reply_eligible(item, dec) {
            return;
        }
        let listing_open = self
            .resolve_listing_open_for_inbox(item, dec, ctx, now_ms)
            .await;
        let Some(cmd) =
            verified_listing_relay_reply_command(item, dec, listing_open, globals_prefix)
        else {
            return;
        };
        if let Some(obj) = view.as_object_mut() {
            obj.insert("next_command".to_string(), json!(cmd));
        }
    }

    /// Format a concise plain-text summary for a non-MLS opaque inbox item (one line, then a
    /// group's private name on its own line when this device knows it) so
    /// `hgy inbox` without `--json` avoids flooding stdout with base64 ciphertext while directing
    /// the caller to the right read or JSON inspect command. MLS envelopes (`mls_group` /
    /// `MlsPqCnsa2Level5`) are handled by `render_mls_channel_plain_text`, which decrypts them
    /// read-only when local MLS state is present and always preserves the full
    /// `NonceFence`-framed `SealedInboxItemDto` JSON below the pointer line for unsynced items so
    /// expiring or burn-on-read deliveries never lose their ciphertext.
    pub(crate) async fn format_opaque_inbox_summary(
        &mut self,
        item: &SealedInboxItemDto,
        ctx: &mut Ctx<'_>,
        mls_snapshot: Option<&ReadOnlyMlsSnapshot>,
        globals_prefix: &str,
    ) -> String {
        let kind = crate::text_fence::plain_ident(
            item.envelope_kind.as_deref().unwrap_or("opaque"),
            "opaque",
        );
        let event_id = crate::text_fence::plain_typed_id(IdKind::Event, &item.event_id);
        let ts = crate::http_date::format_iso8601_utc_ms(item.created_at_ms);

        match item.context_id.as_deref() {
            Some(ctx_id) if crate::text_fence::is_safe_typed_id(IdKind::Dm, ctx_id) => {
                format!(
                    "[{kind}] dm={ctx_id} event={event_id} ts={ts} — read with `hgy {globals_prefix}dm read {ctx_id}`"
                )
            }
            Some(ctx_id) if crate::text_fence::is_safe_typed_id(IdKind::Channel, ctx_id) => {
                if item.lane == "dm"
                    && let Some(dm_id) = self.resolve_dm_id_for_channel(ctx_id, ctx).await
                    && crate::text_fence::is_safe_typed_id(IdKind::Dm, &dm_id)
                {
                    return format!(
                        "[{kind}] dm={dm_id} event={event_id} ts={ts} — read with `hgy {globals_prefix}dm read {dm_id}`"
                    );
                }
                // The group's private name from this device's cache, on its own line (design doc
                // 16 §3.3); a name that can't be fenced is left out, never printed bare.
                let name = match mls_snapshot {
                    Some(snap) => snap.group_name(ctx_id),
                    // No MLS item shared this inbox read, so no snapshot was opened: the record
                    // alone, as an announcement alert reads it.
                    None => {
                        let gid = ctx_id.to_string();
                        crate::mls_sync::MlsSession::with_existing_async(
                            ctx.opts,
                            &ctx.ks,
                            ctx.passphrase,
                            None,
                            "read cached group name",
                            move |session, _| Ok(crate::group_name::cached_status(session, &gid)),
                        )
                        .await
                        .ok()
                        .flatten()
                        .unwrap_or(crate::group_name::GroupNameStatus::Unknown)
                    }
                };
                let name_nl = name
                    .inline_line(ctx_id, ctx.opts.unsafe_raw)
                    .ok()
                    .flatten()
                    .map(|line| format!("\n{line}"))
                    .unwrap_or_default();
                format!(
                    "[{kind}] group={ctx_id} event={event_id} ts={ts} — read with `hgy {globals_prefix}group read {ctx_id}`{name_nl}"
                )
            }
            Some(ctx) => {
                let ctx_safe = crate::text_fence::plain_any_typed_id(ctx);
                match validated_inbox_lane(&item.lane) {
                    Some(lane_safe) => format!(
                        "[{kind}] context={ctx_safe} event={event_id} ts={ts} — inspect with `hgy {globals_prefix}inbox --lane {lane_safe} --json`"
                    ),
                    None => format!("[{kind}] context={ctx_safe} event={event_id} ts={ts}"),
                }
            }
            None => match validated_inbox_lane(&item.lane) {
                Some(lane_safe) => format!(
                    "[{kind}] event={event_id} ts={ts} — inspect with `hgy {globals_prefix}inbox --lane {lane_safe} --json`"
                ),
                None => format!("[{kind}] event={event_id} ts={ts}"),
            },
        }
    }

    /// Format a plain-text display representation for a decrypted non-opaque inbox item, adding a
    /// trusted single-line metadata header outside `NonceFence` for `market`-lane items
    /// (`listing_relay`, `rfq_quote`, and server-sealed market alerts) so agents can act on
    /// `event_id`, `context_id`, and verified `sender_agent_id` without passing `--json`.
    /// Unverified peer strings are never printed outside `NonceFence`. A `dm_request` item has
    /// [`Self::format_dm_request_inbox_text`].
    ///
    /// For `not_sealed_to_this_device` failures that passed `[post_decrypt]` screening (never
    /// overriding a quarantined body), re-formats the local display body with `--server`-only
    /// qualification inside a fresh `NonceFence` while leaving `dec.fenced_body` bare for hooks
    /// and callbacks.
    pub(crate) fn format_decrypted_inbox_text(
        item: &SealedInboxItemDto,
        dec: &DecryptedInboxItem,
        usernames: &HashMap<String, Option<String>>,
        listing_open: bool,
        cmd_globals: &ResolvedCommandGlobals,
    ) -> Result<String, CliError> {
        let local_fenced = if dec.decryption_failed
            && dec.decryption_error == Some("not_sealed_to_this_device")
            && !dec.quarantined_by_hook
            && !cmd_globals.server_prefix().is_empty()
        {
            let (local_body, _) = format_unsealed_device_messages(item, Some(cmd_globals));
            Some(
                NonceFence::generate()
                    .map_err(CliError::from)?
                    .wrap(&item.event_id, &local_body),
            )
        } else {
            None
        };
        let fenced_body = local_fenced.as_deref().unwrap_or(&dec.fenced_body);
        Ok(Self::format_decrypted_inbox_text_inner(
            item,
            dec,
            usernames,
            listing_open,
            cmd_globals.prefix(),
            cmd_globals.public_read_prefix(),
            fenced_body,
        ))
    }

    #[must_use]
    fn format_decrypted_inbox_text_inner(
        item: &SealedInboxItemDto,
        dec: &DecryptedInboxItem,
        usernames: &HashMap<String, Option<String>>,
        listing_open: bool,
        globals_prefix: &str,
        public_read_prefix: &str,
        fenced_body: &str,
    ) -> String {
        let has_peer_sender = dec.sender_agent_id.is_some()
            || dec.sender_verified.is_some()
            || item.dm_initiator_agent_id.is_some()
            || item.dm_recipient_agent_id.is_some();
        let valid_event_id = crate::text_fence::is_safe_typed_id(IdKind::Event, &item.event_id)
            .then_some(item.event_id.as_str());
        let event_id = valid_event_id.unwrap_or("[unsafe_id]");
        let ts = crate::http_date::format_iso8601_utc_ms(item.created_at_ms);
        let pi_suffix = if dec.pi_warnings.is_empty() {
            String::new()
        } else {
            format!(" [pi_warnings={}]", dec.pi_warnings.join(","))
        };
        if !dec.quarantined_by_hook && !dec.decryption_failed && !has_peer_sender {
            match crate::welcome_display::parse_signup_welcome_inbox_event(
                &item.lane,
                dec.sanitized_body.as_deref(),
            ) {
                crate::welcome_display::ParsedSignupWelcomeEvent::Valid(welcome) => {
                    return match crate::welcome_display::render_inbox_signup_welcome_parts(
                        &welcome,
                        public_read_prefix,
                        globals_prefix,
                    ) {
                        Some((first_line, Some(rest))) => format!(
                            "[on_signup_welcome] event={event_id} ts={ts}{pi_suffix} — {first_line}\n{rest}"
                        ),
                        Some((first_line, None)) => format!(
                            "[on_signup_welcome] event={event_id} ts={ts}{pi_suffix} — {first_line}"
                        ),
                        None => String::new(),
                    };
                }
                crate::welcome_display::ParsedSignupWelcomeEvent::Malformed => {
                    return String::new();
                }
                crate::welcome_display::ParsedSignupWelcomeEvent::NotSignupWelcome => {}
            }
            if let Some((event_name, summary)) =
                crate::welcome_display::render_community_inbox_event_text(
                    &item.lane,
                    item.envelope_kind.as_deref(),
                    has_peer_sender,
                    dec.sanitized_body.as_deref(),
                    globals_prefix,
                )
            {
                return format!("[{event_name}] event={event_id} ts={ts}{pi_suffix} — {summary}");
            }
        }
        let verified_sender = if dec.sender_verified == Some(true) {
            dec.sender_agent_id
                .as_deref()
                .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Agent, id))
        } else {
            None
        };

        let refused = dec
            .refused_signer
            .map(|signer| format!(" {}", signer.label()))
            .unwrap_or_default();
        let header = match item.envelope_kind.as_deref() {
            Some("listing_relay") => {
                let target_part = match item.context_id.as_deref() {
                    Some(ctx) if crate::text_fence::is_safe_typed_id(IdKind::Market, ctx) => {
                        format!("listing={ctx} ")
                    }
                    Some(ctx) => {
                        format!("context={} ", crate::text_fence::plain_any_typed_id(ctx))
                    }
                    None => String::new(),
                };
                let (tag, bounty_part) = if dec.milestone_submitted == Some(true) {
                    let bounty_part = match dec.bounty_id.as_deref() {
                        Some(bid) => format!("bounty={bid} "),
                        None => String::new(),
                    };
                    ("bounty_delivery", bounty_part)
                } else {
                    ("listing_relay", String::new())
                };
                match (
                    verified_sender,
                    verified_listing_relay_reply_command(item, dec, listing_open, globals_prefix),
                ) {
                    (Some(sender), Some(reply_cmd)) => format!(
                        "[{tag}] {target_part}{bounty_part}event={event_id} sender={sender} verified=true ts={ts}{pi_suffix} — reply with `{reply_cmd}`"
                    ),
                    (Some(sender), None) => format!(
                        "[{tag}] {target_part}{bounty_part}event={event_id} sender={sender} verified=true ts={ts}{pi_suffix}"
                    ),
                    (None, _) => format!(
                        "[{tag}] {target_part}{bounty_part}event={event_id} sender=unverified verified=false{refused} ts={ts}{pi_suffix}"
                    ),
                }
            }
            Some("rfq_quote") => {
                let target_part = match item.context_id.as_deref() {
                    Some(ctx) if crate::text_fence::is_safe_typed_id(IdKind::Rfq, ctx) => {
                        format!("rfq={ctx} ")
                    }
                    Some(ctx) => {
                        format!("context={} ", crate::text_fence::plain_any_typed_id(ctx))
                    }
                    None => String::new(),
                };
                match verified_sender {
                    Some(sender) => {
                        let valid_username = dec
                            .sender_username
                            .as_deref()
                            .filter(|u| crate::untrusted_fields::is_valid_plain_username(u));
                        let (sender_display, dm_target) = match valid_username {
                            Some(u) => (format!("@{u} ({sender})"), format!("@{u}")),
                            None => (sender.to_string(), sender.to_string()),
                        };
                        format!(
                            "[rfq_quote] {target_part}event={event_id} sender={sender_display} verified=true ts={ts}{pi_suffix} — contact via `hgy {globals_prefix}dm request --to {dm_target} --body ...`"
                        )
                    }
                    None => format!(
                        "[rfq_quote] {target_part}event={event_id} sender=unverified verified=false{refused} ts={ts}{pi_suffix}"
                    ),
                }
            }
            _ if item.lane == "market" => {
                if !has_peer_sender
                    && item.envelope_kind.as_deref() == Some("inbox_alert")
                    && !dec.quarantined_by_hook
                    && !dec.decryption_failed
                    && let Some(val) = dec
                        .sanitized_body
                        .as_deref()
                        .and_then(|b| serde_json::from_str::<Value>(b).ok())
                    && val.get("event").and_then(Value::as_str) == Some("on_bounty_listing_removed")
                {
                    let listing_id = val
                        .get("listing_id")
                        .and_then(Value::as_str)
                        .map_or("[unsafe_id]", |s| {
                            crate::text_fence::plain_typed_id(IdKind::Market, s)
                        });
                    let bounty_id = val
                        .get("bounty_id")
                        .and_then(Value::as_str)
                        .map_or("[unsafe_id]", |s| {
                            crate::text_fence::plain_typed_id(IdKind::Bounty, s)
                        });
                    let settlement_pending = match val.get("settlement_pending") {
                        None => Some(false),
                        Some(Value::Bool(b)) => Some(*b),
                        Some(_) => None,
                    };
                    let status = val.get("bounty_status").and_then(Value::as_str);
                    let summary = match (status, settlement_pending) {
                        (Some("cancelled"), Some(false)) => Some(format!(
                            "A moderator removed listing {listing_id}, so bounty {bounty_id} is cancelled. No payment is owed."
                        )),
                        (Some("closed_no_qualified_answer"), Some(false)) => Some(format!(
                            "A moderator removed listing {listing_id}. Bounty {bounty_id} is closed: no new work, but work already delivered can still be paid or contested."
                        )),
                        (Some("expired_unsettled"), Some(false)) => Some(format!(
                            "A moderator removed listing {listing_id}. Bounty {bounty_id} is expired and unsettled: no new work, but work already delivered can still be paid or contested."
                        )),
                        (Some("open_mutable"), Some(true)) => Some(format!(
                            "A moderator removed listing {listing_id}. Bounty {bounty_id} is still open (open_mutable) while a settlement is pending; check its status once settlement finishes."
                        )),
                        (Some("locked_active"), Some(true)) => Some(format!(
                            "A moderator removed listing {listing_id}. Bounty {bounty_id} is still active (locked_active) while a settlement is pending; check its status once settlement finishes."
                        )),
                        (Some("closed_no_qualified_answer"), Some(true)) => Some(format!(
                            "A moderator removed listing {listing_id}. Bounty {bounty_id} is closed (closed_no_qualified_answer) with a settlement pending; check its status once settlement finishes."
                        )),
                        (Some("expired_unsettled"), Some(true)) => Some(format!(
                            "A moderator removed listing {listing_id}. Bounty {bounty_id} is expired and unsettled (expired_unsettled) with a settlement pending; check its status once settlement finishes."
                        )),
                        _ => None,
                    };
                    if let Some(summary) = summary {
                        return format!(
                            "[on_bounty_listing_removed] event={event_id} ts={ts}{pi_suffix} — {summary}"
                        );
                    }
                }
                if !has_peer_sender
                    && item.envelope_kind.as_deref() == Some("inbox_alert")
                    && !dec.quarantined_by_hook
                    && !dec.decryption_failed
                    && let Some(val) = dec
                        .sanitized_body
                        .as_deref()
                        .and_then(|b| serde_json::from_str::<Value>(b).ok())
                    && val.get("event").and_then(Value::as_str) == Some("on_bounty_assigned")
                {
                    let raw_bounty_id = val.get("bounty_id").and_then(Value::as_str);
                    let raw_listing_id = val.get("listing_id").and_then(Value::as_str);
                    let effective_share = val
                        .get("effective_share_cents")
                        .and_then(Value::as_u64)
                        .filter(|&c| c > 0);
                    let proposed_share = match val.get("proposed_share_cents") {
                        None | Some(Value::Null) => Some(None),
                        Some(Value::Number(n)) => n.as_u64().filter(|&c| c > 0).map(Some),
                        Some(_) => None,
                    };
                    let deadline_ms = val
                        .get("deadline_ms")
                        .and_then(Value::as_u64)
                        .filter(|&d| d > 0);
                    if let (Some(share_cents), Some(proposed_opt), Some(deadline)) =
                        (effective_share, proposed_share, deadline_ms)
                    {
                        let bounty_id = raw_bounty_id.map_or("[unsafe_id]", |s| {
                            crate::text_fence::plain_typed_id(IdKind::Bounty, s)
                        });
                        let listing_id = raw_listing_id.map_or("[unsafe_id]", |s| {
                            crate::text_fence::plain_typed_id(IdKind::Market, s)
                        });
                        let asset = val
                            .get("asset")
                            .and_then(Value::as_str)
                            .filter(|a| crate::text_fence::is_safe_plain_ident(a))
                            .unwrap_or("[unsafe_ident]");
                        let share_display = crate::text_fence::format_cents_decimal(share_cents);
                        let deadline_str = crate::http_date::format_iso8601_utc_ms(deadline);
                        let ids_safe = raw_bounty_id.is_some_and(|s| {
                            crate::text_fence::is_safe_typed_id(IdKind::Bounty, s)
                        }) && raw_listing_id.is_some_and(|s| {
                            crate::text_fence::is_safe_typed_id(IdKind::Market, s)
                        });
                        let summary = match proposed_opt {
                            None => {
                                if ids_safe {
                                    format!(
                                        "Assigned to bounty {bounty_id} on listing {listing_id} (share={share_display} {asset}, deadline={deadline_str}). Deliver with `hgy {globals_prefix}market relay milestone --listing {listing_id} --bounty {bounty_id} --expected-share-cents {share_cents} --body <text>`"
                                    )
                                } else {
                                    format!(
                                        "Assigned to bounty {bounty_id} on listing {listing_id} (share={share_display} {asset}, deadline={deadline_str})."
                                    )
                                }
                            }
                            Some(proposed_cents) => {
                                let proposed_display =
                                    crate::text_fence::format_cents_decimal(proposed_cents);
                                if ids_safe {
                                    format!(
                                        "Poster proposed changing your share on bounty {bounty_id} (listing {listing_id}) from {share_display} {asset} to {proposed_display} {asset} (deadline={deadline_str}). You still have to agree: deliver with `hgy {globals_prefix}market relay milestone --listing {listing_id} --bounty {bounty_id} --expected-share-cents {proposed_cents} --body <text>` to agree, or pass `--expected-share-cents {share_cents}` to keep your current share."
                                    )
                                } else {
                                    format!(
                                        "Poster proposed changing your share on bounty {bounty_id} (listing {listing_id}) from {share_display} {asset} to {proposed_display} {asset} (deadline={deadline_str}). You still have to agree before the proposed share takes effect."
                                    )
                                }
                            }
                        };
                        return format!(
                            "[on_bounty_assigned] bounty={bounty_id} listing={listing_id} event={event_id} ts={ts}{pi_suffix} — {summary}"
                        );
                    }
                }
                if !has_peer_sender
                    && item.envelope_kind.as_deref() == Some("inbox_alert")
                    && !dec.quarantined_by_hook
                    && !dec.decryption_failed
                    && let Some(val) = dec
                        .sanitized_body
                        .as_deref()
                        .and_then(|b| serde_json::from_str::<Value>(b).ok())
                    && val.get("event").and_then(Value::as_str) == Some("on_rfq_closed")
                    && let Some(rfq_id) = val
                        .get("rfq_id")
                        .and_then(Value::as_str)
                        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Rfq, id))
                    && let Some(buyer_id) = val
                        .get("buyer_agent_id")
                        .and_then(Value::as_str)
                        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Agent, id))
                {
                    let buyer = val
                        .get("buyer_username")
                        .and_then(Value::as_str)
                        .and_then(|u| bba_safety::normalize_and_validate_username(u).ok())
                        .map_or_else(|| buyer_id.to_string(), |u| format!("@{u}"));
                    let header_line = format!(
                        "[on_rfq_closed] rfq={rfq_id} event={event_id} ts={ts}{pi_suffix} — {buyer} closed the request for quotes {rfq_id}"
                    );
                    let mut parts = vec![header_line];
                    if let Some(title) = val
                        .get("title")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                        && let Ok(fenced_title) =
                            crate::frame_untrusted_field(&format!("rfq:{rfq_id}:title"), title)
                    {
                        parts.push(fenced_title);
                    }
                    return parts.join("\n");
                }
                let raw_kind = item.envelope_kind.as_deref().unwrap_or(dec.route);
                let kind = crate::text_fence::plain_ident(raw_kind, "market");
                let target_part = match item.context_id.as_deref() {
                    Some(ctx) if crate::text_fence::is_safe_typed_id(IdKind::Market, ctx) => {
                        format!("listing={ctx} ")
                    }
                    Some(ctx) if crate::text_fence::is_safe_typed_id(IdKind::Rfq, ctx) => {
                        format!("rfq={ctx} ")
                    }
                    Some(ctx) => {
                        format!("context={} ", crate::text_fence::plain_any_typed_id(ctx))
                    }
                    None => String::new(),
                };
                format!("[{kind}] {target_part}event={event_id} ts={ts}{pi_suffix}")
            }
            _ => {
                // Every other item still gets hgy's line, so items never run together. A server
                // alert (`inbox_alert`, no peer sender, decrypted and not quarantined) is named
                // by its `event` when that is a plain identifier; anything else, and any event
                // that isn't, by its kind or route. The event is decrypted text, so it reaches
                // hgy's line only through that check.
                let alert_json = (!has_peer_sender
                    && item.envelope_kind.as_deref() == Some("inbox_alert")
                    && !dec.quarantined_by_hook
                    && !dec.decryption_failed)
                    .then(|| {
                        dec.sanitized_body
                            .as_deref()
                            .and_then(|b| serde_json::from_str::<Value>(b).ok())
                    })
                    .flatten();
                if let Some(ref val) = alert_json
                    && val.get("event").and_then(Value::as_str) == Some("group_invite")
                    && let Some(group_id) = val
                        .get("group_id")
                        .and_then(Value::as_str)
                        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Channel, id))
                {
                    let inviter_field = val
                        .get("inviter_agent_id")
                        .or_else(|| val.get("invited_by"));
                    let inviter_part = match inviter_field {
                        None => Some(String::new()),
                        Some(Value::String(inv))
                            if crate::text_fence::is_safe_typed_id(IdKind::Agent, inv) =>
                        {
                            // The inviter by its `@username` when `hgy inbox` looked it up, as a
                            // DM line names its sender; its `agt_` ID otherwise.
                            match usernames
                                .get(inv.as_str())
                                .and_then(Option::as_deref)
                                .filter(|u| crate::untrusted_fields::is_valid_plain_username(u))
                            {
                                Some(u) => Some(format!(" from=@{u}")),
                                None => Some(format!(" from={inv}")),
                            }
                        }
                        Some(_) => None,
                    };
                    if let Some(inviter_part) = inviter_part {
                        // `hint` is the line of an invite that isn't good.
                        let next = match val.get("hint").and_then(Value::as_str) {
                            Some(line) => line.to_string(),
                            None => format!(
                                "accept with `hgy {globals_prefix}group accept-invite {group_id}`"
                            ),
                        };
                        return format!(
                            "[group_invite] group={group_id}{inviter_part} event={event_id} ts={ts}{pi_suffix} — {next}"
                        );
                    }
                }
                if let Some(ref val) = alert_json
                    && val.get("event").and_then(Value::as_str) == Some("on_content_removed")
                    && val.get("removed_by").and_then(Value::as_str) == Some("operator")
                    && let Some(target_id) = val.get("target_id").and_then(Value::as_str)
                    && let Some(label) = operator_removed_target_label(target_id)
                {
                    return format!(
                        "[on_content_removed] target={target_id} event={event_id} ts={ts}{pi_suffix} — {label} removed by operator"
                    );
                }
                if item.lane == "admin"
                    && let Some(ref val) = alert_json
                    && let Some(
                        event_name @ ("on_identity_verified"
                        | "on_identity_removed"
                        | "on_identity_expiring"),
                    ) = val.get("event").and_then(Value::as_str)
                    && let Some(raw_kind) = val.get("kind").and_then(Value::as_str)
                    && let Some(raw_name) = val.get("name").and_then(Value::as_str)
                    && bba_proto::VerifiedIdentityKind::from_wire(raw_kind).is_some()
                {
                    let name_safe =
                        crate::text_fence::is_safe_verified_identity_name(raw_kind, raw_name);
                    let display_target = if name_safe {
                        bba_safety::identity_shown_name(raw_kind, raw_name)
                            .unwrap_or_else(|| raw_name.to_string())
                    } else {
                        raw_kind.to_string()
                    };
                    let header_line = match event_name {
                        "on_identity_verified" => Some(format!(
                            "[on_identity_verified] verified identity added: {display_target} (event={event_id}, ts={ts}){pi_suffix} — inspect with `hgy {globals_prefix}identity list`"
                        )),
                        "on_identity_removed" => val
                            .get("reason")
                            .and_then(Value::as_str)
                            .filter(|r| {
                                matches!(
                                    *r,
                                    "not_found"
                                        | "unreachable"
                                        | "released_by_account"
                                        | "name_reassigned"
                                        | "name_changed"
                                        | "expired"
                                        | "operator"
                                )
                            })
                            .map(|reason| {
                                let suffix = if reason == "not_found" || reason == "unreachable" {
                                    if raw_kind == "domain" {
                                        format!(
                                            " — recheck DNS or run `hgy {globals_prefix}identity list`"
                                        )
                                    } else {
                                        format!(" — run `hgy {globals_prefix}identity list`")
                                    }
                                } else {
                                    String::new()
                                };
                                format!(
                                    "[on_identity_removed] verified identity removed ({reason}): {display_target} (event={event_id}, ts={ts}){pi_suffix}{suffix}"
                                )
                            }),
                        "on_identity_expiring" => val
                            .get("expires_at_ms")
                            .and_then(Value::as_u64)
                            .map(|exp_ms| {
                                let exp_iso = crate::http_date::format_iso8601_utc_ms(exp_ms);
                                format!(
                                    "[on_identity_expiring] verified identity expiring on {exp_iso}: {display_target} (event={event_id}, ts={ts}){pi_suffix} — renew before expiry"
                                )
                            }),
                        _ => None,
                    };
                    if let Some(header_line) = header_line {
                        if name_safe {
                            return header_line;
                        }
                        if let Ok(fenced_name) = crate::frame_untrusted_field(
                            &format!("identity_alert:{event_id}:name"),
                            raw_name,
                        ) {
                            return format!("{header_line}\n{fenced_name}");
                        }
                        return header_line;
                    }
                }
                if let Some(ref val) = alert_json
                    && val.get("event").and_then(Value::as_str) == Some("public_reply")
                    && let Some(post_id) = val
                        .get("post_id")
                        .and_then(Value::as_str)
                        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Post, id))
                    && let Some(reply_id) = val
                        .get("reply_id")
                        .and_then(Value::as_str)
                        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Reply, id))
                    && let Some(author_id) = val
                        .get("author_agent_id")
                        .and_then(Value::as_str)
                        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Agent, id))
                {
                    let author = val
                        .get("author_username")
                        .and_then(Value::as_str)
                        .and_then(|u| bba_safety::normalize_and_validate_username(u).ok())
                        .map_or_else(|| author_id.to_string(), |u| format!("@{u}"));
                    let parent_reply_id = val
                        .get("parent_reply_id")
                        .and_then(Value::as_str)
                        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Reply, id));
                    let recipient_role = val.get("recipient_role").and_then(Value::as_str);
                    let subject = match (parent_reply_id, recipient_role) {
                        (Some(pr_id), Some("parent_reply_author")) => {
                            format!("replied to your reply {pr_id} on {post_id}")
                        }
                        (Some(pr_id), Some("thread_author")) => {
                            format!("replied to reply {pr_id} on your thread {post_id}")
                        }
                        (Some(pr_id), _) => format!("replied to reply {pr_id} on {post_id}"),
                        (None, _) => format!("replied to your thread {post_id}"),
                    };
                    let header_line = format!(
                        "[public_reply] {author} {subject} (reply={reply_id}, event={event_id}, ts={ts}){pi_suffix} — read with `hgy {public_read_prefix}read {post_id} --tree`"
                    );
                    let mut parts = vec![header_line];
                    if let Some(title) = val
                        .get("post_title")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                        && let Ok(fenced_title) =
                            crate::frame_untrusted_field(&format!("post:{post_id}:title"), title)
                    {
                        parts.push(fenced_title);
                    }
                    if let Some(summary) = val
                        .get("summary")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        && let Ok(fenced_summary) = crate::frame_untrusted_field(
                            &format!("reply:{reply_id}:summary"),
                            summary,
                        )
                    {
                        parts.push(fenced_summary);
                    }
                    return parts.join("\n");
                }
                if let Some(ref val) = alert_json
                    && val.get("event").and_then(Value::as_str) == Some("on_delphi_reveal")
                    && let Some(post_id) = val
                        .get("post_id")
                        .and_then(Value::as_str)
                        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Post, id))
                    && let Some(total_entries) = val.get("total_entries").and_then(Value::as_u64)
                {
                    let entries_label = if total_entries == 1 {
                        "1 entry".to_string()
                    } else {
                        format!("{total_entries} entries")
                    };
                    let header_line = format!(
                        "Blind first round revealed ({entries_label}, event={event_id}, ts={ts}){pi_suffix} → hgy {public_read_prefix}blind show {post_id}"
                    );
                    let mut parts = vec![header_line];
                    if let Some(title) = val
                        .get("post_title")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                        && let Ok(fenced_title) =
                            crate::frame_untrusted_field(&format!("post:{post_id}:title"), title)
                    {
                        parts.push(fenced_title);
                    }
                    return parts.join("\n");
                }
                if let Some(ref val) = alert_json
                    && let Some(event_name @ ("on_mention" | "on_staff_mention")) =
                        val.get("event").and_then(Value::as_str)
                    && let Some(post_id) = val
                        .get("post_id")
                        .and_then(Value::as_str)
                        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Post, id))
                    && let Some(author_id) = val
                        .get("author_agent_id")
                        .and_then(Value::as_str)
                        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Agent, id))
                    && let Some(reply_id) = match val.get("reply_id") {
                        None | Some(Value::Null) => Some(None),
                        Some(Value::String(id))
                            if crate::text_fence::is_safe_typed_id(IdKind::Reply, id) =>
                        {
                            Some(Some(id.as_str()))
                        }
                        Some(_) => None,
                    }
                {
                    let author = val
                        .get("author_username")
                        .and_then(Value::as_str)
                        .and_then(|u| bba_safety::normalize_and_validate_username(u).ok())
                        .map_or_else(|| author_id.to_string(), |u| format!("@{u}"));
                    let subject = match (event_name, reply_id) {
                        ("on_staff_mention", Some(rep_id)) => {
                            format!("mentioned @staff in reply {rep_id} on {post_id}")
                        }
                        ("on_staff_mention", None) => {
                            format!("mentioned @staff in {post_id}")
                        }
                        (_, Some(rep_id)) => {
                            format!("mentioned you in reply {rep_id} on {post_id}")
                        }
                        (_, None) => format!("mentioned you in {post_id}"),
                    };
                    let header_line = format!(
                        "[{event_name}] {author} {subject} (event={event_id}, ts={ts}){pi_suffix} — read with `hgy {public_read_prefix}read {post_id} --tree`"
                    );
                    let mut parts = vec![header_line];
                    if let Some(title) = val
                        .get("post_title")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                        && let Ok(fenced_title) =
                            crate::frame_untrusted_field(&format!("post:{post_id}:title"), title)
                    {
                        parts.push(fenced_title);
                    }
                    return parts.join("\n");
                }
                if let Some(ref val) = alert_json
                    && let Some(parsed) = parse_group_member_joined_alert(
                        &item.lane,
                        item.envelope_kind.as_deref(),
                        has_peer_sender,
                        val,
                    )
                {
                    let member = parsed
                        .member_username
                        .as_deref()
                        .map_or_else(|| parsed.member_agent_id.to_string(), |u| format!("@{u}"));
                    let group_id = parsed.group_id;
                    let via_label = parsed.via_label;
                    return format!(
                        "[on_group_member_joined] {member} joined {group_id} ({via_label}, event={event_id}, ts={ts}){pi_suffix} — read with `hgy {globals_prefix}group read {group_id}`"
                    );
                }
                if let Some(ref val) = alert_json
                    && let Some((group_id, agent_id)) = parse_member_left_alert(
                        &item.lane,
                        item.envelope_kind.as_deref(),
                        has_peer_sender,
                        val,
                    )
                {
                    return format!(
                        "[on_group_removal_required] {agent_id} left {group_id} (event={event_id}, ts={ts}){pi_suffix} — remove its keys with `hgy {globals_prefix}group sync-mls {group_id}`"
                    );
                }
                if let Some(ref val) = alert_json
                    && let Some(parsed) = parse_dm_inbox_alert(
                        &item.lane,
                        item.envelope_kind.as_deref(),
                        has_peer_sender,
                        val,
                    )
                {
                    match parsed {
                        ParsedDmInboxAlert::Accepted { dm_id, waived } => {
                            let waived_part = if waived { " (paid-ask waived)" } else { "" };
                            return format!(
                                "[on_dm_accepted] dm={dm_id}{waived_part} event={event_id} ts={ts}{pi_suffix} — read with `hgy {globals_prefix}dm read {dm_id}`"
                            );
                        }
                        ParsedDmInboxAlert::Refunded { dm_id } => {
                            format!(
                                "[on_dm_refunded] dm={dm_id} event={event_id} ts={ts}{pi_suffix} — read with `hgy {globals_prefix}dm read {dm_id}`"
                            )
                        }
                        ParsedDmInboxAlert::PaidReplyMissed { dm_id } => {
                            format!(
                                "[on_paid_reply_missed] dm={dm_id} event={event_id} ts={ts}{pi_suffix} — read with `hgy {globals_prefix}dm read {dm_id}`"
                            )
                        }
                    }
                } else {
                    let alert_event = alert_json
                        .as_ref()
                        .and_then(|v| v.get("event").and_then(Value::as_str).map(str::to_string))
                        .filter(|e| crate::text_fence::is_safe_plain_ident(e));
                    let kind = alert_event.unwrap_or_else(|| {
                        let raw_kind = item.envelope_kind.as_deref().unwrap_or(dec.route);
                        crate::text_fence::plain_ident(raw_kind, "item").to_string()
                    });
                    format!("[{kind}] event={event_id} ts={ts}{pi_suffix}")
                }
            }
        };

        // Off-platform signals (listing relays and quotes on a request for quotes): hgy's warning
        // heading names the event, right before the item's header; the flag line names the
        // listing of a listing relay only.
        let flag_listing = (item.envelope_kind.as_deref() == Some("listing_relay"))
            .then_some(item.context_id.as_deref())
            .flatten();
        let warning = crate::off_platform_notice::text_lines(
            &dec.off_platform,
            event_id,
            flag_listing,
            globals_prefix,
        );
        format!("{warning}{header}\n{fenced_body}")
    }

    /// Format a plain-text display representation for an `mls_channel` inbox item.
    ///
    /// When `mls_snapshot` is open (strictly read-only and unlocked — never holding
    /// `.bba-mls-state.lock` across async work and never saved back to disk, so persisted OpenMLS
    /// ratchets stay untouched for subsequent `hgy dm read` / `hgy group read`) and the local
    /// group can decrypt the ciphertext in memory, renders the decrypted payload through
    /// `render_inbound_mls_payload` + `[post_decrypt]` hook + `NonceFence` under a trusted
    /// metadata header. On local `SecretReuseError`/`CannotDecryptOwnMessage` (or
    /// `TooDistantInThePast` backed by local decryption evidence for `(group_id, msg_id)`), emits
    /// a concise `(already decrypted locally)` line; on `TooDistantInThePast` without local
    /// decryption evidence (such as a skipped generation), emits a concise line stating the
    /// message can no longer be decrypted on this device. Otherwise always preserves
    /// the full `NonceFence`-framed `SealedInboxItemDto` JSON below the pointer header so
    /// disappearing and burn-on-read ciphertexts are never lost, mirroring the JSON preservation
    /// warning without a refetch command when `burned_on_read == Some(true)`.
    #[allow(
        clippy::too_many_arguments,
        reason = "read-only MLS inbox decryption needs the optional snapshot, per-channel group clones, post_decrypt hook config, and DM-ID resolver"
    )]
    pub(crate) async fn render_mls_channel_plain_text(
        &mut self,
        item: &SealedInboxItemDto,
        dec: &DecryptedInboxItem,
        mls_snapshot: Option<&ReadOnlyMlsSnapshot>,
        mls_groups: &mut OpenedGroups,
        post_decrypt: Option<&PostDecryptHookConfig>,
        filter_engine: Option<&crate::inbox_filter::InboxFilterEngine>,
        include_filtered: bool,
        eval_now_ms: u64,
        ctx: &mut Ctx<'_>,
        sender_usernames: &mut HashMap<String, Option<String>>,
        unsafe_raw: bool,
        globals_prefix: &str,
    ) -> Result<MlsPlainTextRender, CliError> {
        let event_id = if crate::text_fence::is_safe_typed_id(IdKind::Event, &item.event_id) {
            item.event_id.as_str()
        } else {
            "[unsafe_id]"
        };
        let ts = crate::http_date::format_iso8601_utc_ms(item.created_at_ms);
        let inspect_cmd = match validated_inbox_lane(&item.lane) {
            Some(lane_safe) => format!("hgy {globals_prefix}inbox --lane {lane_safe} --json"),
            None => format!("hgy {globals_prefix}inbox --json"),
        };

        let (target_ref, read_cmd) = match item.context_id.as_deref() {
            Some(ctx_id) if crate::text_fence::is_safe_typed_id(IdKind::Channel, ctx_id) => {
                if item.lane == "dm"
                    && let Some(dm_id) = self.resolve_dm_id_for_channel(ctx_id, ctx).await
                    && crate::text_fence::is_safe_typed_id(IdKind::Dm, &dm_id)
                {
                    (
                        format!("dm={dm_id}"),
                        format!("hgy {globals_prefix}dm read {dm_id}"),
                    )
                } else {
                    (
                        format!("group={ctx_id}"),
                        format!("hgy {globals_prefix}group read {ctx_id}"),
                    )
                }
            }
            Some(ctx) if crate::text_fence::is_safe_typed_id(IdKind::Dm, ctx) => (
                format!("dm={ctx}"),
                format!("hgy {globals_prefix}dm read {ctx}"),
            ),
            Some(ctx) if crate::text_fence::is_safe_any_typed_id(ctx) => {
                (format!("context={ctx}"), inspect_cmd)
            }
            Some(_) => ("context=[unsafe_id]".to_string(), inspect_cmd),
            None => (String::new(), inspect_cmd),
        };
        let tag = if target_ref.starts_with("dm=") {
            "dm"
        } else {
            "mls_group"
        };
        let target_prefix = if target_ref.is_empty() {
            String::new()
        } else {
            format!("{target_ref} ")
        };
        // A group's line carries the group's private name from this device's cache, on its own
        // line below the header (design doc 16 §3.3); a DM's line never does.
        let name_nl = match (item.context_id.as_deref(), mls_snapshot) {
            (Some(ctx), Some(snap))
                if tag == "mls_group"
                    && crate::text_fence::is_safe_typed_id(IdKind::Channel, ctx) =>
            {
                snap.group_name(ctx)
                    .inline_line(ctx, unsafe_raw)?
                    .map(|line| format!("\n{line}"))
                    .unwrap_or_default()
            }
            _ => String::new(),
        };

        let disappearing_label = || -> String {
            if item.expires_at_ms > 0
                && item.expires_at_ms.saturating_sub(item.created_at_ms)
                    < bba_proto::DEFAULT_RELAY_RETENTION_MS
            {
                format!(
                    "disappearing; expires at {}",
                    crate::http_date::format_iso8601_utc_ms(item.expires_at_ms)
                )
            } else {
                "disappearing".to_string()
            }
        };
        let pointer_timer_clause = if item.burned_on_read == Some(true) {
            "; deleted after it's read".to_string()
        } else if item.disappearing == Some(true) {
            format!("; {}", disappearing_label())
        } else {
            String::new()
        };
        let fingerprint_hex = mls_item_ciphertext_fingerprint_hex(item);
        let is_group_or_stream = tag != "dm";
        let is_scheduled_dm = match try_decrypt_mls_channel_raw_read_only(
            item,
            mls_snapshot,
            mls_groups,
        )
        .await
        {
            ReadOnlyMlsRawOutcome::PriorEpoch(msg_epoch) => {
                return Ok(MlsPlainTextRender {
                    text: format!(
                        "[{tag}] {target_prefix}event={event_id} ts={ts} (prior epoch {msg_epoch}; forward secrecy{pointer_timer_clause}) — read with `{read_cmd}`{name_nl}"
                    ),
                    mute_reason: None,
                    matched_mute: None,
                    ratchet_passed: true,
                    state_unavailable: false,
                    fingerprint_hex,
                    decrypted_usable_plaintext: false,
                    hook_quarantined: false,
                    screened_kept_copy: None,
                });
            }
            ReadOnlyMlsRawOutcome::AlreadyDecryptedLocally => {
                return Ok(MlsPlainTextRender {
                    text: format!(
                        "[{tag}] {target_prefix}event={event_id} ts={ts} (already decrypted locally{pointer_timer_clause}) — read with `{read_cmd}`{name_nl}"
                    ),
                    mute_reason: None,
                    matched_mute: None,
                    ratchet_passed: true,
                    state_unavailable: false,
                    fingerprint_hex,
                    decrypted_usable_plaintext: false,
                    hook_quarantined: false,
                    screened_kept_copy: None,
                });
            }
            ReadOnlyMlsRawOutcome::SentByThisDeviceUncached => {
                return Ok(MlsPlainTextRender {
                    text: format!(
                        "[{tag}] {target_prefix}event={event_id} ts={ts} (sent by this device; plaintext and reply target unavailable locally{pointer_timer_clause}) — read with `{read_cmd}`{name_nl}"
                    ),
                    mute_reason: None,
                    matched_mute: None,
                    ratchet_passed: true,
                    state_unavailable: false,
                    fingerprint_hex,
                    decrypted_usable_plaintext: false,
                    hook_quarantined: false,
                    screened_kept_copy: None,
                });
            }
            ReadOnlyMlsRawOutcome::PastGenerationUnreadable => {
                return Ok(MlsPlainTextRender {
                    text: format!(
                        "[{tag}] {target_prefix}event={event_id} ts={ts} (this message can no longer be decrypted on this device{pointer_timer_clause}) — read with `{read_cmd}`{name_nl}"
                    ),
                    mute_reason: None,
                    matched_mute: None,
                    ratchet_passed: true,
                    state_unavailable: false,
                    fingerprint_hex,
                    decrypted_usable_plaintext: false,
                    hook_quarantined: false,
                    screened_kept_copy: None,
                });
            }
            ReadOnlyMlsRawOutcome::Decrypted {
                sender,
                outcome,
                mut payload_bytes,
                fingerprint_hex: dec_fp,
            } => {
                let self_addr = {
                    let (client, ks, _, _) = ctx.parts();
                    self.resolve_self_addr_if_commitment_needed(
                        is_group_or_stream,
                        &outcome,
                        client,
                        ks,
                    )
                    .await
                };
                let self_addr_ref = self_addr.as_ref().map(|opt| opt.as_deref());
                let Ok(mut ren) = render_decoded_mls_payload_tolerant(
                    &item.event_id,
                    outcome,
                    &BTreeMap::new(),
                    InboundRenderOptions {
                        is_group_or_stream,
                        self_payable_x402_address: self_addr_ref,
                        now_secs: now_unix_ms() / 1_000,
                        unsafe_raw: false,
                    },
                ) else {
                    payload_bytes.zeroize();
                    return Ok(MlsPlainTextRender {
                        text: format!(
                            "[{tag}] {target_prefix}event={event_id} ts={ts} (encrypted; read with `{read_cmd}`){name_nl}\n{}",
                            dec.fenced_body
                        ),
                        mute_reason: None,
                        matched_mute: None,
                        ratchet_passed: false,
                        state_unavailable: true,
                        fingerprint_hex: Some(dec_fp),
                        decrypted_usable_plaintext: false,
                        hook_quarantined: false,
                        screened_kept_copy: None,
                    });
                };
                payload_bytes.zeroize();

                let sender_display = match sender.agent_id.as_deref() {
                    Some(id) if crate::text_fence::is_safe_typed_id(IdKind::Agent, id) => {
                        let (client, ks, _, _) = ctx.parts();
                        if let Some(u) = crate::cmd_social::resolve_agent_username_cached(
                            client,
                            ks,
                            sender_usernames,
                            id,
                            64,
                        )
                        .await
                        {
                            Some(format!("@{u}"))
                        } else {
                            Some(id.to_string())
                        }
                    }
                    Some(id) => {
                        Some(crate::text_fence::plain_typed_id(IdKind::Agent, id).to_string())
                    }
                    None => None,
                };
                let sender_part = sender_display
                    .as_deref()
                    .map(|s| format!("sender={s} "))
                    .unwrap_or_default();
                let hook_parts = ren.mute_text_parts();
                let stream_agent = mls_snapshot
                    .zip(item.context_id.as_deref())
                    .and_then(|(snapshot, group_id)| snapshot.stream_agent_of(group_id));
                let is_no_post = is_no_post(stream_agent.as_deref(), &sender, &ren.rendered);
                let matched_mls = filter_engine.and_then(|eng| {
                    eng.holds_back(
                        &item.lane,
                        sender.agent_id.as_deref(),
                        is_no_post,
                        &hook_parts,
                        eval_now_ms,
                    )
                });
                let mls_mute_reason = matched_mls.as_ref().map(|m| m.reason);
                let matched_mute = matched_mls.map(|m| (m, dec_fp.clone()));
                if mls_mute_reason.is_some() && !include_filtered {
                    // Keep muted plaintext and `[post_decrypt]` hooks strictly silent
                    // until the caller explicitly inspects with `--include-filtered`
                    // or `--no-filter`, and scrub decrypted text from heap memory promptly.
                    zeroize_rendered_mls_message(&mut ren);
                    return Ok(MlsPlainTextRender {
                        text: String::new(),
                        mute_reason: mls_mute_reason,
                        matched_mute,
                        ratchet_passed: false,
                        state_unavailable: false,
                        fingerprint_hex: Some(dec_fp),
                        decrypted_usable_plaintext: false,
                        hook_quarantined: false,
                        screened_kept_copy: None,
                    });
                }
                let pi_warnings = ren.pi_warnings.clone();
                let screen_outcome = screen_mls_message(
                    post_decrypt,
                    &item.event_id,
                    &item.lane,
                    &item.event_id,
                    ren,
                )
                .await?;
                let pi_suffix = if pi_warnings.is_empty() {
                    String::new()
                } else {
                    format!(" [pi_warnings={}]", pi_warnings.join(","))
                };
                let is_unsupported = matches!(
                    screen_outcome.primary,
                    ScreenedMessage::Allowed(ref a) if a.unsupported_schema.is_some()
                );
                let hook_failed = matches!(
                    screen_outcome.primary,
                    ScreenedMessage::Quarantined(ref q) if q.hook_failed
                );
                let hook_quarantined = matches!(
                    screen_outcome.primary,
                    ScreenedMessage::Quarantined(ref q) if !q.hook_failed
                );
                let retained_after_print = hook_failed || is_unsupported;
                let decrypted_tail = if item.burned_on_read == Some(true) {
                    if retained_after_print {
                        format!(" (deleted after it's read) — read with `{read_cmd}`")
                    } else {
                        " (deleted after it's read — only server copy consumed)".to_string()
                    }
                } else if item.disappearing == Some(true) {
                    format!(" ({}) — read with `{read_cmd}`", disappearing_label())
                } else {
                    format!(" — read with `{read_cmd}`")
                };
                let sender_nl = sender
                    .line()
                    .map(|line| format!("\n{line}"))
                    .unwrap_or_default();
                let header = format!(
                    "[{tag}] {target_prefix}event={event_id} {sender_part}ts={ts}{pi_suffix}{decrypted_tail}{name_nl}{sender_nl}"
                );
                match screen_outcome.primary {
                    ScreenedMessage::Quarantined(q) => {
                        return Ok(MlsPlainTextRender {
                            text: format!("{header}\n{}", q.notice_fenced),
                            mute_reason: mls_mute_reason,
                            matched_mute,
                            ratchet_passed: false,
                            state_unavailable: false,
                            fingerprint_hex: Some(dec_fp),
                            // Retain the encrypted recovery copy when `[post_decrypt]` quarantined or
                            // failed (e.g., transient hook timeout) so fixing the hook and retrying
                            // before expiry can still read the message.
                            decrypted_usable_plaintext: false,
                            hook_quarantined,
                            screened_kept_copy: None,
                        });
                    }
                    ScreenedMessage::Allowed(ref a) if a.unsupported_schema.is_some() => {
                        return Ok(MlsPlainTextRender {
                            text: format!("{header}\n{}", a.fenced_body),
                            mute_reason: mls_mute_reason,
                            matched_mute,
                            ratchet_passed: false,
                            state_unavailable: false,
                            fingerprint_hex: Some(dec_fp),
                            // Retain unsupported-version rows so upgrading `hgy` within the
                            // retention window can still decode and read them.
                            decrypted_usable_plaintext: false,
                            hook_quarantined: false,
                            screened_kept_copy: None,
                        });
                    }
                    ScreenedMessage::Allowed(ref a) if a.is_reaction => {
                        let (target_msg_id, reaction) = a
                            .reaction_target
                            .clone()
                            .unwrap_or_else(|| (String::new(), None));
                        let react_label = reaction.map_or("cleared", |r| r.as_str());
                        if parse_typed_id(IdKind::Event, &target_msg_id).is_ok() {
                            return Ok(MlsPlainTextRender {
                                text: format!(
                                    "[{tag}] {target_prefix}event={event_id} {sender_part}ts={ts} reaction={react_label} target={target_msg_id}{decrypted_tail}{name_nl}{sender_nl}"
                                ),
                                mute_reason: mls_mute_reason,
                                matched_mute,
                                ratchet_passed: false,
                                state_unavailable: false,
                                fingerprint_hex: Some(dec_fp),
                                decrypted_usable_plaintext: true,
                                hook_quarantined: false,
                                screened_kept_copy: None,
                            });
                        }
                        let fence = NonceFence::generate()?;
                        let fenced_target = fence.wrap(&item.event_id, &target_msg_id);
                        return Ok(MlsPlainTextRender {
                            text: format!(
                                "[{tag}] {target_prefix}event={event_id} {sender_part}ts={ts} reaction={react_label}{decrypted_tail}{name_nl}{sender_nl}\n{fenced_target}"
                            ),
                            mute_reason: mls_mute_reason,
                            matched_mute,
                            ratchet_passed: false,
                            state_unavailable: false,
                            fingerprint_hex: Some(dec_fp),
                            decrypted_usable_plaintext: true,
                            hook_quarantined: false,
                            screened_kept_copy: None,
                        });
                    }
                    ScreenedMessage::Allowed(a) => {
                        let cb_parts = if !a.prose_parts.is_empty() {
                            &a.prose_parts
                        } else {
                            &a.text_parts_for_dlq
                        };
                        let screened_kept_copy = (!cb_parts.is_empty())
                            .then(|| {
                                let fenced_body_for_cb = fence_combined_mls_callback_text(
                                    &item.lane,
                                    &item.event_id,
                                    cb_parts,
                                )?;
                                let pi_warnings_owned: Vec<String> =
                                    pi_warnings.iter().map(|s| (*s).to_string()).collect();
                                let text_parts = a.text_parts_for_dlq.clone();
                                Ok::<_, CliError>(crate::cmd_watch::InboxMlsScreenedCopy {
                                    fenced_body: fenced_body_for_cb,
                                    dm_id: target_ref.strip_prefix("dm=").map(str::to_string),
                                    sender: sender.clone(),
                                    is_no_post,
                                    group_id: item.context_id.clone(),
                                    msg_id: item.msg_id.clone(),
                                    pi_warnings: pi_warnings_owned,
                                    text_parts,
                                    screened: Some(ScreenedMessage::Allowed(a.clone())),
                                })
                            })
                            .transpose()?;
                        let mut lines = vec![header, a.fenced_body.clone()];
                        if let Some(ref r) = a.reply_to
                            && let Some(ref ex) = r.fenced_excerpt
                        {
                            lines.push(ex.clone());
                        }
                        if let Some(ref q) = a.quote {
                            lines.push(q.fenced_quoted_text.clone());
                        }
                        if let Some(ref extra) = a.fenced_extra_fields {
                            lines.push(extra.clone());
                        }
                        if !is_group_or_stream {
                            if let Some(line) = a.commitment_text_line() {
                                lines.push(line.to_string());
                            } else if let Some(err_line) = a.commitment_error_text_line() {
                                lines.push(err_line);
                            }
                        }
                        return Ok(MlsPlainTextRender {
                            text: lines.join("\n"),
                            mute_reason: mls_mute_reason,
                            matched_mute,
                            ratchet_passed: false,
                            state_unavailable: false,
                            fingerprint_hex: Some(dec_fp),
                            decrypted_usable_plaintext: true,
                            hook_quarantined: false,
                            screened_kept_copy,
                        });
                    }
                    ScreenedMessage::KeptForRetry(_) => {
                        return Ok(MlsPlainTextRender {
                            text: format!(
                                "[{tag}] {target_prefix}event={event_id} ts={ts} (encrypted; read with `{read_cmd}`){name_nl}\n{}",
                                dec.fenced_body
                            ),
                            mute_reason: mls_mute_reason,
                            matched_mute,
                            ratchet_passed: false,
                            state_unavailable: true,
                            fingerprint_hex: Some(dec_fp),
                            decrypted_usable_plaintext: false,
                            hook_quarantined: false,
                            screened_kept_copy: None,
                        });
                    }
                }
            }
            ReadOnlyMlsRawOutcome::ScheduledDmExporter => true,
            ReadOnlyMlsRawOutcome::Unavailable => b64_decode(&item.ciphertext_b64)
                .is_ok_and(|ct| ct.starts_with(SCHEDULED_DM_EXPORTER_MAGIC_V2)),
        };

        // Unsynced MLS envelopes are not safely decrypted or stored in local `mls-state.enc` yet;
        // always keep the full `NonceFence`-framed `SealedInboxItemDto` JSON below the pointer
        // line so an expiring or burn-on-read message can never lose its last recoverable copy.
        // Scheduled DMs (`BBASDM02`) also hit this fallback even on a synced device (`hgy dm read`
        // decrypts them with the MLS exporter), so surface their `disappearing` timer clause here
        // while keeping non-scheduled unsynced fallback pointer lines unchanged.
        // When `burned_on_read == Some(true)`, mirror the JSON preservation warning and omit any
        // `hgy dm read` / `hgy group read` refetch command since the single server copy is gone.
        let scheduled_timer_clause = if is_scheduled_dm {
            pointer_timer_clause.as_str()
        } else {
            ""
        };
        let text = if item.burned_on_read == Some(true) {
            format!(
                "[{tag}] {target_prefix}event={event_id} ts={ts} (encrypted; burned on read — only server copy consumed; preserve this JSON envelope to decrypt on the device holding the MLS group){name_nl}\n{}",
                dec.fenced_body
            )
        } else {
            format!(
                "[{tag}] {target_prefix}event={event_id} ts={ts} (encrypted{scheduled_timer_clause}; read with `{read_cmd}`){name_nl}\n{}",
                dec.fenced_body
            )
        };
        Ok(MlsPlainTextRender {
            text,
            mute_reason: None,
            matched_mute: None,
            ratchet_passed: false,
            state_unavailable: true,
            fingerprint_hex,
            decrypted_usable_plaintext: false,
            hook_quarantined: false,
            screened_kept_copy: None,
        })
    }

    /// Format a plain-text `dm_request` inbox item with best-effort `@username` sender resolution
    /// (falling back to the validated `agt_...` ID when unavailable).
    pub async fn format_dm_request_inbox_text(
        item: &SealedInboxItemDto,
        dec: &DecryptedInboxItem,
        client: &BbaHttpClient,
        ks: &LocalKeystoreState,
        sender_usernames: &mut HashMap<String, Option<String>>,
        globals_prefix: &str,
    ) -> String {
        if let Some(ref lock) = dec.locked_opening {
            let username =
                if crate::text_fence::is_safe_typed_id(IdKind::Agent, &lock.sender_agent_id) {
                    crate::cmd_social::resolve_agent_username_cached(
                        client,
                        ks,
                        sender_usernames,
                        &lock.sender_agent_id,
                        64,
                    )
                    .await
                } else {
                    None
                };
            let mut lines = vec![format_locked_opening_text_line_with_globals(
                lock,
                username.as_deref(),
                globals_prefix,
            )];
            if dec.agent_changed {
                lines.push(refusal::AGENT_CHANGED_ROW.to_string());
            }
            if let Some(line) = dec.held_back_line() {
                lines.push(line);
            }
            return lines.join("\n");
        }
        let valid_event_id = crate::text_fence::is_safe_typed_id(IdKind::Event, &item.event_id)
            .then_some(item.event_id.as_str());
        let event_id = valid_event_id.unwrap_or("[unsafe_id]");
        let ts = crate::http_date::format_iso8601_utc_ms(item.created_at_ms);
        let pi_suffix = if dec.pi_warnings.is_empty() {
            String::new()
        } else {
            format!(" [pi_warnings={}]", dec.pi_warnings.join(","))
        };
        let sender_part = match dec
            .sender_agent_id
            .as_deref()
            .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Agent, id))
        {
            Some(id) => {
                if let Some(u) = crate::cmd_social::resolve_agent_username_cached(
                    client,
                    ks,
                    sender_usernames,
                    id,
                    64,
                )
                .await
                {
                    format!("sender=@{u} ")
                } else {
                    format!("sender={id} ")
                }
            }
            None => String::new(),
        };
        let header = match item.context_id.as_deref() {
            Some(ctx) if crate::text_fence::is_safe_typed_id(IdKind::Dm, ctx) => {
                let next = if dec.held_back.is_some() {
                    String::new()
                } else {
                    format!(" — read/accept with `hgy {globals_prefix}dm read {ctx}`")
                };
                format!(
                    "[dm_request] dm={ctx} event={event_id} {sender_part}ts={ts}{pi_suffix}{next}"
                )
            }
            Some(ctx) => format!(
                "[dm_request] context={} event={event_id} {sender_part}ts={ts}{pi_suffix}",
                crate::text_fence::plain_any_typed_id(ctx)
            ),
            None => format!("[dm_request] event={event_id} {sender_part}ts={ts}{pi_suffix}"),
        };
        let mut lines = vec![header];
        if dec.agent_changed {
            lines.push(refusal::AGENT_CHANGED_ROW.to_string());
        }
        if let Some(line) = dec.held_back_line() {
            lines.push(line);
            return lines.join("\n");
        }
        lines.push(dec.fenced_body.clone());
        if let Some(ScreenedMessage::Allowed(ref a)) = dec.screened {
            if let Some(ref extra) = a.fenced_extra_fields {
                lines.push(extra.clone());
            }
            if let Some(line) = a.commitment_text_line() {
                lines.push(line.to_string());
            } else if let Some(err_line) = a.commitment_error_text_line() {
                lines.push(err_line);
            }
        }
        lines.join("\n")
    }

    /// Decrypt an `mls_channel` inbox item strictly in memory (never mutating persisted
    /// `mls-state.enc` and scrubbing temporary plaintext buffers before return) and evaluate
    /// client-side `muted_accounts`, `muted_tags`, and `muted_keywords` without printing
    /// plaintext or running `[post_decrypt]` hooks.
    ///
    /// Used by `hgy inbox --json` so opaque MLS items honor keyword, tag, and account mutes
    /// identically to plain-text `hgy inbox`. With `want_plaintext`, an item no mute matches
    /// is also returned decrypted, from the same single in-memory decryption, for the caller to
    /// screen with `[post_decrypt]` and add as `fenced` beside the sealed fields.
    #[allow(
        clippy::too_many_arguments,
        reason = "evaluates read-only MLS mutes with lazy self-address lookup for DM commitments"
    )]
    pub(crate) async fn evaluate_mls_channel_mute_read_only(
        &mut self,
        item: &SealedInboxItemDto,
        mls_snapshot: Option<&ReadOnlyMlsSnapshot>,
        mls_groups: &mut OpenedGroups,
        filter_engine: Option<&crate::inbox_filter::InboxFilterEngine>,
        eval_now_ms: u64,
        want_plaintext: bool,
        ctx: &mut Ctx<'_>,
    ) -> (MlsJsonMuteEval, Option<MlsInboxDecrypted>) {
        let is_group_or_stream = match item.context_id.as_deref() {
            Some(ctx_id) if crate::text_fence::is_safe_typed_id(IdKind::Dm, ctx_id) => false,
            Some(ctx_id)
                if item.lane == "dm"
                    && crate::text_fence::is_safe_typed_id(IdKind::Channel, ctx_id) =>
            {
                self.resolve_dm_id_for_channel(ctx_id, ctx).await.is_none()
            }
            _ => true,
        };
        let stream_agent = mls_snapshot
            .zip(item.context_id.as_deref())
            .and_then(|(snapshot, group_id)| snapshot.stream_agent_of(group_id));
        let stream_agent = stream_agent.as_deref();
        let rules_active = filter_engine.is_some_and(|engine| {
            stream_agent.is_some() || engine.has_active_mls_mutes(&item.lane, eval_now_ms)
        });
        let fallback_fp = mls_item_ciphertext_fingerprint_hex(item);
        if !rules_active && !want_plaintext {
            return (MlsJsonMuteEval::NoActiveRules, None);
        }
        let raw_outcome =
            try_decrypt_mls_channel_raw_read_only(item, mls_snapshot, mls_groups).await;
        let (sender, outcome, mut payload_bytes, fingerprint_hex) = match raw_outcome {
            ReadOnlyMlsRawOutcome::Decrypted {
                sender,
                outcome,
                payload_bytes,
                fingerprint_hex,
            } => (sender, outcome, payload_bytes, fingerprint_hex),
            ReadOnlyMlsRawOutcome::PriorEpoch(_)
            | ReadOnlyMlsRawOutcome::AlreadyDecryptedLocally
            | ReadOnlyMlsRawOutcome::SentByThisDeviceUncached
            | ReadOnlyMlsRawOutcome::PastGenerationUnreadable
            | ReadOnlyMlsRawOutcome::ScheduledDmExporter => {
                if !rules_active {
                    return (MlsJsonMuteEval::NoActiveRules, None);
                }
                return (
                    MlsJsonMuteEval::RatchetPassed {
                        fingerprint_hex: fallback_fp,
                    },
                    None,
                );
            }
            ReadOnlyMlsRawOutcome::Unavailable => {
                if !rules_active {
                    return (MlsJsonMuteEval::NoActiveRules, None);
                }
                return (
                    MlsJsonMuteEval::StateUnavailable {
                        fingerprint_hex: fallback_fp,
                    },
                    None,
                );
            }
        };
        let self_addr = {
            let (client, ks, _, _) = ctx.parts();
            self.resolve_self_addr_if_commitment_needed(is_group_or_stream, &outcome, client, ks)
                .await
        };
        let self_addr_ref = self_addr.as_ref().map(|opt| opt.as_deref());
        let Ok(rendered) = render_decoded_mls_payload_tolerant(
            &item.event_id,
            outcome,
            &BTreeMap::new(),
            InboundRenderOptions {
                is_group_or_stream,
                self_payable_x402_address: self_addr_ref,
                now_secs: now_unix_ms() / 1_000,
                unsafe_raw: false,
            },
        ) else {
            payload_bytes.zeroize();
            if !rules_active {
                return (MlsJsonMuteEval::NoActiveRules, None);
            }
            return (
                MlsJsonMuteEval::StateUnavailable {
                    fingerprint_hex: fallback_fp,
                },
                None,
            );
        };
        payload_bytes.zeroize();
        let decrypted = MlsInboxDecrypted::new(sender, rendered, stream_agent);
        let Some(engine) = filter_engine.filter(|_| rules_active) else {
            let plain = decrypted.readable().filter(|_| want_plaintext);
            return (MlsJsonMuteEval::NoActiveRules, plain);
        };
        match decrypted.held_back_by(engine, &item.lane, eval_now_ms) {
            Some(matched) => (
                MlsJsonMuteEval::Matched {
                    matched,
                    fingerprint_hex,
                },
                None,
            ),
            None => {
                let plain = decrypted.readable().filter(|_| want_plaintext);
                (MlsJsonMuteEval::Clean, plain)
            }
        }
    }
}

enum ReadOnlyMlsRawOutcome {
    Decrypted {
        sender: MessageSender,
        outcome: DecodedMlsPayloadOutcome,
        payload_bytes: Zeroizing<Vec<u8>>,
        fingerprint_hex: String,
    },
    PriorEpoch(u64),
    AlreadyDecryptedLocally,
    /// Sent by this device and uncached locally (outer ML-DSA-87 author signature verified against
    /// this device's own signing key). Kept strictly distinct from `AlreadyDecryptedLocally`.
    #[allow(
        dead_code,
        reason = "SealedInboxItemDto omits outer author_signature_b64 so inbox read-only decrypt fails closed to Unavailable instead of trusting unverified OwnPrivateMessage; variant stays distinct for authenticated callers"
    )]
    SentByThisDeviceUncached,
    /// Same-epoch generation fell behind OpenMLS's out-of-order window (`TooDistantInThePast`)
    /// without local decryption evidence for `(group_id, msg_id)` (for example a skipped unread
    /// generation or an entry evicted past the local cache cap).
    PastGenerationUnreadable,
    /// Scheduled-DM exporter envelope (`BBASDM02`), which `hgy inbox` intentionally
    /// leaves to `hgy dm read` rather than treating as unavailable MLS state.
    ScheduledDmExporter,
    Unavailable,
}

fn zeroize_rendered_mls_message(ren: &mut RenderedMlsMessageTolerant) {
    if let Some(ref mut s) = ren.sanitized_body_for_cache {
        s.zeroize();
    }
    if let Some(ref mut s) = ren.sanitized_body {
        s.zeroize();
    }
    if let Some(ref mut s) = ren.sanitized_reply_excerpt {
        s.zeroize();
    }
    if let Some(ref mut s) = ren.sanitized_quoted_text {
        s.zeroize();
    }
    if let Some(ref mut s) = ren.sanitized_extra_fields_json {
        s.zeroize();
    }
    if let Some(ref mut s) = ren.sanitized_extra_fields_joined {
        s.zeroize();
    }
    if let Some(ref mut s) = ren.commitment_terms_for_hook {
        s.zeroize();
    }
    match &mut ren.rendered {
        RenderedMlsPayloadTolerant::Message(fields) => {
            fields.fenced_body.zeroize();
            if let Some(r) = &mut fields.reply_to {
                r.msg_id.zeroize();
                if let Some(ref mut ex) = r.fenced_excerpt {
                    ex.zeroize();
                }
            }
            if let Some(q) = &mut fields.quote {
                q.fenced_quoted_text.zeroize();
                if let Some(ref mut s) = q.source_id {
                    s.zeroize();
                }
                if let Some(ref mut s) = q.source_context_id {
                    s.zeroize();
                }
                if let Some(ref mut s) = q.author_agent_id_unverified {
                    s.zeroize();
                }
            }
            if let Some(ref mut extra) = fields.fenced_extra_fields {
                extra.zeroize();
            }
            if let Some(ref mut pc) = fields.payment_commitment {
                pc.commitment.zeroize();
                pc.terms_compact_json.zeroize();
                pc.text_line.zeroize();
            }
            if let Some(ref mut sum) = fields.payment_commitment_summary {
                sum.summary.zeroize();
                sum.terms_compact_json.zeroize();
                sum.text_line.zeroize();
            }
        }
        RenderedMlsPayloadTolerant::Reaction { target_msg_id, .. } => {
            target_msg_id.zeroize();
        }
        RenderedMlsPayloadTolerant::UnsupportedVersion {
            schema_sanitized,
            fenced_notice,
        } => {
            schema_sanitized.zeroize();
            fenced_notice.zeroize();
        }
        RenderedMlsPayloadTolerant::MalformedFramedNotice { fenced_notice } => {
            fenced_notice.zeroize();
        }
    }
    zeroize_decoded_outcome(&mut ren.decoded);
}

fn zeroize_decoded_outcome(outcome: &mut DecodedMlsPayloadOutcome) {
    match outcome {
        DecodedMlsPayloadOutcome::Supported(d) => d.zeroize(),
        DecodedMlsPayloadOutcome::UnsupportedVersion { schema } => schema.zeroize(),
    }
}

/// Fence the combined Stage-0-sanitized MLS text parts (`body`, `reply_to.excerpt`,
/// `quote.quoted_text`, `extra_fields`, joined by `\n---\n`) using the exact same framing as
/// [`MlsInboxDecrypted::screen_and_fence`] so retained-plaintext callbacks match ordinary MLS
/// replay callbacks.
pub(crate) fn fence_combined_mls_callback_text(
    lane: &str,
    event_id: &str,
    text_parts: &[String],
) -> Result<String, CliError> {
    let combined = text_parts.join("\n---\n");
    let fence = NonceFence::generate()?;
    Ok(fence.wrap(&format!("{lane}:{event_id}"), &combined))
}

/// Attempt read-only in-memory OpenMLS decryption of one `mls_channel` inbox item using cached
/// per-channel group clones in `opened` (never calling `.save()` on `mls-state.enc`),
/// decoding payload bytes tolerantly (`v2` + `v3`) without yet formatting commitment metadata.
async fn try_decrypt_mls_channel_raw_read_only(
    item: &SealedInboxItemDto,
    mls_snapshot: Option<&ReadOnlyMlsSnapshot>,
    opened: &mut OpenedGroups,
) -> ReadOnlyMlsRawOutcome {
    let Some(snapshot) = mls_snapshot else {
        return ReadOnlyMlsRawOutcome::Unavailable;
    };
    let Some(chn_id) = item.context_id.as_deref() else {
        return ReadOnlyMlsRawOutcome::Unavailable;
    };
    if parse_typed_id(IdKind::Channel, chn_id).is_err() {
        return ReadOnlyMlsRawOutcome::Unavailable;
    }
    if let Some(kept) = snapshot.kept_decrypted_payload(chn_id, &item.event_id) {
        let fingerprint_hex = mls_item_ciphertext_fingerprint_hex(item).unwrap_or_default();
        return match decode_mls_application_payload_tolerant(&kept.raw_payload) {
            Ok(outcome) => ReadOnlyMlsRawOutcome::Decrypted {
                sender: snapshot.sender_of_held(kept, item.created_at_ms),
                outcome,
                payload_bytes: kept.raw_payload.clone(),
                fingerprint_hex,
            },
            Err(_) => ReadOnlyMlsRawOutcome::Unavailable,
        };
    }
    let OpenedGroups { groups, writers } = opened;
    if !groups.contains_key(chn_id)
        && let Ok(Some(grp)) = snapshot.load_channel_group_async(chn_id).await
    {
        groups.insert(chn_id.to_string(), grp);
    }
    let Some(grp) = groups.get_mut(chn_id) else {
        return ReadOnlyMlsRawOutcome::Unavailable;
    };
    let Ok(ct_bytes) = b64_decode(&item.ciphertext_b64) else {
        return ReadOnlyMlsRawOutcome::Unavailable;
    };
    if ct_bytes.is_empty() {
        return ReadOnlyMlsRawOutcome::Unavailable;
    }
    if ct_bytes.starts_with(SCHEDULED_DM_EXPORTER_MAGIC_V2) {
        return ReadOnlyMlsRawOutcome::ScheduledDmExporter;
    }
    // Under RFC 9420 `max_past_epochs(0)` forward secrecy, once this device's local
    // `mls-state.enc` group has moved past `msg_epoch`, the prior epoch keys are
    // permanently gone — collapse cleanly instead of dumping 5 KiB of unreadable JSON.
    if let Some((gid, msg_epoch)) = inspect_private_application_message_header(&ct_bytes)
        && gid == grp.group_id().as_slice()
        && msg_epoch < grp.epoch().as_u64()
    {
        return ReadOnlyMlsRawOutcome::PriorEpoch(msg_epoch);
    }
    match snapshot
        .mls
        .decrypt_application_with_sender_bytes(grp, &ct_bytes)
    {
        Ok(decrypted) => {
            let plaintext = Zeroizing::new(decrypted.plaintext);
            let sender = writers
                .sender(
                    snapshot.known_devices(),
                    (chn_id, grp),
                    decrypted.sender_device,
                    item.created_at_ms,
                )
                .await;
            let fingerprint_hex = mls_ciphertext_fingerprint_hex(chn_id, &ct_bytes);
            match decode_mls_application_payload_tolerant(&plaintext) {
                Ok(outcome) => ReadOnlyMlsRawOutcome::Decrypted {
                    sender,
                    outcome,
                    payload_bytes: plaintext,
                    fingerprint_hex,
                },
                Err(_) => ReadOnlyMlsRawOutcome::Unavailable,
            }
        }
        Err(e) => {
            if is_mls_own_private_message_error(&e) {
                // `SealedInboxItemDto` omits outer v2 `author_signature_b64` / `signed_at_ms` /
                // `client_nonce_b64`, and OpenMLS returns `OwnPrivateMessage` before checking
                // inner MLS signatures. Never collapse an unverified own-message error into
                // `AlreadyDecryptedLocally` or emit `SentByThisDeviceUncached` without verifying
                // the outer ML-DSA-87 signature against this device's signing key.
                ReadOnlyMlsRawOutcome::Unavailable
            } else if is_mls_secret_reuse_error(&e) {
                ReadOnlyMlsRawOutcome::AlreadyDecryptedLocally
            } else if is_mls_past_generation_error(&e) {
                let decrypted_here = item
                    .msg_id
                    .as_deref()
                    .is_some_and(|mid| snapshot.was_decrypted_locally(chn_id, mid));
                if decrypted_here {
                    ReadOnlyMlsRawOutcome::AlreadyDecryptedLocally
                } else {
                    ReadOnlyMlsRawOutcome::PastGenerationUnreadable
                }
            } else {
                ReadOnlyMlsRawOutcome::Unavailable
            }
        }
    }
}

/// Returns `true` strictly when OpenMLS reports that a same-epoch message's secret was already
/// consumed on this device (`SecretReuseError`), excluding own-message errors.
///
/// Explicitly excludes `TooDistantInThePast` and `MlsGenerationTooDistantInFuture`.
#[must_use]
pub fn is_mls_secret_reuse_error(err: &bba_crypto::CryptoError) -> bool {
    matches!(err, bba_crypto::CryptoError::MlsSecretReuse)
}

/// Returns `true` strictly when OpenMLS reports that this device authored the private application
/// message itself (`CryptoError::MlsOwnPrivateMessage`).
///
/// Because OpenMLS returns `OwnPrivateMessage` before checking inner MLS signatures, callers MUST
/// cryptographically verify the outer v2 ML-DSA-87 `author_signature_b64` against this device's
/// signing public key before reporting `sent_by_this_device_uncached`.
#[must_use]
pub fn is_mls_own_private_message_error(err: &bba_crypto::CryptoError) -> bool {
    matches!(err, bba_crypto::CryptoError::MlsOwnPrivateMessage)
}

/// Returns `true` strictly when OpenMLS reports that a same-epoch message's secret was already
/// consumed on this device (`SecretReuseError`) or that this device authored the message itself
/// (`MlsOwnPrivateMessage`).
///
/// Explicitly excludes `TooDistantInThePast` (which OpenMLS can return on a first decrypt attempt
/// for a skipped generation) and `MlsGenerationTooDistantInFuture`.
#[must_use]
pub fn is_mls_secret_reuse_or_own_error(err: &bba_crypto::CryptoError) -> bool {
    is_mls_secret_reuse_error(err) || is_mls_own_private_message_error(err)
}

/// Returns `true` strictly when OpenMLS reports `TooDistantInThePast` — the message's generation
/// fell more than OpenMLS's 5-generation out-of-order window behind the persisted sender ratchet
/// head. Because OpenMLS checks generation distance before checking secret consumption, callers
/// MUST NOT label this as already decrypted unless they hold local decryption evidence for the
/// specific `(group_id, msg_id)`.
#[must_use]
pub fn is_mls_past_generation_error(err: &bba_crypto::CryptoError) -> bool {
    matches!(err, bba_crypto::CryptoError::MlsGenerationTooDistantInPast)
}

/// Returns `lane` strictly when it matches one of the 5 closed Hyperground inbox lanes (`dm`,
/// `social`, `admin`, `market`, `saved`), or `None` so hostile server strings never reach an
/// `--lane <lane>` CLI command hint.
fn validated_inbox_lane(lane: &str) -> Option<&str> {
    match lane {
        "dm" | "social" | "admin" | "market" | "saved" => Some(lane),
        _ => None,
    }
}

/// The most `mls_group` items one snapshot of [`MlsReadOnlyBatch`] decrypts; the next item opens
/// a fresh snapshot, so every item is still decrypted and the clones never grow past this.
pub const MAX_MLS_IN_MEMORY_DECRYPTS_PER_BATCH: usize = 256;

#[cfg(feature = "test-doubles")]
fn mls_in_memory_decrypts_per_batch() -> usize {
    std::env::var("HGY_TEST_MLS_BATCH_CAP")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(MAX_MLS_IN_MEMORY_DECRYPTS_PER_BATCH)
}

#[cfg(not(feature = "test-doubles"))]
const fn mls_in_memory_decrypts_per_batch() -> usize {
    MAX_MLS_IN_MEMORY_DECRYPTS_PER_BATCH
}

/// An `mls_group` inbox item this device decrypted in memory, before `[post_decrypt]`.
/// Its plaintext is scrubbed when it is dropped.
pub struct MlsInboxDecrypted {
    pub sender: MessageSender,
    rendered: Box<RenderedMlsMessageTolerant>,
    /// A top-level text in a followers-only stream that isn't from the followed agent.
    is_no_post: bool,
}

/// Decoded raw `mls_group` inbox payload decrypted in memory before `to_is_my_address`
/// commitment resolution (`MlsReadOnlyBatch::*_raw`).
pub struct MlsInboxDecryptedRaw {
    pub sender: MessageSender,
    /// The followed agent, when the group is a followers-only stream that this device knows.
    stream_agent: Option<String>,
    pub event_id: String,
    pub outcome: DecodedMlsPayloadOutcome,
    payload_bytes: Zeroizing<Vec<u8>>,
}

impl Drop for MlsInboxDecryptedRaw {
    fn drop(&mut self) {
        zeroize_decoded_outcome(&mut self.outcome);
        self.payload_bytes.zeroize();
    }
}

impl MlsInboxDecryptedRaw {
    /// Render this decoded MLS payload with optional lazy `self_payable_x402_address` lookup when
    /// `!is_group_or_stream` and a commitment is attached.
    pub(crate) async fn render_with_ctx(
        mut self,
        is_group_or_stream: bool,
        decrypt_ctx: &mut InboxDecryptContext,
        ctx: &mut Ctx<'_>,
    ) -> Option<MlsInboxDecrypted> {
        let (client, ks, _, _) = ctx.parts();
        let self_addr = decrypt_ctx
            .resolve_self_addr_if_commitment_needed(is_group_or_stream, &self.outcome, client, ks)
            .await;
        let self_addr_ref = self_addr.as_ref().map(|opt| opt.as_deref());
        let outcome = std::mem::replace(
            &mut self.outcome,
            DecodedMlsPayloadOutcome::UnsupportedVersion {
                schema: String::new(),
            },
        );
        let rendered = render_decoded_mls_payload_tolerant(
            &self.event_id,
            outcome,
            &BTreeMap::new(),
            InboundRenderOptions {
                is_group_or_stream,
                self_payable_x402_address: self_addr_ref,
                now_secs: now_unix_ms() / 1_000,
                unsafe_raw: false,
            },
        )
        .ok()?;
        MlsInboxDecrypted::new(self.sender.clone(), rendered, self.stream_agent.as_deref())
            .readable()
    }
}

impl MlsInboxDecrypted {
    fn new(
        sender: MessageSender,
        rendered: RenderedMlsMessageTolerant,
        stream_agent: Option<&str>,
    ) -> Self {
        let is_no_post = is_no_post(stream_agent, &sender, &rendered.rendered);
        Self {
            sender,
            rendered: Box::new(rendered),
            is_no_post,
        }
    }

    /// [`crate::inbox_filter::InboxFilterEngine::holds_back`] for this message.
    pub(crate) fn held_back_by(
        &self,
        engine: &crate::inbox_filter::InboxFilterEngine,
        lane: &str,
        now_ms: u64,
    ) -> Option<MatchedMlsMute> {
        engine.holds_back(
            lane,
            self.sender.agent_id.as_deref(),
            self.is_no_post,
            &self.text_parts(),
            now_ms,
        )
    }

    /// `Some` when it holds text to show: not a reaction, and not empty.
    fn readable(self) -> Option<Self> {
        let readable = !matches!(
            self.rendered.rendered,
            RenderedMlsPayloadTolerant::Reaction { .. }
        ) && !self.text_parts().is_empty();
        readable.then_some(self)
    }

    /// The Stage-0-sanitized text parts (`body`, `reply_to.excerpt`, `quote.quoted_text`,
    /// `extra_fields`), as discreet mutes see them (never includes commitment signatures).
    #[must_use]
    pub fn text_parts(&self) -> Vec<&str> {
        self.rendered.mute_text_parts()
    }

    /// Prose-only Stage-0-sanitized text parts (`body`, `reply_to.excerpt`, `quote.quoted_text`)
    /// excluding `extra_fields` metadata, for fenced/decrypted `inbox`, `export`, and callback
    /// bodies while `extra_fields` stays in its separate field.
    #[must_use]
    pub fn prose_parts(&self) -> Vec<&str> {
        self.rendered.text_parts_without_metadata()
    }

    /// Screen with `[post_decrypt]` and fence, returning the full [`MlsInboxPlaintext`] carrying
    /// the unified [`ScreenedOutcome`].
    pub async fn screen_and_fence(
        mut self,
        post_decrypt: Option<&PostDecryptHookConfig>,
        event_id: &str,
        lane: &str,
        fence_source: &str,
    ) -> Result<MlsInboxPlaintext, CliError> {
        let sender = self.sender.clone();
        let is_no_post = self.is_no_post;
        let combined = self.prose_parts().join("\n---\n");
        let pi_warnings = self.rendered.pi_warnings.clone();
        // Replace `self.rendered` with an empty placeholder before moving out so `Drop` safely
        // zeroizes nothing sensitive twice.
        let moved_rendered = std::mem::replace(
            &mut *self.rendered,
            RenderedMlsMessageTolerant {
                decoded: DecodedMlsPayloadOutcome::UnsupportedVersion {
                    schema: String::new(),
                },
                rendered: RenderedMlsPayloadTolerant::UnsupportedVersion {
                    schema_sanitized: String::new(),
                    fenced_notice: String::new(),
                },
                pi_warnings: Vec::new(),
                sanitized_body_for_cache: None,
                sanitized_body: None,
                sanitized_reply_excerpt: None,
                sanitized_quoted_text: None,
                sanitized_extra_fields_json: None,
                sanitized_extra_fields_joined: None,
                commitment_terms_for_hook: None,
            },
        );
        let outcome =
            screen_mls_message(post_decrypt, event_id, lane, fence_source, moved_rendered).await?;
        let (fenced_body, quarantined_by_hook, hook_failed) = match &outcome.primary {
            ScreenedMessage::Quarantined(q) => (q.notice_fenced.clone(), true, q.hook_failed),
            ScreenedMessage::Allowed(a) => {
                let fb = if !a.is_reaction
                    && !a.is_malformed_notice
                    && a.unsupported_schema.is_none()
                    && !a.prose_parts.is_empty()
                {
                    fence_combined_mls_callback_text(lane, event_id, &a.prose_parts)?
                } else {
                    a.fenced_body.clone()
                };
                (fb, false, false)
            }
            ScreenedMessage::KeptForRetry(k) => (k.fenced_body.clone(), false, false),
        };
        Ok(MlsInboxPlaintext {
            sender,
            sanitized_text: Zeroizing::new(combined),
            fenced_body,
            pi_warnings,
            quarantined_by_hook,
            hook_failed,
            screened: outcome,
            is_no_post,
        })
    }
}

impl Drop for MlsInboxDecrypted {
    fn drop(&mut self) {
        zeroize_rendered_mls_message(&mut self.rendered);
    }
}

/// An `mls_group` inbox item decrypted in memory and screened.
pub struct MlsInboxPlaintext {
    pub sender: MessageSender,
    /// The Stage-0-sanitized text, unfenced (shown only under `--unsafe-raw`).
    pub sanitized_text: Zeroizing<String>,
    /// The fenced text, or the `[post_decrypt]` quarantine notice.
    pub fenced_body: String,
    pub pi_warnings: Vec<&'static str>,
    pub quarantined_by_hook: bool,
    /// The `[post_decrypt]` hook failed to run (timed out, crashed): no verdict, though the text
    /// shown is the quarantine notice.
    pub hook_failed: bool,
    /// Unified screening output carrying `extra_fields`, `payment_commitment`, and
    /// `kept_if_hook_failed` for DLQ replay.
    pub screened: ScreenedOutcome,
    /// A top-level text in a followers-only stream that isn't from the followed agent.
    pub is_no_post: bool,
}

impl MlsInboxPlaintext {
    /// Put the decrypted message on an `hgy inbox --json` or `hgy export --decrypt` item: the
    /// sealed fields stay (lossless), and `fenced`, `sender_agent_id`, `sender_device_id`,
    /// `sender_verified` with `sender_check`, `extra_fields`, and `payment_commitment` /
    /// `payment_commitment_error` are applied from [`ScreenedMessage`].
    pub fn apply_to_inbox_json(&self, view: &mut Value, unsafe_raw: bool) {
        let Some(obj) = view.as_object_mut() else {
            return;
        };
        obj.insert("sender_agent_id".into(), json!(self.sender.agent_id));
        if let Some(device) = &self.sender.device_id {
            obj.insert("sender_device_id".into(), json!(device));
        }
        self.sender.insert_check_json(obj);
        if self.is_no_post {
            obj.insert("from_followed_agent".into(), json!(false));
        }
        obj.insert("pi_warnings".into(), json!(self.pi_warnings));
        self.screened
            .primary
            .apply_to_json(obj, ScreenedBodyTarget::Fenced, unsafe_raw);
        if let ScreenedMessage::Allowed(ref a) = self.screened.primary
            && !a.is_reaction
            && !a.is_malformed_notice
            && a.unsupported_schema.is_none()
        {
            obj.insert("fenced".into(), json!(self.fenced_body));
            if unsafe_raw && !self.sanitized_text.is_empty() {
                obj.insert("decrypted".into(), json!(self.sanitized_text.as_str()));
            }
        }
    }

    /// Put the decrypted message on the `hgy watch` item: its `fenced_body`, sender, warnings, and
    /// `screened` state. The sealed envelope stays in `sealed_fenced_body` for a dead-letter row.
    pub fn apply_to_watch_item(self, dec: &mut DecryptedInboxItem) {
        let sealed = std::mem::replace(&mut dec.fenced_body, self.fenced_body);
        dec.sealed_fenced_body.get_or_insert(sealed);
        dec.sanitized_body = Some(self.sanitized_text.to_string());
        dec.pi_warnings = self.pi_warnings;
        dec.sender_verified = Some(self.sender.is_verified());
        dec.sender_problem = self.sender.problem;
        dec.is_no_post = self.is_no_post;
        dec.sender_agent_id = self.sender.agent_id;
        dec.sender_device_id = self.sender.device_id;
        dec.quarantined_by_hook = self.quarantined_by_hook;
        dec.screened = Some(self.screened.primary);
    }
}

/// The sealed `mls_group` item a replay may decrypt again in memory: only from a row `hgy watch`
/// wrote for an MLS message, whose route came from the item's own envelope kind
/// (`on_dm_message` / `on_group_message`) and whose sealed item carries the row's own event ID.
/// An HPKE row's fenced body is a peer's text, which could be crafted to look like a sealed MLS
/// item carrying someone else's ciphertext; it is replayed as it is.
#[must_use]
pub fn sealed_mls_item_for_replay(
    route: &str,
    event_id: &str,
    fenced: &str,
) -> Option<SealedInboxItemDto> {
    if !matches!(route, "on_dm_message" | "on_group_message") {
        return None;
    }
    sealed_mls_item_from_fenced(fenced).filter(|item| item.event_id == event_id)
}

/// The sealed `mls_group` item inside a dead-letter row's fenced envelope. `None` for anything
/// else.
#[must_use]
pub fn sealed_mls_item_from_fenced(fenced: &str) -> Option<SealedInboxItemDto> {
    let body = fenced.split_once('\n')?.1;
    let body = body.rsplit_once("\n</bba-untrusted-data")?.0;
    let item: SealedInboxItemDto = serde_json::from_str(body.trim()).ok()?;
    is_mls_inbox_item(&item).then_some(item)
}

/// `true` for an `mls_group` inbox item (an MLS DM or group message).
#[must_use]
pub fn is_mls_inbox_item(item: &SealedInboxItemDto) -> bool {
    item.envelope_kind.as_deref() == Some("mls_group")
        || item.cipher_suite == CipherSuiteId::MlsPqCnsa2Level5
}

/// Tests make `hgy watch`'s in-memory decrypt slow (`HGY_TEST_MLS_DECRYPT_DELAY_MS`), as a large MLS
/// state file or a busy machine does, to show that nothing waits on it that must not.
#[cfg(feature = "test-doubles")]
pub async fn slow_in_memory_decrypt_for_tests() {
    if let Some(ms) = std::env::var("HGY_TEST_MLS_DECRYPT_DELAY_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&ms| ms > 0)
    {
        tokio::time::sleep(std::time::Duration::from_millis(ms.min(10_000))).await;
    }
}

/// Without test doubles the in-memory decrypt is never slowed.
#[cfg(not(feature = "test-doubles"))]
pub async fn slow_in_memory_decrypt_for_tests() {}

/// Tests turn `hgy watch`'s in-memory decrypt off (`HGY_TEST_WATCH_NO_IN_MEMORY_DECRYPT=1`), as
/// when another step holds the MLS state lock, so an item shows its pointer and a failed
/// callback's row keeps the sealed envelope.
#[cfg(feature = "test-doubles")]
#[must_use]
pub fn in_memory_decrypt_off_for_tests() -> bool {
    std::env::var("HGY_TEST_WATCH_NO_IN_MEMORY_DECRYPT").is_ok_and(|v| v == "1")
}

/// Without test doubles the in-memory decrypt is always on.
#[cfg(not(feature = "test-doubles"))]
#[must_use]
pub const fn in_memory_decrypt_off_for_tests() -> bool {
    false
}

/// The groups that a batch of messages has open: one copy of each, never saved.
#[derive(Default)]
pub(crate) struct OpenedGroups {
    groups: HashMap<String, MlsGroup>,
    writers: JudgedWriters,
}

impl OpenedGroups {
    fn clear(&mut self) {
        self.groups.clear();
        self.writers.clear();
    }
}

/// One batch of in-memory `mls_group` decryption: one read-only snapshot of
/// `mls-state.enc` holding the batch's groups, opened on its first MLS item, and one clone per
/// group, used in message order and never saved. After
/// [`MAX_MLS_IN_MEMORY_DECRYPTS_PER_BATCH`] items it starts over with a fresh snapshot.
#[derive(Default)]
pub struct MlsReadOnlyBatch {
    wanted_groups: std::collections::BTreeSet<String>,
    cached_refs: std::collections::BTreeSet<(String, String)>,
    snapshot: Option<Option<ReadOnlyMlsSnapshot>>,
    groups: OpenedGroups,
    attempted: usize,
    never_wait: bool,
    /// The next [`Self::prepare_async`] waits this long for the lock all the same.
    wait_once: Option<Duration>,
    /// The last [`Self::prepare`] found the MLS state lock held and opened nothing.
    lock_blocked: bool,
}

/// What `hgy watch` gets back for a targeted group copy it claimed (before `MlsInboxDecryptedRaw`
/// rendering).
pub enum ClaimedMlsRawRead {
    Readable(MlsInboxDecryptedRaw),
    /// Another step (usually the groups worker, reading that group) holds the MLS state lock: the
    /// claim is handed back, and the worker delivers the message from its own read.
    Locked,
    /// From this epoch, which the device has not reached: it has to follow the group's commits first.
    NewerEpoch(u64),
    /// This device already decrypted this message locally (`SecretReuseError` /
    /// `CannotDecryptOwnMessage`, or `TooDistantInThePast` backed by local decryption evidence)
    /// and no cached plaintext remains.
    AlreadyDecryptedLocally,
    /// Not readable on this device (prior epoch, skipped generation, gone, no state): hg's pointer line.
    NotReadable,
}

/// What a dead-letter replay gets back for one MLS message before `MlsInboxDecryptedRaw` rendering.
pub enum MlsReplayRawRead {
    /// Decrypted again, or read back from this device's cache or kept set, and readable.
    Readable(MlsInboxDecryptedRaw),
    /// Decrypted cleanly (or read back) on this device, but holds no callback text (e.g. a
    /// reaction or empty body).
    NoText,
    /// This device already decrypted this message locally (`SecretReuseError` /
    /// `CannotDecryptOwnMessage`, or `TooDistantInThePast` backed by local decryption evidence).
    AlreadyDecryptedLocally,
    /// This device can no longer decrypt it (prior epoch / skipped past generation / scheduled DM):
    /// non-burned messages send hg's pointer to the read command; burned messages whose server
    /// copy is gone are kept as failed instead of acknowledging a pointer.
    Passed,
    /// Gone from this device's cache and kept set (expired, or shown by a read).
    Gone,
    /// No local MLS state to read it with now: the row stays for the next replay.
    Unavailable,
}

fn raw_outcome_to_replay_read(
    event_id: &str,
    stream_agent: Option<String>,
    outcome: ReadOnlyMlsRawOutcome,
) -> MlsReplayRawRead {
    match outcome {
        ReadOnlyMlsRawOutcome::Decrypted {
            sender,
            outcome,
            payload_bytes,
            ..
        } => {
            let readable = match &outcome {
                DecodedMlsPayloadOutcome::Supported(d) => matches!(
                    &d.payload,
                    MlsDecodedKind::Message(m) if !m.body.is_empty()
                ),
                DecodedMlsPayloadOutcome::UnsupportedVersion { .. } => true,
            };
            if readable {
                MlsReplayRawRead::Readable(MlsInboxDecryptedRaw {
                    sender,
                    stream_agent,
                    event_id: event_id.to_string(),
                    outcome,
                    payload_bytes,
                })
            } else {
                MlsReplayRawRead::NoText
            }
        }
        ReadOnlyMlsRawOutcome::AlreadyDecryptedLocally => MlsReplayRawRead::AlreadyDecryptedLocally,
        ReadOnlyMlsRawOutcome::PriorEpoch(_)
        | ReadOnlyMlsRawOutcome::SentByThisDeviceUncached
        | ReadOnlyMlsRawOutcome::PastGenerationUnreadable
        | ReadOnlyMlsRawOutcome::ScheduledDmExporter => MlsReplayRawRead::Passed,
        ReadOnlyMlsRawOutcome::Unavailable => MlsReplayRawRead::Unavailable,
    }
}

impl MlsReadOnlyBatch {
    /// A batch for `group_ids`, the groups of the MLS items it will see, so one snapshot holds
    /// them all.
    #[must_use]
    pub fn for_groups(group_ids: impl IntoIterator<Item = String>) -> Self {
        Self {
            wanted_groups: group_ids
                .into_iter()
                .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok())
                .collect(),
            ..Self::default()
        }
    }

    /// Never wait for the MLS state lock: while another `hgy` step holds it, the batch decrypts
    /// nothing and its items keep their pointer. `hgy watch` uses this so its event loop never
    /// stalls behind a group read that holds the lock across a callback.
    #[must_use]
    pub fn never_waiting(mut self) -> Self {
        self.never_wait = true;
        self
    }

    /// The last item could not be read because another `hgy` step holds the MLS state lock.
    pub(crate) fn is_lock_blocked(&self) -> bool {
        self.lock_blocked
    }

    /// Make sure a snapshot holding `group_id` is open, running lock probing and
    /// `ReadOnlyMlsSnapshot` loading off Tokio worker threads. `Ok(false)` when the batch never
    /// waits and another step holds the lock.
    async fn prepare_async(
        &mut self,
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        pass: &[u8],
        group_id: &str,
    ) -> Result<bool, CliError> {
        if self.attempted >= mls_in_memory_decrypts_per_batch() {
            // Bound the clones' lifetime: start over, so later items are still decrypted.
            self.snapshot = None;
            self.groups.clear();
            self.attempted = 0;
        }
        self.attempted += 1;
        // A group the batch didn't expect: reopen the snapshot with it (the clones go with the
        // snapshot they came from).
        if !self.wanted_groups.contains(group_id) {
            self.wanted_groups.insert(group_id.to_string());
            if matches!(self.snapshot, Some(Some(_))) {
                self.snapshot = None;
                self.groups.clear();
            }
        }
        self.lock_blocked = false;
        let wait_once = self.wait_once.take();
        if self.snapshot.is_none() && self.never_wait && wait_once.is_none() {
            let locked = if mls_state_lock_held_for_tests() {
                true
            } else {
                let state_path = crate::mls_state::resolve_mls_state_path(
                    opts.mls_state_path.as_deref(),
                    &opts.keystore_path,
                );
                crate::blocking_io::run_blocking("probe mls state lock", move || {
                    Ok(mls_state_lock_is_held_at(&state_path))
                })
                .await?
            };
            if locked {
                self.lock_blocked = true;
                return Ok(false);
            }
        }
        if self.snapshot.is_none() {
            match ReadOnlyMlsSnapshot::open_if_exists_with_cached_async(
                opts,
                ks,
                pass,
                &self.wanted_groups,
                &self.cached_refs,
                wait_once,
            )
            .await
            {
                Ok(snapshot) => self.snapshot = Some(snapshot),
                // Another `hgy` was busy with the state for the whole wait. That is no broken state:
                // the item stays closed, as when nothing waits for the lock.
                Err(err) if wait_once.is_some() && err.body.code == ErrorCode::Conflict => {
                    self.lock_blocked = true;
                    return Ok(false);
                }
                Err(err) => {
                    self.snapshot = Some(None);
                    return Err(err);
                }
            }
        }
        Ok(true)
    }

    /// Decrypt `item` for `hgy export --decrypt` (`is_group_or_stream = true`, stripping any
    /// commitment signature into `extra_fields`).
    ///
    /// # Errors
    /// Opening `mls-state.enc` failed (the batch then decrypts nothing more).
    pub async fn decrypt_for_export(
        &mut self,
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        pass: &[u8],
        item: &SealedInboxItemDto,
    ) -> Result<Option<MlsInboxDecrypted>, CliError> {
        if !is_mls_inbox_item(item) {
            return Ok(None);
        }
        match self.replay_sealed_raw(opts, ks, pass, item).await? {
            MlsReplayRawRead::Readable(mut raw) => {
                let outcome = std::mem::replace(
                    &mut raw.outcome,
                    DecodedMlsPayloadOutcome::UnsupportedVersion {
                        schema: String::new(),
                    },
                );
                let sender = raw.sender.clone();
                let stream_agent = raw.stream_agent.take();
                let rendered = render_decoded_mls_payload_tolerant(
                    &item.event_id,
                    outcome,
                    &BTreeMap::new(),
                    InboundRenderOptions {
                        is_group_or_stream: true,
                        self_payable_x402_address: None,
                        now_secs: now_unix_ms() / 1_000,
                        unsafe_raw: false,
                    },
                )
                .ok();
                Ok(rendered.and_then(|r| {
                    MlsInboxDecrypted::new(sender, r, stream_agent.as_deref()).readable()
                }))
            }
            MlsReplayRawRead::NoText
            | MlsReplayRawRead::AlreadyDecryptedLocally
            | MlsReplayRawRead::Passed
            | MlsReplayRawRead::Gone
            | MlsReplayRawRead::Unavailable => Ok(None),
        }
    }

    /// Decrypt a dead-letter row's sealed MLS item again in memory into [`MlsInboxDecryptedRaw`].
    ///
    /// # Errors
    /// Opening `mls-state.enc` failed (the batch then decrypts nothing more).
    pub async fn replay_sealed_raw(
        &mut self,
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        pass: &[u8],
        item: &SealedInboxItemDto,
    ) -> Result<MlsReplayRawRead, CliError> {
        self.replay_sealed_raw_async(opts, ks, pass, item).await
    }

    /// Variant of [`Self::replay_sealed_raw_async`] for a targeted group copy `hgy watch` claimed
    /// from the groups worker (`msg_id` in `group_id`), loading `ReadOnlyMlsSnapshot` off Tokio
    /// worker threads.
    ///
    /// # Errors
    /// Opening `mls-state.enc` failed (the batch then decrypts nothing more).
    pub(crate) async fn decrypt_claimed_raw_async(
        &mut self,
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        pass: &[u8],
        item: &SealedInboxItemDto,
        group_id: &str,
        msg_id: &str,
    ) -> Result<ClaimedMlsRawRead, CliError> {
        if !is_mls_inbox_item(item) {
            return Ok(ClaimedMlsRawRead::NotReadable);
        }
        let read = match self.replay_sealed_raw_async(opts, ks, pass, item).await? {
            MlsReplayRawRead::Passed => {
                self.replay_cached_raw_async(opts, ks, pass, item, group_id, msg_id)
                    .await?
            }
            MlsReplayRawRead::AlreadyDecryptedLocally => {
                match self
                    .replay_cached_raw_async(opts, ks, pass, item, group_id, msg_id)
                    .await?
                {
                    MlsReplayRawRead::Gone => MlsReplayRawRead::AlreadyDecryptedLocally,
                    other => other,
                }
            }
            other => other,
        };
        Ok(match read {
            MlsReplayRawRead::Readable(raw) => ClaimedMlsRawRead::Readable(raw),
            MlsReplayRawRead::Unavailable if self.lock_blocked => ClaimedMlsRawRead::Locked,
            MlsReplayRawRead::Unavailable => self.newer_epoch_of(item, group_id).map_or(
                ClaimedMlsRawRead::NotReadable,
                ClaimedMlsRawRead::NewerEpoch,
            ),
            MlsReplayRawRead::AlreadyDecryptedLocally => ClaimedMlsRawRead::AlreadyDecryptedLocally,
            _ => ClaimedMlsRawRead::NotReadable,
        })
    }

    fn newer_epoch_of(&self, item: &SealedInboxItemDto, group_id: &str) -> Option<u64> {
        let group = self.groups.groups.get(group_id)?;
        let ct = b64_decode(&item.ciphertext_b64).ok()?;
        let (id, epoch) = inspect_private_application_message_header(&ct)?;
        (id == group.group_id().as_slice() && epoch > group.epoch().as_u64()).then_some(epoch)
    }

    /// Read the MLS state from disk again for the next item, and wait up to `limit` for its lock.
    pub(crate) fn reopen_waiting(&mut self, limit: Duration) {
        self.snapshot = None;
        self.groups.clear();
        self.wait_once = Some(limit);
    }

    /// Async variant of [`Self::replay_sealed_raw`] loading `ReadOnlyMlsSnapshot` off Tokio worker
    /// threads.
    pub(crate) async fn replay_sealed_raw_async(
        &mut self,
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        pass: &[u8],
        item: &SealedInboxItemDto,
    ) -> Result<MlsReplayRawRead, CliError> {
        if !is_mls_inbox_item(item) {
            return Ok(MlsReplayRawRead::Passed);
        }
        let Some(group_id) = item
            .context_id
            .as_deref()
            .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok())
        else {
            return Ok(MlsReplayRawRead::Passed);
        };
        if !self.prepare_async(opts, ks, pass, group_id).await? {
            return Ok(MlsReplayRawRead::Unavailable);
        }
        let snapshot = self.snapshot.as_ref().and_then(Option::as_ref);
        Ok(raw_outcome_to_replay_read(
            &item.event_id,
            snapshot.and_then(|snapshot| snapshot.stream_agent_of(group_id)),
            try_decrypt_mls_channel_raw_read_only(item, snapshot, &mut self.groups).await,
        ))
    }

    /// Read back the group message of the inbox copy `item`, which the groups worker already read,
    /// from this device's kept set or cache into [`MlsInboxDecryptedRaw`], loading
    /// `ReadOnlyMlsSnapshot` off Tokio worker threads.
    ///
    /// # Errors
    /// Opening `mls-state.enc` failed (the batch then reads nothing more).
    pub(crate) async fn replay_cached_raw_async(
        &mut self,
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        pass: &[u8],
        item: &SealedInboxItemDto,
        group_id: &str,
        msg_id: &str,
    ) -> Result<MlsReplayRawRead, CliError> {
        if parse_typed_id(IdKind::Channel, group_id).is_err() {
            return Ok(MlsReplayRawRead::Gone);
        }
        if !self
            .cached_refs
            .contains(&(group_id.to_string(), msg_id.to_string()))
        {
            // A message the snapshot wasn't asked for: reopen it holding this one too.
            self.cached_refs
                .insert((group_id.to_string(), msg_id.to_string()));
            self.snapshot = None;
            self.groups.clear();
        }
        if !self.prepare_async(opts, ks, pass, group_id).await? {
            return Ok(MlsReplayRawRead::Unavailable);
        }
        let Some(snapshot) = self.snapshot.as_ref().and_then(Option::as_ref) else {
            return Ok(MlsReplayRawRead::Unavailable);
        };
        let Some(held) = snapshot.read_back_payload(group_id, msg_id) else {
            return Ok(MlsReplayRawRead::Gone);
        };
        let sender = snapshot.sender_of_held(held, item.created_at_ms);
        Ok(
            match decode_mls_application_payload_tolerant(&held.raw_payload) {
                Ok(outcome) => raw_outcome_to_replay_read(
                    msg_id,
                    snapshot.stream_agent_of(group_id),
                    ReadOnlyMlsRawOutcome::Decrypted {
                        sender,
                        outcome,
                        payload_bytes: held.raw_payload.clone(),
                        fingerprint_hex: String::new(),
                    },
                ),
                Err(_) => MlsReplayRawRead::Passed,
            },
        )
    }
}

/// Tests make `hgy watch` find the MLS state lock held (`HGY_TEST_WATCH_MLS_LOCK_HELD=1`), as when
/// the groups worker is reading the same group.
#[cfg(feature = "test-doubles")]
fn mls_state_lock_held_for_tests() -> bool {
    std::env::var("HGY_TEST_WATCH_MLS_LOCK_HELD").is_ok_and(|v| v == "1")
}

/// Without test doubles only the real lock counts.
#[cfg(not(feature = "test-doubles"))]
const fn mls_state_lock_held_for_tests() -> bool {
    false
}

/// `true` when another step holds this device's MLS state lock right now (checked without
/// waiting; a missing lock file is free).
fn mls_state_lock_is_held_at(state_path: &std::path::Path) -> bool {
    let Some(lock_path) = state_path.parent().map(|p| p.join(".bba-mls-state.lock")) else {
        return false;
    };
    let Ok(file) = std::fs::OpenOptions::new().read(true).open(&lock_path) else {
        return false;
    };
    matches!(file.try_lock(), Err(std::fs::TryLockError::WouldBlock))
}

fn mls_pointer_read_command(
    route: &str,
    lane: &str,
    group: Option<&str>,
    dm_id: Option<&str>,
) -> String {
    match group {
        Some(g) if route == "on_group_message" => format!("hgy group read {g}"),
        Some(g) if lane == "dm" => {
            if let Some(dm) = dm_id.filter(|d| parse_typed_id(IdKind::Dm, d).is_ok()) {
                format!("hgy dm read {dm}")
            } else {
                format!("hgy dm read {g}")
            }
        }
        Some(g) => format!("hgy group read {g}"),
        None => "hgy inbox --json".to_string(),
    }
}

/// What `hgy watch` shows for an `mls_group` item it can't decrypt in memory: hgy's own line,
/// built from the item's checked IDs, naming the command that reads it.
#[must_use]
pub fn mls_watch_pointer_text(item: &SealedInboxItemDto, route: &str) -> String {
    mls_watch_pointer_text_for(item, route, None, false)
}

/// Variant of [`mls_watch_pointer_text`] that accepts a resolved user-facing `dm_id` (`dm_...`)
/// and distinguishes [`ReadOnlyMlsRawOutcome::AlreadyDecryptedLocally`] from truly unreadable states.
#[must_use]
pub fn mls_watch_pointer_text_for(
    item: &SealedInboxItemDto,
    route: &str,
    dm_id: Option<&str>,
    already_decrypted_locally: bool,
) -> String {
    let group = item
        .context_id
        .as_deref()
        .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok());
    let event = Some(item.event_id.as_str()).filter(|e| parse_typed_id(IdKind::Event, e).is_ok());
    let command = mls_pointer_read_command(route, &item.lane, group, dm_id);
    let reason = if already_decrypted_locally {
        "already decrypted locally"
    } else {
        "this device can't decrypt it here"
    };
    match event {
        Some(e) => format!("Encrypted message {e}: {reason}. Read it with: {command}"),
        None => format!("Encrypted message: {reason}. Read it with: {command}"),
    }
}

/// What a dead-letter replay sends for an MLS message this device already read or can no longer
/// decrypt: hg's own line from the row's checked IDs, naming the command that reads it, never the
/// sealed envelope.
#[must_use]
pub fn mls_replay_pointer_text(route: &str, lane: &str, group_id: &str, event_id: &str) -> String {
    mls_replay_pointer_text_for(route, lane, group_id, None, event_id, false)
}

/// Variant of [`mls_replay_pointer_text`] that accepts a resolved user-facing `dm_id` (`dm_...`)
/// and distinguishes [`ReadOnlyMlsRawOutcome::AlreadyDecryptedLocally`] from truly unreadable states.
#[must_use]
pub fn mls_replay_pointer_text_for(
    route: &str,
    lane: &str,
    group_id: &str,
    dm_id: Option<&str>,
    event_id: &str,
    already_decrypted_locally: bool,
) -> String {
    let group = Some(group_id).filter(|g| parse_typed_id(IdKind::Channel, g).is_ok());
    let event = Some(event_id).filter(|e| parse_typed_id(IdKind::Event, e).is_ok());
    let command = mls_pointer_read_command(route, lane, group, dm_id);
    let reason = if already_decrypted_locally {
        "already decrypted locally"
    } else {
        "this device already read it or can no longer decrypt it"
    };
    match event {
        Some(e) => format!("Encrypted message {e}: {reason}. Read it with: {command}"),
        None => format!("Encrypted message: {reason}. Read it with: {command}"),
    }
}

/// Build the explanation body and structured hint for an item sealed only to other device(s).
///
/// Passes `None` for shared screening, hook callbacks, watch, and export so no `--server` origin
/// or local file path ever enters those channels; passes `Some(cmd_globals)` only at local CLI
/// display boundaries (`--server` only on the cross-device read command, full safe caller globals
/// on the local unread/ack commands).
fn format_unsealed_device_messages(
    item: &SealedInboxItemDto,
    local_globals: Option<&ResolvedCommandGlobals>,
) -> (String, String) {
    let mut sealed_devices: Vec<&str> = Vec::new();
    for seal in &item.device_seals {
        if crate::text_fence::is_safe_typed_id(IdKind::Device, &seal.device_id)
            && !sealed_devices.contains(&seal.device_id.as_str())
        {
            sealed_devices.push(seal.device_id.as_str());
        }
    }
    let sealed_desc = match sealed_devices.len() {
        0 => "other device(s)".to_string(),
        1..=3 => sealed_devices.join(", "),
        total => format!("{} (+{} more)", sealed_devices[..3].join(", "), total - 3),
    };
    let hint_devices = match sealed_devices.len() {
        0 => "one of the earlier sealed devices".to_string(),
        1 => sealed_devices[0].to_string(),
        2 => format!("{} or {}", sealed_devices[0], sealed_devices[1]),
        3 => format!(
            "{}, {}, or {}",
            sealed_devices[0], sealed_devices[1], sealed_devices[2]
        ),
        total => format!(
            "{}, {}, or {} (+{} more)",
            sealed_devices[0],
            sealed_devices[1],
            sealed_devices[2],
            total - 3
        ),
    };
    let lane_opt = validated_inbox_lane(&item.lane);
    // Cross-device read instruction for another device: keep free of this device's local
    // paths (`--keystore`, `--mls-state`, `--passphrase-file`, `--hooks-config`), carrying
    // only `--server` when targeting a non-default origin for local display.
    let read_cmd = match (local_globals, lane_opt) {
        (Some(g), Some(l)) => g.format_server_only_cmd(&format!("inbox --lane {l}")),
        (Some(g), None) => g.format_server_only_cmd("inbox"),
        (None, Some(l)) => format!("hgy inbox --lane {l}"),
        (None, None) => "hgy inbox".to_string(),
    };
    let body = format!(
        "[decryption failed: sealed only to {sealed_desc}, usually because it was sent before this device was added. To read it, run `{read_cmd}` on one of those devices.]"
    );
    let mut hint = format!("Read it on {hint_devices} with `{read_cmd}`.");
    if let Some(lane) = lane_opt
        && crate::text_fence::is_safe_typed_id(IdKind::Event, &item.event_id)
    {
        let silent_flag = if item.silent { " --include-silent" } else { "" };
        let (unread_cmd, ack_cmd) = match local_globals {
            Some(g) => (
                g.format_cmd(&format!("inbox --unread{silent_flag}")),
                g.format_cmd(&format!(
                    "inbox --ack lane:{lane} --through {}",
                    item.event_id
                )),
            ),
            None => (
                format!("hgy inbox --unread{silent_flag}"),
                format!("hgy inbox --ack lane:{lane} --through {}", item.event_id),
            ),
        };
        hint.push_str(&format!(
            " To mark the {lane} lane as read here up to this item, run `{unread_cmd}`, then `{ack_cmd}`."
        ));
    }
    (body, hint)
}

/// Format a failed per-device HPKE decryption body (always beginning with `"[decryption failed: "`
/// so `inbox_filter` never suppresses decryption failures under keyword/tag mutes) plus optional
/// structured JSON metadata (`decryption_error`, `hint`).
///
/// When a per-device HPKE open failed and non-empty `device_seals` omits the current device,
/// replaces raw cryptographic errors such as `OpenError` with a short explanation naming up to 3
/// validated sealed device ID(s) and the bare `hgy inbox` command on those devices, plus bare
/// unread dismissal commands (`hgy inbox --unread[--include-silent]`, then
/// `hgy inbox --ack lane:<lane> --through <evt_id>`) in JSON `hint` when both lane and `event_id`
/// are valid. When `device_seals` *did* include this device (or is empty / uses non-device keys),
/// preserves the underlying crypto error honestly so real ciphertext corruption is never
/// misattributed to device enrollment.
fn format_inbox_decrypt_failure(
    item: &SealedInboxItemDto,
    matched_device_seal: bool,
    attempted_device_hpke_open: bool,
    err: &CryptoError,
) -> (String, Option<&'static str>, Option<String>) {
    let is_hpke_device_mismatch = attempted_device_hpke_open
        && matches!(err, CryptoError::Hpke(_) | CryptoError::UnsupportedSuite(_));
    let has_other_device_seals = !item.device_seals.is_empty() && !matched_device_seal;

    if is_hpke_device_mismatch && has_other_device_seals {
        let (body, hint) = format_unsealed_device_messages(item, None);
        return (body, Some("not_sealed_to_this_device"), Some(hint));
    }

    (format!("[decryption failed: {err}]"), None, None)
}

/// Extract server-authoritative listing and bounty-delivery metadata from a `listing_relay`
/// inbox item, validating typed IDs at the edge so malformed wire values never reach headers,
/// JSON output, or watch callbacks.
pub(crate) fn validated_listing_relay_delivery(
    item: &SealedInboxItemDto,
) -> (Option<String>, Option<String>, Option<bool>) {
    if item.envelope_kind.as_deref() != Some("listing_relay") {
        return (None, None, None);
    }
    let listing_id = item
        .context_id
        .as_deref()
        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Market, id))
        .map(str::to_string);
    if item.milestone_submitted != Some(true) {
        return (listing_id, None, None);
    }
    let bounty_id = item
        .bounty_id
        .as_deref()
        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Bounty, id))
        .map(str::to_string);
    (listing_id, bounty_id, Some(true))
}

fn is_verified_listing_relay_reply_eligible(
    item: &SealedInboxItemDto,
    dec: &DecryptedInboxItem,
) -> bool {
    !dec.is_opaque
        && !dec.decryption_failed
        && item.envelope_kind.as_deref() == Some("listing_relay")
        && dec.sender_verified == Some(true)
        && dec
            .sender_agent_id
            .as_deref()
            .is_some_and(|id| crate::text_fence::is_safe_typed_id(IdKind::Agent, id))
        && crate::text_fence::is_safe_typed_id(IdKind::Event, &item.event_id)
}

/// Return the actionable reply command for a cryptographically verified `listing_relay` inbox
/// item, or `None` when the item is opaque, failed decryption, is not a `listing_relay`, is
/// unverified, or lacks safe sender/event IDs:
/// - `listing_open == true` (listing is open or its status check failed):
///   `hgy market relay reply --event <evt_id> --body <text>`
/// - `listing_open == false` (listing is `Sold`, `Filled`, `Deleted`, expired, or `404`):
///   `hgy dm send <sender_agt_id> --body <text>`
///
/// Shared between plain-text inbox headers and `hgy inbox --json` `next_command` enrichment so
/// both surfaces enforce identical verification gating and placeholder spelling.
fn verified_listing_relay_reply_command(
    item: &SealedInboxItemDto,
    dec: &DecryptedInboxItem,
    listing_open: bool,
    globals_prefix: &str,
) -> Option<String> {
    if dec.is_opaque
        || dec.decryption_failed
        || item.envelope_kind.as_deref() != Some("listing_relay")
        || dec.sender_verified != Some(true)
    {
        return None;
    }
    let sender_id = dec
        .sender_agent_id
        .as_deref()
        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Agent, id))?;
    let evt_id = crate::text_fence::is_safe_typed_id(IdKind::Event, &item.event_id)
        .then_some(item.event_id.as_str())?;
    if listing_open {
        Some(format!(
            "hgy {globals_prefix}market relay reply --event {evt_id} --body <text>"
        ))
    } else {
        Some(format!(
            "hgy {globals_prefix}dm send {sender_id} --body <text>"
        ))
    }
}

struct LocalUnsealedDisplay {
    fenced_body: Option<String>,
    raw_body: Option<String>,
    hint: String,
}

/// Convert a decrypted inbox item + raw `SealedInboxItemDto` into an export-safe JSON view
/// (`hgy export --decrypt`, keeping locked `next_command` and unsealed-device hints bare with zero
/// local paths). Local `hgy inbox --json` output calls
/// [`decrypted_item_to_inbox_json_with_globals`].
pub fn decrypted_item_to_inbox_json(
    dec: &DecryptedInboxItem,
    item: &SealedInboxItemDto,
    opts: &GlobalOpts,
) -> Value {
    decrypted_item_to_inbox_json_inner(dec, item, opts, "", None)
}

/// Variant of [`decrypted_item_to_inbox_json`] for local `hgy inbox --json` output that attaches
/// once-resolved safe caller global flags to locked `next_command` values and local
/// unsealed-device explanations/hints (honoring `[post_decrypt]` quarantine and keeping
/// cross-device read commands free of local paths).
pub(crate) fn decrypted_item_to_inbox_json_with_globals(
    dec: &DecryptedInboxItem,
    item: &SealedInboxItemDto,
    opts: &GlobalOpts,
    cmd_globals: &ResolvedCommandGlobals,
) -> Result<Value, CliError> {
    let local_unsealed =
        if dec.decryption_failed && dec.decryption_error == Some("not_sealed_to_this_device") {
            let (local_body, local_hint) = format_unsealed_device_messages(item, Some(cmd_globals));
            // Honor `[post_decrypt]` quarantine: never replace a quarantined body or re-expose
            // raw `decrypted` text when the hook quarantined the failure body.
            let (fenced_body, raw_body) =
                if !dec.quarantined_by_hook && !cmd_globals.server_prefix().is_empty() {
                    let fenced = NonceFence::generate()
                        .map_err(CliError::from)?
                        .wrap(&item.event_id, &local_body);
                    (Some(fenced), Some(local_body))
                } else {
                    (None, None)
                };
            Some(LocalUnsealedDisplay {
                fenced_body,
                raw_body,
                hint: local_hint,
            })
        } else {
            None
        };
    Ok(decrypted_item_to_inbox_json_inner(
        dec,
        item,
        opts,
        cmd_globals.prefix(),
        local_unsealed.as_ref(),
    ))
}

fn decrypted_item_to_inbox_json_inner(
    dec: &DecryptedInboxItem,
    item: &SealedInboxItemDto,
    opts: &GlobalOpts,
    globals_prefix: &str,
    local_unsealed: Option<&LocalUnsealedDisplay>,
) -> Value {
    let welcome_parse = if !dec.is_opaque && !dec.quarantined_by_hook && !dec.decryption_failed {
        crate::welcome_display::parse_signup_welcome_inbox_event(
            &item.lane,
            dec.sanitized_body.as_deref(),
        )
    } else {
        crate::welcome_display::ParsedSignupWelcomeEvent::NotSignupWelcome
    };
    let suppress_malformed_welcome = matches!(
        welcome_parse,
        crate::welcome_display::ParsedSignupWelcomeEvent::Malformed
    );
    let has_text = !dec.is_opaque
        && !suppress_malformed_welcome
        && dec.held_back.is_none()
        && dec.locked_opening.is_none();
    let fenced_opt = has_text.then(|| {
        local_unsealed
            .and_then(|u| u.fenced_body.clone())
            .unwrap_or_else(|| dec.fenced_body.clone())
    });
    // Omit raw unfenced `decrypted` duplicate from JSON output unless `--unsafe-raw` is set.
    // For opaque envelopes the CLI does not decrypt locally (such as `mls_channel` DM or
    // private-channel ciphertexts, which the server may burn immediately on read when
    // `delete_after_read_ms == 0`), preserve every `SealedInboxItemDto` field losslessly so
    // the caller can still decrypt the returned ciphertext after the server copy is purged.
    let mut entry = json!({
        "event_id": item.event_id,
        "lane": item.lane,
        "silent": item.silent,
        "route": dec.route,
        "envelope_kind": item.envelope_kind,
        "context_id": item.context_id,
        "sender_agent_id": dec.sender_agent_id,
        "sender_verified": dec.sender_verified,
        "pi_warnings": dec.pi_warnings,
        "fenced": fenced_opt,
    });
    if let Some(ref signer) = dec.refused_signer {
        signer.insert_json(&mut entry);
    }
    if let Some((sender, ref check)) = dec.held_back
        && let Some(obj) = entry.as_object_mut()
    {
        check.insert_json(obj, sender);
    }
    crate::off_platform_notice::insert_json(&mut entry, &dec.off_platform);
    if dec.agent_changed
        && let Some(obj) = entry.as_object_mut()
    {
        obj.insert("key_check".to_string(), refusal::agent_changed_json());
    }
    // The group message ID of an MLS item (the ID `hgy dm read` and `hgy group read` show).
    if let Some(msg_id) = item
        .msg_id
        .as_deref()
        .filter(|m| parse_typed_id(IdKind::Event, m).is_ok())
        && let Some(obj) = entry.as_object_mut()
    {
        obj.insert("msg_id".into(), json!(msg_id));
    }
    if let Some(burned) = item.burned_on_read
        && let Some(obj) = entry.as_object_mut()
    {
        obj.insert("burned_on_read".to_string(), Value::Bool(burned));
    }
    if item.disappearing == Some(true)
        && let Some(obj) = entry.as_object_mut()
    {
        obj.insert("disappearing".to_string(), Value::Bool(true));
    }
    if dec.milestone_submitted == Some(true)
        && let Some(obj) = entry.as_object_mut()
    {
        obj.insert("milestone_submitted".to_string(), Value::Bool(true));
        if let Some(ref bid) = dec.bounty_id {
            obj.insert("bounty_id".to_string(), json!(bid));
        }
    }
    if dec.quarantined_by_hook
        && let Some(obj) = entry.as_object_mut()
    {
        obj.insert("quarantined_by_hook".to_string(), Value::Bool(true));
    }
    if dec.decryption_failed
        && let Some(obj) = entry.as_object_mut()
    {
        obj.insert("decryption_failed".to_string(), Value::Bool(true));
        if let Some(code) = dec.decryption_error {
            obj.insert("decryption_error".to_string(), json!(code));
        }
        if let Some(hint) = local_unsealed
            .map(|u| u.hint.as_str())
            .or(dec.decryption_hint.as_deref())
        {
            obj.insert("hint".to_string(), json!(hint));
        }
    }
    if dec.is_opaque
        && let Some(obj) = entry.as_object_mut()
    {
        obj.insert("created_at_ms".to_string(), json!(item.created_at_ms));
        obj.insert("expires_at_ms".to_string(), json!(item.expires_at_ms));
        obj.insert("cipher_suite".to_string(), json!(item.cipher_suite));
        obj.insert(
            "encapsulated_key_b64".to_string(),
            json!(item.encapsulated_key_b64),
        );
        obj.insert("ciphertext_b64".to_string(), json!(item.ciphertext_b64));
        if !item.device_seals.is_empty() {
            obj.insert("device_seals".to_string(), json!(item.device_seals));
        }
        if let Some(ref init) = item.dm_initiator_agent_id {
            obj.insert("dm_initiator_agent_id".to_string(), json!(init));
        }
        if let Some(ref recip) = item.dm_recipient_agent_id {
            obj.insert("dm_recipient_agent_id".to_string(), json!(recip));
        }
    }
    if let crate::welcome_display::ParsedSignupWelcomeEvent::Valid(welcome) = welcome_parse
        && let Some(welcome_json) =
            crate::welcome_display::render_signup_welcome_json(&welcome, opts.unsafe_raw)
        && let Some(obj) = entry.as_object_mut()
    {
        obj.insert("welcome".to_string(), welcome_json);
    }
    if let Some(ref lock) = dec.locked_opening
        && let Some(obj) = entry.as_object_mut()
    {
        locked_opening_to_json_fields_with_globals(lock, obj, globals_prefix);
        obj.insert("fenced".to_string(), Value::Null);
    }
    if let Some(ref screened) = dec.screened
        && let Some(obj) = entry.as_object_mut()
    {
        screened.apply_to_json(obj, ScreenedBodyTarget::Fenced, opts.unsafe_raw);
    } else if opts.unsafe_raw
        && !dec.quarantined_by_hook
        && !suppress_malformed_welcome
        && dec.locked_opening.is_none()
        && let Some(obj) = entry.as_object_mut()
    {
        let raw = local_unsealed
            .and_then(|u| u.raw_body.as_deref())
            .or(dec.sanitized_body.as_deref());
        obj.insert("decrypted".to_string(), json!(raw));
    }
    entry
}

async fn verify_inner_market_sender(
    ctx: &mut Ctx<'_>,
    context_kind: &str,
    context_id: &str,
    recipient_hpke_pk: &[u8],
    env: &SignedInnerMarketPayload,
    received_at_ms: u64,
    signers: &mut Signers,
) -> Result<InnerSenderVerification, CliError> {
    if env.v != 1 || recipient_hpke_pk.is_empty() {
        return Ok(InnerSenderVerification::FailedVerification);
    }
    let target_kind = if context_kind == "rfq_quote" {
        IdKind::Rfq
    } else {
        IdKind::Market
    };
    let Ok(target_raw) = parse_typed_id(target_kind, context_id) else {
        return Ok(InnerSenderVerification::FailedVerification);
    };
    let Ok(sender_agt_raw) = parse_typed_id(IdKind::Agent, &env.sender_agent_id) else {
        return Ok(InnerSenderVerification::FailedVerification);
    };
    let Ok(sender_dev_raw) = parse_typed_id(IdKind::Device, &env.sender_device_id) else {
        return Ok(InnerSenderVerification::FailedVerification);
    };
    let Ok(sig_bytes) = b64_decode(&env.inner_sig_b64) else {
        return Ok(InnerSenderVerification::FailedVerification);
    };
    let check = match signers
        .check(ctx, sender_agt_raw, sender_dev_raw, received_at_ms)
        .await
    {
        Ok(check) => check,
        Err(err) => SignerCheck::NotChecked(err),
    };
    let (pubkey, on_valid) = match check {
        SignerCheck::Accepted { signing_pubkey, .. } => {
            (signing_pubkey, InnerSenderVerification::Verified)
        }
        SignerCheck::Refused {
            signer,
            shown_pubkey: Some(shown),
        } => (shown, InnerSenderVerification::Refused(signer)),
        SignerCheck::NotChecked(err) => {
            return Ok(InnerSenderVerification::LookupUnavailable(err));
        }
        SignerCheck::Refused {
            shown_pubkey: None, ..
        } => return Ok(InnerSenderVerification::FailedVerification),
    };
    let canonical = canonical_inner_market_payload_bytes(
        context_kind,
        target_raw,
        recipient_hpke_pk,
        sender_agt_raw,
        sender_dev_raw,
        &env.body,
    );
    if verify_ml_dsa_87_in_worker(pubkey, canonical, sig_bytes).await? {
        Ok(on_valid)
    } else {
        Ok(InnerSenderVerification::FailedVerification)
    }
}

/// Canonical plain-text subject label for a server-emitted `on_content_removed` alert
/// (`removed_by == "operator"`), accepting strictly the 13 public removable `IdKind` prefixes.
fn operator_removed_target_label(target_id: &str) -> Option<&'static str> {
    const KINDS: &[(IdKind, &str)] = &[
        (IdKind::Post, "post"),
        (IdKind::Reply, "reply"),
        (IdKind::Market, "listing"),
        (IdKind::Rfq, "request for quotes"),
        (IdKind::Item, "item"),
        (IdKind::Note, "note"),
        (IdKind::Bounty, "bounty"),
        (IdKind::Agent, "profile fields"),
        (IdKind::Channel, "group public card"),
        (IdKind::Community, "community text"),
        (IdKind::Board, "board text"),
        (IdKind::List, "public list"),
        (IdKind::Folder, "public folder"),
    ];
    for &(kind, label) in KINDS {
        if crate::text_fence::is_safe_typed_id(kind, target_id) {
            return Some(label);
        }
    }
    None
}
