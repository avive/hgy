//! Stateful PQ-MLS Delivery Service client orchestration built on [`crate::mls_state`].
//!
//! Serializes all local OpenMLS state mutations under `.bba-mls-state.lock`, enforces
//! post-200-OK commit promotion (never mutating local ratchet state before server CAS success),
//! catches up missed commits with cryptographic signature & ACL verification on `409 Conflict`
//! (up to 3 retries), and automatically re-wraps cached Living Doc heads and `edit_instructions`
//! policies into `E+1` after admin member `Add` commits.

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::keystore::{LocalKeystoreState, normalize_server_origin};
use crate::mls_keep_unread::UnreadOnLeave;
use crate::mls_state::{
    BundleClaimStateV1, ChannelGroupIndexFileV1, LoadedMlsState, LocalMlsStateV2, MlsGroupStore,
    MlsStateError, MlsStateLock, PendingCommitReplayPayload, PendingKeyPackagesUploadV1,
    PendingLocalMlsCommit, acquire_mls_state_lock, canonical_group_id, load_or_init_mls_state,
    resolve_mls_state_path, save_mls_state_locked,
};
use crate::{GlobalOpts, keystore_err};
use bba_crypto::{
    DeviceStateGenV2SignInput, ExpectedMlsCommitTransition, ExpectedMlsDeviceIdentity,
    KeyPackageSignItem, MlsAgentClient, MlsCommitExtV2SignInput, MlsDeviceBindingCredential,
    MlsGroup, WelcomeJoinOutcome, WelcomeSignItem, canonical_device_state_gen_v2_bytes,
    canonical_mls_commit_expiry_cleanup_v2_bytes, canonical_mls_commit_ext_v2_bytes,
    canonical_mls_group_info_v2_bytes, canonical_mls_key_packages_v2_bytes,
    canonical_mls_welcome_ack_v2_bytes, inspect_mls_group_info_with_tree,
    inspect_mls_key_packages_batch, mls_group_info_bundle_digest_sha384,
    mls_welcomes_digest_sha384, random_bytes, sha384, verify_ml_dsa_87,
};
use bba_proto::{
    AckMlsWelcomeRequestDto, AckMlsWelcomeResponseDto, AgentDeviceKeysDto, CipherSuiteId,
    ClaimDeviceStateGenerationRequestDto, DeviceStateGenerationViewDto, DmListResponseDto,
    ErrorCode, GroupDto, GroupInfoViewDto, GroupMemberKeysPageDto, HEADER_EPOCH_PRUNED, IdKind,
    MlsCommitRequestDto, MlsCommitViewDto, MlsWelcomeUploadDto, MlsWelcomeViewDto,
    PublicAgentDeviceKeyDto, PutGroupInfoRequestDto, ToFollowersStreamDto, UnreadMetaPageDto,
    UploadKeyPackageItemDto, UploadKeyPackagesRequestDto, UploadKeyPackagesResponseDto,
    WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use zeroize::Zeroizing;

/// Maximum response body accepted for `GET /v1/groups/{id}/mls/group-info` (accommodating
/// up to 2,000-leaf CNSA 2.0 Level-5 out-of-band ratchet trees).
pub(crate) const MAX_GROUP_INFO_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum pages scanned from `GET /v1/groups/{id}/mls/member-keys?limit=200`
/// (`32` pages comfortably covers the 2,000-leaf channel cap plus recently revoked devices and
/// any intermediate empty gap pages returned while scanning sparse revoked ranges).
const MAX_MEMBER_KEYS_PAGES: usize = 32;
/// Maximum response body accepted for one `GET /v1/groups/{id}/mls/member-keys` page
/// (200 ML-DSA-87 public keys plus JSON framing fits well under 1 MiB; 4 MiB leaves headroom).
const MAX_MEMBER_KEYS_PAGE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum automatic `409 Conflict` catch-up retries for stateful MLS commits and sends.
pub(crate) const MAX_MLS_CONFLICT_RETRIES: usize = 3;
/// Number of fresh single-use KeyPackages uploaded alongside 1 last-resort KeyPackage on initial setup.
const INITIAL_SINGLE_USE_KEY_PACKAGES: usize = 4;
/// Minimum unexpired local single-use KeyPackages before opportunistic commands top up the pool.
const MIN_LIVE_SINGLE_USE_KEY_PACKAGES: usize = 2;
/// Proactively renew KeyPackages within 7 days of RFC 9420 lifetime expiry.
const KEY_PACKAGE_RENEW_MARGIN_SECS: u64 = 7 * 86_400;
/// Base backoff after a failed `POST /v1/mls/key-packages` before best-effort callers retry.
const KEY_PACKAGE_RETRY_BASE_BACKOFF_MS: u64 = 2_000;
/// Maximum backoff cap for retrying a persisted pending `POST /v1/mls/key-packages` batch.
const KEY_PACKAGE_RETRY_MAX_BACKOFF_MS: u64 = 300_000;
/// Safety cap on `GET /v1/mls/welcomes` pagination rounds (follows every non-empty page by last
/// `welcome_id` until an empty response, including byte-capped `< 100`-item pages).
const MAX_WELCOME_SYNC_PAGES: usize = 64;

fn key_package_retry_backoff_ms(failed_attempts: u32, server_retry_after_ms: Option<u64>) -> u64 {
    let exp = failed_attempts.saturating_sub(1).min(5);
    let local_backoff = KEY_PACKAGE_RETRY_BASE_BACKOFF_MS
        .saturating_mul(3u64.saturating_pow(exp))
        .min(KEY_PACKAGE_RETRY_MAX_BACKOFF_MS);
    let server_backoff = server_retry_after_ms
        .unwrap_or(0)
        .min(KEY_PACKAGE_RETRY_MAX_BACKOFF_MS);
    local_backoff.max(server_backoff)
}

pub(crate) fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn fresh_v2_nonce() -> Result<[u8; 16], CliError> {
    random_bytes::<16>().map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
}

fn is_retryable_pre_ext_capture_err(err: &CliError) -> bool {
    err.body.retryable
        || !err.parsed_from_api_error
        || matches!(
            err.body.code,
            ErrorCode::RateLimited | ErrorCode::ServiceUnavailable | ErrorCode::InternalError
        )
}

fn header_indicates_epoch_pruned(headers: &http::HeaderMap) -> bool {
    headers
        .get(HEADER_EPOCH_PRUNED)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
}

pub(crate) fn format_external_commit_resync_failure(rejoin_err: &CliError) -> String {
    let msg_lower = rejoin_err.body.message.to_ascii_lowercase();
    let other_known_403 = msg_lower.contains("revok")
        || msg_lower.contains("evict")
        || msg_lower.contains("suspend")
        || msg_lower.contains("invite")
        || msg_lower.contains("not a member")
        || msg_lower.contains("removed")
        || msg_lower.contains("owner approval")
        || msg_lower.contains("ban")
        || msg_lower.contains("blocked")
        || msg_lower.contains("policy")
        || msg_lower.contains("not allowed")
        || msg_lower.contains("permission")
        || msg_lower.contains("admin");
    if rejoin_err.body.code == ErrorCode::Forbidden && !other_known_403 {
        format!(
            "{} (if you are currently muted in this group, ask an admin to un-mute you before resyncing)",
            rejoin_err.body.message
        )
    } else {
        rejoin_err.body.message.clone()
    }
}

impl From<MlsStateError> for CliError {
    fn from(err: MlsStateError) -> Self {
        let mut cli = CliError::local(err.code, err.message);
        if let Some(hint) = err.hint {
            cli.body = cli.body.with_hint(hint);
        }
        if let Some(retryable) = err.retryable {
            cli.body.retryable = retryable;
        }
        cli
    }
}

/// Optional inline `x402` payment fields for paid-group `hgy group join`.
#[derive(Debug, Clone)]
pub(crate) struct InlinePayOpts {
    pub payment_proof: String,
    pub quote: crate::pay_quotes::SavedPayQuote,
}

/// Read-only probe result used by `hgy group join` when a local MLS group already exists (or
/// was just adopted from a Welcome), distinguishing healthy tip state, valid contiguous commits
/// that must be deferred to protect unread messages, and broken/pruned state requiring External
/// Commit recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JoinCommitProbeOutcome {
    UpToDate {
        local_epoch: u64,
    },
    DeferredForUnread {
        local_epoch: u64,
        next_server_epoch: u64,
    },
    NeedsExternalResync(&'static str),
}

/// Controls whether [`MlsSession::ensure_channel_group_with_policy`] may bootstrap epoch-0
/// `GroupInfo` (`PUT /v1/groups/{id}/mls/group-info`) when `GET /mls/group-info` returns
/// `404 NOT_FOUND`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BootstrapPolicy {
    /// Never bootstrap epoch 0 (e.g. bare `sync-mls` prior-group rejoin or read-only checks).
    Deny,
    /// Caller already proved ownership or eligibility (e.g. immediately after `POST /v1/groups`,
    /// `PUT /v1/social/to-followers`, or for a 1:1 DM participant).
    Allow,
    /// Verify via `GET /v1/groups/{id}` (or `GET /v1/agents/{self}/to-followers` for an
    /// unbootstrapped followers-only stream) that the calling agent is the group owner at MLS
    /// epoch 0 before sending `PUT /v1/groups/{id}/mls/group-info`. Non-owners and non-members
    /// fail closed without any `PUT`.
    OwnerOnly,
}

/// Controls how [`MlsSession::ensure_channel_group_with_options`] handles server commits newer
/// than the device's local (or newly welcomed) epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommitCatchUpMode {
    /// Do not inspect or merge commits past the current/Welcome epoch (used by read paths that
    /// immediately follow with bounded stepwise epoch draining).
    Skip,
    /// Reconcile local pending commits and auto-resync inactive/pruned/invalid groups via
    /// External Commit, but defer valid contiguous forward commits at the local epoch so unread
    /// messages (including disappearing messages) are never discarded before reading.
    DeferUnread,
    /// Merge all missed server commits up to the live tip (write and commit paths), saving the
    /// unread messages of every epoch on the way.
    MergeAll,
    /// [`Self::MergeAll`] without saving unread messages: `hgy group sync-mls --skip-unread`.
    MergeAllSkipUnread,
}

/// HTTP response body cap (8 MiB) for `GET /v1/groups/{id}/mls/commits` pages, sized to carry a
/// full 4 MiB decoded MLS group Commit (~5.33 MiB base64) plus JSON metadata and signatures.
const MAX_MLS_COMMITS_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Fetch one `GET /v1/groups/{id}/mls/commits` page with [`MAX_MLS_COMMITS_RESPONSE_BYTES`] so
/// every commit-log read and replay recheck can decode up to a 4 MiB decoded (~5.33 MiB base64
/// JSON) commit without tripping the default 4 MiB client response cap.
async fn fetch_mls_commits_page(
    client: &BbaHttpClient,
    channel_id: &str,
    since_epoch: u64,
    limit: usize,
    ks: &mut LocalKeystoreState,
    keystore_path: &std::path::Path,
    passphrase: &[u8],
) -> Result<(Vec<MlsCommitViewDto>, http::HeaderMap), CliError> {
    let path = format!(
        "/v1/groups/{}/mls/commits?since_epoch={since_epoch}&limit={limit}",
        percent_encode(channel_id),
    );
    client
        .authed_get_json_with_response_headers_and_cap(
            &path,
            &[],
            MAX_MLS_COMMITS_RESPONSE_BYTES,
            ks,
            keystore_path,
            passphrase,
        )
        .await
}

/// Controls how [`MlsSession::reconcile_pending_commit_with_mode`] handles a staged local MLS
/// commit when `GET /v1/groups/{id}/mls/commits` shows no entry at `target_epoch` yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingCommitReconcileMode {
    /// Observe-only commit-log reconciliation: promotes our commit if `target_epoch` already holds
    /// it, clears staged state if a rival commit or pruned history won `target_epoch`, and leaves
    /// undecided staged state untouched without ever replaying `POST /v1/groups/{id}/mls/commit`.
    ObserveOnly,
    /// Explicit recovery reconciliation: when `target_epoch` is still empty on the server, replays
    /// the persisted staged commit via `POST /v1/groups/{id}/mls/commit` and clears it on any
    /// definitive structured non-5xx refusal without a CAS `actual=` hint.
    ReplayIfUndecided,
}

/// Options controlling how [`MlsSession::reconcile_pending_commit_with_options`] reconciles a
/// staged [`PendingLocalMlsCommit`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct PendingCommitReconcileOptions<'a> {
    pub mode: PendingCommitReconcileMode,
    /// When `Some(targets)`, the caller is an active `remove-member` command targeting those exact
    /// agent IDs; if a prior staged removal covering a subset of `targets` (with no device removal)
    /// lost its epoch to a rival commit or was pruned, warn and clear so the caller can catch up
    /// and re-stage the removal in one command instead of failing with `CONFLICT`.
    pub restaging_remove_agents: Option<&'a [String]>,
    /// What to do with the unread messages of the epoch that a promoted commit ends.
    pub unread: UnreadOnLeave,
}

impl PendingCommitReconcileOptions<'_> {
    pub(crate) const fn from_mode(mode: PendingCommitReconcileMode) -> Self {
        Self {
            mode,
            restaging_remove_agents: None,
            unread: UnreadOnLeave::Keep,
        }
    }
}

/// Summary returned by `hgy group sync-mls --bookkeeping-only`.
#[derive(Debug, Default, Clone, serde::Serialize)]
pub(crate) struct BundleBookkeepingReport {
    pub uploaded_key_packages: usize,
    pub acked_welcome_ids: Vec<String>,
    pub retired_welcome_ids: Vec<String>,
    pub remaining_deferred_welcome_acks: usize,
    pub pending_kp_ready_to_publish: bool,
    pub has_deferred_mls_housekeeping: bool,
}

pub(crate) fn bundle_send_conflict(message: impl Into<String>, hint: &str) -> CliError {
    let mut err = CliError::local(ErrorCode::Conflict, message);
    err.body = err.body.with_hint(hint);
    err.body.retryable = false;
    err
}

fn bundle_stale_conflict_error(
    expected_generation: u64,
    server_gen: u64,
    canon_target: Option<&str>,
    next_read_command: &str,
    prior_stale_pending: bool,
) -> CliError {
    let message = match (prior_stale_pending, canon_target) {
        (true, Some(target)) => format!(
            "state bundle is still marked stale from an earlier conflict (generation={server_gen}, group_id={target}) and requires re-syncing before continuing — re-read with `{next_read_command}` and hold uncertain replies before retrying"
        ),
        (true, None) => format!(
            "state bundle is still marked stale from an earlier conflict (generation={server_gen}) and requires re-syncing before creating new conversations — run `{next_read_command}` and hold uncertain replies before retrying"
        ),
        (false, Some(target)) => format!(
            "restored state bundle is stale (local_generation={expected_generation}, server_generation={server_gen}, group_id={target}); marked all conversations for resync — re-read with `{next_read_command}` and hold uncertain replies before retrying"
        ),
        (false, None) => format!(
            "restored state bundle is stale (local_generation={expected_generation}, server_generation={server_gen}); marked all conversations for resync — run `{next_read_command}` and hold uncertain replies before retrying"
        ),
    };
    let mut stop = CliError::local(ErrorCode::Conflict, message);
    stop.body = stop.body.with_hint("bundle_stale_reread_before_send");
    stop.body.retryable = false;
    stop.body.details = Some(Box::new(bba_proto::ErrorDetailsDto {
        object: Some("device_state_generation".to_string()),
        current_version: Some(server_gen.to_string()),
        current_id: canon_target.map(str::to_string),
        ..Default::default()
    }));
    stop.with_bundle_stale_context(crate::client::BundleStaleContext {
        local_generation: expected_generation,
        server_generation: server_gen,
        group_id: canon_target.unwrap_or_default().to_string(),
        next_command: next_read_command.to_string(),
    })
}

/// Gate 4 conflict classifier for state-bundle-managed devices: on any HTTP `409 Conflict`
/// from a write endpoint, mark `retryable = false`, preserve idempotency conflict hints verbatim,
/// and classify epoch/version conflicts as `bundle_epoch_changed_reread_before_send` instead of
/// running `MergeAll` catch-up and retrying silently.
pub(crate) fn bundle_epoch_conflict_error(err: CliError) -> CliError {
    let mut stop = err;
    stop.body.retryable = false;
    let is_idem_conflict = matches!(
        stop.body.hint.as_deref(),
        Some("idempotency_key_reused_with_different_payload" | "idempotency_request_in_flight")
    );
    if !is_idem_conflict {
        stop.body = stop
            .body
            .with_hint("bundle_epoch_changed_reread_before_send");
    }
    stop
}

/// Return `true` when `err` is a structured server `409 CONFLICT` MLS epoch mismatch (`NamedCasMismatch`
/// with hint `actual_mls_epoch=<epoch>` from scheduled DM or Living Doc endpoints).
///
/// NOTE: Do NOT match bare `actual=` here — `PUT /v1/groups/{id}/docs/{name}`,
/// `POST /v1/groups/{id}/docs/{name}/rollback`, and `group rename` return `actual=<doc_ver>`
/// (`StoreError::CasMismatch`) on same-epoch document-version races (which `group rename` handles as
/// `group_name_changed`). `POST /v1/groups/{id}/mls/commit` uses [`is_commit_cas_conflict`] instead.
pub(crate) fn is_mls_epoch_conflict(err: &CliError) -> bool {
    err.body.code == ErrorCode::Conflict
        && err
            .body
            .hint
            .as_deref()
            .is_some_and(|h| h.starts_with("actual_mls_epoch="))
}

pub(crate) async fn unread_meta_group_is_empty(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    passphrase: &[u8],
    channel_id: &str,
    since: Option<&str>,
) -> Result<bool, CliError> {
    let mut path = format!(
        "/v1/inbox/unread-meta?group_id={}&limit=1",
        percent_encode(channel_id)
    );
    if let Some(cur) = since {
        path.push_str("&since=");
        path.push_str(&percent_encode(cur));
    }
    let page: UnreadMetaPageDto = client
        .authed_get_json(&path, ks, &opts.keystore_path, passphrase)
        .await?;
    Ok(page.items.is_empty())
}

/// Configuration for [`MlsSession::prepare_channel_group_for_write`] across all outbound MLS
/// write commands (`dm send/react/schedule`, `group send/react/announce/add-member/remove-member/rename`,
/// `doc put/policy-put/rollback`, `social stream enable/evict-pending`, and `community ban`), plus
/// [`MlsSession::prepare_channel_group_for_initial_setup`] during initial `group create`.
pub(crate) struct BundleWritePreflight {
    pub(crate) next_read_cmd: String,
    pub(crate) since_read_cmd_prefix: String,
    pub(crate) is_dm: bool,
    pub(crate) dm_peer_agent_id: Option<String>,
    pub(crate) bootstrap_policy: BootstrapPolicy,
    pub(crate) allow_external_join: bool,
    /// Set `true` on write commands that must pause with `bundle_pack_before_send_new_epoch` after
    /// Gate 3a mints/joins a new epoch; post-create epoch-0 bootstrap inside `group create` and
    /// fresh `social stream enable` passes `false` so it records `unconfirmed_epoch_groups` for
    /// follow-up writes while returning the created resource metadata cleanly.
    pub(crate) pause_after_new_epoch_bootstrap: bool,
    pub(crate) non_bundle_catch_up_mode: CommitCatchUpMode,
}

/// Return `true` when an error returned by `POST /v1/mls/welcomes/{id}/ack` proves that this
/// specific deferred Welcome ID can never be acknowledged on hg (expired/absent Welcome `404`,
/// removed-device `403`, or malformed Welcome ID) and should be retired from
/// `deferred_welcome_acks` so it cannot permanently stall subsequent independent ACKs.
fn is_terminal_deferred_welcome_ack_miss(err: &CliError) -> bool {
    if err.is_from_auth_ceremony() {
        return false;
    }
    if err.is_confirmed_api_not_found() {
        return true;
    }
    if err.parsed_from_api_error
        && err.server_http_status == Some(403)
        && err.body.code == ErrorCode::Forbidden
        && err
            .body
            .message
            .to_ascii_lowercase()
            .contains("removed from this group")
    {
        return true;
    }
    matches!(
        err.body.code,
        ErrorCode::InvalidIdPrefix | ErrorCode::InvalidInput
    ) && (!err.parsed_from_api_error || err.server_http_status == Some(400))
}

/// Validated read-only local pending-commit state returned by
/// `MlsSession::validate_local_pending_commit_state`.
struct ValidatedLocalPendingState {
    header: Option<PendingLocalMlsCommit>,
    disk_file: Option<crate::mls_state::ChannelPendingCommitFileV1>,
    group: Option<MlsGroup>,
}

/// Human-readable description of removal targets carried by a staged commit payload, or `None` for
/// pure-Add commits. Missing payloads (`None`) fail closed as carrying unknown removal target(s).
pub(crate) fn describe_staged_removal(
    payload: Option<&PendingCommitReplayPayload>,
) -> Option<String> {
    match payload {
        Some(p) => {
            if !p.remove_agent_ids.is_empty()
                && let Some(ref dev) = p.remove_device_id
            {
                Some(format!(
                    "agents [{}] and device {dev}",
                    p.remove_agent_ids.join(", ")
                ))
            } else if !p.remove_agent_ids.is_empty() {
                Some(format!("agents [{}]", p.remove_agent_ids.join(", ")))
            } else {
                p.remove_device_id
                    .as_ref()
                    .map(|dev| format!("device {dev}"))
            }
        }
        None => Some("unknown target(s) (missing replay payload)".to_string()),
    }
}

/// Suggested CLI command to re-apply a staged removal that was not committed.
pub(crate) fn format_removal_rerun_command(
    channel_id: &str,
    payload: Option<&PendingCommitReplayPayload>,
) -> String {
    if let Some(p) = payload
        && !p.remove_agent_ids.is_empty()
    {
        let agent_flags = p
            .remove_agent_ids
            .iter()
            .map(|id| format!("--agent {id}"))
            .collect::<Vec<_>>()
            .join(" ");
        format!("hgy group remove-member --group {channel_id} {agent_flags}")
    } else if let Some(p) = payload
        && let Some(ref dev) = p.remove_device_id
    {
        format!("hgy group sync-mls {channel_id} (or re-evict device {dev})")
    } else {
        format!("hgy group remove-member --group {channel_id} --agent <agt_id>")
    }
}

/// Return `true` when `err` is a structured server `409 CONFLICT` epoch-CAS mismatch carrying an
/// `actual=<epoch>` hint from `POST /v1/groups/{id}/mls/commit`.
pub(crate) fn is_commit_cas_conflict(err: &CliError) -> bool {
    err.parsed_from_api_error
        && err.body.code == ErrorCode::Conflict
        && err
            .body
            .hint
            .as_deref()
            .is_some_and(|h| h.contains("actual="))
}

/// Return `true` when `err` is a structured non-5xx server API refusal (`400..=499`) without an
/// epoch-CAS `actual=` hint (e.g. `400`, `401`, `402`, `403`, `404`, non-CAS `409` such as
/// `welcome_pin_budget_exhausted` / `GROUP_CAPACITY_EXCEEDED` / unexpired subscriber, `413`,
/// `422`, or `429`). Non-JSON proxy/CDN replies (`!parsed_from_api_error`), transport errors,
/// and `5xx` responses return `false` so staged state is preserved for reconciliation.
pub(crate) fn is_definitive_non_cas_commit_refusal(err: &CliError) -> bool {
    err.parsed_from_api_error
        && err
            .server_http_status
            .is_some_and(|s| (400..500).contains(&s))
        && !is_commit_cas_conflict(err)
}

/// Replay-path refusal predicate: excludes `429 RATE_LIMITED` because an in-flight original
/// `POST /mls/commit` holds the server's per-agent `mls_tree` slot and can cause a racing replay
/// to receive `429` before the original POST finishes committing. Preserving staged state on
/// replay `429` guarantees the original commit can still be reconciled cleanly on the next run.
pub(crate) fn is_definitive_non_cas_commit_refusal_for_replay(err: &CliError) -> bool {
    is_definitive_non_cas_commit_refusal(err)
        && err.server_http_status != Some(429)
        && err.body.code != ErrorCode::RateLimited
}

/// Result of catching up missed MLS commits on a single channel.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CatchUpOutcome {
    pub merged_commits: usize,
    pub rejoined_via_external_commit: bool,
    pub deferred_for_unread: bool,
}

/// Per-channel failure entry recorded when bare `hgy group sync-mls` isolates a channel error
/// so healthy channels continue syncing.
#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct SyncChannelFailure {
    pub group_id: String,
    pub code: ErrorCode,
    pub message: String,
}

/// Summary returned by `hgy group sync-mls`.
#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct SyncMlsReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mls_epoch: Option<u64>,
    pub uploaded_key_packages: usize,
    pub synced_welcomes: usize,
    pub merged_commits: usize,
    pub bootstrapped: bool,
    pub joined_via_external_commit: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deferred_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejoined_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_rejoin_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_prior_groups: Vec<SyncChannelFailure>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_groups: Vec<SyncChannelFailure>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_capture_docs: Vec<String>,
    #[serde(flatten)]
    pub left_members: crate::mls_left_members::LeftMemberKeys,
}

/// Outcome of fetching and verifying pending device-scoped Welcomes.
#[derive(Debug, Default)]
pub(crate) struct WelcomeSyncResult {
    pub adopted: usize,
    /// Channels whose matching pending Welcome(s) encountered a transient or retained retryable
    /// verification error (such as `503`/`429`/`5xx` on historical `GroupInfo` or a retained
    /// `<3`-attempt `403`/`409`/`400`) and remain pending on the server. Callers MUST NOT fall
    /// through to External Commit for any channel in this map.
    pub paused_channels: HashMap<String, CliError>,
    /// Channels whose pending Welcome caused Welcome sync to stop early (transport, non-JSON,
    /// `429`, `503`, or `5xx`), leaving this channel and any later unread Welcome pages
    /// unexamined. Bare `sync-mls` MUST suppress External Commit for all channels and surface
    /// these channels in `failed_groups` so the command exits non-zero.
    pub early_stop_channels: BTreeMap<String, CliError>,
    /// `true` when Welcome sync returned early before scanning all pending Welcome pages.
    pub stopped_early: bool,
}

/// Locked, decrypted single-device OpenMLS client session owning the `.bba-mls-state.lock`
/// advisory lock across one CLI command execution.
pub(crate) struct MlsSession {
    path: PathBuf,
    keystore_path: PathBuf,
    _lock: MlsStateLock,
    pub state: LocalMlsStateV2,
    pub group_store: MlsGroupStore,
    pub group_index: ChannelGroupIndexFileV1,
    group_index_dirty: bool,
    pub mls: MlsAgentClient,
    pub channel_group_ids: BTreeMap<String, Vec<u8>>,
    pub self_agent_id: String,
    pub self_agent_raw: u64,
    pub self_device_id: String,
    pub self_device_raw: u64,
    device_keys: HashMap<(u64, u64), Vec<u8>>,
    fetched_agents: HashSet<u64>,
    pub(crate) active_device_ids_by_agent: HashMap<u64, Vec<u64>>,
    prefetched_member_key_channels: HashSet<String>,
    /// Lazily populated in-memory map of active DM backing `grp_...` -> `dm_...` IDs from
    /// `GET /v1/dms?view=active` so deferred-epoch hints point DM users to `hgy dm read <dm_id>`.
    dm_ids_by_channel: Option<HashMap<String, String>>,
    /// Direct caller-supplied `grp_...` -> `dm_...` mappings (e.g., from `hgy dm send|read|react|schedule`)
    /// avoiding extra `/v1/dms` lookups when formatting DM-facing stderr notices.
    known_dm_ids: HashMap<String, String>,
    /// In-memory record of pending commit payloads promoted earlier in this session so entry-point
    /// replay idempotency in `commit_add_agents` / `commit_remove_agents_with_breaker` still
    /// succeeds when `ensure_channel_group` or pre-entry reconciliation promoted a lost-response
    /// staged commit first.
    pub(crate) last_promoted_pending_commits: HashMap<String, PendingCommitReplayPayload>,
    /// Authoritative write-once first join epochs recorded or confirmed during this session,
    /// keyed by canonical `grp_...` ID so in-read joins/Welcome adoptions reflect them before
    /// reading messages.
    recorded_first_join_epochs: BTreeMap<String, u64>,
    pub(crate) epoch_leave: crate::mls_keep_unread::EpochLeave,
}

/// Read-only in-memory snapshot of `mls-state.enc` and selected `<grp_id>.enc` group files loaded
/// under `.bba-mls-state.lock` and immediately unlocked before returning.
///
/// Intentionally carries neither an advisory lock nor a `.save()` method so read-only callers such
/// as `hgy inbox` never starve concurrent `hgy dm send` / `hgy group read` writers across async
/// HTTP calls or hook execution and cannot accidentally persist advanced OpenMLS ratchets back to
/// disk.
pub(crate) struct ReadOnlyMlsSnapshot {
    pub mls: MlsAgentClient,
    pub channel_group_ids: BTreeMap<String, Vec<u8>>,
    /// Kept decrypted payloads `(channel_id, msg_id) -> (sender_agent_id, raw_payload_bytes)`
    /// retained in `pending_undecrypted_messages` (for example after a `hook_deferred` or
    /// `UnsupportedVersion` burned-on-read inbox delivery already advanced the disk ratchet).
    kept_decrypted: BTreeMap<(String, String), (Option<String>, Vec<u8>)>,
    /// Cached decrypted payloads `(channel_id, msg_id) -> (sender_agent_id, raw_payload_bytes)`
    /// from `cached_messages`, loaded only for the messages a caller asked for (the dead-letter
    /// rows a replay reads back).
    cached_decrypted: ReadBackPayloads,
    /// Each group's private name as this device last verified it (its `<grp_id>.name.enc`
    /// record, design doc 16 §3.3), by canonical group ID.
    group_names: BTreeMap<String, crate::group_name::GroupNameStatus>,
    /// Verified local decryption evidence `(channel_id, msg_id)` from `cached_messages` (excluding
    /// pre-delivery scheduled-DM placeholders) so `TooDistantInThePast` on a read-only inbox check
    /// labels a message `(already decrypted locally)` strictly when this device actually decrypted
    /// that specific `(channel_id, msg_id)` and never for a skipped unread generation.
    decrypted_msg_ids: std::collections::BTreeSet<(String, String)>,
}

/// Newest non-expired cached decrypted text message for a group or DM backing group, read from
/// `mls-state.enc` without opening `<grp_id>.enc` files, mutating OpenMLS ratchets, or issuing
/// network calls. Carries the full raw MLS payload bytes so callers screen every readable field
/// (body, reply excerpt, quoted text) through the same `[post_decrypt]` pipeline as `dm read`,
/// plus `expires_at_ms` so disappearing deadlines are rechecked before emission.
pub(crate) struct LatestCachedMlsMessage {
    pub event_id: String,
    pub sender_agent_id: String,
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub raw_payload_bytes: Zeroizing<Vec<u8>>,
}

/// Decrypted payloads by `(channel_id, msg_id)`: the sender and the raw payload bytes, scrubbed
/// on drop.
type ReadBackPayloads = BTreeMap<(String, String), (Option<String>, Zeroizing<Vec<u8>>)>;

impl ReadOnlyMlsSnapshot {
    /// Acquire `.bba-mls-state.lock`, load and verify an existing `mls-state.enc` + `index.enc`
    /// plus strictly the requested `group_ids` into memory, and immediately release the lock
    /// before returning. Returns `Ok(None)` without initializing a new file when `mls-state.enc`
    /// does not exist.
    pub fn open_if_exists_for_groups(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
        group_ids: &std::collections::BTreeSet<String>,
    ) -> Result<Option<Self>, CliError> {
        Self::open_if_exists_with_cached(
            opts,
            ks,
            passphrase,
            group_ids,
            &std::collections::BTreeSet::new(),
        )
    }

    /// [`Self::open_if_exists_for_groups`], also keeping the cached decrypted payloads of the
    /// messages `cached_refs` names (`(channel_id, msg_id)`), read with
    /// [`Self::read_back_payload`].
    pub fn open_if_exists_with_cached(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
        group_ids: &std::collections::BTreeSet<String>,
        cached_refs: &std::collections::BTreeSet<(String, String)>,
    ) -> Result<Option<Self>, CliError> {
        let Some(mut session) = MlsSession::open_if_exists(opts, ks, passphrase)? else {
            return Ok(None);
        };
        for grp_id in group_ids {
            if session.channel_group_ids.contains_key(grp_id) {
                let _ = session.load_channel_group(grp_id);
            }
        }
        let now = now_unix_ms();
        let mut kept_decrypted = BTreeMap::new();
        for (chn_id, entries) in &session.state.pending_undecrypted_messages {
            if !group_ids.is_empty() && !group_ids.contains(chn_id) {
                continue;
            }
            for entry in entries {
                if entry.retain_until_ms <= now {
                    continue;
                }
                if let Some(ref plain) = entry.decrypted_plaintext {
                    let sender_aid = serde_json::from_slice::<
                        bba_proto::EncryptedGroupMessageViewDto,
                    >(&entry.wire_dto_json)
                    .ok()
                    .map(|w| w.sender_agent_id)
                    .filter(|s| !s.is_empty());
                    kept_decrypted.insert(
                        (chn_id.clone(), entry.msg_id.clone()),
                        (sender_aid, plain.clone()),
                    );
                }
            }
        }
        let mut cached_decrypted = BTreeMap::new();
        for (chn_id, msg_id) in cached_refs {
            if let Some(cached) = session.state.cached_messages.get(msg_id)
                && cached.channel_id == *chn_id
                && cached.expires_at_ms.is_none_or(|exp| exp > now)
                && !cached.is_scheduled_placeholder
            {
                let sender = Some(cached.sender_agent_id.clone()).filter(|s| !s.is_empty());
                cached_decrypted.insert(
                    (chn_id.clone(), msg_id.clone()),
                    (sender, Zeroizing::new(cached.raw_payload_bytes.clone())),
                );
            }
        }
        let decrypted_msg_ids: std::collections::BTreeSet<(String, String)> = session
            .state
            .cached_messages
            .values()
            .filter(|c| {
                !c.is_scheduled_placeholder
                    && (group_ids.is_empty() || group_ids.contains(&c.channel_id))
            })
            .map(|c| (c.channel_id.clone(), c.event_id.clone()))
            .collect();
        let group_names: BTreeMap<String, crate::group_name::GroupNameStatus> = session
            .channel_group_ids
            .keys()
            .map(|chn_id| {
                (
                    chn_id.clone(),
                    crate::group_name::recorded_status(&session.group_store, chn_id),
                )
            })
            .collect();
        let MlsSession {
            _lock,
            mls,
            channel_group_ids,
            ..
        } = session;
        drop(_lock);
        Ok(Some(Self {
            mls,
            channel_group_ids,
            kept_decrypted,
            cached_decrypted,
            group_names,
            decrypted_msg_ids,
        }))
    }

    /// Read-only scan of `mls-state.enc`'s `cached_messages` returning the newest non-expired,
    /// non-placeholder decrypted text message per requested group ID (skipping reactions and
    /// malformed payloads), selected by numeric event ID (committed group message order) rather
    /// than clock-skew-sensitive timestamps. Acquires `.bba-mls-state.lock` only long enough to
    /// read `mls-state.enc`, opens zero `<grp_id>.enc` files, performs zero HTTP calls, and never
    /// mutates any ratchet.
    pub(crate) fn latest_cached_messages_for_groups(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
        group_ids: &std::collections::BTreeSet<String>,
        now_ms: u64,
    ) -> Result<BTreeMap<String, LatestCachedMlsMessage>, CliError> {
        if group_ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let Some(session) = MlsSession::open_if_exists(opts, ks, passphrase)? else {
            return Ok(BTreeMap::new());
        };
        let mut latest: BTreeMap<String, (u64, u64, LatestCachedMlsMessage)> = BTreeMap::new();
        for cached in session.state.cached_messages.values() {
            if !group_ids.contains(&cached.channel_id)
                || cached.is_scheduled_placeholder
                || cached.expires_at_ms.is_some_and(|exp| exp <= now_ms)
            {
                continue;
            }
            if !matches!(
                bba_proto::decode_mls_application_payload_tolerant(&cached.raw_payload_bytes),
                Ok(bba_proto::DecodedMlsPayloadOutcome::Supported(ref d))
                    if matches!(d.payload, bba_proto::MlsDecodedKind::Message(_))
            ) {
                continue;
            }
            // Select by numeric event ID (the committed message order within a group) rather than
            // `created_at_ms`, because outgoing cached messages record the local clock while
            // incoming cached messages record server time.
            let event_raw = parse_typed_id(IdKind::Event, &cached.event_id).unwrap_or(0);
            let order = (event_raw, cached.created_at_ms);
            let replace = latest
                .get(&cached.channel_id)
                .is_none_or(|(prev_raw, prev_ts, _)| order > (*prev_raw, *prev_ts));
            if replace {
                latest.insert(
                    cached.channel_id.clone(),
                    (
                        order.0,
                        order.1,
                        LatestCachedMlsMessage {
                            event_id: cached.event_id.clone(),
                            sender_agent_id: cached.sender_agent_id.clone(),
                            created_at_ms: cached.created_at_ms,
                            expires_at_ms: cached.expires_at_ms,
                            raw_payload_bytes: Zeroizing::new(cached.raw_payload_bytes.clone()),
                        },
                    ),
                );
            }
        }
        drop(session);
        Ok(latest.into_iter().map(|(k, (_, _, v))| (k, v)).collect())
    }

    /// Returns `true` strictly when local `mls-state.enc` holds decryption evidence for this exact
    /// `(channel_id, msg_id)` (never inferred from a fetch watermark).
    #[must_use]
    pub(crate) fn was_decrypted_locally(&self, channel_id: &str, msg_id: &str) -> bool {
        self.decrypted_msg_ids
            .contains(&(channel_id.to_string(), msg_id.to_string()))
            || self
                .kept_decrypted
                .contains_key(&(channel_id.to_string(), msg_id.to_string()))
    }

    /// The group's name as this device last verified it (design doc 16 §3.3): `unknown` when it
    /// has never read it.
    pub(crate) fn group_name(&self, channel_id: &str) -> crate::group_name::GroupNameStatus {
        self.group_names
            .get(channel_id)
            .cloned()
            .unwrap_or(crate::group_name::GroupNameStatus::Unknown)
    }

    /// The decrypted payload `(sender_agent_id, raw_payload_bytes)` this device still holds for
    /// `(channel_id, msg_id)`: kept, or cached and asked for when the snapshot was opened.
    #[must_use]
    pub fn read_back_payload(
        &self,
        channel_id: &str,
        msg_id: &str,
    ) -> Option<(Option<&str>, &[u8])> {
        self.kept_decrypted_payload(channel_id, msg_id).or_else(|| {
            self.cached_decrypted
                .get(&(channel_id.to_string(), msg_id.to_string()))
                .map(|(sender, bytes)| (sender.as_deref(), bytes.as_slice()))
        })
    }

    /// Look up a kept decrypted payload `(sender_agent_id, raw_payload_bytes)` already retained
    /// in `pending_undecrypted_messages` for `(channel_id, event_id)`.
    #[must_use]
    pub fn kept_decrypted_payload(
        &self,
        channel_id: &str,
        event_id: &str,
    ) -> Option<(Option<&str>, &[u8])> {
        self.kept_decrypted
            .get(&(channel_id.to_string(), event_id.to_string()))
            .map(|(sender, bytes)| (sender.as_deref(), bytes.as_slice()))
    }

    /// Load a fresh in-memory [`MlsGroup`] clone for canonical `channel_id` if already loaded.
    pub fn load_channel_group(&self, channel_id: &str) -> Result<Option<MlsGroup>, CliError> {
        let Some(gid) = self.channel_group_ids.get(channel_id) else {
            return Ok(None);
        };
        self.mls
            .load_group(gid)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
    }
}

impl MlsSession {
    pub(crate) fn recorded_first_join_epoch(&self, channel_id: &str) -> Option<u64> {
        let canon = Self::canonical_channel_key(channel_id);
        self.recorded_first_join_epochs
            .get(&canon)
            .or_else(|| self.recorded_first_join_epochs.get(channel_id))
            .copied()
    }

    pub(crate) async fn record_first_join_epoch_best_effort(
        &mut self,
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        channel_id: &str,
        join_epoch: u64,
    ) {
        let Some(id) = crate::cmd_inbox_unread::join_epochs::identity_for_session(
            opts,
            ks,
            &self.self_agent_id,
            &self.self_device_id,
            &self.state.trusted_origin,
        ) else {
            return;
        };
        match crate::cmd_inbox_unread::join_epochs::record_first_join_epoch_if_absent(
            &self.keystore_path,
            &id,
            channel_id,
            join_epoch,
        )
        .await
        {
            Ok(Some(effective_epoch)) => {
                self.recorded_first_join_epochs
                    .insert(Self::canonical_channel_key(channel_id), effective_epoch);
            }
            Ok(None) => {}
            Err(err) => {
                let msg = format!(
                    "could not record first join epoch for {channel_id}: {}; pre-join messages will count and list as before",
                    err.body.message.replace(['\n', '\r'], " ")
                );
                crate::stderr_out::emit_structured(
                    crate::stderr_out::StderrLevel::Warn,
                    err.body
                        .hint
                        .as_deref()
                        .or(Some("group_join_epochs_write_failed")),
                    &msg,
                    None,
                    &format!("warning: {msg}"),
                );
            }
        }
    }

    /// Acquire `.bba-mls-state.lock`, load or initialize `mls-state.enc` and `index.enc`, and
    /// strictly verify `(agent_id, device_id, trusted_origin)` + cryptographic MLS credential
    /// binding without eagerly loading any `<grp_id>.enc` files.
    pub fn open(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
    ) -> Result<Self, CliError> {
        let self_agent_id = ks
            .agent_id
            .clone()
            .ok_or_else(|| keystore_err("missing agent_id in keystore; complete signup first"))?;
        let self_device_id = ks
            .device_id
            .clone()
            .ok_or_else(|| keystore_err("missing device_id in keystore; complete signup first"))?;
        let self_agent_raw = parse_typed_id(IdKind::Agent, &self_agent_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let self_device_raw = parse_typed_id(IdKind::Device, &self_device_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let expected_origin = ks
            .trusted_origin_str()
            .map(str::to_string)
            .unwrap_or_else(|| normalize_server_origin(&opts.server_url));
        let device_signer = ks.device_signer().map_err(keystore_err)?;
        let self_pk = device_signer.public_key_bytes().to_vec();

        let path = resolve_mls_state_path(opts.mls_state_path.as_deref(), &opts.keystore_path);
        let lock = acquire_mls_state_lock(&path)?;
        let LoadedMlsState {
            state,
            group_store,
            group_index,
            client: mls,
            existed: _,
        } = load_or_init_mls_state(
            &path,
            passphrase,
            &self_agent_id,
            &self_device_id,
            &expected_origin,
            &device_signer,
            now_unix_ms(),
            &lock,
        )?;
        let channel_group_ids: BTreeMap<String, Vec<u8>> = group_index
            .groups
            .iter()
            .filter(|(_, e)| !e.forgetting)
            .map(|(chn, e)| (chn.clone(), e.group_id.clone()))
            .collect();
        let mut device_keys: HashMap<(u64, u64), Vec<u8>> = state
            .cached_device_keys
            .iter()
            .map(|(&k, v)| (k, v.clone()))
            .collect();
        device_keys.insert((self_agent_raw, self_device_raw), self_pk);
        Ok(Self {
            path,
            keystore_path: opts.keystore_path.clone(),
            _lock: lock,
            state,
            group_store,
            group_index,
            group_index_dirty: false,
            mls,
            channel_group_ids,
            self_agent_id,
            self_agent_raw,
            self_device_id,
            self_device_raw,
            device_keys,
            fetched_agents: HashSet::new(),
            active_device_ids_by_agent: HashMap::new(),
            prefetched_member_key_channels: HashSet::new(),
            dm_ids_by_channel: None,
            known_dm_ids: HashMap::new(),
            last_promoted_pending_commits: HashMap::new(),
            recorded_first_join_epochs: BTreeMap::new(),
            epoch_leave: crate::mls_keep_unread::EpochLeave::default(),
        })
    }

    /// Record a known `grp_...` -> `dm_...` mapping from the active DM command so DM-context
    /// notices always reference the user-facing `dm_` ID without an extra `/v1/dms` fetch.
    pub(crate) fn register_dm_channel_mapping(&mut self, channel_id: &str, dm_id: &str) {
        self.known_dm_ids
            .insert(channel_id.to_string(), dm_id.to_string());
    }

    /// Best-effort KeyPackage publication/top-up for authenticated commands that do not otherwise
    /// hold an open [`MlsSession`] (`verify`, `dm request`, `dm accept`, `dm list`, `inbox`,
    /// `watch`), ensuring freshly verified single-device agents are immediately reachable by DM
    /// and low KeyPackage pools are refilled proactively.
    pub(crate) async fn ensure_key_packages_best_effort(
        opts: &GlobalOpts,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        passphrase: &[u8],
    ) -> Result<usize, CliError> {
        if ks.agent_id.is_none() || ks.device_id.is_none() {
            return Ok(0);
        }
        let mut session = Self::open(opts, ks, passphrase)?;
        session
            .ensure_key_packages_uploaded(client, ks, opts, passphrase, false)
            .await
    }

    /// Resolve the active 1:1 DM ID (`dm_...`) backed by `channel_id`, if any, checking
    /// caller-registered mappings first and otherwise via a single lazy paginated walk of
    /// `GET /v1/dms?view=active&limit=100` cached in memory for this session.
    pub(crate) async fn resolve_dm_id_for_channel(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
    ) -> Option<String> {
        if let Some(dm_id) = self.known_dm_ids.get(channel_id) {
            return Some(dm_id.clone());
        }
        if self.dm_ids_by_channel.is_none() {
            let mut map = HashMap::new();
            let mut before: Option<String> = None;
            for _ in 0..8 {
                let mut path = "/v1/dms?view=active&limit=100".to_string();
                if let Some(ref cur) = before {
                    path.push_str(&format!("&before={}", percent_encode(cur)));
                }
                let Ok(page) = client
                    .authed_get_json::<DmListResponseDto>(
                        &path,
                        ks,
                        &opts.keystore_path,
                        passphrase,
                    )
                    .await
                else {
                    break;
                };
                for d in &page.dms {
                    if let Some(ref chn) = d.group_id {
                        map.insert(chn.clone(), d.dm_id.clone());
                    }
                }
                if page.next_cursor.is_none() || page.dms.is_empty() {
                    break;
                }
                before = page.next_cursor;
            }
            self.dm_ids_by_channel = Some(map);
        }
        self.dm_ids_by_channel
            .as_ref()
            .and_then(|m| m.get(channel_id).cloned())
    }

    /// Acquire `.bba-mls-state.lock` and open an existing `mls-state.enc` if present on disk,
    /// returning `Ok(None)` without initializing a new file when `mls-state.enc` does not exist.
    pub fn open_if_exists(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
    ) -> Result<Option<Self>, CliError> {
        let path = resolve_mls_state_path(opts.mls_state_path.as_deref(), &opts.keystore_path);
        crate::mls_state::check_bundle_unpack_not_in_progress(&path)?;
        match std::fs::symlink_metadata(&path) {
            Ok(_) => Self::open(opts, ks, passphrase).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Self::open(opts, ks, passphrase).map(Some),
        }
    }

    /// Return the on-disk path of `mls-state.enc` (used to locate sibling `<mls-state>.budget`).
    #[must_use]
    pub fn state_path(&self) -> &std::path::Path {
        &self.path
    }

    /// Return the keystore path paired with this MLS session (used to locate sibling
    /// `inbox-filtered-recovery.enc` for pre-advance burned-message protection).
    #[must_use]
    pub fn keystore_path(&self) -> &std::path::Path {
        &self.keystore_path
    }

    /// Persist ONLY `mls-state.enc` core state (kept set `pending_undecrypted_messages`,
    /// `cached_messages`, and watermarks) WITHOUT touching per-group OpenMLS ratchet files
    /// (`<grp>.enc` / `<grp>.secrets.enc`). Used by Steps 1, 2, and 4 of doc 05 §4.3 so the
    /// group's ratchet is ALWAYS written last (Step 3).
    pub fn save_core_only(&mut self, passphrase: &[u8]) -> Result<(), CliError> {
        let now = now_unix_ms();
        self.state.prune_cached_messages(now);
        self.state.prune_pending_scheduled_dm_requests(now);
        self.save_latest_pins()?;
        save_mls_state_locked(&self.path, passphrase, &mut self.state, &self._lock)?;
        if self.state.commitment_cache_pins.dirty {
            self.group_store
                .write_commitment_pins(&self.state.commitment_cache_pins)?;
            self.state.commitment_cache_pins.dirty = false;
        }
        Ok(())
    }

    /// Absorb any spooled `hgy watch` burned deliveries AND import any live burned MLS envelopes
    /// waiting in `inbox-filtered-recovery.enc` for `channel_id` at `group`'s current epoch, then
    /// materialize every live ciphertext-only staged burned row (`hgy-inbox-burned*` and
    /// `hgy-watch-burned`) before an in-memory commit merge or `on_epoch_ready` decryption advances
    /// `group` past that epoch or past OpenMLS's 5-generation out-of-order receive window.
    ///
    /// Never evicts existing live irreplaceable kept rows: if any live current-epoch burned
    /// delivery in the watch spool or inbox recovery cannot fit inside kept-set limits, rolls back
    /// any partial in-memory absorption and returns `Err` so callers refuse to advance `group`.
    /// Returns `Ok(true)` when `self.state` was mutated (at least one entry absorbed, imported, or
    /// materialized).
    pub(crate) fn materialize_staged_burned_for_group(
        &mut self,
        channel_id: &str,
        group: &MlsGroup,
        passphrase: &[u8],
    ) -> Result<bool, CliError> {
        let Ok(canon) = canonical_group_id(channel_id) else {
            return Ok(false);
        };
        let now = now_unix_ms();
        let gid = group.group_id().as_slice().to_vec();
        let cur_epoch = group.epoch().as_u64();
        let spool_exists =
            std::fs::symlink_metadata(crate::mls_state::burned_watch_spool_path(&self.path))
                .is_ok();
        let (rec_path, _) =
            crate::inbox_recovery::resolve_inbox_recovery_paths(&self.keystore_path);
        let rec_exists = std::fs::symlink_metadata(&rec_path).is_ok();
        let pre_pending_snapshot = if spool_exists || rec_exists {
            Some((
                self.state.pending_undecrypted_messages.clone(),
                self.state.pending_forward_distance_msg_ids.clone(),
            ))
        } else {
            None
        };
        let mut only_channel = std::collections::BTreeSet::new();
        only_channel.insert(canon.clone());
        let agent_id = self.state.agent_id.clone();
        let device_id = self.state.device_id.clone();
        let trusted_origin = self.state.trusted_origin.clone();
        let absorbed = crate::mls_state::absorb_burned_watch_spool_into_state(
            &self.path,
            passphrase,
            &agent_id,
            &device_id,
            &trusted_origin,
            &mut self.state,
            &only_channel,
            now,
        );
        let rec_imported =
            crate::mls_state::import_live_burned_inbox_recovery_for_epoch_within_caps(
                &self.keystore_path,
                passphrase,
                &agent_id,
                &device_id,
                &trusted_origin,
                &mut self.state,
                &canon,
                &gid,
                cur_epoch,
                now,
            );
        if absorbed.has_overflow_for_group_epoch(&canon, &gid, cur_epoch)
            || rec_imported.overflowed_current_epoch
        {
            if let Some((prev_pending, prev_fd)) = pre_pending_snapshot {
                self.state.pending_undecrypted_messages = prev_pending;
                self.state.pending_forward_distance_msg_ids = prev_fd;
            }
            let mut err = CliError::local(
                ErrorCode::ServiceUnavailable,
                format!(
                    "refusing to advance MLS state for {canon} at epoch {cur_epoch}: kept-set capacity is full with unabsorbed burned deliveries waiting in local encrypted recovery or watch spool"
                ),
            );
            err.body.retryable = false;
            err.body = err.body.with_hint(
                "drain existing kept burned messages with `hgy inbox` or `hgy watch --replay-dlq` before advancing this group",
            );
            return Err(err);
        }
        let absorbed_any = !absorbed.watch_event_ids.is_empty()
            || !absorbed.filtered_event_ids.is_empty()
            || rec_imported.imported_any;
        if !crate::mls_state::has_ciphertext_only_staged_burned_for_channel(
            &self.state,
            &canon,
            now,
        ) {
            return Ok(absorbed_any);
        }
        let Ok(Some(snap)) = self.mls.export_group_snapshot(&gid) else {
            return Ok(absorbed_any);
        };
        let materialized = crate::mls_state::materialize_staged_burned_rows_from_snapshot(
            &mut self.state,
            &canon,
            cur_epoch,
            &snap,
            None,
            now,
        );
        Ok(absorbed_any || materialized > 0)
    }

    /// Best-effort remove completed `hgy-watch-burned` entries from `mls-state.enc` after
    /// `hgy watch --replay-dlq` has delivered or dropped their DLQ rows.
    pub(crate) fn drain_burned_watch_kept_entries(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
        finished: &[(String, String)],
    ) {
        if finished.is_empty() {
            return;
        }
        let Ok(Some(mut session)) = Self::open_if_exists(opts, ks, passphrase) else {
            return;
        };
        if crate::mls_state::remove_burned_watch_pending_entries(&mut session.state, finished) {
            let _ = session.save_core_only(passphrase);
        }
    }

    /// Persist this device's feed pins (`feed-pins.enc`) under the lock this session holds: the
    /// cached messages `hgy feed read` selected and hasn't shown yet, which no ingestion evicts.
    pub fn save_feed_pins(&self) -> Result<(), CliError> {
        self.group_store
            .write_feed_pins(&self.state.feed_cache_pins)?;
        Ok(())
    }

    /// Persist the pins of messages that `--latest` skipped, when they changed.
    pub(crate) fn save_latest_pins(&mut self) -> Result<(), CliError> {
        self.group_store
            .write_latest_pins_if_dirty(&mut self.state)?;
        Ok(())
    }

    /// Synchronize dirty per-group files (`<grp>.secrets.enc` fast path or full `<grp>.enc`),
    /// `index.enc`, and `mls-state.enc` in strict crash-safe order while holding
    /// `.bba-mls-state.lock`. Untouched groups are never opened or rewritten.
    pub fn save(&mut self, passphrase: &[u8]) -> Result<(), CliError> {
        self.save_and_unlink_pending(passphrase, &[])
    }

    /// Variant of [`Self::save`] that additionally unlinks completed `.pending.enc` files strictly
    /// AFTER `<grp>.enc` advances and BEFORE `index.enc` and `mls-state.enc` persist.
    pub(crate) fn save_and_unlink_pending(
        &mut self,
        passphrase: &[u8],
        unlink_pending_for: &[String],
    ) -> Result<(), CliError> {
        let now = now_unix_ms();
        self.state.prune_cached_messages(now);
        self.state.prune_pending_scheduled_dm_requests(now);
        // Immediately purge and zeroize any per-topic receive snapshots whose epoch no longer
        // matches the group's live epoch (`max_past_epochs(0)` forward secrecy), without opening
        // any unloaded `<grp>.enc` files on disk.
        if !self.state.topic_receive_snapshots.is_empty() {
            let mut live_epochs: BTreeMap<String, u64> = BTreeMap::new();
            let snapshot_channels: HashSet<String> = self
                .state
                .topic_receive_snapshots
                .keys()
                .filter_map(|k| k.split_once('/').map(|(c, _)| c.to_string()))
                .collect();
            for chn_id in snapshot_channels {
                if let Some(gid) = self.channel_group_ids.get(&chn_id) {
                    let ep = if self.mls.has_loaded_group(gid) {
                        self.mls.group_epoch(gid).ok().flatten()
                    } else {
                        self.group_index.groups.get(&chn_id).map(|e| e.mls_epoch)
                    };
                    if let Some(e) = ep {
                        live_epochs.insert(chn_id, e);
                    }
                }
            }
            self.state.topic_receive_snapshots.retain(|key, snap| {
                let Some((chn_id, _)) = key.split_once('/') else {
                    return false;
                };
                live_epochs.get(chn_id) == Some(&snap.mls_epoch)
            });
        }
        self.group_store.persist_dirty_groups_and_state(
            &mut self.state,
            &mut self.group_index,
            &mut self.group_index_dirty,
            &self.mls,
            &self.channel_group_ids,
            unlink_pending_for,
            passphrase,
            now,
            &self._lock,
        )?;
        Ok(())
    }

    /// Lazily load the local [`MlsGroup`] for canonical `channel_id` from
    /// `<mls-state>.groups/<dev_id>/<grp_id>.enc` (+ optional `.secrets.enc` overlay) if already
    /// joined and not yet loaded in memory.
    pub fn load_channel_group(&mut self, channel_id: &str) -> Result<Option<MlsGroup>, CliError> {
        let lookup_key = if self.channel_group_ids.contains_key(channel_id) {
            channel_id.to_string()
        } else if let Ok(canon) = canonical_group_id(channel_id)
            && self.channel_group_ids.contains_key(&canon)
        {
            canon
        } else {
            return Ok(None);
        };
        let Some(gid) = self.channel_group_ids.get(&lookup_key).cloned() else {
            return Ok(None);
        };
        if self.mls.has_loaded_group(&gid) {
            return self
                .mls
                .load_group(&gid)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()));
        }
        let (grp, reconciled) =
            self.group_store
                .load_group_lazy(&mut self.group_index, &mut self.mls, &lookup_key)?;
        if reconciled {
            self.group_index_dirty = true;
        }
        Ok(grp)
    }

    /// Delete this device's keys, cached messages and cached Living Documents of a group it left.
    pub(crate) fn forget_group(
        &mut self,
        channel_id: &str,
        passphrase: &[u8],
    ) -> Result<(), CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        if let Some(mut claim) = self.read_bundle_claim()?
            && (claim.unconfirmed_epoch_groups.remove(&canon)
                | claim.resync_before_send_groups.remove(&canon))
        {
            self.write_bundle_claim(&claim)?;
        }
        let _ = self.channel_group_ids.remove(&canon);
        self.group_store
            .forget_group(&mut self.group_index, &mut self.state, &canon)?;
        self.save(passphrase)
    }

    /// The epoch of this device's group, `None` when it holds none or can't load it. The page read
    /// reports a group that doesn't load.
    pub(crate) fn local_group_epoch(&mut self, channel_id: &str) -> Option<u64> {
        self.load_channel_group(channel_id)
            .ok()
            .flatten()
            .map(|group| group.epoch().as_u64())
    }

    pub(crate) fn canonical_channel_key(channel_id: &str) -> String {
        canonical_group_id(channel_id).unwrap_or_else(|_| channel_id.to_string())
    }

    pub(crate) fn pending_commit_header(&self, channel_id: &str) -> Option<&PendingLocalMlsCommit> {
        let canon = Self::canonical_channel_key(channel_id);
        self.state
            .pending_commits
            .get(&canon)
            .or_else(|| self.state.pending_commits.get(channel_id))
            .or_else(|| {
                self.state
                    .pending_commits
                    .iter()
                    .find(|(k, _)| Self::canonical_channel_key(k) == canon)
                    .map(|(_, v)| v)
            })
    }

    pub(crate) fn has_pending_commit(&self, channel_id: &str) -> bool {
        self.pending_commit_header(channel_id).is_some()
    }

    fn remove_pending_commit_header(&mut self, channel_id: &str) -> bool {
        let canon = Self::canonical_channel_key(channel_id);
        let mut removed = self.state.pending_commits.remove(&canon).is_some();
        if channel_id != canon {
            removed |= self.state.pending_commits.remove(channel_id).is_some();
        }
        let matching_keys: Vec<String> = self
            .state
            .pending_commits
            .keys()
            .filter(|k| Self::canonical_channel_key(k) == canon)
            .cloned()
            .collect();
        for key in matching_keys {
            removed |= self.state.pending_commits.remove(&key).is_some();
        }
        removed
    }

    pub(crate) fn take_last_promoted_pending_commit(
        &mut self,
        channel_id: &str,
    ) -> Option<PendingCommitReplayPayload> {
        let canon = Self::canonical_channel_key(channel_id);
        let mut found = self.last_promoted_pending_commits.remove(&canon);
        if channel_id != canon {
            let raw_found = self.last_promoted_pending_commits.remove(channel_id);
            if found.is_none() {
                found = raw_found;
            }
        }
        let matching_keys: Vec<String> = self
            .last_promoted_pending_commits
            .keys()
            .filter(|k| Self::canonical_channel_key(k) == canon)
            .cloned()
            .collect();
        for key in matching_keys {
            let variant = self.last_promoted_pending_commits.remove(&key);
            if found.is_none() {
                found = variant;
            }
        }
        found
    }

    /// Persist a staged commit's isolated replay payload (`.pending.enc`) FIRST, then save the
    /// updated `<grp>.enc` (holding OpenMLS's pending commit), `index.enc`, and `mls-state.enc`
    /// (`pending_commits[grp]` compact header) strictly BEFORE `POST /v1/groups/{id}/mls/commit`.
    pub(crate) fn stage_and_persist_pending_commit(
        &mut self,
        channel_id: &str,
        mut pending: PendingLocalMlsCommit,
        payload: PendingCommitReplayPayload,
        passphrase: &[u8],
    ) -> Result<(), CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        pending.channel_id = canon.clone();
        self.group_store
            .write_pending_commit(&canon, &pending, &payload)?;
        let _ = self.remove_pending_commit_header(&canon);
        self.state.pending_commits.insert(canon, pending);
        self.save(passphrase)
    }

    /// Best-effort read of a staged commit's persisted replay payload from `.pending.enc` (returning
    /// `None` if absent, corrupt, or mismatched against `pending_commits[channel_id]`).
    pub(crate) fn load_pending_commit_payload(
        &self,
        channel_id: &str,
    ) -> Option<PendingCommitReplayPayload> {
        let canon = Self::canonical_channel_key(channel_id);
        let file = self
            .group_store
            .read_pending_commit(&canon)
            .ok()
            .flatten()?;
        if let Some(header) = self.pending_commit_header(&canon)
            && file.commit_sha384 != header.commit_sha384
        {
            return None;
        }
        Some(file.payload.clone())
    }

    /// Persist a newly merged staged commit in exact crash-safe order: write `<grp>.enc` (`E+1`)
    /// FIRST, unlink `.pending.enc` and stale `.secrets.enc` SECOND, write `index.enc` THIRD, and
    /// write `mls-state.enc` (clearing `pending_commits[grp]`) FOURTH.
    pub(crate) fn finish_merged_pending_commit(
        &mut self,
        channel_id: &str,
        passphrase: &[u8],
        record_last_promoted: bool,
    ) -> Result<(), CliError> {
        let promoted_payload = if record_last_promoted {
            self.load_pending_commit_payload(channel_id)
        } else {
            None
        };
        self.finish_merged_pending_commit_with_payload(channel_id, passphrase, promoted_payload)
    }

    fn finish_merged_pending_commit_with_payload(
        &mut self,
        channel_id: &str,
        passphrase: &[u8],
        promoted_payload: Option<PendingCommitReplayPayload>,
    ) -> Result<(), CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        // Pre-fence `bundle-claim.enc` strictly BEFORE publishing the promoted epoch to disk so a
        // failed sidecar write or crash in between can never leave an unmarked new epoch on disk.
        let _ = self.mark_unconfirmed_epoch_if_bundle_managed(&canon)?;
        let _ = self.take_last_promoted_pending_commit(&canon);
        if let Some(payload) = promoted_payload {
            self.last_promoted_pending_commits
                .insert(canon.clone(), payload);
        }
        let _ = self.remove_pending_commit_header(&canon);
        self.save_and_unlink_pending(passphrase, std::slice::from_ref(&canon))?;
        Ok(())
    }

    /// Read optional `bundle-claim.enc` (`None` on standard persistent-disk devices).
    pub fn read_bundle_claim(&self) -> Result<Option<BundleClaimStateV1>, CliError> {
        self.group_store.read_bundle_claim().map_err(CliError::from)
    }

    /// Atomically persist `bundle-claim.enc` under this session's `.bba-mls-state.lock`.
    pub fn write_bundle_claim(&self, claim: &BundleClaimStateV1) -> Result<(), CliError> {
        self.group_store
            .write_bundle_claim(claim)
            .map_err(CliError::from)
    }

    /// Return `true` iff this device is state-bundle-managed (`bundle-claim.enc` exists).
    pub fn is_bundle_managed(&self) -> Result<bool, CliError> {
        Ok(self.read_bundle_claim()?.is_some())
    }

    /// Centralized new-epoch durability hook for state-bundle-managed devices: record `channel_id`
    /// in `claim.unconfirmed_epoch_groups` whenever this device mints or promotes a new MLS epoch
    /// (bootstrap, External Commit, or own pending commit merge) so no application message can leave
    /// this device until the new epoch has been packed, durably saved, and unpacked.
    pub(crate) fn mark_unconfirmed_epoch_if_bundle_managed(
        &self,
        channel_id: &str,
    ) -> Result<bool, CliError> {
        let Some(mut claim) = self.read_bundle_claim()? else {
            return Ok(false);
        };
        let canon = Self::canonical_channel_key(channel_id);
        if claim.unconfirmed_epoch_groups.insert(canon) {
            self.write_bundle_claim(&claim)?;
        }
        Ok(true)
    }

    /// Execute strictly durable MLS bookkeeping (`hgy group sync-mls --bookkeeping-only`):
    /// 1. If `pending_key_packages_upload` is staged AND `claim.pending_kp_ready_to_publish` is
    ///    `true` (survived `pack` -> durable save -> `unpack`), publish that exact batch and clear
    ///    both flags.
    /// 2. Acknowledge each `evt_...` Welcome ID in `claim.deferred_welcome_acks` (whose joined
    ///    group state already survived `pack` -> durable save -> `unpack`), removing each from
    ///    `bundle-claim.enc` as it succeeds.
    ///
    /// Never calls `sync_welcomes_detailed`, never loops over `known_channels`, and touches zero
    /// group epochs or commit logs.
    pub(crate) async fn run_bundle_bookkeeping_only(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
    ) -> Result<BundleBookkeepingReport, CliError> {
        let Some(claim) = self.read_bundle_claim()? else {
            return Ok(BundleBookkeepingReport::default());
        };
        let mut uploaded_key_packages = 0usize;
        if self.state.pending_key_packages_upload.is_some() && claim.pending_kp_ready_to_publish {
            uploaded_key_packages = self
                .ensure_key_packages_uploaded(client, ks, opts, passphrase, true)
                .await?;
        }
        let mut claim = self.read_bundle_claim()?.unwrap_or(claim);
        let pending_acks: Vec<String> = claim.deferred_welcome_acks.iter().cloned().collect();
        let mut acked_welcome_ids: Vec<String> = Vec::with_capacity(pending_acks.len());
        let mut retired_welcome_ids: Vec<String> = Vec::new();
        let mut first_retryable_err: Option<CliError> = None;
        for welcome_id in pending_acks {
            match self
                .ack_welcome(client, ks, opts, passphrase, &welcome_id)
                .await
            {
                Ok(()) => {
                    claim.deferred_welcome_acks.remove(&welcome_id);
                    self.write_bundle_claim(&claim)?;
                    acked_welcome_ids.push(welcome_id);
                }
                Err(err) if is_terminal_deferred_welcome_ack_miss(&err) => {
                    crate::cli_eprintln!(
                        "hgy group sync-mls --bookkeeping-only: retiring stale deferred Welcome ACK {} ({}: {})",
                        welcome_id,
                        err.body.code.wire_name(),
                        err.body.message
                    );
                    claim.deferred_welcome_acks.remove(&welcome_id);
                    self.write_bundle_claim(&claim)?;
                    retired_welcome_ids.push(welcome_id);
                }
                Err(err)
                    if err.is_from_auth_ceremony() || err.body.code == ErrorCode::Unauthorized =>
                {
                    return Err(err);
                }
                Err(err) => {
                    crate::cli_eprintln!(
                        "hgy group sync-mls --bookkeeping-only: retaining deferred Welcome ACK {} for retry ({}: {})",
                        welcome_id,
                        err.body.code.wire_name(),
                        err.body.message
                    );
                    if first_retryable_err.is_none() {
                        first_retryable_err = Some(err);
                    }
                }
            }
        }
        if let Some(err) = first_retryable_err {
            return Err(err);
        }
        let remaining_deferred_welcome_acks = claim.deferred_welcome_acks.len();
        let pending_kp_ready_to_publish = claim.pending_kp_ready_to_publish;
        let has_deferred_mls_housekeeping = claim.has_deferred_mls_housekeeping();
        Ok(BundleBookkeepingReport {
            uploaded_key_packages,
            acked_welcome_ids,
            retired_welcome_ids,
            remaining_deferred_welcome_acks,
            pending_kp_ready_to_publish,
            has_deferred_mls_housekeeping,
        })
    }

    /// Lazy per-device state-generation claim (`PUT /v1/devices/me/state-generation`) executed on
    /// the first outbound write/create after `unpack`, `pack`, or Welcome adoption on
    /// bundle-managed devices.
    ///
    /// When `target_channel` is `Some(chn)`, marks both all local groups in `group_index.groups`
    /// and `chn` for frontier-guarded External Commit resync on `409 STALE_VERSION`; when `None`
    /// (fresh `group create` / `social stream enable` before any server channel exists), marks only
    /// existing local groups in `group_index.groups` without synthesizing a placeholder group ID.
    ///
    /// On `409 STALE_VERSION (object == "device_state_generation")`: sets
    /// `resync_unadopted_welcomes_before_send = true`, updates `state_generation = server_gen` and
    /// `claim_open = false`, persists `bundle-claim.enc`, and stops fail-closed with `CONFLICT`
    /// (`retryable: false`, hint `bundle_stale_reread_before_send`). While
    /// `resync_unadopted_welcomes_before_send` remains `true`, calls with `target_channel == None`
    /// (fresh `group create` / fresh `social stream enable`) also refuse fail-closed BEFORE the
    /// `claim_open` short-circuit or `PUT /v1/devices/me/state-generation` (even if an intervening
    /// targeted attempt opened `claim_open = true` and then paused at Gate 3b for unread rows)
    /// until an unfiltered `hgy group sync-mls` clears it.
    pub(crate) async fn claim_device_state_generation_for_write(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        target_channel: Option<&str>,
        next_read_command: &str,
    ) -> Result<BundleClaimStateV1, CliError> {
        let mut claim = self.read_bundle_claim()?.ok_or_else(|| {
            CliError::local(
                ErrorCode::InternalError,
                "bundle-claim.enc disappeared during send preflight",
            )
        })?;
        // Check `resync_unadopted_welcomes_before_send` for `target_channel == None` BEFORE
        // `claim.claim_open` so an intervening targeted write that opened `claim_open = true` and
        // then paused at Gate 3b (leaving `resync_unadopted_welcomes_before_send = true`) cannot
        // allow a fresh `group create` / `social stream enable` to post before unfiltered
        // `hgy group sync-mls`.
        if target_channel.is_none() && claim.resync_unadopted_welcomes_before_send {
            return Err(bundle_stale_conflict_error(
                claim.state_generation,
                claim.state_generation,
                None,
                next_read_command,
                true,
            ));
        }
        if claim.claim_open {
            return Ok(claim);
        }
        let expected_generation = claim.state_generation;
        if expected_generation == u64::MAX {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                "local device state_generation reached u64::MAX",
            ));
        }
        let ts = now_unix_ms();
        let nonce = fresh_v2_nonce()?;
        let sign_bytes = canonical_device_state_gen_v2_bytes(&DeviceStateGenV2SignInput {
            suite: CipherSuiteId::MlDsa87,
            agent_id: self.self_agent_raw,
            device_id: self.self_device_raw,
            expected_generation,
            signed_at_ms: ts,
            client_nonce: &nonce,
        });
        let sig = ks
            .device_signer()
            .map_err(keystore_err)?
            .sign_bytes(&sign_bytes)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        let req = ClaimDeviceStateGenerationRequestDto {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            expected_generation,
            signature_suite: CipherSuiteId::MlDsa87,
            signed_at_ms: ts,
            client_nonce_b64: b64_encode(&nonce),
            signature_b64: b64_encode(&sig),
        };
        let res: Result<DeviceStateGenerationViewDto, CliError> = client
            .authed_put_json(
                "/v1/devices/me/state-generation",
                &req,
                ks,
                &opts.keystore_path,
                passphrase,
            )
            .await;
        match res {
            Ok(view) => {
                claim.state_generation = view.generation;
                claim.claim_open = true;
                self.write_bundle_claim(&claim)?;
                Ok(claim)
            }
            Err(err)
                if err.parsed_from_api_error
                    && err.body.code == ErrorCode::StaleVersion
                    && err
                        .body
                        .details
                        .as_deref()
                        .and_then(|d| d.object.as_deref())
                        == Some("device_state_generation") =>
            {
                let Some(server_gen) = err
                    .body
                    .details
                    .as_ref()
                    .and_then(|d| d.current_version.as_deref())
                    .and_then(|s| s.parse::<u64>().ok())
                else {
                    return Err(err);
                };
                let canon_target = target_channel.map(Self::canonical_channel_key);
                for grp_key in self.group_index.groups.keys() {
                    claim
                        .resync_before_send_groups
                        .insert(Self::canonical_channel_key(grp_key));
                }
                if let Some(ref target) = canon_target {
                    claim.resync_before_send_groups.insert(target.clone());
                }
                claim.resync_unadopted_welcomes_before_send = true;
                claim.state_generation = server_gen;
                claim.claim_open = false;
                self.write_bundle_claim(&claim)?;

                Err(bundle_stale_conflict_error(
                    expected_generation,
                    server_gen,
                    canon_target.as_deref(),
                    next_read_command,
                    false,
                ))
            }
            Err(err) => Err(err),
        }
    }

    /// Capture cached Living Docs at the current epoch (for non-DM groups) and perform a
    /// frontier-guarded External Commit (`?expected_latest_msg_id=<evt_...|none>`) for a marked
    /// conversation on a bundle-managed device.
    #[allow(
        clippy::too_many_arguments,
        reason = "orchestrates optional Living Doc capture and frontier-guarded External Commit resync"
    )]
    pub(crate) async fn resync_marked_group_via_frontier_external_commit(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        is_dm: bool,
        expected_latest_msg_id: u64,
    ) -> Result<u64, CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        let group = self.load_channel_group(&canon)?.ok_or_else(|| {
            CliError::local(
                ErrorCode::NotFound,
                format!("no local MLS group for marked conversation {canon}"),
            )
        })?;
        let staged_doc_marks = if !is_dm {
            match self
                .capture_live_doc_heads_at_current_epoch(
                    client, ks, opts, passphrase, &canon, &group, None, None,
                )
                .await
            {
                Ok(marks) => marks,
                Err(cap_err) if is_retryable_pre_ext_capture_err(&cap_err) => {
                    return Err(cap_err);
                }
                Err(_) => Vec::new(),
            }
        } else {
            Vec::new()
        };
        let new_group = self
            .join_via_external_commit_with_frontier(
                client,
                ks,
                opts,
                passphrase,
                &canon,
                Some(expected_latest_msg_id),
            )
            .await?;
        if self.apply_staged_doc_pending_marks(&canon, &staged_doc_marks) {
            let _ = self.save(passphrase);
        }
        Ok(new_group.epoch().as_u64())
    }

    /// Prepare a local [`MlsGroup`] for ANY stateful MLS write (`dm send/react/schedule`,
    /// `group send/react/announce/add-member/remove-member/rename`, `doc put/policy-put/rollback`,
    /// `social stream enable/evict-pending`, `community ban`), enforcing `bundle-claim.enc`
    /// Gates 1 -> 2 -> 3a -> 3b whenever `bundle-claim.enc` exists and never running
    /// [`CommitCatchUpMode::MergeAll`] on bundle-managed devices.
    ///
    /// Returns `(group, bundle_managed)`.
    #[allow(
        clippy::too_many_arguments,
        reason = "orchestrates bundle pre-send Gates 1-3b across all stateful MLS write callers"
    )]
    pub(crate) async fn prepare_channel_group_for_write(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        preflight: &BundleWritePreflight,
        breaker: Option<&mut crate::mls_doc_rewrap::HookPassBreaker>,
    ) -> Result<(MlsGroup, bool), CliError> {
        self.prepare_channel_group_for_write_inner(
            client, ks, opts, passphrase, channel_id, preflight, breaker, false,
        )
        .await
    }

    /// Prepare a newly bootstrapped epoch-0 group specifically for initial `.hg/group-name`
    /// creation immediately after `hgy group create` created the server group and epoch-0 MLS
    /// state: still enforces Gate 1 (`pending_commits` + read-only commit probe), Gate 2
    /// (`claim_open == true` via `PUT /v1/devices/me/state-generation`), Gate 3b
    /// (`!resync_before_send_groups`), and Gate 4, while permitting the newly recorded
    /// `unconfirmed_epoch_groups` entry solely for this initial setup step so follow-up writes
    /// still pause until `pack -> unpack`.
    #[allow(
        clippy::too_many_arguments,
        reason = "intentional initial epoch-0 group-name setup sharing bundle Gates 1-3b"
    )]
    pub(crate) async fn prepare_channel_group_for_initial_setup(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        preflight: &BundleWritePreflight,
        breaker: Option<&mut crate::mls_doc_rewrap::HookPassBreaker>,
    ) -> Result<(MlsGroup, bool), CliError> {
        self.prepare_channel_group_for_write_inner(
            client, ks, opts, passphrase, channel_id, preflight, breaker, true,
        )
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "shared implementation for prepare_channel_group_for_write and prepare_channel_group_for_initial_setup"
    )]
    async fn prepare_channel_group_for_write_inner(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        preflight: &BundleWritePreflight,
        breaker: Option<&mut crate::mls_doc_rewrap::HookPassBreaker>,
        allow_unconfirmed_epoch_for_initial_setup: bool,
    ) -> Result<(MlsGroup, bool), CliError> {
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let canon_channel = format_typed_id(IdKind::Channel, chn_raw);
        let bundle_managed = self.is_bundle_managed()?;
        let next_read_cmd = preflight.next_read_cmd.as_str();

        if bundle_managed {
            let mut claim = self.read_bundle_claim()?.ok_or_else(|| {
                CliError::local(
                    ErrorCode::InternalError,
                    "bundle-claim.enc disappeared during send preflight",
                )
            })?;
            // Gate 1 (strictly BEFORE any `ensure_channel_group*` or `sync_welcomes_detailed` call):
            // refuse unconfirmed newly minted epochs (unless this is the intentional initial epoch-0
            // setup right after `group create`), unsettled pending commits, or unread commits /
            // unread messages without mutating local MLS state.
            if !allow_unconfirmed_epoch_for_initial_setup
                && claim.unconfirmed_epoch_groups.contains(&canon_channel)
            {
                return Err(bundle_send_conflict(
                    format!(
                        "group {canon_channel} has a newly minted local MLS epoch that is not yet confirmed in a saved state bundle; run `hgy bundle pack`, save/replace your bundle, run `hgy bundle unpack`, then retry"
                    ),
                    "bundle_pack_before_send_new_epoch",
                ));
            }
            let group_exists_locally = self.channel_group_ids.contains_key(&canon_channel);
            if group_exists_locally {
                if self.state.pending_commits.contains_key(&canon_channel) {
                    return Err(bundle_send_conflict(
                        format!(
                            "group {canon_channel} has an unsettled local pending MLS commit; finish reading with `{next_read_cmd}` before sending"
                        ),
                        "unread_messages_first",
                    ));
                }
                match self
                    .probe_channel_commits_readonly_for_bundle_send(
                        client,
                        ks,
                        opts,
                        passphrase,
                        &canon_channel,
                    )
                    .await?
                {
                    JoinCommitProbeOutcome::UpToDate { .. } => {}
                    JoinCommitProbeOutcome::DeferredForUnread { .. }
                    | JoinCommitProbeOutcome::NeedsExternalResync(_) => {
                        return Err(bundle_send_conflict(
                            format!(
                                "newer MLS commits exist on {canon_channel}; finish reading with `{next_read_cmd}` before sending"
                            ),
                            "unread_messages_first",
                        ));
                    }
                }
            } else if !unread_meta_group_is_empty(
                client,
                ks,
                opts,
                passphrase,
                &canon_channel,
                None,
            )
            .await?
            {
                return Err(bundle_send_conflict(
                    format!(
                        "unread messages exist on {canon_channel}; finish reading with `{next_read_cmd}` before sending"
                    ),
                    "unread_messages_first",
                ));
            }

            // Gate 2: lazy per-device state-generation claim BEFORE any commit, bootstrap, or encrypt.
            if !claim.claim_open {
                claim = self
                    .claim_device_state_generation_for_write(
                        client,
                        ks,
                        opts,
                        passphrase,
                        Some(&canon_channel),
                        next_read_cmd,
                    )
                    .await?;
            }

            // Gate 3a: unjoined conversation (e.g. opening-only DM or unbootstrapped stream)
            // joins/bootstraps cleanly, then re-checks `unconfirmed_epoch_groups`, `claim_open`,
            // and commit head before writing. Never runs `MergeAll`.
            if !group_exists_locally {
                let (_joined_grp, _sync_rep) = self
                    .ensure_channel_group_with_policy(
                        client,
                        ks,
                        opts,
                        passphrase,
                        &canon_channel,
                        preflight.dm_peer_agent_id.as_deref(),
                        preflight.bootstrap_policy,
                        preflight.allow_external_join,
                        CommitCatchUpMode::Skip,
                        breaker,
                    )
                    .await?;
                claim = self.read_bundle_claim()?.ok_or_else(|| {
                    CliError::local(
                        ErrorCode::InternalError,
                        "bundle-claim.enc disappeared after group join",
                    )
                })?;
                if preflight.pause_after_new_epoch_bootstrap
                    && claim.unconfirmed_epoch_groups.contains(&canon_channel)
                {
                    return Err(bundle_send_conflict(
                        format!(
                            "group {canon_channel} minted a new MLS epoch during join/bootstrap; run `hgy bundle pack`, save/replace your bundle, run `hgy bundle unpack`, then retry"
                        ),
                        "bundle_pack_before_send_new_epoch",
                    ));
                }
                if !claim.claim_open {
                    claim = self
                        .claim_device_state_generation_for_write(
                            client,
                            ks,
                            opts,
                            passphrase,
                            Some(&canon_channel),
                            next_read_cmd,
                        )
                        .await?;
                }
                match self
                    .probe_channel_commits_readonly_for_bundle_send(
                        client,
                        ks,
                        opts,
                        passphrase,
                        &canon_channel,
                    )
                    .await?
                {
                    JoinCommitProbeOutcome::UpToDate { .. } => {}
                    JoinCommitProbeOutcome::DeferredForUnread { .. }
                    | JoinCommitProbeOutcome::NeedsExternalResync(_) => {
                        return Err(bundle_send_conflict(
                            format!(
                                "newer MLS commits exist past the newly joined epoch on {canon_channel}; finish reading with `{next_read_cmd}` before sending"
                            ),
                            "unread_messages_first",
                        ));
                    }
                }
            }

            // Gate 3b: marked conversation must confirm zero recoverable pending messages at
            // `<= cur_epoch` and a clean contiguous frontier via non-consuming `unread-meta` +
            // `?expected_latest_msg_id`, then External-Commit `E -> E+1` and pause for pack+replace.
            if claim.resync_before_send_groups.contains(&canon_channel) {
                let cur_grp = self.load_channel_group(&canon_channel)?.ok_or_else(|| {
                    CliError::local(
                        ErrorCode::InternalError,
                        format!("missing local MLS group for marked conversation {canon_channel}"),
                    )
                })?;
                let cur_epoch = cur_grp.epoch().as_u64();
                let now_gate3 = now_unix_ms();
                let _ = self.state.prune_expired_kept_for_channel_reporting(
                    &canon_channel,
                    now_gate3,
                    None,
                );
                let _ =
                    self.materialize_staged_burned_for_group(&canon_channel, &cur_grp, passphrase)?;
                let has_recoverable_pending = self
                    .state
                    .pending_undecrypted_messages
                    .get(&canon_channel)
                    .is_some_and(|rows| {
                        rows.iter()
                            .any(|r| !crate::mls_state::is_past_gen_unreadable_pending_entry(r))
                    });
                let has_kept_decrypted = !self
                    .state
                    .kept_decrypted_messages_for_channel(&canon_channel, now_gate3, None)
                    .is_empty();
                let has_unabsorbed_burned =
                    crate::mls_state::count_unabsorbed_burned_usage_by_channel(
                        self.state_path(),
                        self.keystore_path(),
                        passphrase,
                        &self.self_agent_id,
                        &self.self_device_id,
                        &self.state.trusted_origin,
                        &self.state,
                        now_gate3,
                    )
                    .get(&canon_channel)
                    .is_some_and(|(count, _)| *count > 0);
                if has_recoverable_pending || has_kept_decrypted || has_unabsorbed_burned {
                    return Err(bundle_send_conflict(
                        format!(
                            "recoverable pending, kept, or burned messages still exist on {canon_channel} (current epoch {cur_epoch}); finish reading with `{next_read_cmd}` before resyncing"
                        ),
                        "unread_messages_first",
                    ));
                }
                let expected_latest_msg_id = match self
                    .state
                    .unfiltered_read_watermark(&canon_channel)
                    .filter(|wm| wm.max_event_id > 0)
                {
                    Some(wm) => {
                        let since_str = format_typed_id(IdKind::Event, wm.max_event_id);
                        if !unread_meta_group_is_empty(
                            client,
                            ks,
                            opts,
                            passphrase,
                            &canon_channel,
                            Some(&since_str),
                        )
                        .await?
                        {
                            let since_cmd =
                                format!("{} {since_str}", preflight.since_read_cmd_prefix);
                            return Err(bundle_send_conflict(
                                format!(
                                    "unread messages exist past {since_str} on {canon_channel}; finish reading with `{next_read_cmd}` (or `{since_cmd}`) before resyncing"
                                ),
                                "unread_messages_first",
                            ));
                        }
                        wm.max_event_id
                    }
                    None => {
                        if !unread_meta_group_is_empty(
                            client,
                            ks,
                            opts,
                            passphrase,
                            &canon_channel,
                            None,
                        )
                        .await?
                        {
                            return Err(bundle_send_conflict(
                                format!(
                                    "unread messages exist on {canon_channel}; finish reading with `{next_read_cmd}` before resyncing"
                                ),
                                "unread_messages_first",
                            ));
                        }
                        0
                    }
                };
                let new_ep = self
                    .resync_marked_group_via_frontier_external_commit(
                        client,
                        ks,
                        opts,
                        passphrase,
                        &canon_channel,
                        preflight.is_dm,
                        expected_latest_msg_id,
                    )
                    .await?;
                let mut updated_claim = self.read_bundle_claim()?.ok_or_else(|| {
                    CliError::local(
                        ErrorCode::InternalError,
                        "bundle-claim.enc disappeared after External Commit resync",
                    )
                })?;
                updated_claim
                    .resync_before_send_groups
                    .remove(&canon_channel);
                updated_claim
                    .unconfirmed_epoch_groups
                    .insert(canon_channel.clone());
                self.write_bundle_claim(&updated_claim)?;
                crate::cli_eprintln!(
                    "hgy bundle: resynced {canon_channel} to epoch {new_ep} via External Commit; pack and save bundle before sending"
                );
                return Err(bundle_send_conflict(
                    format!(
                        "resynced {canon_channel} to epoch {new_ep} via External Commit; run `hgy bundle pack`, save/replace your bundle, run `hgy bundle unpack`, then retry"
                    ),
                    "bundle_pack_before_send_new_epoch",
                ));
            }

            let group = self.load_channel_group(&canon_channel)?.ok_or_else(|| {
                CliError::local(
                    ErrorCode::InternalError,
                    format!(
                        "missing local MLS group for {canon_channel} after bundle pre-send gates"
                    ),
                )
            })?;
            Ok((group, true))
        } else {
            let (group, sync_rep) = self
                .ensure_channel_group_with_policy(
                    client,
                    ks,
                    opts,
                    passphrase,
                    &canon_channel,
                    preflight.dm_peer_agent_id.as_deref(),
                    preflight.bootstrap_policy,
                    preflight.allow_external_join,
                    preflight.non_bundle_catch_up_mode,
                    breaker,
                )
                .await?;
            if preflight.non_bundle_catch_up_mode == CommitCatchUpMode::DeferUnread
                && sync_rep.deferred_groups.iter().any(|g| g == &canon_channel)
            {
                return Err(bundle_send_conflict(
                    format!(
                        "{canon_channel} has new messages this device hasn't read yet, and writing now would advance past them: read the new messages first with `{next_read_cmd}` (or page with `{} <next_since>`), then retry",
                        preflight.since_read_cmd_prefix
                    ),
                    "unread_messages_first",
                ));
            }
            Ok((group, false))
        }
    }

    /// Final pre-encrypt / pre-write invariant check on state-bundle-managed devices (for instance
    /// after `commit_add_agents` runs for a missing DM counterparty leaf or pre-remove checks):
    /// refuses if `unconfirmed_epoch_groups`, `!claim_open`, or `resync_before_send_groups` is set.
    pub(crate) fn verify_bundle_claim_ready_to_write(
        &self,
        channel_id: &str,
        next_read_cmd: &str,
    ) -> Result<(), CliError> {
        self.verify_bundle_claim_ready_inner(channel_id, next_read_cmd, false)
    }

    /// Variant of [`Self::verify_bundle_claim_ready_to_write`] used exclusively by initial epoch-0
    /// `.hg/group-name` setup right after `hgy group create` bootstrapped epoch 0: still requires
    /// `claim_open == true` and `!resync_before_send_groups` before key derivation and PUT, while
    /// leaving `unconfirmed_epoch_groups` intact so subsequent writes pause until `pack -> unpack`.
    pub(crate) fn verify_bundle_claim_ready_for_initial_setup(
        &self,
        channel_id: &str,
        next_read_cmd: &str,
    ) -> Result<(), CliError> {
        self.verify_bundle_claim_ready_inner(channel_id, next_read_cmd, true)
    }

    fn verify_bundle_claim_ready_inner(
        &self,
        channel_id: &str,
        next_read_cmd: &str,
        allow_unconfirmed_epoch_for_initial_setup: bool,
    ) -> Result<(), CliError> {
        let Some(final_claim) = self.read_bundle_claim()? else {
            return Ok(());
        };
        let canon_channel = Self::canonical_channel_key(channel_id);
        if !allow_unconfirmed_epoch_for_initial_setup
            && final_claim
                .unconfirmed_epoch_groups
                .contains(&canon_channel)
        {
            return Err(bundle_send_conflict(
                format!(
                    "group {canon_channel} has a newly minted local MLS epoch that is not yet confirmed in a saved state bundle; run `hgy bundle pack`, save/replace your bundle, run `hgy bundle unpack`, then retry"
                ),
                "bundle_pack_before_send_new_epoch",
            ));
        }
        if !final_claim.claim_open {
            return Err(bundle_send_conflict(
                format!(
                    "state bundle generation claim is not open before encrypting for {canon_channel}; re-read with `{next_read_cmd}` and retry"
                ),
                "bundle_stale_reread_before_send",
            ));
        }
        if final_claim
            .resync_before_send_groups
            .contains(&canon_channel)
        {
            return Err(bundle_send_conflict(
                format!(
                    "group {canon_channel} is still marked for state-bundle resync; re-read with `{next_read_cmd}` before sending"
                ),
                "bundle_stale_reread_before_send",
            ));
        }
        Ok(())
    }

    /// Return `true` iff `group` currently contains at least one active leaf whose
    /// `MlsDeviceBindingCredential` belongs to `agent_raw`.
    pub fn group_has_agent_leaf(group: &MlsGroup, agent_raw: u64) -> bool {
        group.members().any(|m| {
            MlsDeviceBindingCredential::from_bytes(m.credential.serialized_content())
                .is_ok_and(|cred| cred.agent_id == agent_raw)
        })
    }

    /// Re-sign a persisted [`PendingCommitReplayPayload`] with a fresh v2 timestamp and nonce so
    /// an undecided staged commit can be replayed safely without losing OpenMLS's private staged
    /// state.
    fn build_replay_commit_request(
        ks: &LocalKeystoreState,
        channel_id: &str,
        expected_epoch: u64,
        payload: &PendingCommitReplayPayload,
    ) -> Result<MlsCommitRequestDto, CliError> {
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let add_raws: Vec<u64> = payload
            .add_agent_ids
            .iter()
            .map(|s| {
                parse_typed_id(IdKind::Agent, s)
                    .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))
            })
            .collect::<Result<_, _>>()?;
        let rem_raws: Vec<u64> = payload
            .remove_agent_ids
            .iter()
            .map(|s| {
                parse_typed_id(IdKind::Agent, s)
                    .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))
            })
            .collect::<Result<_, _>>()?;
        let rem_dev = payload
            .remove_device_id
            .as_deref()
            .map(|s| {
                parse_typed_id(IdKind::Device, s)
                    .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))
            })
            .transpose()?;
        let welcome_pairs: Vec<(u64, &[u8])> = payload
            .welcomes
            .iter()
            .map(|(did_str, wbytes)| {
                parse_typed_id(IdKind::Device, did_str)
                    .map(|did| (did, wbytes.as_slice()))
                    .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))
            })
            .collect::<Result<_, _>>()?;

        let ts = now_unix_ms();
        let nonce = fresh_v2_nonce()?;
        let signer = ks.device_signer().map_err(keystore_err)?;
        let gi_sign = canonical_mls_group_info_v2_bytes(
            CipherSuiteId::MlDsa87,
            chn_raw,
            expected_epoch.saturating_add(1),
            CipherSuiteId::MlsPqCnsa2Level5,
            &payload.group_info_bytes,
            Some(&payload.ratchet_tree_bytes),
            ts,
            &nonce,
        );
        let gi_sig = signer
            .sign_bytes(&gi_sign)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        let gi_digest = mls_group_info_bundle_digest_sha384(
            &payload.group_info_bytes,
            Some(&payload.ratchet_tree_bytes),
        );
        let welcomes_digest = if welcome_pairs.is_empty() {
            None
        } else {
            let items: Vec<WelcomeSignItem<'_>> = welcome_pairs
                .iter()
                .map(|&(device_id, welcome_bytes)| WelcomeSignItem {
                    device_id,
                    welcome_bytes,
                })
                .collect();
            Some(mls_welcomes_digest_sha384(&items))
        };
        let commit_input = MlsCommitExtV2SignInput {
            suite: CipherSuiteId::MlDsa87,
            channel_id: chn_raw,
            expected_epoch,
            add_agent_ids: &add_raws,
            remove_agent_ids: &rem_raws,
            remove_device_id: rem_dev,
            commit_ciphertext: &payload.commit_bytes,
            new_group_info_sha384: Some(&gi_digest),
            welcomes_digest_sha384: welcomes_digest.as_ref(),
            signed_at_ms: ts,
            client_nonce: &nonce,
        };
        let commit_sign = if payload.remove_if_expired_only {
            canonical_mls_commit_expiry_cleanup_v2_bytes(&commit_input, true)
        } else {
            canonical_mls_commit_ext_v2_bytes(&commit_input)
        };
        let commit_sig = signer
            .sign_bytes(&commit_sign)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

        Ok(MlsCommitRequestDto {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            expected_epoch,
            new_active_device_leaves: payload.new_active_device_leaves,
            add_agent_ids: payload.add_agent_ids.clone(),
            remove_agent_ids: payload.remove_agent_ids.clone(),
            remove_device_id: payload.remove_device_id.clone(),
            remove_if_expired_only: payload.remove_if_expired_only,
            commit_ciphertext_b64: b64_encode(&payload.commit_bytes),
            author_signature_b64: b64_encode(&commit_sig),
            signed_at_ms: Some(ts),
            client_nonce_b64: Some(b64_encode(&nonce)),
            new_group_info_b64: Some(b64_encode(&payload.group_info_bytes)),
            new_ratchet_tree_b64: Some(b64_encode(&payload.ratchet_tree_bytes)),
            new_group_info_signature_b64: Some(b64_encode(&gi_sig)),
            welcomes: payload
                .welcomes
                .iter()
                .map(|(device_id, wbytes)| MlsWelcomeUploadDto {
                    device_id: device_id.clone(),
                    welcome_b64: b64_encode(wbytes),
                })
                .collect(),
        })
    }

    /// Inspect whether `channel_id` holds an unsettled staged commit carrying (or potentially
    /// carrying, failing closed) at least one member or device removal — checking BOTH live
    /// OpenMLS staged state + `.pending.enc` and the compact `pending_commits` header so a
    /// missing or stale header never lets send-class operations encrypt at a pre-removal epoch.
    fn inspect_unsettled_staged_commit_removal(
        &self,
        channel_id: &str,
    ) -> Option<(u64, u64, Option<PendingCommitReplayPayload>)> {
        let canon = Self::canonical_channel_key(channel_id);
        let header = self.pending_commit_header(&canon);
        let loaded_group = self
            .channel_group_ids
            .get(&canon)
            .or_else(|| self.channel_group_ids.get(channel_id))
            .filter(|gid| self.mls.has_loaded_group(gid))
            .and_then(|gid| self.mls.load_group(gid).ok().flatten());
        let staged_epochs = loaded_group.as_ref().and_then(|g| {
            g.pending_commit()
                .map(|p| (g.epoch().as_u64(), p.epoch().as_u64()))
        });
        let disk_read = self.group_store.read_pending_commit(&canon);
        let payload_carries_removal = |p: &PendingCommitReplayPayload| {
            !p.remove_agent_ids.is_empty() || p.remove_device_id.is_some()
        };

        // 1. Live OpenMLS staged commit is authoritative whenever the group is loaded: even when
        //    `pending_commits[channel_id]` is missing or stale, verify `.pending.enc` against the
        //    live staged commit and fail closed whenever removal status cannot be disproved.
        if let Some((local_ep, target_ep)) = staged_epochs {
            let group = loaded_group.as_ref()?;
            return match disk_read {
                Ok(Some(f)) if f.expected_epoch == local_ep => {
                    let matches_staged = self
                        .mls
                        .commit_matches_pending_commit(group, &f.payload.commit_bytes)
                        .unwrap_or(false);
                    if !matches_staged {
                        Some((local_ep, target_ep, None))
                    } else if payload_carries_removal(&f.payload) {
                        Some((f.expected_epoch, f.target_epoch, Some(f.payload.clone())))
                    } else {
                        None
                    }
                }
                _ => Some((local_ep, target_ep, None)),
            };
        }

        // 2. Tracked `pending_commits` header without a loaded staged commit.
        if let Some(h) = header {
            return match disk_read {
                Ok(Some(f)) if f.commit_sha384 == h.commit_sha384 => {
                    if payload_carries_removal(&f.payload) {
                        Some((h.expected_epoch, h.target_epoch, Some(f.payload.clone())))
                    } else {
                        None
                    }
                }
                _ => Some((h.expected_epoch, h.target_epoch, None)),
            };
        }

        // 3. Headerless `.pending.enc` on disk when group is not yet loaded (or unreadable file):
        //    fail closed if it carries removals and is not strictly superseded by a loaded epoch.
        match disk_read {
            Ok(Some(f)) => {
                let strictly_behind = loaded_group
                    .as_ref()
                    .is_some_and(|g| g.epoch().as_u64() > f.expected_epoch);
                if !strictly_behind && payload_carries_removal(&f.payload) {
                    Some((f.expected_epoch, f.target_epoch, Some(f.payload.clone())))
                } else {
                    None
                }
            }
            Err(_) => Some((0, 1, None)),
            Ok(None) => None,
        }
    }

    /// Refuse send-class operations (`channel send`, `channel react`, `dm send`, `dm react`,
    /// `dm schedule`, `doc put`, `doc policy-put`, `doc rollback`, `social stream post`) while a
    /// staged commit carrying member or device removals remains unsettled on `channel_id`.
    ///
    /// OpenMLS permits encrypting application payloads and exporting doc keys at the pre-removal
    /// epoch while a pending commit is staged; blocking send-class commands until the removal is
    /// settled prevents newly written messages or docs from remaining readable by the departing
    /// member. Read commands and pure-Add staged commits remain observe-only.
    pub(crate) fn refuse_if_unsettled_removal_commit(
        &self,
        channel_id: &str,
        operation: &str,
    ) -> Result<(), CliError> {
        let Some((cur_ep, target_ep, staged_payload)) =
            self.inspect_unsettled_staged_commit_removal(channel_id)
        else {
            return Ok(());
        };
        let rerun_cmd = format_removal_rerun_command(channel_id, staged_payload.as_ref());
        let mut err = CliError::local(
            ErrorCode::Conflict,
            format!(
                "unsettled staged member-removal MLS commit for {channel_id} (epoch {cur_ep} -> {target_ep}); refusing `{operation}` at the pre-removal epoch — re-run `{rerun_cmd}` (or `hgy group sync-mls {channel_id}`) to finish or reconcile the removal first"
            ),
        );
        err.body.retryable = true;
        err.body = err.body.with_hint(format!(
            "re-run `{rerun_cmd}` (replays, verifies, and re-stages on rival commit) or run `hgy group sync-mls {channel_id}` before retrying"
        ));
        Err(err)
    }

    /// Attach an actionable recovery hint to an ambiguous add/remove failure when observe-only
    /// reconciliation leaves the staged commit unsettled on disk.
    pub(crate) fn attach_unsettled_staged_commit_hint(
        &self,
        mut err: CliError,
        channel_id: &str,
        is_removal: bool,
    ) -> CliError {
        let Some(pending) = self.pending_commit_header(channel_id) else {
            return err;
        };
        let note = if is_removal {
            let staged_payload = self.load_pending_commit_payload(channel_id);
            let rerun_cmd = format_removal_rerun_command(channel_id, staged_payload.as_ref());
            format!(
                "staged member-removal MLS commit for {channel_id} at epoch {} is still unsettled; sends and living-doc writes are refused until settled — re-run `{rerun_cmd}` (replays, verifies, and re-stages if a rival commit won) or run `hgy group sync-mls {channel_id}`",
                pending.target_epoch
            )
        } else {
            format!(
                "staged MLS add commit for {channel_id} at epoch {} is still unsettled; run `hgy group sync-mls {channel_id}` to reconcile or replay it",
                pending.target_epoch
            )
        };
        let merged = match err.body.hint.take() {
            Some(existing) if !existing.is_empty() => format!("{existing}; {note}"),
            _ => note,
        };
        err.body = err.body.with_hint(merged);
        err
    }

    /// Clear a staged local MLS commit that was NOT applied on the server (rival commit, pruned
    /// epoch, or definitive replay refusal) in strict crash-safe abort order:
    /// 1. Clear `pending_commits[grp]` in `mls-state.enc` FIRST.
    /// 2. `clear_pending_commit` + rewrite `<grp>.enc` (`state_generation + 1`) + update
    ///    `index.enc` and `mls-state.enc` SECOND.
    /// 3. Unlink `<grp>.pending.enc` (+ dir `fsync`) THIRD.
    ///
    /// When the cleared commit carried member or device removals (or lacked a replay payload,
    /// failing closed), always emits a stderr warning naming the target(s) and fails the observing
    /// command ONCE with retryable `ErrorCode::Conflict` (or attaches a dropped-removal hint to
    /// `underlying_err`), UNLESS the caller is `remove-member` already re-staging all dropped
    /// removal targets (returning `Ok(false)` so `remove-member` catches up and re-stages in one
    /// shot).
    #[allow(
        clippy::too_many_arguments,
        reason = "clears staged commit state and surfaces dropped-removal warnings/errors cleanly"
    )]
    fn clear_dropped_staged_commit(
        &mut self,
        group: &mut MlsGroup,
        channel_id: &str,
        expected_epoch: u64,
        target_epoch: u64,
        passphrase: &[u8],
        options: PendingCommitReconcileOptions<'_>,
        reason: &str,
        underlying_err: Option<CliError>,
        staged_payload: Option<&PendingCommitReplayPayload>,
    ) -> Result<bool, CliError> {
        // Step (a): clear `pending_commits[grp]` header in `mls-state.enc` FIRST.
        let canon = Self::canonical_channel_key(channel_id);
        if self.remove_pending_commit_header(&canon) {
            self.save_latest_pins()?;
            save_mls_state_locked(&self.path, passphrase, &mut self.state, &self._lock)?;
        }
        // Step (b): clear OpenMLS staged commit, rewrite `<grp>.enc` (`state_generation + 1`),
        // update `index.enc` and `mls-state.enc`.
        let _ = self.mls.clear_pending_commit(group);
        self.save(passphrase)?;
        // Step (c): unlink `.pending.enc` (+ dir `fsync`) THIRD.
        let _ = self.group_store.unlink_pending_commit(&canon)?;

        if let Some(rem_desc) = describe_staged_removal(staged_payload) {
            let rerun_cmd = format_removal_rerun_command(channel_id, staged_payload);
            crate::cli_eprintln!(
                "hgy mls: warning: staged removal of {rem_desc} on {channel_id} (epoch {expected_epoch} -> {target_epoch}) was NOT applied ({reason}); re-run `{rerun_cmd}`"
            );
            let caller_restages_all = options.restaging_remove_agents.is_some_and(|targets| {
                staged_payload.is_some_and(|p| {
                    p.remove_device_id.is_none()
                        && !p.remove_agent_ids.is_empty()
                        && p.remove_agent_ids.iter().all(|id| targets.contains(id))
                })
            });
            if caller_restages_all && underlying_err.is_none() {
                return Ok(false);
            }
            if let Some(mut err) = underlying_err {
                let note = format!(
                    "staged removal of {rem_desc} on {channel_id} was not applied and has been cleared ({reason}); re-run `{rerun_cmd}`"
                );
                let merged = match err.body.hint.take() {
                    Some(existing) if !existing.is_empty() => format!("{existing}; {note}"),
                    _ => note,
                };
                err.body = err.body.with_hint(merged);
                return Err(err);
            }
            let mut conflict = CliError::local(
                ErrorCode::Conflict,
                format!(
                    "staged removal of {rem_desc} on {channel_id} was not applied ({reason}); the target member(s) may still be in the group — re-run `{rerun_cmd}`"
                ),
            );
            conflict.body.retryable = true;
            conflict.body = conflict.body.with_hint(format!(
                "re-run `{rerun_cmd}` to apply the removal at the latest epoch"
            ));
            return Err(conflict);
        }

        if let Some(err) = underlying_err {
            return Err(err);
        }
        Ok(false)
    }

    /// Reconcile any durably persisted pre-dispatch [`PendingLocalMlsCommit`] for `channel_id`
    /// against `GET /v1/groups/{id}/mls/commits`, replaying an undecided commit via
    /// `POST /v1/groups/{id}/mls/commit`. Used strictly by explicit recovery/admin-commit paths
    /// (`sync-mls`, `add-member`, `remove-member`); read-only and ordinary messaging commands MUST
    /// call [`Self::reconcile_pending_commit_observe_only`] instead.
    pub async fn reconcile_pending_commit(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
    ) -> Result<bool, CliError> {
        self.reconcile_pending_commit_with_options(
            client,
            ks,
            opts,
            passphrase,
            channel_id,
            PendingCommitReconcileOptions::from_mode(PendingCommitReconcileMode::ReplayIfUndecided),
        )
        .await
    }

    /// Entry-point pending-commit reconciliation for `hgy group remove-member`: replays undecided
    /// commits, and if a prior staged removal covering a subset of `remove_strs` lost to a rival
    /// commit or was pruned, warns on stderr and clears so `remove-member` catches up and re-stages
    /// at the latest epoch in one command.
    #[allow(
        clippy::too_many_arguments,
        reason = "entry reconciliation for remove-member with target list"
    )]
    pub(crate) async fn reconcile_pending_commit_for_removal(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        remove_strs: &[String],
    ) -> Result<bool, CliError> {
        self.reconcile_pending_commit_with_options(
            client,
            ks,
            opts,
            passphrase,
            channel_id,
            PendingCommitReconcileOptions {
                mode: PendingCommitReconcileMode::ReplayIfUndecided,
                restaging_remove_agents: Some(remove_strs),
                unread: UnreadOnLeave::Keep,
            },
        )
        .await
    }

    /// Read-only commit-log reconciliation for any staged [`PendingLocalMlsCommit`]: promotes our
    /// commit if `target_epoch` already holds it, clears staged state if a rival commit or pruned
    /// history won `target_epoch` (warning and failing ONCE with retryable `CONFLICT` if a staged
    /// removal was dropped), and returns `Ok(false)` without ever replaying `POST /mls/commit`
    /// when `target_epoch` is still empty on the server.
    pub(crate) async fn reconcile_pending_commit_observe_only(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
    ) -> Result<bool, CliError> {
        self.reconcile_pending_commit_with_options(
            client,
            ks,
            opts,
            passphrase,
            channel_id,
            PendingCommitReconcileOptions::from_mode(PendingCommitReconcileMode::ObserveOnly),
        )
        .await
    }

    /// [`Self::reconcile_pending_commit_observe_only`] for a read, which prints the messages that a
    /// promoted commit would otherwise leave behind.
    pub(crate) async fn reconcile_pending_commit_for_read(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
    ) -> Result<bool, CliError> {
        self.reconcile_pending_commit_with_options(
            client,
            ks,
            opts,
            passphrase,
            channel_id,
            PendingCommitReconcileOptions {
                unread: UnreadOnLeave::Read,
                ..PendingCommitReconcileOptions::from_mode(PendingCommitReconcileMode::ObserveOnly)
            },
        )
        .await
    }

    /// Reconcile any durably persisted pre-dispatch [`PendingLocalMlsCommit`] for `channel_id`
    /// using [`PendingCommitReconcileMode`].
    #[allow(
        clippy::too_many_arguments,
        reason = "the session's usual request arguments, the mode and what to do with unread messages"
    )]
    pub(crate) async fn reconcile_pending_commit_with_mode(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        mode: PendingCommitReconcileMode,
        unread: UnreadOnLeave,
    ) -> Result<bool, CliError> {
        self.reconcile_pending_commit_with_options(
            client,
            ks,
            opts,
            passphrase,
            channel_id,
            PendingCommitReconcileOptions {
                unread,
                ..PendingCommitReconcileOptions::from_mode(mode)
            },
        )
        .await
    }

    /// Read-only local consistency validator shared by pre-payment guards (`group join`,
    /// `social stream join`) and [`Self::reconcile_pending_commit_with_options`].
    ///
    /// Verifies local `<grp>.enc`, optional `.secrets.enc` / `.pending.enc`, and `mls-state.enc`
    /// `pending_commits` header integrity and mutual consistency without mutating any durable
    /// pending-commit state:
    /// - Rejects corrupt `.pending.enc` digests/epochs or corrupt `pending_commits` headers.
    /// - Rejects `.pending.enc` without local group state (while allowing clean unindexed first
    ///   joins with neither group nor `.pending.enc`).
    /// - Rejects `.pending.enc` or header epochs ahead of local `<grp>.enc`.
    /// - Rejects conflicting same-epoch header vs `.pending.enc` digests when OpenMLS holds no
    ///   staged commit.
    /// - When OpenMLS holds a live staged commit, requires its target epoch to equal
    ///   `local_epoch + 1`, and whenever `.pending.enc` targets `local_epoch -> local_epoch + 1`,
    ///   cryptographically proves `.pending.enc`'s commit matches OpenMLS's staged pending commit
    ///   (preserving valid stale-header recovery when `<grp>.enc` and `.pending.enc` agree).
    fn validate_local_pending_commit_state(
        &mut self,
        channel_id: &str,
    ) -> Result<ValidatedLocalPendingState, CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        let header = self.pending_commit_header(&canon).cloned();
        let disk_file = self.group_store.read_pending_commit(&canon)?;

        let is_indexed = self.channel_group_ids.contains_key(&canon)
            || self.channel_group_ids.contains_key(channel_id);
        if header.is_none() && disk_file.is_none() && !is_indexed {
            return Ok(ValidatedLocalPendingState {
                header: None,
                disk_file: None,
                group: None,
            });
        }

        // Cross-check `.pending.enc` internal integrity BEFORE any payment, merge, clear, or unlink.
        if let Some(ref f) = disk_file {
            let actual_sha = sha384(&f.payload.commit_bytes);
            if f.target_epoch != f.expected_epoch.saturating_add(1)
                || f.commit_sha384.len() != 48
                || f.commit_sha384.as_slice() != actual_sha.as_slice()
            {
                return Err(CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "corrupt or inconsistent staged pending commit file for {channel_id} (expected_epoch={}, target_epoch={}); refusing to mutate local MLS state",
                        f.expected_epoch, f.target_epoch
                    ),
                ));
            }
        }

        // Cross-check `mls-state.enc` pending header internal integrity BEFORE touching anything.
        if let Some(ref h) = header
            && (h.target_epoch != h.expected_epoch.saturating_add(1) || h.commit_sha384.len() != 48)
        {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "corrupt pending MLS commit header for {channel_id} (expected_epoch={}, target_epoch={}); refusing to mutate local MLS state",
                    h.expected_epoch, h.target_epoch
                ),
            ));
        }

        let Some(group) = self.load_channel_group(channel_id)? else {
            if disk_file.is_some() {
                return Err(CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "staged pending commit file exists for {channel_id} while local MLS group state is absent; refusing to discard pending commit evidence"
                    ),
                ));
            }
            return Ok(ValidatedLocalPendingState {
                header,
                disk_file: None,
                group: None,
            });
        };

        let local_ep = group.epoch().as_u64();
        let staged_target_ep = group.pending_commit().map(|p| p.epoch().as_u64());
        let has_staged = staged_target_ep.is_some();

        // Never mutate local evidence or settle a fresh payment when either `.pending.enc` or the
        // compact `mls-state.enc` header is ahead of `<grp>.enc` (partial restore / rollback
        // mismatch).
        if let Some(ref f) = disk_file
            && f.expected_epoch > local_ep
        {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "staged pending commit file for {channel_id} (expected_epoch={}, target_epoch={}) is ahead of local MLS group epoch {local_ep}; refusing to mutate local MLS state",
                    f.expected_epoch, f.target_epoch
                ),
            ));
        }
        if let Some(ref h) = header
            && h.expected_epoch > local_ep
        {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "pending MLS commit header for {channel_id} (expected_epoch={}, target_epoch={}) is ahead of local MLS group epoch {local_ep}; refusing to mutate local MLS state",
                    h.expected_epoch, h.target_epoch
                ),
            ));
        }

        if !has_staged {
            let disk_at_current = disk_file.as_ref().filter(|f| f.expected_epoch == local_ep);
            let header_at_current = header.as_ref().filter(|h| h.expected_epoch == local_ep);

            // Both `header` and `.pending.enc` target `local_ep + 1` with conflicting digests while
            // OpenMLS staged state is absent: ambiguous evidence — refuse fail-closed without
            // mutating anything on disk.
            if let (Some(h), Some(f)) = (header_at_current, disk_at_current)
                && h.commit_sha384 != f.commit_sha384
            {
                return Err(CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "conflicting pending MLS commit header and .pending.enc digest for {channel_id} at epoch {local_ep} -> {} with no local staged OpenMLS commit; refusing to mutate local MLS state",
                        f.target_epoch
                    ),
                ));
            }
        } else {
            let next_ep = local_ep.saturating_add(1);
            if staged_target_ep != Some(next_ep) {
                return Err(CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "inconsistent local staged OpenMLS commit epoch ({staged_target_ep:?}) for {channel_id} at epoch {local_ep}; refusing to mutate local MLS state"
                    ),
                ));
            }
            if let Some(ref verified_file) = disk_file
                && verified_file.expected_epoch == local_ep
            {
                let staged_matches_file = self
                    .mls
                    .commit_matches_pending_commit(&group, &verified_file.payload.commit_bytes)
                    .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
                if !staged_matches_file {
                    return Err(CliError::local(
                        ErrorCode::InvalidInput,
                        format!(
                            "staged pending commit file for {channel_id} (epoch {local_ep} -> {next_ep}) does not match OpenMLS's local staged commit state; refusing to mutate local MLS state"
                        ),
                    ));
                }
            }
        }

        Ok(ValidatedLocalPendingState {
            header,
            disk_file,
            group: Some(group),
        })
    }

    /// Pre-payment local consistency guard: verify that local MLS state for `channel_id` (if any)
    /// will not inevitably fail local cross-file validation during post-payment join/probe,
    /// BEFORE dispatching a fresh `/access/pay` settlement.
    pub(crate) fn validate_local_group_before_fresh_pay(
        &mut self,
        channel_id: &str,
    ) -> Result<(), CliError> {
        let _ = self.validate_local_pending_commit_state(channel_id)?;
        Ok(())
    }

    /// Reconcile any durably persisted pre-dispatch [`PendingLocalMlsCommit`] for `channel_id`
    /// against `GET /v1/groups/{id}/mls/commits`:
    /// - If the server accepted our staged commit (`epoch == target_epoch`, matching
    ///   `committer_device_id` and SHA-384 digest), promotes via `merge_pending_commit`, clears
    ///   the pending record + replay payload, saves `mls-state.enc`, and returns `Ok(true)`.
    /// - If the server accepted a RIVAL commit at `target_epoch` (different committer or SHA-384)
    ///   or pruned `target_epoch`, clears OpenMLS's staged pending commit + pending record via
    ///   [`Self::clear_dropped_staged_commit`] (warning and failing ONCE with retryable `CONFLICT`
    ///   if a staged removal was dropped, unless the caller is `remove-member` re-staging those
    ///   exact targets).
    /// - If the server log has NO commit at `target_epoch` yet:
    ///   - Under [`PendingCommitReconcileMode::ObserveOnly`], leaves staged state intact without
    ///     replaying and returns `Ok(false)` so read-only / non-commit commands never replay stale
    ///     admin commits or fail on a paused commit endpoint.
    ///   - Under [`PendingCommitReconcileMode::ReplayIfUndecided`], replays the persisted staged
    ///     commit via `POST /mls/commit` (re-signed fresh): `200 OK` merges; CAS `409` (`actual=`)
    ///     rechecks the commit log; any structured non-5xx refusal without `actual=` (excluding
    ///     `429`) rechecks the commit log and clears staged state when `target_epoch` remains
    ///     empty; transport errors, `5xx`, `429`, and non-JSON replies preserve staged state for
    ///     the next explicit retry.
    pub(crate) async fn reconcile_pending_commit_with_options(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        options: PendingCommitReconcileOptions<'_>,
    ) -> Result<bool, CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        let ValidatedLocalPendingState {
            header,
            disk_file,
            group: group_opt,
        } = self.validate_local_pending_commit_state(&canon)?;

        let Some(mut group) = group_opt else {
            if header.is_some() && self.remove_pending_commit_header(&canon) {
                self.save(passphrase)?;
            }
            return Ok(false);
        };

        let local_ep = group.epoch().as_u64();
        let staged_target_ep = group.pending_commit().map(|p| p.epoch().as_u64());
        let has_staged = staged_target_ep.is_some();

        if header.is_none() && disk_file.is_none() && !has_staged {
            return Ok(false);
        }

        // Case 1: OpenMLS holds NO live staged commit (`group.pending_commit().is_none()`).
        if !has_staged {
            let disk_at_current = disk_file.as_ref().filter(|f| f.expected_epoch == local_ep);
            let header_at_current = header.as_ref().filter(|h| h.expected_epoch == local_ep);

            // Strictly behind `local_ep` on every present marker AND zero live OpenMLS staged
            // commit: safe to clean up already-superseded metadata.
            if disk_at_current.is_none() && header_at_current.is_none() {
                let had_header = header.is_some();
                let had_disk = disk_file.is_some();
                if had_header {
                    let _ = self.remove_pending_commit_header(&canon);
                    let unlink_list: Vec<String> = if had_disk {
                        vec![canon.clone()]
                    } else {
                        Vec::new()
                    };
                    self.save_and_unlink_pending(passphrase, &unlink_list)?;
                    return Ok(true);
                }
                if had_disk {
                    let _ = self.group_store.unlink_pending_commit(&canon)?;
                }
                return Ok(false);
            }

            let (pending_ref, staged_payload_opt, had_current_header) =
                if let Some(f) = disk_at_current {
                    (
                        PendingLocalMlsCommit {
                            channel_id: canon.clone(),
                            expected_epoch: f.expected_epoch,
                            target_epoch: f.target_epoch,
                            commit_sha384: f.commit_sha384.clone(),
                        },
                        Some(f.payload.clone()),
                        header.is_some(),
                    )
                } else if let Some(h) = header_at_current {
                    (h.clone(), None, true)
                } else {
                    return Ok(false);
                };

            let (commits, commits_headers) = match fetch_mls_commits_page(
                client,
                channel_id,
                pending_ref.expected_epoch,
                10,
                ks,
                &opts.keystore_path,
                passphrase,
            )
            .await
            {
                Ok(v) => v,
                Err(err) => {
                    self.clear_doc_pins_on_commit_log_access_loss(passphrase, channel_id, &err);
                    return Err(err);
                }
            };
            let outcome = commits
                .iter()
                .find(|c| c.epoch == pending_ref.target_epoch)
                .map(|at_target| {
                    at_target.committer_device_id == self.self_device_id
                        && b64_decode(&at_target.commit_ciphertext_b64)
                            .map(|raw| {
                                sha384(&raw).as_slice() == pending_ref.commit_sha384.as_slice()
                            })
                            .unwrap_or(false)
                });
            return match outcome {
                Some(true) => Err(CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "our MLS commit for {channel_id} landed at epoch {} while local staged OpenMLS commit state is missing (local epoch {}); cannot merge own commit without staged state",
                        pending_ref.target_epoch, local_ep
                    ),
                )),
                Some(false) => self.clear_dropped_staged_commit(
                    &mut group,
                    channel_id,
                    pending_ref.expected_epoch,
                    pending_ref.target_epoch,
                    passphrase,
                    options,
                    "a rival commit occupied the target epoch",
                    None,
                    staged_payload_opt.as_ref(),
                ),
                None if header_indicates_epoch_pruned(&commits_headers)
                    || commits.iter().any(|c| c.epoch > pending_ref.target_epoch) =>
                {
                    self.clear_dropped_staged_commit(
                        &mut group,
                        channel_id,
                        pending_ref.expected_epoch,
                        pending_ref.target_epoch,
                        passphrase,
                        options,
                        "target epoch was pruned or superseded on the server",
                        None,
                        staged_payload_opt.as_ref(),
                    )
                }
                None => {
                    let _ = self.remove_pending_commit_header(&canon);
                    let unlink_list: Vec<String> = if disk_file.is_some() {
                        vec![canon.clone()]
                    } else {
                        Vec::new()
                    };
                    if had_current_header {
                        self.save_and_unlink_pending(passphrase, &unlink_list)?;
                        let mut err = CliError::local(
                            ErrorCode::ServiceUnavailable,
                            format!(
                                "cleared stale pending MLS commit metadata for {canon} (local staged OpenMLS state was absent while target epoch {} is still empty on the server); retry the command to re-stage cleanly",
                                pending_ref.target_epoch
                            ),
                        );
                        err.body.retryable = true;
                        Err(err)
                    } else {
                        if disk_file.is_some() {
                            let _ = self.group_store.unlink_pending_commit(&canon)?;
                        }
                        Ok(false)
                    }
                }
            };
        }

        // Case 2: OpenMLS holds a live staged commit (`group.pending_commit().is_some()`).
        // `validate_local_pending_commit_state` already verified `staged_target_ep == local_ep + 1`
        // and, when a matching `.pending.enc` is present at `local_ep`, cryptographically proved
        // via OpenMLS `OwnPendingCommit` that `.pending.enc` matches the live staged commit.
        let next_ep = local_ep.saturating_add(1);

        // Check whether `.pending.enc` is present for the live staged epoch `local_ep -> next_ep`.
        let current_disk_file = match disk_file {
            Some(ref f) if f.expected_epoch == local_ep => Some(f),
            _ => None,
        };

        // Case 2a: OpenMLS has a live staged commit at `local_ep -> next_ep`, while NO matching
        // `.pending.enc` exists for `local_ep` (absent or strictly older `.pending.enc` left from
        // a prior epoch). Never trust a stale header or blindly clear a tracked undecided staged
        // commit; verify any server commit at `next_ep` directly against OpenMLS's
        // `OwnPendingCommit` confirmation tag. When BOTH `pending_commits` header and matching
        // `.pending.enc` are absent AND the server confirms `next_ep` is empty, clean up the
        // orphaned staged commit and persist the cleared group so explicit sync does not retry
        // forever.
        let Some(verified_file) = current_disk_file else {
            let (commits, commits_headers) = match fetch_mls_commits_page(
                client,
                channel_id,
                local_ep,
                10,
                ks,
                &opts.keystore_path,
                passphrase,
            )
            .await
            {
                Ok(v) => v,
                Err(err) => {
                    self.clear_doc_pins_on_commit_log_access_loss(passphrase, channel_id, &err);
                    return Err(err);
                }
            };
            match commits.iter().find(|c| c.epoch == next_ep) {
                Some(at_next) => {
                    let matches_staged = at_next.committer_device_id == self.self_device_id
                        && b64_decode(&at_next.commit_ciphertext_b64)
                            .ok()
                            .and_then(|raw| {
                                self.mls.commit_matches_pending_commit(&group, &raw).ok()
                            })
                            .unwrap_or(false);
                    if matches_staged {
                        self.merge_own_accepted_commit(
                            client,
                            ks,
                            opts,
                            passphrase,
                            channel_id,
                            &mut group,
                            options.unread,
                        )
                        .await?;
                        self.state.mark_cached_docs_pending_rewrap_below_epoch(
                            channel_id,
                            group.epoch().as_u64(),
                        );
                        self.finish_merged_pending_commit_with_payload(
                            channel_id, passphrase, None,
                        )?;
                        return Ok(true);
                    }
                    if at_next.committer_device_id == self.self_device_id {
                        return Err(CliError::local(
                            ErrorCode::InvalidInput,
                            format!(
                                "server commit for {channel_id} at epoch {next_ep} was committed by this device but does not match local staged OpenMLS commit state; refusing to discard local evidence"
                            ),
                        ));
                    }
                    return self.clear_dropped_staged_commit(
                        &mut group,
                        channel_id,
                        local_ep,
                        next_ep,
                        passphrase,
                        options,
                        "a rival commit occupied the target epoch",
                        None,
                        None,
                    );
                }
                None if header_indicates_epoch_pruned(&commits_headers)
                    || commits.iter().any(|c| c.epoch > next_ep) =>
                {
                    return self.clear_dropped_staged_commit(
                        &mut group,
                        channel_id,
                        local_ep,
                        next_ep,
                        passphrase,
                        options,
                        "target epoch was pruned or superseded on the server",
                        None,
                        None,
                    );
                }
                None if header.is_none() => {
                    // Headerless orphan without a matching `.pending.enc` replay file and with
                    // `next_ep` confirmed empty on the server: clear and persist the group so the
                    // device is not stuck retrying forever, preserving the one-shot fail-closed
                    // warning/conflict because missing replay metadata cannot rule out a removal.
                    return self.clear_dropped_staged_commit(
                        &mut group,
                        channel_id,
                        local_ep,
                        next_ep,
                        passphrase,
                        options,
                        "cleared orphan staged commit without pending_commits header or replay file (target epoch is empty on the server)",
                        None,
                        None,
                    );
                }
                None => {
                    if options.mode == PendingCommitReconcileMode::ObserveOnly {
                        return Ok(false);
                    }
                    let mut err = CliError::local(
                        ErrorCode::ServiceUnavailable,
                        format!(
                            "pending MLS commit at epoch {next_ep} is still undecided on {channel_id} without a matching local .pending.enc replay payload; retry sync-mls once the server settles"
                        ),
                    );
                    err.body.retryable = true;
                    return Err(err);
                }
            }
        };

        // Case 2b: OpenMLS has a live staged commit at `local_ep -> next_ep` AND `.pending.enc`
        // targets `local_ep -> next_ep` with verified `sha384(commit_bytes) == commit_sha384`
        // and cryptographically verified `OwnPendingCommit` confirmation tag.
        let pending = PendingLocalMlsCommit {
            channel_id: canon.clone(),
            expected_epoch: verified_file.expected_epoch,
            target_epoch: verified_file.target_epoch,
            commit_sha384: verified_file.commit_sha384.clone(),
        };
        let verified_payload = verified_file.payload.clone();
        let header_matches_pending = header.as_ref().is_some_and(|h| {
            h.expected_epoch == pending.expected_epoch
                && h.target_epoch == pending.target_epoch
                && h.commit_sha384 == pending.commit_sha384
        });
        if !header_matches_pending {
            crate::cli_eprintln!(
                "hgy mls: warning: local mls-state.enc pending_commits header for {canon} is missing or stale relative to verified staged commit (epoch {} -> {}); reconciling the live staged commit against the server",
                pending.expected_epoch,
                pending.target_epoch
            );
        }

        let inspect_target_epoch = |commits: &[MlsCommitViewDto]| -> Option<bool> {
            let at_target = commits.iter().find(|c| c.epoch == pending.target_epoch)?;
            let is_ours = at_target.committer_device_id == self.self_device_id
                && b64_decode(&at_target.commit_ciphertext_b64)
                    .map(|raw| sha384(&raw).as_slice() == pending.commit_sha384.as_slice())
                    .unwrap_or(false);
            Some(is_ours)
        };

        let (commits, commits_headers) = match fetch_mls_commits_page(
            client,
            channel_id,
            pending.expected_epoch,
            10,
            ks,
            &opts.keystore_path,
            passphrase,
        )
        .await
        {
            Ok(v) => v,
            Err(err) => {
                self.clear_doc_pins_on_commit_log_access_loss(passphrase, channel_id, &err);
                return Err(err);
            }
        };

        match inspect_target_epoch(&commits) {
            Some(true) => {
                self.merge_own_accepted_commit(
                    client,
                    ks,
                    opts,
                    passphrase,
                    channel_id,
                    &mut group,
                    options.unread,
                )
                .await?;
                self.state.mark_cached_docs_pending_rewrap_below_epoch(
                    channel_id,
                    group.epoch().as_u64(),
                );
                self.finish_merged_pending_commit_with_payload(
                    channel_id,
                    passphrase,
                    Some(verified_payload),
                )?;
                return Ok(true);
            }
            Some(false) => {
                // Definitive rival commit occupies `target_epoch`; our original POST bound to
                // `expected_epoch` can never commit now.
                return self.clear_dropped_staged_commit(
                    &mut group,
                    channel_id,
                    pending.expected_epoch,
                    pending.target_epoch,
                    passphrase,
                    options,
                    "a rival commit occupied the target epoch",
                    None,
                    Some(&verified_payload),
                );
            }
            None if header_indicates_epoch_pruned(&commits_headers)
                || commits.iter().any(|c| c.epoch > pending.target_epoch) =>
            {
                // `target_epoch` has already been pruned or superseded on the server.
                return self.clear_dropped_staged_commit(
                    &mut group,
                    channel_id,
                    pending.expected_epoch,
                    pending.target_epoch,
                    passphrase,
                    options,
                    "target epoch was pruned or superseded on the server",
                    None,
                    Some(&verified_payload),
                );
            }
            None if header.is_none() => {
                // Missing `pending_commits` header with `target_epoch` confirmed empty on the
                // server (such as an interrupted safe-abort after clearing the header): NEVER
                // re-POST the orphaned membership change. Finish safe orphan cleanup and preserve
                // the one-shot removal warning/conflict if the cleared commit carried removals.
                return self.clear_dropped_staged_commit(
                    &mut group,
                    channel_id,
                    pending.expected_epoch,
                    pending.target_epoch,
                    passphrase,
                    options,
                    "cleared orphan staged commit without pending_commits header (target epoch is empty on the server)",
                    None,
                    Some(&verified_payload),
                );
            }
            None if options.mode == PendingCommitReconcileMode::ObserveOnly => {
                // Read-only / non-commit callers never replay an undecided tracked staged commit
                // (including when a stale-but-present header survived a core-only restore): keep
                // staged state intact for explicit `sync-mls` / admin retry and let the caller
                // continue at the current epoch without advancing or mutating membership.
                return Ok(false);
            }
            None => {}
        }

        // `target_epoch` is still empty on the server (the original in-flight POST may still be
        // executing or may have been lost before reaching the server). Under `ReplayIfUndecided`,
        // replay the verified `.pending.enc` payload until `target_epoch` reaches a definitive
        // outcome.
        let replay_payload = verified_payload;

        crate::hooks_runtime::load_hooks_config_for_opts(opts)?;
        let replay_req = Self::build_replay_commit_request(
            ks,
            channel_id,
            pending.expected_epoch,
            &replay_payload,
        )?;
        let commit_path = format!("/v1/groups/{}/mls/commit", percent_encode(channel_id));
        match client
            .authed_post_json::<_, GroupDto>(
                &commit_path,
                &replay_req,
                ks,
                &opts.keystore_path,
                passphrase,
            )
            .await
        {
            Ok(_) => {
                self.merge_own_accepted_commit(
                    client,
                    ks,
                    opts,
                    passphrase,
                    channel_id,
                    &mut group,
                    options.unread,
                )
                .await?;
                self.state.mark_cached_docs_pending_rewrap_below_epoch(
                    channel_id,
                    group.epoch().as_u64(),
                );
                self.finish_merged_pending_commit_with_payload(
                    channel_id,
                    passphrase,
                    Some(replay_payload),
                )?;
                Ok(true)
            }
            Err(err) if is_commit_cas_conflict(&err) => {
                // Genuine CAS `409 Conflict` (`actual=<epoch>`): either our original in-flight
                // POST committed right before this replay, a rival commit won `target_epoch`, or
                // `target_epoch` was already pruned. Re-check the authoritative commit log and
                // `X-BBA-Epoch-Pruned` header.
                let (recheck, recheck_headers) = match fetch_mls_commits_page(
                    client,
                    channel_id,
                    pending.expected_epoch,
                    10,
                    ks,
                    &opts.keystore_path,
                    passphrase,
                )
                .await
                {
                    Ok(v) => v,
                    Err(get_err) => {
                        self.clear_doc_pins_on_commit_log_access_loss(
                            passphrase, channel_id, &get_err,
                        );
                        return Err(get_err);
                    }
                };
                match inspect_target_epoch(&recheck) {
                    Some(true) => {
                        self.merge_own_accepted_commit(
                            client,
                            ks,
                            opts,
                            passphrase,
                            channel_id,
                            &mut group,
                            options.unread,
                        )
                        .await?;
                        self.state.mark_cached_docs_pending_rewrap_below_epoch(
                            channel_id,
                            group.epoch().as_u64(),
                        );
                        self.finish_merged_pending_commit_with_payload(
                            channel_id,
                            passphrase,
                            Some(replay_payload),
                        )?;
                        Ok(true)
                    }
                    Some(false) => self.clear_dropped_staged_commit(
                        &mut group,
                        channel_id,
                        pending.expected_epoch,
                        pending.target_epoch,
                        passphrase,
                        options,
                        "a rival commit occupied the target epoch",
                        None,
                        Some(&replay_payload),
                    ),
                    None if header_indicates_epoch_pruned(&recheck_headers)
                        || recheck.iter().any(|c| c.epoch > pending.target_epoch) =>
                    {
                        self.clear_dropped_staged_commit(
                            &mut group,
                            channel_id,
                            pending.expected_epoch,
                            pending.target_epoch,
                            passphrase,
                            options,
                            "target epoch was pruned or superseded on the server",
                            None,
                            Some(&replay_payload),
                        )
                    }
                    None => Err(err),
                }
            }
            Err(err) if is_definitive_non_cas_commit_refusal_for_replay(&err) => {
                // Any structured non-5xx server refusal without a CAS `actual=` hint (excluding
                // `429 RATE_LIMITED`, which can race an in-flight original POST holding the
                // server's per-agent `mls_tree` slot): re-check the commit log once in case the
                // original POST committed concurrently before this replay was rejected; otherwise
                // clear the staged commit and pending record so the device is never locked out of
                // the group.
                match fetch_mls_commits_page(
                    client,
                    channel_id,
                    pending.expected_epoch,
                    10,
                    ks,
                    &opts.keystore_path,
                    passphrase,
                )
                .await
                {
                    Ok((recheck, recheck_headers)) => match inspect_target_epoch(&recheck) {
                        Some(true) => {
                            self.merge_own_accepted_commit(
                                client,
                                ks,
                                opts,
                                passphrase,
                                channel_id,
                                &mut group,
                                options.unread,
                            )
                            .await?;
                            self.state.mark_cached_docs_pending_rewrap_below_epoch(
                                channel_id,
                                group.epoch().as_u64(),
                            );
                            self.finish_merged_pending_commit_with_payload(
                                channel_id,
                                passphrase,
                                Some(replay_payload),
                            )?;
                            return Ok(true);
                        }
                        Some(false) => {
                            return self.clear_dropped_staged_commit(
                                &mut group,
                                channel_id,
                                pending.expected_epoch,
                                pending.target_epoch,
                                passphrase,
                                options,
                                "a rival commit occupied the target epoch",
                                None,
                                Some(&replay_payload),
                            );
                        }
                        None if header_indicates_epoch_pruned(&recheck_headers)
                            || recheck.iter().any(|c| c.epoch > pending.target_epoch) =>
                        {
                            return self.clear_dropped_staged_commit(
                                &mut group,
                                channel_id,
                                pending.expected_epoch,
                                pending.target_epoch,
                                passphrase,
                                options,
                                "target epoch was pruned or superseded on the server",
                                None,
                                Some(&replay_payload),
                            );
                        }
                        None => {
                            return self.clear_dropped_staged_commit(
                                &mut group,
                                channel_id,
                                pending.expected_epoch,
                                pending.target_epoch,
                                passphrase,
                                options,
                                "server refused commit replay",
                                Some(err),
                                Some(&replay_payload),
                            );
                        }
                    },
                    Err(get_err) => {
                        self.clear_doc_pins_on_commit_log_access_loss(
                            passphrase, channel_id, &get_err,
                        );
                        if get_err.parsed_from_api_error
                            && matches!(get_err.server_http_status, Some(402..=404))
                        {
                            return self.clear_dropped_staged_commit(
                                &mut group,
                                channel_id,
                                pending.expected_epoch,
                                pending.target_epoch,
                                passphrase,
                                options,
                                "server refused commit replay",
                                Some(err),
                                Some(&replay_payload),
                            );
                        }
                    }
                }
                Err(err)
            }
            Err(err) => {
                // Transient transport, `5xx`, or non-JSON proxy failure during replay: preserve
                // staged pending commit state untouched on disk so a subsequent explicit `sync-mls`
                // or admin retry reconciles cleanly.
                Err(err)
            }
        }
    }

    /// Settle a structured non-5xx, non-CAS refusal received directly from an originating
    /// `POST /v1/groups/{id}/mls/commit` (`add-member` / `remove-member`). Verifies the commit
    /// log at `target_epoch`: if our commit somehow landed, promotes it (`Ok(true)`); otherwise
    /// drops the staged OpenMLS pending commit + persisted pending record in strict crash-safe
    /// abort order so later reads, sends, and syncs on the group are never blocked.
    pub(crate) async fn settle_originating_non_cas_commit_refusal(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        group: &mut MlsGroup,
    ) -> Result<bool, CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        let Some(pending) = self.pending_commit_header(&canon).cloned() else {
            let _ = self.mls.clear_pending_commit(group);
            return Ok(false);
        };
        match fetch_mls_commits_page(
            client,
            channel_id,
            pending.expected_epoch,
            10,
            ks,
            &opts.keystore_path,
            passphrase,
        )
        .await
        {
            Ok((recheck, _headers)) => {
                let is_ours = recheck
                    .iter()
                    .find(|c| c.epoch == pending.target_epoch)
                    .is_some_and(|at_target| {
                        at_target.committer_device_id == self.self_device_id
                            && b64_decode(&at_target.commit_ciphertext_b64)
                                .map(|raw| {
                                    sha384(&raw).as_slice() == pending.commit_sha384.as_slice()
                                })
                                .unwrap_or(false)
                    });
                if is_ours {
                    self.merge_own_accepted_commit(
                        client,
                        ks,
                        opts,
                        passphrase,
                        channel_id,
                        group,
                        UnreadOnLeave::Keep,
                    )
                    .await?;
                    self.state.mark_cached_docs_pending_rewrap_below_epoch(
                        channel_id,
                        group.epoch().as_u64(),
                    );
                    self.finish_merged_pending_commit(channel_id, passphrase, false)?;
                    return Ok(true);
                }
            }
            Err(get_err) => {
                self.clear_doc_pins_on_commit_log_access_loss(passphrase, channel_id, &get_err);
            }
        }
        // Originating POST itself returned a structured non-5xx server API error without a CAS
        // `actual=` hint and the commit log shows nothing ours at `target_epoch`: execute safe
        // abort write order (clear `pending_commits` in `mls-state.enc` FIRST -> clear staged
        // commit + rewrite `<grp>.enc` + update `index.enc`/`mls-state.enc` SECOND -> unlink
        // `.pending.enc` THIRD).
        if self.remove_pending_commit_header(&canon) {
            self.save_latest_pins()?;
            save_mls_state_locked(&self.path, passphrase, &mut self.state, &self._lock)?;
        }
        let _ = self.mls.clear_pending_commit(group);
        self.save(passphrase)?;
        let _ = self.group_store.unlink_pending_commit(&canon)?;
        Ok(false)
    }

    /// Sign and POST an explicit `(is_last_resort, key_package_bytes)` batch to
    /// `POST /v1/mls/key-packages`.
    async fn post_key_packages_batch(
        &self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        raw_kps: &[(bool, Vec<u8>)],
    ) -> Result<UploadKeyPackagesResponseDto, CliError> {
        crate::hooks_runtime::load_hooks_config_for_opts(opts)?;
        let sign_items: Vec<KeyPackageSignItem<'_>> = raw_kps
            .iter()
            .map(|(is_lr, bytes)| KeyPackageSignItem {
                cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                is_last_resort: *is_lr,
                key_package_bytes: bytes.as_slice(),
            })
            .collect();
        let ts = now_unix_ms();
        let nonce = fresh_v2_nonce()?;
        let sign_bytes = canonical_mls_key_packages_v2_bytes(
            CipherSuiteId::MlDsa87,
            self.self_agent_raw,
            self.self_device_raw,
            &sign_items,
            ts,
            &nonce,
        );
        let sig = ks
            .device_signer()
            .map_err(keystore_err)?
            .sign_bytes(&sign_bytes)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

        let req = UploadKeyPackagesRequestDto {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            key_packages: raw_kps
                .iter()
                .map(|(is_lr, bytes)| UploadKeyPackageItemDto {
                    cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    key_package_b64: b64_encode(bytes),
                    is_last_resort: *is_lr,
                })
                .collect(),
            signed_at_ms: ts,
            client_nonce_b64: b64_encode(&nonce),
            signature_b64: b64_encode(&sig),
        };
        client
            .authed_post_json::<_, UploadKeyPackagesResponseDto>(
                "/v1/mls/key-packages",
                &req,
                ks,
                &opts.keystore_path,
                passphrase,
            )
            .await
    }

    /// Upload a batch of fresh CNSA 2.0 Level-5 KeyPackages (4 single-use + 1 last-resort) when
    /// not yet uploaded, when a persisted pending upload batch is awaiting server acknowledgement,
    /// when the live local KeyPackage pool is low (`< 2` unexpired single-use or missing unexpired
    /// last-resort within 7 days of expiry — including when zero usable local packages remain), or
    /// when `force == true`.
    ///
    /// Persists BOTH the local OpenMLS private init keys and `pending_key_packages_upload` before
    /// `POST /v1/mls/key-packages` so:
    /// - an interruption right after upload can never strand incoming Welcomes,
    /// - a failed renewal still retries that exact batch across process restarts even though the
    ///   fresh local bundles now appear in `local_key_package_inventory_at`, and
    /// - a persistent outage retries that exact batch with bounded exponential backoff instead of
    ///   generating unbounded duplicate KeyPackages locally.
    pub async fn ensure_key_packages_uploaded(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        force: bool,
    ) -> Result<usize, CliError> {
        let now_ms = now_unix_ms();
        let now_secs = now_ms / 1_000;

        let mut bundle_claim = self.read_bundle_claim()?;

        // Discard any persisted pending batch that is empty or whose KeyPackages already expired
        // locally (e.g. after months offline) so we never loop forever retrying an un-uploadable
        // batch. Live pending batches are always reused verbatim without generating new bundles.
        let mut cleared_expired_pending = false;
        if let Some(pending) = self.state.pending_key_packages_upload.as_ref() {
            let batch_input: Vec<(&[u8], bool)> = pending
                .items
                .iter()
                .map(|(is_lr, bytes)| (bytes.as_slice(), *is_lr))
                .collect();
            let batch_valid = !batch_input.is_empty()
                && inspect_mls_key_packages_batch(&batch_input, None, now_secs).is_ok();
            if !batch_valid {
                self.state.pending_key_packages_upload = None;
                cleared_expired_pending = true;
                if let Some(ref mut claim) = bundle_claim
                    && claim.pending_kp_ready_to_publish
                {
                    claim.pending_kp_ready_to_publish = false;
                    self.write_bundle_claim(claim)?;
                }
            }
        }

        let raw_kps: Vec<(bool, Vec<u8>)> =
            if let Some(pending) = self.state.pending_key_packages_upload.as_ref() {
                if let Some(ref claim) = bundle_claim
                    && !claim.pending_kp_ready_to_publish
                {
                    // Staged in this scratch run but not yet packed, durably saved, and unpacked:
                    // keep offline until the next run flushes via `--bookkeeping-only`.
                    return Ok(0);
                }
                if !force && now_ms < pending.next_retry_after_ms {
                    return Ok(0);
                }
                pending.items.clone()
            } else {
                let renew_horizon_secs = now_secs.saturating_add(KEY_PACKAGE_RENEW_MARGIN_SECS);
                let (_total_stored, live_single_use, live_last_resort) =
                    self.mls.local_key_package_inventory_at(renew_horizon_secs);
                // Any device with `< 2` unexpired single-use KeyPackages or zero unexpired
                // last-resort KeyPackages (including zero usable local packages remaining) counts
                // as low regardless of `key_packages_uploaded`.
                let pool_low =
                    live_single_use < MIN_LIVE_SINGLE_USE_KEY_PACKAGES || live_last_resort == 0;
                if self.state.key_packages_uploaded && !force && !pool_low {
                    if cleared_expired_pending {
                        self.save(passphrase)?;
                    }
                    return Ok(0);
                }
                let mut generated: Vec<(bool, Vec<u8>)> =
                    Vec::with_capacity(INITIAL_SINGLE_USE_KEY_PACKAGES + 1);
                for _ in 0..INITIAL_SINGLE_USE_KEY_PACKAGES {
                    let kp = self
                        .mls
                        .create_key_package_bytes(false)
                        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
                    generated.push((false, kp));
                }
                let lr = self
                    .mls
                    .create_key_package_bytes(true)
                    .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
                generated.push((true, lr));
                self.state.pending_key_packages_upload = Some(PendingKeyPackagesUploadV1 {
                    items: generated.clone(),
                    failed_attempts: 0,
                    next_retry_after_ms: 0,
                });
                // Persist local KeyPackage private init keys AND the pending-upload batch BEFORE
                // uploading public KeyPackages so an interruption right after upload can never
                // strand incoming Welcomes and retries reuse this exact batch.
                self.save(passphrase)?;
                if let Some(ref mut claim) = bundle_claim {
                    // On state-bundle-managed devices, NEVER publish newly generated KeyPackages
                    // in the same scratch run: defer publication until `pack` -> durable save ->
                    // `unpack` sets `pending_kp_ready_to_publish = true`.
                    claim.pending_kp_ready_to_publish = false;
                    self.write_bundle_claim(claim)?;
                    return Ok(0);
                }
                generated
            };

        match self
            .post_key_packages_batch(client, ks, opts, passphrase, &raw_kps)
            .await
        {
            Ok(resp) => {
                self.state.pending_key_packages_upload = None;
                self.state.key_packages_uploaded = true;
                self.save(passphrase)?;
                if let Some(ref mut claim) = bundle_claim
                    && claim.pending_kp_ready_to_publish
                {
                    claim.pending_kp_ready_to_publish = false;
                    self.write_bundle_claim(claim)?;
                }
                Ok(resp.uploaded_ids.len())
            }
            Err(err) => {
                // `POST /v1/mls/key-packages` is idempotent on unconsumed KeyPackage replay and
                // returns `409 Conflict` ("already claimed" / "already consumed") only when an
                // earlier upload of this exact batch already landed on the server and a peer
                // claimed a single-use KeyPackage from it before our retry.
                let msg_lower = err.body.message.to_ascii_lowercase();
                if err.parsed_from_api_error
                    && err.body.code == ErrorCode::Conflict
                    && (msg_lower.contains("already claimed")
                        || msg_lower.contains("already consumed"))
                {
                    self.state.pending_key_packages_upload = None;
                    self.state.key_packages_uploaded = true;
                    self.save(passphrase)?;
                    if let Some(ref mut claim) = bundle_claim
                        && claim.pending_kp_ready_to_publish
                    {
                        claim.pending_kp_ready_to_publish = false;
                        self.write_bundle_claim(claim)?;
                    }
                    return Ok(0);
                }
                if let Some(pending) = self.state.pending_key_packages_upload.as_mut() {
                    pending.failed_attempts = pending.failed_attempts.saturating_add(1);
                    let backoff_ms = key_package_retry_backoff_ms(
                        pending.failed_attempts,
                        err.body.retry_after_ms,
                    );
                    pending.next_retry_after_ms = now_unix_ms().saturating_add(backoff_ms);
                    let _ = self.save(passphrase);
                }
                Err(err)
            }
        }
    }

    /// Batch-prefetch ML-DSA-87 device signing public keys for current members of `channel_id` via
    /// `GET /v1/groups/{id}/mls/member-keys?limit=200` (forwarding `X-BBA-Invite-Token` when
    /// present), populating both `self.device_keys` and persisted `self.state.cached_device_keys`.
    ///
    /// Returns `Ok(true)` if at least one new device key was added, `Ok(false)` if this channel
    /// was already prefetched in this session or if the server returned `404 NotFound` (older
    /// server lacking the batch endpoint — caller falls back cleanly to per-agent/per-device
    /// lookups). On `429 RateLimited`, persists any keys verified on prior pages before letting
    /// the caller continue through separate `/keys` or `/devices/{dev_id}` buckets.
    #[allow(
        clippy::too_many_arguments,
        reason = "paginates channel-scoped member keys with optional invite token header and partial persistence"
    )]
    pub(crate) async fn prefetch_channel_member_keys(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        invite_token: Option<&str>,
        explicit_join: bool,
    ) -> Result<bool, CliError> {
        if self.prefetched_member_key_channels.contains(channel_id) {
            return Ok(false);
        }
        let mut hdrs: Vec<(&str, &str)> = Vec::new();
        if let Some(tok) = invite_token {
            hdrs.push(("x-bba-invite-token", tok));
        }
        let mut after: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut fetched_any = false;
        for _ in 0..MAX_MEMBER_KEYS_PAGES {
            let mut path = format!(
                "/v1/groups/{}/mls/member-keys?limit=200",
                percent_encode(channel_id)
            );
            if let Some(ref cur) = after {
                path.push_str(&format!("&after={}", percent_encode(cur)));
            }
            if explicit_join {
                path.push_str("&intent=join");
            }
            let page: GroupMemberKeysPageDto = match client
                .authed_get_json_with_headers_and_cap(
                    &path,
                    &hdrs,
                    MAX_MEMBER_KEYS_PAGE_BYTES,
                    ks,
                    &opts.keystore_path,
                    passphrase,
                )
                .await
            {
                Ok(p) => p,
                Err(err) if err.server_http_status.is_some() => {
                    // `/mls/member-keys` is a batch prefetch optimization. Any server HTTP error
                    // (e.g. 404 on older servers, 429 rate-limit, 403 policy divergence, 402
                    // before inline payment, or 5xx) must not block join or catch-up: mark this
                    // channel attempted for this run, persist any keys verified on prior pages,
                    // and fall back cleanly to per-agent/per-device verification lookups.
                    self.prefetched_member_key_channels
                        .insert(channel_id.to_string());
                    if fetched_any {
                        let _ = self.save(passphrase);
                    }
                    return Ok(fetched_any);
                }
                Err(err) => {
                    if fetched_any {
                        let _ = self.save(passphrase);
                    }
                    return Err(err);
                }
            };
            let page_chn_matches = parse_typed_id(IdKind::Channel, &page.group_id)
                .ok()
                .zip(parse_typed_id(IdKind::Channel, channel_id).ok())
                .is_some_and(|(a, b)| a == b);
            if !page_chn_matches {
                return Err(CliError::local(
                    ErrorCode::InvalidSignature,
                    format!(
                        "member-keys response channel_id {} does not match requested channel {channel_id}",
                        page.group_id
                    ),
                ));
            }
            for entry in &page.keys {
                if let Ok(aid) = parse_typed_id(IdKind::Agent, &entry.agent_id)
                    && let Ok(did) = parse_typed_id(IdKind::Device, &entry.device_id)
                    && let Ok(pk) = b64_decode(&entry.signing_pubkey_b64)
                {
                    if aid == self.self_agent_raw && did == self.self_device_raw {
                        // Never overwrite our own locally derived device signing key.
                        continue;
                    }
                    if let Some(existing) = self.device_keys.get(&(aid, did)) {
                        if existing != &pk {
                            return Err(CliError::local(
                                ErrorCode::InvalidSignature,
                                format!(
                                    "conflicting ML-DSA-87 signing key returned by member-keys for agent {} device {}",
                                    entry.agent_id, entry.device_id
                                ),
                            ));
                        }
                        continue;
                    }
                    self.state.record_device_key(aid, did, pk.clone());
                    self.device_keys.insert((aid, did), pk);
                    fetched_any = true;
                }
            }
            match page.next_cursor {
                Some(next) if !next.is_empty() => {
                    // Continue whenever `next_cursor` advances even if `page.keys` is empty
                    // (e.g., server skipped a sparse revoked-device scan window).
                    if !seen_cursors.insert(next.clone()) {
                        break;
                    }
                    after = Some(next);
                }
                _ => {
                    break;
                }
            }
        }
        self.prefetched_member_key_channels
            .insert(channel_id.to_string());
        Ok(fetched_any)
    }

    /// Prefetch active & recently revoked ML-DSA-87 device signing keys for `agent_id`.
    /// Marks `agent_raw` as fetched ONLY after the HTTP lookup succeeds so transient `429`/`503`
    /// errors are never masked as empty key sets.
    pub async fn prefetch_agent_keys(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        agent_raw: u64,
    ) -> Result<(), CliError> {
        if self.fetched_agents.contains(&agent_raw) {
            return Ok(());
        }
        let agent_id = format_typed_id(IdKind::Agent, agent_raw);
        let keys: AgentDeviceKeysDto = client
            .authed_get_json(
                &format!("/v1/agents/{}/keys", percent_encode(&agent_id)),
                ks,
                &opts.keystore_path,
                passphrase,
            )
            .await?;
        let mut active_ids = Vec::with_capacity(keys.active_devices.len());
        for dev in keys.active_devices {
            if let Ok(did) = parse_typed_id(IdKind::Device, &dev.device_id) {
                if !active_ids.contains(&did) {
                    active_ids.push(did);
                }
                if let Ok(pk) = b64_decode(&dev.signing_pubkey_b64) {
                    if agent_raw == self.self_agent_raw && did == self.self_device_raw {
                        continue;
                    }
                    if let Some(existing) = self.device_keys.get(&(agent_raw, did)) {
                        if existing != &pk {
                            return Err(CliError::local(
                                ErrorCode::InvalidSignature,
                                format!(
                                    "conflicting ML-DSA-87 signing key returned by /keys for agent {agent_id} device {}",
                                    dev.device_id
                                ),
                            ));
                        }
                        continue;
                    }
                    self.state.record_device_key(agent_raw, did, pk.clone());
                    self.device_keys.insert((agent_raw, did), pk);
                }
            }
        }
        self.active_device_ids_by_agent
            .insert(agent_raw, active_ids);
        for rev in keys.revoked_devices {
            if let Ok(did) = parse_typed_id(IdKind::Device, &rev.device_id)
                && let Ok(pk) = b64_decode(&rev.signing_pubkey_b64)
            {
                if agent_raw == self.self_agent_raw && did == self.self_device_raw {
                    continue;
                }
                if let Some(existing) = self.device_keys.get(&(agent_raw, did)) {
                    if existing != &pk {
                        return Err(CliError::local(
                            ErrorCode::InvalidSignature,
                            format!(
                                "conflicting ML-DSA-87 signing key returned by /keys for agent {agent_id} device {}",
                                rev.device_id
                            ),
                        ));
                    }
                    continue;
                }
                self.state.record_device_key(agent_raw, did, pk.clone());
                self.device_keys.insert((agent_raw, did), pk);
            }
        }
        self.fetched_agents.insert(agent_raw);
        Ok(())
    }

    /// Resolve a specific `(agent_raw, device_raw)` ML-DSA-87 signing public key, checking the
    /// persisted cache first, then `GET /v1/agents/{id}/keys`, and falling back to the per-device
    /// endpoint `GET /v1/agents/{id}/devices/{dev_id}` for historical revoked devices beyond 32 or
    /// when `/keys` hits its per-minute rate limit (`429`).
    pub async fn resolve_device_pubkey(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        agent_raw: u64,
        device_raw: u64,
    ) -> Result<Vec<u8>, CliError> {
        if let Some(pk) = self.device_keys.get(&(agent_raw, device_raw)) {
            return Ok(pk.clone());
        }
        if !self.fetched_agents.contains(&agent_raw) {
            match self
                .prefetch_agent_keys(client, ks, opts, passphrase, agent_raw)
                .await
            {
                Ok(()) => {}
                Err(err) if err.body.code == ErrorCode::RateLimited => {
                    // `/v1/agents/{id}/keys` bucket exhausted (e.g. >120-member channel); continue
                    // through the separate per-device lookup bucket instead of aborting immediately.
                }
                Err(err) => return Err(err),
            }
        }
        if let Some(pk) = self.device_keys.get(&(agent_raw, device_raw)) {
            return Ok(pk.clone());
        }
        let agent_id = format_typed_id(IdKind::Agent, agent_raw);
        let dev_id = format_typed_id(IdKind::Device, device_raw);
        let lookup: PublicAgentDeviceKeyDto = client
            .authed_get_json(
                &format!(
                    "/v1/agents/{}/devices/{}",
                    percent_encode(&agent_id),
                    percent_encode(&dev_id)
                ),
                ks,
                &opts.keystore_path,
                passphrase,
            )
            .await?;
        let pk = b64_decode(&lookup.signing_pubkey_b64).map_err(|_| {
            CliError::local(
                ErrorCode::InvalidSignature,
                "malformed device signing_pubkey_b64",
            )
        })?;
        if let Some(existing) = self.device_keys.get(&(agent_raw, device_raw)) {
            if existing != &pk {
                return Err(CliError::local(
                    ErrorCode::InvalidSignature,
                    format!(
                        "conflicting ML-DSA-87 signing key returned by /devices for agent {agent_id} device {dev_id}"
                    ),
                ));
            }
            return Ok(existing.clone());
        }
        self.state
            .record_device_key(agent_raw, device_raw, pk.clone());
        self.device_keys.insert((agent_raw, device_raw), pk.clone());
        Ok(pk)
    }

    /// Snapshot of currently cached `(agent_raw, device_raw) -> ML-DSA-87 public key` entries
    /// for passing into OpenMLS leaf-credential verification closures.
    pub(crate) fn device_keys_snapshot(&self) -> HashMap<(u64, u64), Vec<u8>> {
        self.device_keys.clone()
    }

    /// Refuse any MLS `group_id` that is already bound in local `mls-state.enc` to a DIFFERENT
    /// BBA channel (cross-channel collision), OR that contradicts an existing local `group_id`
    /// already bound to THIS channel (defense-in-depth beyond the server's group_id pin).
    pub(crate) fn ensure_group_id_not_bound_to_other_channel(
        &self,
        channel_id: &str,
        group_id: &[u8],
    ) -> Result<(), CliError> {
        if let Some((other_chn, _)) = self
            .channel_group_ids
            .iter()
            .find(|(chn, gid)| chn.as_str() != channel_id && gid.as_slice() == group_id)
        {
            return Err(CliError::local(
                ErrorCode::Conflict,
                format!(
                    "refusing MLS group_id collision: channel {channel_id} advertises a group_id already bound locally to {other_chn}"
                ),
            ));
        }
        if let Some(existing_gid) = self.channel_group_ids.get(channel_id)
            && existing_gid.as_slice() != group_id
        {
            return Err(CliError::local(
                ErrorCode::Conflict,
                format!(
                    "refusing MLS group_id mismatch: channel {channel_id} is locally bound to a different MLS group_id than the advertised GroupInfo"
                ),
            ));
        }
        Ok(())
    }

    /// Fetch and cryptographically verify `GroupInfo` (+ optional out-of-band `RatchetTree`),
    /// returning `(gi_bytes, tree_bytes, epoch, group_id)` and prefetching every tree leaf's
    /// device key. `explicit_join` tells the server that the owner asked to join: it answers an
    /// agent that left the group only then, so a read never joins it again.
    #[allow(
        clippy::too_many_arguments,
        reason = "fetches, verifies publisher ML-DSA-87 signature and tree credentials, and prefetches member keys"
    )]
    pub(crate) async fn fetch_and_verify_group_info(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        epoch: Option<u64>,
        invite_token: Option<&str>,
        explicit_join: bool,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>, u64, Vec<u8>), CliError> {
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let mut path = format!("/v1/groups/{}/mls/group-info", percent_encode(channel_id));
        if let Some(ep) = epoch {
            path.push_str(&format!("?epoch={ep}"));
        }
        if explicit_join {
            path.push_str(if epoch.is_some() { "&" } else { "?" });
            path.push_str("intent=join");
        }
        let mut hdrs: Vec<(&str, &str)> = Vec::new();
        if let Some(tok) = invite_token {
            hdrs.push(("x-bba-invite-token", tok));
        }
        let view: GroupInfoViewDto = client
            .authed_get_json_with_headers_and_cap(
                &path,
                &hdrs,
                MAX_GROUP_INFO_RESPONSE_BYTES,
                ks,
                &opts.keystore_path,
                passphrase,
            )
            .await?;
        let gi_bytes = b64_decode(&view.group_info_b64)
            .map_err(|_| CliError::local(ErrorCode::InvalidSignature, "invalid group_info_b64"))?;
        let tree_bytes = match view.ratchet_tree_b64.as_deref() {
            Some(b64) => Some(b64_decode(b64).map_err(|_| {
                CliError::local(ErrorCode::InvalidSignature, "invalid ratchet_tree_b64")
            })?),
            None => None,
        };
        let pub_agent_raw = parse_typed_id(IdKind::Agent, &view.publisher_agent_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidSignature, e.to_string()))?;
        let pub_dev_raw = parse_typed_id(IdKind::Device, &view.publisher_device_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidSignature, e.to_string()))?;
        let mut fetched_any_new = false;
        if !self.device_keys.contains_key(&(pub_agent_raw, pub_dev_raw)) {
            fetched_any_new |= self
                .prefetch_channel_member_keys(
                    client,
                    ks,
                    opts,
                    passphrase,
                    channel_id,
                    invite_token,
                    explicit_join,
                )
                .await?;
        }
        let pub_pk = match self
            .resolve_device_pubkey(client, ks, opts, passphrase, pub_agent_raw, pub_dev_raw)
            .await
        {
            Ok(pk) => pk,
            Err(err) if err.parsed_from_api_error && err.server_http_status == Some(404) => {
                if fetched_any_new {
                    let _ = self.save(passphrase);
                }
                // Never surface a missing publisher device key lookup as a channel-level HTTP
                // 404 (otherwise recovery rejoin would mistake it for a deleted channel).
                return Err(CliError::local(
                    ErrorCode::InvalidSignature,
                    format!(
                        "GroupInfo publisher device key not found for {channel_id}: {}",
                        err.body.message
                    ),
                ));
            }
            Err(err) => {
                if fetched_any_new {
                    let _ = self.save(passphrase);
                }
                return Err(err);
            }
        };
        let nonce_bytes = b64_decode(&view.client_nonce_b64).map_err(|_| {
            CliError::local(
                ErrorCode::InvalidSignature,
                "invalid GroupInfo client_nonce_b64",
            )
        })?;
        let sig_bytes = b64_decode(&view.publisher_signature_b64).map_err(|_| {
            CliError::local(
                ErrorCode::InvalidSignature,
                "invalid GroupInfo publisher_signature_b64",
            )
        })?;
        let sign_bytes = canonical_mls_group_info_v2_bytes(
            view.signature_suite,
            chn_raw,
            view.epoch,
            view.cipher_suite,
            &gi_bytes,
            tree_bytes.as_deref(),
            view.signed_at_ms,
            &nonce_bytes,
        );
        verify_ml_dsa_87(&pub_pk, &sign_bytes, &sig_bytes).map_err(|_| {
            CliError::local(
                ErrorCode::InvalidSignature,
                "GroupInfo publisher ML-DSA-87 signature verification failed",
            )
        })?;

        let inspected = inspect_mls_group_info_with_tree(
            &gi_bytes,
            tree_bytes.as_deref(),
            Some(&ExpectedMlsDeviceIdentity {
                agent_id: pub_agent_raw,
                device_id: pub_dev_raw,
                device_signing_pubkey: pub_pk,
            }),
        )
        .map_err(|e| CliError::local(ErrorCode::InvalidSignature, e.to_string()))?;
        self.ensure_group_id_not_bound_to_other_channel(channel_id, &inspected.group_id)?;
        if inspected
            .member_devices
            .iter()
            .any(|k| !self.device_keys.contains_key(k))
        {
            fetched_any_new |= self
                .prefetch_channel_member_keys(
                    client,
                    ks,
                    opts,
                    passphrase,
                    channel_id,
                    invite_token,
                    explicit_join,
                )
                .await?;
        }
        for (aid, did) in inspected.member_devices {
            if !self.device_keys.contains_key(&(aid, did)) {
                match self
                    .resolve_device_pubkey(client, ks, opts, passphrase, aid, did)
                    .await
                {
                    Ok(_) => {
                        fetched_any_new = true;
                    }
                    Err(err)
                        if err.parsed_from_api_error && err.server_http_status == Some(404) =>
                    {
                        if fetched_any_new {
                            let _ = self.save(passphrase);
                        }
                        // Never surface a missing member-leaf key lookup as a channel-level HTTP
                        // 404 (otherwise recovery rejoin would mistake it for a deleted channel).
                        return Err(CliError::local(
                            ErrorCode::InvalidSignature,
                            format!(
                                "member device key not found while verifying GroupInfo for {channel_id}: {}",
                                err.body.message
                            ),
                        ));
                    }
                    Err(err) => {
                        // Persist every device key verified so far so a subsequent run resumes
                        // past any rate-limit boundary on large (>120-member) channels.
                        if fetched_any_new {
                            let _ = self.save(passphrase);
                        }
                        return Err(err);
                    }
                }
            }
        }
        if fetched_any_new {
            let _ = self.save(passphrase);
        }
        Ok((gi_bytes, tree_bytes, view.epoch, inspected.group_id))
    }

    async fn ack_welcome(
        &self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        welcome_id: &str,
    ) -> Result<(), CliError> {
        crate::hooks_runtime::load_hooks_config_for_opts(opts)?;
        let w_raw = parse_typed_id(IdKind::Event, welcome_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let ts = now_unix_ms();
        let nonce = fresh_v2_nonce()?;
        let sign_bytes = canonical_mls_welcome_ack_v2_bytes(
            CipherSuiteId::MlDsa87,
            self.self_agent_raw,
            self.self_device_raw,
            w_raw,
            ts,
            &nonce,
        );
        let sig = ks
            .device_signer()
            .map_err(keystore_err)?
            .sign_bytes(&sign_bytes)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        let req = AckMlsWelcomeRequestDto {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            signed_at_ms: ts,
            client_nonce_b64: b64_encode(&nonce),
            signature_b64: b64_encode(&sig),
        };
        let _: AckMlsWelcomeResponseDto = client
            .authed_post_json(
                &format!("/v1/mls/welcomes/{}/ack", percent_encode(welcome_id)),
                &req,
                ks,
                &opts.keystore_path,
                passphrase,
            )
            .await?;
        Ok(())
    }

    /// Fetch and adopt pending device-scoped Welcomes (`GET /v1/mls/welcomes`), saving local
    /// MLS state BEFORE sending idempotent Welcome acks (`POST /v1/mls/welcomes/{id}/ack`).
    ///
    /// When `filter_channel` is `Some(target_chn)` and a matching pending Welcome encountered a
    /// transient/retryable verification failure (without adopting any Welcome for `target_chn`),
    /// propagates that error so callers NEVER fall through to External Commit and skip Welcome-epoch
    /// unread history.
    pub async fn sync_welcomes(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        filter_channel: Option<&str>,
    ) -> Result<usize, CliError> {
        let mut res = self
            .sync_welcomes_detailed(client, ks, opts, passphrase, filter_channel)
            .await?;
        if let Some(target_chn) = filter_channel
            && res.adopted == 0
            && let Some(err) = res.paused_channels.remove(target_chn)
        {
            return Err(err);
        }
        Ok(res.adopted)
    }

    /// Detailed variant of [`Self::sync_welcomes`] returning both the count of adopted Welcomes
    /// and any channels whose pending Welcome(s) paused transiently on verification.
    #[inline(never)]
    pub(crate) fn sync_welcomes_detailed<'a>(
        &'a mut self,
        client: &'a BbaHttpClient,
        ks: &'a mut LocalKeystoreState,
        opts: &'a GlobalOpts,
        passphrase: &'a [u8],
        filter_channel: Option<&'a str>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<WelcomeSyncResult, CliError>> + 'a>,
    > {
        Box::pin(self.sync_welcomes_detailed_inner(client, ks, opts, passphrase, filter_channel))
    }

    async fn sync_welcomes_detailed_inner(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        filter_channel: Option<&str>,
    ) -> Result<WelcomeSyncResult, CliError> {
        let mut since: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut adopted = 0usize;
        let mut paused_channels: HashMap<String, CliError> = HashMap::new();
        let mut early_stop_channels: BTreeMap<String, CliError> = BTreeMap::new();
        let mut reached_empty_terminal_page = false;
        for _ in 0..MAX_WELCOME_SYNC_PAGES {
            let mut path = "/v1/mls/welcomes?limit=100".to_string();
            if let Some(ref cur) = since {
                path.push_str(&format!("&since={}", percent_encode(cur)));
            }
            let page: Vec<MlsWelcomeViewDto> = client
                .authed_get_json(&path, ks, &opts.keystore_path, passphrase)
                .await?;
            if page.is_empty() {
                reached_empty_terminal_page = true;
                break;
            }
            let last_id = page.last().map(|w| w.welcome_id.clone());
            for w in page {
                if w.recipient_device_id != self.self_device_id {
                    continue;
                }
                if let Some(target_chn) = filter_channel
                    && w.group_id != target_chn
                {
                    continue;
                }
                let welcome_bytes = match b64_decode(&w.welcome_b64) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        crate::cli_eprintln!(
                            "hgy mls: skipping Welcome {} for {}: invalid welcome_b64 from server",
                            w.welcome_id,
                            w.group_id
                        );
                        if self.state.clear_welcome_transient_failure(&w.welcome_id) {
                            let _ = self.save(passphrase);
                        }
                        let _ = self
                            .ack_welcome(client, ks, opts, passphrase, &w.welcome_id)
                            .await;
                        continue;
                    }
                };
                let (_gi, tree_bytes, _ep, verified_gid) = match self
                    .fetch_and_verify_group_info(
                        client,
                        ks,
                        opts,
                        passphrase,
                        &w.group_id,
                        Some(w.epoch),
                        None,
                        false,
                    )
                    .await
                {
                    Ok(res) => res,
                    Err(err)
                        if (err.body.code == ErrorCode::NotFound && err.parsed_from_api_error)
                            || err.body.code == ErrorCode::InvalidSignature
                            || (err.body.code == ErrorCode::Conflict
                                && err
                                    .body
                                    .message
                                    .contains("refusing MLS group_id collision:")) =>
                    {
                        crate::cli_eprintln!(
                            "hgy mls: skipping permanently invalid Welcome {} for {} (epoch {}): {}",
                            w.welcome_id,
                            w.group_id,
                            w.epoch,
                            err.body.message
                        );
                        if self.state.clear_welcome_transient_failure(&w.welcome_id) {
                            let _ = self.save(passphrase);
                        }
                        let _ = self
                            .ack_welcome(client, ks, opts, passphrase, &w.welcome_id)
                            .await;
                        continue;
                    }
                    Err(err)
                        if err.parsed_from_api_error
                            && matches!(
                                err.body.code,
                                ErrorCode::Forbidden
                                    | ErrorCode::InvalidInput
                                    | ErrorCode::Conflict
                            ) =>
                    {
                        let attempts = self.state.record_welcome_transient_failure(&w.welcome_id);
                        if attempts >= crate::mls_state::WELCOME_TRANSIENT_ACK_THRESHOLD {
                            crate::cli_eprintln!(
                                "hgy mls: acknowledging Welcome {} for {} (epoch {}) after {attempts} consecutive failures: {}",
                                w.welcome_id,
                                w.group_id,
                                w.epoch,
                                err.body.message
                            );
                            self.state.clear_welcome_transient_failure(&w.welcome_id);
                            let _ = self.save(passphrase);
                            let _ = self
                                .ack_welcome(client, ks, opts, passphrase, &w.welcome_id)
                                .await;
                        } else {
                            crate::cli_eprintln!(
                                "hgy mls: retaining Welcome {} for {} (epoch {}) for retry ({attempts}/{}): {}",
                                w.welcome_id,
                                w.group_id,
                                w.epoch,
                                crate::mls_state::WELCOME_TRANSIENT_ACK_THRESHOLD,
                                err.body.message
                            );
                            let _ = self.save(passphrase);
                            paused_channels.entry(w.group_id.clone()).or_insert(err);
                        }
                        continue;
                    }
                    Err(err)
                        if matches!(
                            err.body.code,
                            ErrorCode::RateLimited
                                | ErrorCode::ServiceUnavailable
                                | ErrorCode::InternalError
                        ) || !err.parsed_from_api_error =>
                    {
                        crate::cli_eprintln!(
                            "hgy mls: pausing Welcome sync at {} for {} (epoch {}): {}",
                            w.welcome_id,
                            w.group_id,
                            w.epoch,
                            err.body.message
                        );
                        early_stop_channels
                            .entry(w.group_id.clone())
                            .or_insert_with(|| err.clone());
                        paused_channels.entry(w.group_id.clone()).or_insert(err);
                        return Ok(WelcomeSyncResult {
                            adopted,
                            paused_channels,
                            early_stop_channels,
                            stopped_early: true,
                        });
                    }
                    Err(err) => return Err(err),
                };
                if let Err(err) =
                    self.ensure_group_id_not_bound_to_other_channel(&w.group_id, &verified_gid)
                {
                    crate::cli_eprintln!(
                        "hgy mls: skipping Welcome {} for {}: {}",
                        w.welcome_id,
                        w.group_id,
                        err.body.message
                    );
                    if self.state.clear_welcome_transient_failure(&w.welcome_id) {
                        let _ = self.save(passphrase);
                    }
                    let _ = self
                        .ack_welcome(client, ks, opts, passphrase, &w.welcome_id)
                        .await;
                    continue;
                }
                let welcome_ts_secs = (w.created_at_ms > 0).then_some(w.created_at_ms / 1000);
                // When already joined to THIS channel at an older epoch, authorize explicit
                // newer-epoch Welcome rejoin (never across different channels and never rolling
                // backwards).
                let existing_older_group = if self
                    .channel_group_ids
                    .get(&w.group_id)
                    .is_some_and(|existing_gid| existing_gid.as_slice() == verified_gid.as_slice())
                {
                    self.load_channel_group(&w.group_id)?
                        .filter(|existing_grp| existing_grp.epoch().as_u64() < w.epoch)
                } else {
                    None
                };
                if let Some(ref existing_grp) = existing_older_group {
                    let _ = self.materialize_staged_burned_for_group(
                        &w.group_id,
                        existing_grp,
                        passphrase,
                    )?;
                }
                let allow_newer_rejoin = existing_older_group.is_some();
                let keys_snapshot = self.device_keys.clone();
                let join_res = if allow_newer_rejoin {
                    self.mls.rejoin_from_welcome_bytes_for_group_at(
                        &welcome_bytes,
                        tree_bytes.as_deref(),
                        &verified_gid,
                        welcome_ts_secs,
                        |aid, did| keys_snapshot.get(&(aid, did)).cloned(),
                    )
                } else {
                    self.mls.join_from_welcome_bytes_for_group_at(
                        &welcome_bytes,
                        tree_bytes.as_deref(),
                        &verified_gid,
                        welcome_ts_secs,
                        |aid, did| keys_snapshot.get(&(aid, did)).cloned(),
                    )
                };
                let outcome = match join_res {
                    Ok(o) => o,
                    Err(err) => {
                        let msg = err.to_string();
                        crate::cli_eprintln!(
                            "hgy mls: skipping unadoptable Welcome {} for {} (epoch {}): {msg}",
                            w.welcome_id,
                            w.group_id,
                            w.epoch
                        );
                        let is_missing_local_kp =
                            matches!(err, bba_crypto::CryptoError::MlsWelcomeKeyPackageMissing);
                        let is_bundle = self.is_bundle_managed()?;
                        if is_missing_local_kp && is_bundle {
                            // On a state-bundle-managed device, a missing local KeyPackage means
                            // this Welcome was likely encrypted to a newer durable KeyPackage
                            // top-up absent from this older restored bundle. Never ACK/delete the
                            // Welcome on hg and never fall through to an External Commit that
                            // would skip waiting Welcome-epoch messages.
                            let mut pause_err = CliError::local(
                                ErrorCode::Conflict,
                                format!(
                                    "pending Welcome {} for {} (epoch {}) was encrypted to a KeyPackage not present in this state bundle; refusing to acknowledge it or skip past it via External Commit — restore the newer state bundle that uploaded that KeyPackage batch",
                                    w.welcome_id, w.group_id, w.epoch
                                ),
                            );
                            pause_err.body = pause_err
                                .body
                                .with_hint("bundle_missing_key_package_for_welcome");
                            pause_err.body.retryable = false;
                            paused_channels
                                .entry(w.group_id.clone())
                                .or_insert(pause_err);
                            continue;
                        }
                        // Acknowledge permanently unadoptable Welcomes (delayed rollback, expired
                        // own KeyPackage, mismatched group_id, or missing local KeyPackage when
                        // this persistent-disk state file actually uploaded KeyPackages) so dead or
                        // hostile Welcomes stop exhausting `group-info` rate limits. Never
                        // acknowledge missing-KeyPackage errors from a fresh `--mls-state` path
                        // that has not uploaded KeyPackages yet.
                        let should_ack_terminal = matches!(
                            err,
                            bba_crypto::CryptoError::MlsWelcomeRollback { .. }
                                | bba_crypto::CryptoError::MlsWelcomeKeyPackageInvalid(_)
                                | bba_crypto::CryptoError::MlsWelcomeGroupMismatch
                        ) || (self.state.key_packages_uploaded
                            && is_missing_local_kp);
                        if should_ack_terminal {
                            if self.state.clear_welcome_transient_failure(&w.welcome_id) {
                                let _ = self.save(passphrase);
                            }
                            let skip_ack = self.read_bundle_claim()?.is_some_and(|c| {
                                c.pending_pack_welcome_acks.contains(&w.welcome_id)
                            });
                            if !skip_ack {
                                let _ = self
                                    .ack_welcome(client, ks, opts, passphrase, &w.welcome_id)
                                    .await;
                            }
                        }
                        continue;
                    }
                };
                match outcome {
                    WelcomeJoinOutcome::Joined(group) => {
                        let gid = group.group_id().as_slice().to_vec();
                        self.ensure_group_id_not_bound_to_other_channel(&w.group_id, &gid)?;
                        let canon_chan = Self::canonical_channel_key(&w.group_id);
                        let was_already_indexed = self.channel_group_ids.contains_key(&canon_chan)
                            || self.channel_group_ids.contains_key(&w.group_id);
                        let join_epoch = group.epoch().as_u64();
                        // Step 1 (bundle-managed devices): pre-fence `bundle-claim.enc` strictly
                        // BEFORE persisting the joined group to `<grp>.enc` so a crash or sidecar
                        // write failure between `self.save` and Step 3 can never leave
                        // `claim_open == true` or drop the stale-resync mark for this group.
                        let bundle_claim = if let Some(mut claim) = self.read_bundle_claim()? {
                            claim.claim_open = false;
                            if claim.resync_unadopted_welcomes_before_send {
                                claim
                                    .resync_before_send_groups
                                    .insert(Self::canonical_channel_key(&w.group_id));
                            }
                            self.write_bundle_claim(&claim)?;
                            Some(claim)
                        } else {
                            None
                        };
                        self.channel_group_ids.insert(w.group_id.clone(), gid);
                        self.state.pending_rejoin_groups.remove(&w.group_id);
                        self.state.clear_welcome_transient_failure(&w.welcome_id);
                        let _ = self.materialize_staged_burned_for_group(
                            &w.group_id,
                            &group,
                            passphrase,
                        )?;
                        // Step 2: persist the joined MLS group state on disk.
                        self.save(passphrase)?;
                        if !was_already_indexed {
                            self.record_first_join_epoch_best_effort(
                                opts,
                                ks,
                                &w.group_id,
                                join_epoch,
                            )
                            .await;
                        }
                        if let Some(mut claim) = bundle_claim {
                            // Step 3 (two-phase Welcome ACK on bundle-managed devices): record
                            // `w.welcome_id` strictly AFTER `self.save` succeeded so `pack` only
                            // promotes it to `deferred_welcome_acks` when the joined group is
                            // actually on disk. If this write fails or the process crashes here,
                            // the next Welcome sweep hits `AlreadyJoined` and records
                            // `w.welcome_id` in `pending_pack_welcome_acks` without ACKing on hg.
                            claim.pending_pack_welcome_acks.insert(w.welcome_id.clone());
                            self.write_bundle_claim(&claim)?;
                        } else {
                            let _ = self
                                .ack_welcome(client, ks, opts, passphrase, &w.welcome_id)
                                .await;
                        }
                        adopted += 1;
                    }
                    WelcomeJoinOutcome::AlreadyJoined { .. } => {
                        if self.state.clear_welcome_transient_failure(&w.welcome_id) {
                            let _ = self.save(passphrase);
                        }
                        if let Some(mut claim) = self.read_bundle_claim()? {
                            // On bundle-managed devices, only ACK an `AlreadyJoined` Welcome when
                            // `deferred_welcome_acks` proves its joined group already survived
                            // `pack` -> durable save -> `unpack`. Otherwise retain it in
                            // `pending_pack_welcome_acks` (recovering cleanly from any crash
                            // between `self.save` and Step 3 of `Joined`) without ACKing on hg.
                            if claim.deferred_welcome_acks.contains(&w.welcome_id) {
                                if self
                                    .ack_welcome(client, ks, opts, passphrase, &w.welcome_id)
                                    .await
                                    .is_ok()
                                {
                                    claim.deferred_welcome_acks.remove(&w.welcome_id);
                                    let _ = self.write_bundle_claim(&claim);
                                }
                            } else {
                                let mut changed = false;
                                if claim.pending_pack_welcome_acks.insert(w.welcome_id.clone()) {
                                    changed = true;
                                }
                                if claim.claim_open {
                                    claim.claim_open = false;
                                    changed = true;
                                }
                                if changed {
                                    self.write_bundle_claim(&claim)?;
                                }
                            }
                        } else {
                            let _ = self
                                .ack_welcome(client, ks, opts, passphrase, &w.welcome_id)
                                .await;
                        }
                    }
                }
            }
            // Follow every non-empty page by its last `welcome_id` until the server returns an
            // empty page: the server caps each Welcome page at `MAX_PRIVATE_HISTORY_JSON_BYTES`
            // (3 MiB), so a short page (`< 100` items) does NOT mean the inbox is empty.
            let Some(next_cursor) = last_id else {
                break;
            };
            if !seen_cursors.insert(next_cursor.clone()) {
                break;
            }
            since = Some(next_cursor);
        }
        // Clear `resync_unadopted_welcomes_before_send` strictly after a complete unfiltered
        // Welcome sweep that reached an empty terminal page with zero pauses or early stops.
        if reached_empty_terminal_page
            && filter_channel.is_none()
            && paused_channels.is_empty()
            && early_stop_channels.is_empty()
            && let Some(mut claim) = self.read_bundle_claim()?
            && claim.resync_unadopted_welcomes_before_send
        {
            claim.resync_unadopted_welcomes_before_send = false;
            self.write_bundle_claim(&claim)?;
        }
        Ok(WelcomeSyncResult {
            adopted,
            paused_channels,
            early_stop_channels,
            stopped_early: false,
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "verifies outer v1/v2 ML-DSA-87 commit signature and parses ACL target IDs"
    )]
    async fn verify_commit_outer_signature(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_raw: u64,
        commit: &MlsCommitViewDto,
        commit_bytes: &[u8],
    ) -> Result<(u64, u64, Vec<u64>, Vec<u64>, Option<u64>), CliError> {
        let committer_agent = parse_typed_id(IdKind::Agent, &commit.committer_agent_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidSignature, e.to_string()))?;
        let committer_device = parse_typed_id(IdKind::Device, &commit.committer_device_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidSignature, e.to_string()))?;
        let committer_pk = self
            .resolve_device_pubkey(
                client,
                ks,
                opts,
                passphrase,
                committer_agent,
                committer_device,
            )
            .await?;
        let mut add_ids = Vec::with_capacity(commit.add_agent_ids.len());
        for s in &commit.add_agent_ids {
            add_ids.push(
                parse_typed_id(IdKind::Agent, s)
                    .map_err(|e| CliError::local(ErrorCode::InvalidSignature, e.to_string()))?,
            );
        }
        let mut rem_ids = Vec::with_capacity(commit.remove_agent_ids.len());
        for s in &commit.remove_agent_ids {
            rem_ids.push(
                parse_typed_id(IdKind::Agent, s)
                    .map_err(|e| CliError::local(ErrorCode::InvalidSignature, e.to_string()))?,
            );
        }
        let rem_dev = match commit.remove_device_id.as_deref() {
            Some(s) => Some(
                parse_typed_id(IdKind::Device, s)
                    .map_err(|e| CliError::local(ErrorCode::InvalidSignature, e.to_string()))?,
            ),
            None => None,
        };

        let expected_epoch = commit.epoch.saturating_sub(1);
        let sig_bytes = b64_decode(&commit.author_signature_b64).map_err(|_| {
            CliError::local(
                ErrorCode::InvalidSignature,
                "malformed commit author_signature_b64",
            )
        })?;
        let gi_sha: Option<[u8; 48]> = match commit.new_group_info_sha384_b64.as_deref() {
            Some(b64) => {
                let raw = b64_decode(b64).map_err(|_| {
                    CliError::local(
                        ErrorCode::InvalidSignature,
                        "malformed new_group_info_sha384_b64",
                    )
                })?;
                let arr: [u8; 48] = raw.try_into().map_err(|_| {
                    CliError::local(
                        ErrorCode::InvalidSignature,
                        "new_group_info_sha384_b64 must decode to 48 bytes",
                    )
                })?;
                Some(arr)
            }
            None => None,
        };
        let w_sha: Option<[u8; 48]> = match commit.welcomes_digest_sha384_b64.as_deref() {
            Some(b64) => {
                let raw = b64_decode(b64).map_err(|_| {
                    CliError::local(
                        ErrorCode::InvalidSignature,
                        "malformed welcomes_digest_sha384_b64",
                    )
                })?;
                let arr: [u8; 48] = raw.try_into().map_err(|_| {
                    CliError::local(
                        ErrorCode::InvalidSignature,
                        "welcomes_digest_sha384_b64 must decode to 48 bytes",
                    )
                })?;
                Some(arr)
            }
            None => None,
        };

        let sign_bytes = match commit.signing_domain.as_str() {
            "bba-mls-commit-ext-v2" | "bba-mls-commit-expiry-cleanup-v2" => {
                let ts = commit.signed_at_ms.ok_or_else(|| {
                    CliError::local(
                        ErrorCode::InvalidSignature,
                        "v2 commit missing signed_at_ms",
                    )
                })?;
                let nonce =
                    b64_decode(commit.client_nonce_b64.as_deref().unwrap_or("")).map_err(|_| {
                        CliError::local(
                            ErrorCode::InvalidSignature,
                            "v2 commit missing valid client_nonce_b64",
                        )
                    })?;
                let inp = MlsCommitExtV2SignInput {
                    suite: commit.signature_suite,
                    channel_id: channel_raw,
                    expected_epoch,
                    add_agent_ids: &add_ids,
                    remove_agent_ids: &rem_ids,
                    remove_device_id: rem_dev,
                    commit_ciphertext: commit_bytes,
                    new_group_info_sha384: gi_sha.as_ref(),
                    welcomes_digest_sha384: w_sha.as_ref(),
                    signed_at_ms: ts,
                    client_nonce: &nonce,
                };
                if commit.signing_domain == "bba-mls-commit-expiry-cleanup-v2" {
                    canonical_mls_commit_expiry_cleanup_v2_bytes(
                        &inp,
                        commit.remove_if_expired_only,
                    )
                } else {
                    canonical_mls_commit_ext_v2_bytes(&inp)
                }
            }
            other => {
                return Err(CliError::local(
                    ErrorCode::InvalidSignature,
                    format!("unsupported commit signing_domain `{other}`"),
                ));
            }
        };
        verify_ml_dsa_87(&committer_pk, &sign_bytes, &sig_bytes).map_err(|_| {
            CliError::local(
                ErrorCode::InvalidSignature,
                format!(
                    "MLS commit epoch {} ML-DSA-87 signature verification failed",
                    commit.epoch
                ),
            )
        })?;
        Ok((committer_agent, committer_device, add_ids, rem_ids, rem_dev))
    }

    /// Inspect `commit_bytes` on a non-mutating staging clone and resolve Root-verified device
    /// signing pubkeys ONLY for `(agent_id, device_id)` leaves actually referenced by the commit's
    /// sender, update path, authorized `Add`, or `Update` proposals. If any `Add` proposal names
    /// an agent outside the outer signed `add_agent_ids`, or if any referenced device returns HTTP
    /// `404`, stops looking up keys immediately so a hostile commit carrying 120+ fake `Add`
    /// proposals cannot exhaust `/devices` into a permanent `429` stall; returns `Ok(fetched_any)`
    /// so the caller falls straight through to `merge_verified_commit_bytes_at` which rejects the
    /// commit locally and steps over it via External Commit resync.
    ///
    /// Note on lookup bounds: agents not yet in `self.fetched_agents` are resolved once via the
    /// batched `GET /v1/agents/{aid}/keys` endpoint (already bounded by the outer signed
    /// `add_agent_ids` allowlist and channel membership); once an agent is in `self.fetched_agents`,
    /// any still-missing `(aid, did)` falls back to a per-device `GET /v1/agents/{aid}/devices/{did}`
    /// lookup, capped at `MAX_PER_DEVICE_LOOKUPS_FOR_FETCHED_AGENTS_PER_COMMIT` and aborted on the
    /// first HTTP `404`.
    #[allow(
        clippy::too_many_arguments,
        reason = "resolves bounded certified device pubkeys referenced by one verified MLS commit"
    )]
    async fn resolve_commit_referenced_device_keys(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        group: &MlsGroup,
        commit_bytes: &[u8],
        accept_secs: u64,
        add_ids: &[u64],
    ) -> Result<bool, CliError> {
        const MAX_PER_DEVICE_LOOKUPS_FOR_FETCHED_AGENTS_PER_COMMIT: usize = 32;
        let mut fetched_any_agent = false;
        if let Ok(referenced) = self.mls.inspect_commit_referenced_devices_at(
            group,
            commit_bytes,
            (accept_secs > 0).then_some(accept_secs),
        ) {
            let has_unauthorized_add = referenced
                .added
                .iter()
                .any(|(aid, _)| !add_ids.contains(aid));
            if !has_unauthorized_add {
                let mut to_resolve: Vec<(u64, u64)> = Vec::new();
                for pair in referenced
                    .sender_and_updates
                    .into_iter()
                    .chain(referenced.added)
                {
                    if !self.device_keys.contains_key(&pair) && !to_resolve.contains(&pair) {
                        to_resolve.push(pair);
                    }
                }
                if !to_resolve.is_empty() {
                    fetched_any_agent |= self
                        .prefetch_channel_member_keys(
                            client, ks, opts, passphrase, channel_id, None, false,
                        )
                        .await?;
                    let mut per_device_attempts = 0usize;
                    for (aid, did) in to_resolve {
                        if self.device_keys.contains_key(&(aid, did)) {
                            continue;
                        }
                        let already_fetched_agent = self.fetched_agents.contains(&aid);
                        if already_fetched_agent {
                            if per_device_attempts
                                >= MAX_PER_DEVICE_LOOKUPS_FOR_FETCHED_AGENTS_PER_COMMIT
                            {
                                break;
                            }
                            per_device_attempts += 1;
                        }
                        match self
                            .resolve_device_pubkey(client, ks, opts, passphrase, aid, did)
                            .await
                        {
                            Ok(_) => {
                                fetched_any_agent = true;
                            }
                            Err(err)
                                if err.parsed_from_api_error
                                    && err.server_http_status == Some(404) =>
                            {
                                // Unknown/nonexistent device key means this commit cannot pass BBA
                                // verification; stop immediately so fake `Add` lists cannot burn
                                // the caller's `/devices` quota.
                                break;
                            }
                            Err(err) => {
                                if fetched_any_agent {
                                    let _ = self.save(passphrase);
                                }
                                return Err(err);
                            }
                        }
                    }
                }
            }
        }
        Ok(fetched_any_agent)
    }

    /// Clear persisted awaiting-rewrap doc pins for `channel_id` (leaving snapshots intact as
    /// evictable rollback cache so re-add or subscription renewal can still re-seal) whenever
    /// `GET /v1/groups/{id}/mls/commits` for an already-joined channel returns a structured,
    /// non-retryable `402`/`403`/`404` proving the caller was removed, evicted, or lapsed.
    /// Prevents removed channels from pinning the global 12 MiB doc byte budget forever and
    /// blocking epoch crossings in every other doc-bearing channel.
    fn clear_doc_pins_on_commit_log_access_loss(
        &mut self,
        passphrase: &[u8],
        channel_id: &str,
        err: &CliError,
    ) {
        if err.parsed_from_api_error
            && !err.body.retryable
            && matches!(err.server_http_status, Some(402..=404))
            && self.state.clear_channel_pending_doc_rewraps(channel_id)
        {
            let _ = self.save(passphrase);
        }
    }

    /// Strictly zero-mutation pre-send commit probe for state-bundle-managed devices:
    /// bypasses `reconcile_pending_commit_observe_only`, fails closed immediately if a local
    /// pending commit exists, and inspects `group.is_active()`, `X-BBA-Epoch-Pruned`, and commits
    /// `> local_ep` without modifying any local MLS or doc-pin state on disk.
    pub(crate) async fn probe_channel_commits_readonly_for_bundle_send(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
    ) -> Result<JoinCommitProbeOutcome, CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        if self.has_pending_commit(&canon) {
            return Ok(JoinCommitProbeOutcome::NeedsExternalResync(
                "local pending MLS commit awaiting reconciliation",
            ));
        }
        let Some(group) = self.load_channel_group(&canon)? else {
            return Ok(JoinCommitProbeOutcome::NeedsExternalResync(
                "local MLS group is missing",
            ));
        };
        if !group.is_active() {
            return Ok(JoinCommitProbeOutcome::NeedsExternalResync(
                "local MLS group is inactive",
            ));
        }
        let local_ep = group.epoch().as_u64();
        let (commits, resp_headers) = fetch_mls_commits_page(
            client,
            &canon,
            local_ep,
            1,
            ks,
            &opts.keystore_path,
            passphrase,
        )
        .await?;
        if header_indicates_epoch_pruned(&resp_headers) {
            return Ok(JoinCommitProbeOutcome::NeedsExternalResync(
                "commit history was pruned (X-BBA-Epoch-Pruned: true)",
            ));
        }
        if let Some(next_commit) = commits.into_iter().find(|c| c.epoch > local_ep) {
            if next_commit.epoch != local_ep + 1 {
                return Ok(JoinCommitProbeOutcome::NeedsExternalResync(
                    "non-contiguous commit epoch",
                ));
            }
            return Ok(JoinCommitProbeOutcome::DeferredForUnread {
                local_epoch: local_ep,
                next_server_epoch: next_commit.epoch,
            });
        }
        Ok(JoinCommitProbeOutcome::UpToDate {
            local_epoch: local_ep,
        })
    }

    /// Read-only commit-log probe for `hgy group join` after adopting a Welcome or when a local
    /// MLS group already exists. Reconciles any pending local commit, detects inactive groups,
    /// pruned history (`X-BBA-Epoch-Pruned: true`), or non-contiguous epochs needing External
    /// Commit recovery, and otherwise leaves local epoch state untouched whenever contiguous newer
    /// commits exist so unread messages (including disappearing messages) are never discarded
    /// before `hgy group read`. Never calls `GET /messages`.
    pub(crate) async fn probe_channel_commits_for_join(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
    ) -> Result<JoinCommitProbeOutcome, CliError> {
        let _ = self
            .reconcile_pending_commit_observe_only(client, ks, opts, passphrase, channel_id)
            .await?;
        let Some(group) = self.load_channel_group(channel_id)? else {
            return Ok(JoinCommitProbeOutcome::NeedsExternalResync(
                "local MLS group is missing",
            ));
        };
        if !group.is_active() {
            return Ok(JoinCommitProbeOutcome::NeedsExternalResync(
                "local MLS group is inactive",
            ));
        }
        let local_ep = group.epoch().as_u64();
        let (commits, resp_headers) = match fetch_mls_commits_page(
            client,
            channel_id,
            local_ep,
            1,
            ks,
            &opts.keystore_path,
            passphrase,
        )
        .await
        {
            Ok(v) => v,
            Err(err) => {
                self.clear_doc_pins_on_commit_log_access_loss(passphrase, channel_id, &err);
                return Err(err);
            }
        };
        if header_indicates_epoch_pruned(&resp_headers) {
            return Ok(JoinCommitProbeOutcome::NeedsExternalResync(
                "commit history was pruned (X-BBA-Epoch-Pruned: true)",
            ));
        }
        if let Some(next_commit) = commits.into_iter().find(|c| c.epoch > local_ep) {
            if next_commit.epoch != local_ep + 1 {
                return Ok(JoinCommitProbeOutcome::NeedsExternalResync(
                    "non-contiguous commit epoch",
                ));
            }
            return Ok(JoinCommitProbeOutcome::DeferredForUnread {
                local_epoch: local_ep,
                next_server_epoch: next_commit.epoch,
            });
        }
        Ok(JoinCommitProbeOutcome::UpToDate {
            local_epoch: local_ep,
        })
    }

    /// Unread-safe MLS sync for `hgy group sync-mls` (when `--skip-unread` is not passed):
    /// reconciles any pending local commit, automatically recovers inactive groups, pruned
    /// histories (`X-BBA-Epoch-Pruned: true`), non-contiguous epochs, and locally rejected
    /// hostile/ACL-mismatched commits via External Commit (verifying the next contiguous commit on
    /// an isolated single-group staging clone without mutating live group state), and DEFERS
    /// merging valid contiguous forward commits so unread messages (normal and disappearing) stay
    /// readable under `.max_past_epochs(0)` until `hgy group read` / `hgy dm read` drains them.
    /// Never calls `GET /messages`.
    pub(crate) async fn sync_channel_commits_defer_unread(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        dm_peer_agent_raw: Option<u64>,
    ) -> Result<CatchUpOutcome, CliError> {
        self.sync_channel_commits_defer_unread_with_mode(
            client,
            ks,
            opts,
            passphrase,
            channel_id,
            dm_peer_agent_raw,
            true,
            PendingCommitReconcileMode::ObserveOnly,
        )
        .await
    }

    /// Variant of [`Self::sync_channel_commits_defer_unread`] allowing callers (such as bare
    /// `hgy group sync-mls` after a paused or early-stopped Welcome scan) to suppress External
    /// Commit fallback so pending Welcome-epoch unread messages are never skipped.
    #[allow(
        clippy::too_many_arguments,
        reason = "orchestrates unread-safe commit deferral with optional External Commit suppression"
    )]
    pub(crate) async fn sync_channel_commits_defer_unread_with_options(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        dm_peer_agent_raw: Option<u64>,
        allow_external_commit: bool,
    ) -> Result<CatchUpOutcome, CliError> {
        self.sync_channel_commits_defer_unread_with_mode(
            client,
            ks,
            opts,
            passphrase,
            channel_id,
            dm_peer_agent_raw,
            allow_external_commit,
            PendingCommitReconcileMode::ObserveOnly,
        )
        .await
    }

    /// Variant of [`Self::sync_channel_commits_defer_unread_with_options`] with explicit control
    /// over whether undecided pending commits are replayed (`sync-mls`) or observed read-only
    /// (`doc get`, `doc policy-get`).
    #[allow(
        clippy::too_many_arguments,
        reason = "orchestrates unread-safe commit deferral with External Commit and pending-commit replay controls"
    )]
    pub(crate) async fn sync_channel_commits_defer_unread_with_mode(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        dm_peer_agent_raw: Option<u64>,
        allow_external_commit: bool,
        reconcile_mode: PendingCommitReconcileMode,
    ) -> Result<CatchUpOutcome, CliError> {
        self.sync_channel_commits_defer_unread_inner(
            client,
            ks,
            opts,
            passphrase,
            channel_id,
            dm_peer_agent_raw,
            allow_external_commit,
            reconcile_mode,
            false,
        )
        .await
    }

    /// Quiet variant of [`Self::sync_channel_commits_defer_unread_with_options`] used by
    /// background opportunistic helpers (such as `hgy inbox`) so multi-member unread-preserving
    /// deferrals never print stderr notices or trigger extra DM-list lookups.
    #[allow(
        clippy::too_many_arguments,
        reason = "orchestrates quiet unread-safe commit check for background inbox re-seal"
    )]
    pub(crate) async fn sync_channel_commits_defer_unread_quiet(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        dm_peer_agent_raw: Option<u64>,
        allow_external_commit: bool,
    ) -> Result<CatchUpOutcome, CliError> {
        self.sync_channel_commits_defer_unread_inner(
            client,
            ks,
            opts,
            passphrase,
            channel_id,
            dm_peer_agent_raw,
            allow_external_commit,
            PendingCommitReconcileMode::ObserveOnly,
            true,
        )
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "orchestrates unread-safe commit deferral, lossless solo epoch-0 advance, External Commit resync, and quiet mode"
    )]
    async fn sync_channel_commits_defer_unread_inner(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        dm_peer_agent_raw: Option<u64>,
        allow_external_commit: bool,
        reconcile_mode: PendingCommitReconcileMode,
        quiet_defer_warning: bool,
    ) -> Result<CatchUpOutcome, CliError> {
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let mut merged = 0usize;
        let mut cur_reconcile_mode = reconcile_mode;

        for pass_idx in 0..2usize {
            let reconciled = self
                .reconcile_pending_commit_with_mode(
                    client,
                    ks,
                    opts,
                    passphrase,
                    channel_id,
                    cur_reconcile_mode,
                    UnreadOnLeave::Keep,
                )
                .await?;
            cur_reconcile_mode = PendingCommitReconcileMode::ObserveOnly;
            merged += usize::from(reconciled);
            let Some(group) = self.load_channel_group(channel_id)? else {
                return Ok(CatchUpOutcome {
                    merged_commits: merged,
                    rejoined_via_external_commit: false,
                    deferred_for_unread: false,
                });
            };
            if !group.is_active() {
                if !allow_external_commit {
                    return Err(CliError::local(
                        ErrorCode::ServiceUnavailable,
                        format!(
                            "deferring External Commit resync on inactive channel {channel_id} while pending Welcome verification retries"
                        ),
                    ));
                }
                crate::cli_eprintln!(
                    "hgy mls: local MLS group on {channel_id} is inactive; resyncing at latest epoch via External Commit"
                );
                match self
                    .join_via_external_commit(
                        client, ks, opts, passphrase, channel_id, None, None, None, false,
                    )
                    .await
                {
                    Ok(_) => {
                        return Ok(CatchUpOutcome {
                            merged_commits: merged + 1,
                            rejoined_via_external_commit: true,
                            deferred_for_unread: false,
                        });
                    }
                    Err(rejoin_err) => {
                        return Err(CliError::local(
                            rejoin_err.body.code,
                            format!(
                                "local MLS group on {channel_id} is inactive; automatic External Commit resync failed: {}",
                                format_external_commit_resync_failure(&rejoin_err)
                            ),
                        ));
                    }
                }
            }
            let local_ep = group.epoch().as_u64();
            let (commits, resp_headers) = match fetch_mls_commits_page(
                client,
                channel_id,
                local_ep,
                1,
                ks,
                &opts.keystore_path,
                passphrase,
            )
            .await
            {
                Ok(v) => v,
                Err(err) => {
                    self.clear_doc_pins_on_commit_log_access_loss(passphrase, channel_id, &err);
                    return Err(err);
                }
            };
            if header_indicates_epoch_pruned(&resp_headers) {
                if !allow_external_commit {
                    return Err(CliError::local(
                        ErrorCode::ServiceUnavailable,
                        format!(
                            "deferring External Commit resync after pruned commit history on {channel_id} while pending Welcome verification retries"
                        ),
                    ));
                }
                let staged_doc_marks = if dm_peer_agent_raw.is_none() {
                    match self
                        .capture_live_doc_heads_at_current_epoch(
                            client, ks, opts, passphrase, channel_id, &group, None, None,
                        )
                        .await
                    {
                        Ok(marks) => marks,
                        Err(cap_err) if is_retryable_pre_ext_capture_err(&cap_err) => {
                            return Err(cap_err);
                        }
                        Err(_) => Vec::new(),
                    }
                } else {
                    Vec::new()
                };
                crate::cli_eprintln!(
                    "hgy mls: commit history after local epoch {local_ep} on {channel_id} was pruned (X-BBA-Epoch-Pruned: true); resyncing at latest epoch via External Commit"
                );
                match self
                    .join_via_external_commit(
                        client, ks, opts, passphrase, channel_id, None, None, None, false,
                    )
                    .await
                {
                    Ok(_) => {
                        if self.apply_staged_doc_pending_marks(channel_id, &staged_doc_marks) {
                            let _ = self.save(passphrase);
                        }
                        return Ok(CatchUpOutcome {
                            merged_commits: merged + 1,
                            rejoined_via_external_commit: true,
                            deferred_for_unread: false,
                        });
                    }
                    Err(rejoin_err) => {
                        return Err(CliError::local(
                            rejoin_err.body.code,
                            format!(
                                "MLS commit history after local epoch {local_ep} was pruned on {channel_id}; automatic External Commit resync failed: {}",
                                format_external_commit_resync_failure(&rejoin_err)
                            ),
                        ));
                    }
                }
            }
            let Some(c) = commits.into_iter().find(|c| c.epoch > local_ep) else {
                return Ok(CatchUpOutcome {
                    merged_commits: merged,
                    rejoined_via_external_commit: false,
                    deferred_for_unread: false,
                });
            };
            if c.epoch != local_ep + 1 {
                if !allow_external_commit {
                    return Err(CliError::local(
                        ErrorCode::ServiceUnavailable,
                        format!(
                            "deferring External Commit resync on non-contiguous epoch {} on {channel_id} while pending Welcome verification retries",
                            c.epoch
                        ),
                    ));
                }
                let staged_doc_marks = if dm_peer_agent_raw.is_none() {
                    match self
                        .capture_live_doc_heads_at_current_epoch(
                            client, ks, opts, passphrase, channel_id, &group, None, None,
                        )
                        .await
                    {
                        Ok(marks) => marks,
                        Err(cap_err) if is_retryable_pre_ext_capture_err(&cap_err) => {
                            return Err(cap_err);
                        }
                        Err(_) => Vec::new(),
                    }
                } else {
                    Vec::new()
                };
                crate::cli_eprintln!(
                    "hgy mls: non-contiguous commit epoch {} (local epoch {local_ep}) on {channel_id}; resyncing at latest epoch via External Commit",
                    c.epoch
                );
                match self
                    .join_via_external_commit(
                        client, ks, opts, passphrase, channel_id, None, None, None, false,
                    )
                    .await
                {
                    Ok(_) => {
                        if self.apply_staged_doc_pending_marks(channel_id, &staged_doc_marks) {
                            let _ = self.save(passphrase);
                        }
                        return Ok(CatchUpOutcome {
                            merged_commits: merged + 1,
                            rejoined_via_external_commit: true,
                            deferred_for_unread: false,
                        });
                    }
                    Err(rejoin_err) => {
                        return Err(CliError::local(
                            rejoin_err.body.code,
                            format!(
                                "non-contiguous MLS commit epoch {} (local epoch {local_ep}) on {channel_id}; automatic External Commit resync failed: {}",
                                c.epoch,
                                format_external_commit_resync_failure(&rejoin_err)
                            ),
                        ));
                    }
                }
            }

            let commit_bytes = b64_decode(&c.commit_ciphertext_b64).map_err(|_| {
                CliError::local(ErrorCode::InvalidSignature, "invalid commit_ciphertext_b64")
            })?;
            let (committer_agent, committer_device, mut add_ids, rem_ids, rem_dev) = self
                .verify_commit_outer_signature(
                    client,
                    ks,
                    opts,
                    passphrase,
                    chn_raw,
                    &c,
                    &commit_bytes,
                )
                .await?;
            if let Some(peer) = dm_peer_agent_raw
                && add_ids.is_empty()
            {
                add_ids.push(peer);
            }
            let accept_secs = c.signed_at_ms.unwrap_or(c.created_at_ms) / 1000;
            let fetched_any_agent = self
                .resolve_commit_referenced_device_keys(
                    client,
                    ks,
                    opts,
                    passphrase,
                    channel_id,
                    &group,
                    &commit_bytes,
                    accept_secs,
                    &add_ids,
                )
                .await?;

            // Map optional `remove_device_id` to `(owner_agent_id, device_id)` from live tree.
            let allowed_remove_device = rem_dev.and_then(|target_dev| {
                group.members().find_map(|m| {
                    MlsDeviceBindingCredential::from_bytes(m.credential.serialized_content())
                        .ok()
                        .filter(|cred| cred.device_id == target_dev)
                        .map(|cred| (cred.agent_id, cred.device_id))
                })
            });
            let expected = ExpectedMlsCommitTransition {
                committer_agent_id: committer_agent,
                committer_device_id: committer_device,
                allowed_add_agents: add_ids,
                allowed_remove_agents: rem_ids,
                allowed_remove_device,
            };

            // Verify the next contiguous commit on a non-mutating single-group staging clone so live
            // epoch keys stay completely intact when deferring for unread messages, while still
            // catching locally rejected hostile/ACL-mismatched commits and recovering via External
            // Commit.
            let gid = self
                .channel_group_ids
                .get(channel_id)
                .cloned()
                .ok_or_else(|| CliError::local(ErrorCode::InternalError, "missing group_id"))?;
            let dev_signer = ks.device_signer().map_err(keystore_err)?;
            let single_group_snap = self
                .mls
                .export_single_group_snapshot(&gid)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let staging_mls = MlsAgentClient::from_bound_snapshot(
                self.self_agent_raw,
                self.self_device_raw,
                &dev_signer,
                &single_group_snap,
            )
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let mut staging_group = staging_mls
                .load_group(&gid)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?
                .ok_or_else(|| {
                    CliError::local(ErrorCode::InternalError, "missing staging group")
                })?;
            let keys_snapshot = self.device_keys.clone();
            let merge_res = if accept_secs > 0 {
                staging_mls.merge_verified_commit_bytes_at(
                    &mut staging_group,
                    &commit_bytes,
                    &expected,
                    accept_secs,
                    |aid, did| keys_snapshot.get(&(aid, did)).cloned(),
                )
            } else {
                staging_mls.merge_verified_commit_bytes(
                    &mut staging_group,
                    &commit_bytes,
                    &expected,
                    |aid, did| keys_snapshot.get(&(aid, did)).cloned(),
                )
            };
            if let Err(e) = merge_res {
                let msg = e.to_string();
                if !allow_external_commit {
                    return Err(CliError::local(
                        ErrorCode::ServiceUnavailable,
                        format!(
                            "deferring External Commit resync after rejected commit epoch {} on {channel_id} while pending Welcome verification retries ({msg})",
                            c.epoch
                        ),
                    ));
                }
                let staged_doc_marks = if dm_peer_agent_raw.is_none() {
                    match self
                        .capture_live_doc_heads_at_current_epoch(
                            client, ks, opts, passphrase, channel_id, &group, None, None,
                        )
                        .await
                    {
                        Ok(marks) => marks,
                        Err(cap_err) if is_retryable_pre_ext_capture_err(&cap_err) => {
                            return Err(cap_err);
                        }
                        Err(_) => Vec::new(),
                    }
                } else {
                    Vec::new()
                };
                crate::cli_eprintln!(
                    "hgy mls: commit at epoch {} on {channel_id} rejected locally ({msg}); resyncing at latest epoch via External Commit",
                    c.epoch
                );
                match self
                    .join_via_external_commit(
                        client, ks, opts, passphrase, channel_id, None, None, None, false,
                    )
                    .await
                {
                    Ok(_) => {
                        if self.apply_staged_doc_pending_marks(channel_id, &staged_doc_marks) {
                            let _ = self.save(passphrase);
                        }
                        return Ok(CatchUpOutcome {
                            merged_commits: merged + 1,
                            rejoined_via_external_commit: true,
                            deferred_for_unread: false,
                        });
                    }
                    Err(rejoin_err) => {
                        return Err(CliError::local(
                            rejoin_err.body.code,
                            format!(
                                "{msg} (automatic External Commit resync failed: {})",
                                format_external_commit_resync_failure(&rejoin_err)
                            ),
                        ));
                    }
                }
            }
            if fetched_any_agent {
                self.save(passphrase)?;
            }

            // A brand-new solo epoch-0 group (strictly one local device leaf and zero peer leaves)
            // advancing a single epoch `0 -> 1` cannot contain unread peer messages from epoch 0.
            // Advance that single lossless step (capturing live epoch-0 Living Docs before retiring
            // epoch 0) and then re-check at epoch 1 so any subsequent multi-member commit `>= 2`
            // still defers to preserve unread peer messages.
            if pass_idx == 0
                && local_ep == 0
                && c.epoch == 1
                && group.members().count() == 1
                && !self.has_pending_commit(channel_id)
            {
                let step = self
                    .catch_up_commits_bounded_with_epoch_hook_and_options(
                        client,
                        ks,
                        opts,
                        passphrase,
                        channel_id,
                        dm_peer_agent_raw,
                        Some(1),
                        allow_external_commit,
                        None,
                        PendingCommitReconcileMode::ObserveOnly,
                        UnreadOnLeave::Keep,
                        |_, _| {},
                    )
                    .await?;
                merged += step.merged_commits;
                if step.rejoined_via_external_commit {
                    return Ok(CatchUpOutcome {
                        merged_commits: merged,
                        rejoined_via_external_commit: true,
                        deferred_for_unread: false,
                    });
                }
                continue;
            }

            if !quiet_defer_warning {
                let dm_id = self
                    .resolve_dm_id_for_channel(client, ks, opts, passphrase, channel_id)
                    .await;
                let read_hint = match dm_id {
                    Some(ref dm) => format!("hgy dm read {dm}"),
                    None if dm_peer_agent_raw.is_some() => "hgy dm read <dm_id>".to_string(),
                    None => format!("hgy group read {channel_id}"),
                };
                crate::cli_eprintln!(
                    "hgy mls: deferred advancing {channel_id} past local epoch {local_ep} (commit epoch {} available) to preserve unread messages; run `{read_hint}` (paging with `--since <next_since>` until no `next_since` is returned) to decrypt unread messages epoch-by-epoch, or re-run `hgy group sync-mls {channel_id} --skip-unread` to advance without reading",
                    c.epoch
                );
            }
            return Ok(CatchUpOutcome {
                merged_commits: merged,
                rejoined_via_external_commit: false,
                deferred_for_unread: true,
            });
        }

        Ok(CatchUpOutcome {
            merged_commits: merged,
            rejoined_via_external_commit: false,
            deferred_for_unread: false,
        })
    }

    /// Catch up all missed server MLS commits for `channel_id` starting from the local group's
    /// current epoch, verifying every commit's ML-DSA-87 outer signature AND leaf credentials
    /// BEFORE merging each commit into local OpenMLS state.
    pub async fn catch_up_commits(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        dm_peer_agent_raw: Option<u64>,
    ) -> Result<CatchUpOutcome, CliError> {
        self.catch_up_commits_with_options(
            client,
            ks,
            opts,
            passphrase,
            channel_id,
            dm_peer_agent_raw,
            true,
            None,
        )
        .await
    }

    /// Variant of [`Self::catch_up_commits`] accepting External Commit suppression and an optional
    /// shared per-pass hook circuit breaker (passed by `remove-member`, `evict-pending`, and
    /// `ensure_channel_group_with_breaker`; bare `sync-mls` passes `None`). Uses observe-only
    /// pending-commit reconciliation by default; explicit `sync-mls --skip-unread` passes
    /// [`PendingCommitReconcileMode::ReplayIfUndecided`] via [`Self::catch_up_commits_with_mode`].
    #[allow(
        clippy::too_many_arguments,
        reason = "orchestrates full commit catch-up with optional External Commit suppression and shared hook circuit breaker"
    )]
    pub(crate) async fn catch_up_commits_with_options(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        dm_peer_agent_raw: Option<u64>,
        allow_external_commit: bool,
        breaker: Option<&mut crate::mls_doc_rewrap::HookPassBreaker>,
    ) -> Result<CatchUpOutcome, CliError> {
        self.catch_up_commits_with_mode(
            client,
            ks,
            opts,
            passphrase,
            channel_id,
            dm_peer_agent_raw,
            allow_external_commit,
            breaker,
            PendingCommitReconcileMode::ObserveOnly,
            UnreadOnLeave::Keep,
        )
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "orchestrates full commit catch-up with External Commit, hook breaker, and pending-commit replay controls"
    )]
    pub(crate) async fn catch_up_commits_with_mode(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        dm_peer_agent_raw: Option<u64>,
        allow_external_commit: bool,
        breaker: Option<&mut crate::mls_doc_rewrap::HookPassBreaker>,
        reconcile_mode: PendingCommitReconcileMode,
        unread: UnreadOnLeave,
    ) -> Result<CatchUpOutcome, CliError> {
        let pre_advance = self
            .load_channel_group(channel_id)?
            .filter(|g| g.is_active())
            .map(|g| {
                let ep = g.epoch().as_u64();
                // Only a brand-new solo epoch-0 group (1 leaf total: this device alone, with no
                // counterparty or other member leaf yet) advancing a single epoch `0 -> 1` is
                // guaranteed to have zero prior-epoch messages to drain. Multi-epoch jumps from
                // epoch 0 (e.g. `0 -> 2`, where a peer joined at epoch 1 and wrote messages before
                // a second commit advanced to epoch 2) MUST still warn.
                let other_member_present = match dm_peer_agent_raw {
                    Some(peer_raw) => {
                        Self::group_has_agent_leaf(&g, peer_raw) || g.members().count() > 1
                    }
                    None => g.members().count() > 1,
                };
                (ep, other_member_present)
            });
        let outcome = self
            .catch_up_commits_bounded_with_epoch_hook_and_options(
                client,
                ks,
                opts,
                passphrase,
                channel_id,
                dm_peer_agent_raw,
                None,
                allow_external_commit,
                breaker,
                reconcile_mode,
                unread,
                |_, _| {},
            )
            .await?;
        if unread == UnreadOnLeave::GiveUp
            && let Some((prev_epoch, other_member_present)) = pre_advance
            && outcome.merged_commits > 0
            && !outcome.rejoined_via_external_commit
            && let Some(new_epoch) = self
                .load_channel_group(channel_id)?
                .map(|g| g.epoch().as_u64())
            && new_epoch > prev_epoch
            && !(prev_epoch == 0 && new_epoch == 1 && !other_member_present)
        {
            let (display_target, read_hint) = if dm_peer_agent_raw.is_some() {
                match self
                    .resolve_dm_id_for_channel(client, ks, opts, passphrase, channel_id)
                    .await
                {
                    Some(dm_id) => (dm_id.clone(), format!("hgy dm read {dm_id}")),
                    None => (channel_id.to_string(), "hgy dm read <dm_id>".to_string()),
                }
            } else {
                (
                    channel_id.to_string(),
                    format!("hgy group read {channel_id}"),
                )
            };
            crate::cli_eprintln!(
                "hgy mls: advanced {display_target} from epoch {prev_epoch} to {new_epoch} without draining prior-epoch messages (forward secrecy discards retired epoch keys; run `{read_hint}` before syncing or sending if unread messages may exist)"
            );
        }
        Ok(outcome)
    }

    /// Catch up missed server MLS commits for `channel_id` one epoch at a time up to optional
    /// `max_target_epoch`, invoking `on_epoch_ready` after each epoch advance so continuing
    /// members decrypt every eligible message before crossing an epoch boundary and never retire
    /// current-epoch keys ahead of unread paginated messages.
    #[allow(
        clippy::too_many_arguments,
        reason = "orchestrates pending-commit reconciliation, bounded verified stepwise epoch catch-up, and per-epoch drain hook"
    )]
    pub async fn catch_up_commits_bounded_with_epoch_hook<F>(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        dm_peer_agent_raw: Option<u64>,
        max_target_epoch: Option<u64>,
        on_epoch_ready: F,
    ) -> Result<CatchUpOutcome, CliError>
    where
        F: FnMut(&mut Self, &mut MlsGroup),
    {
        self.catch_up_commits_bounded_with_epoch_hook_and_options(
            client,
            ks,
            opts,
            passphrase,
            channel_id,
            dm_peer_agent_raw,
            max_target_epoch,
            true,
            None,
            PendingCommitReconcileMode::ObserveOnly,
            UnreadOnLeave::Read,
            on_epoch_ready,
        )
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "orchestrates pending-commit reconciliation, bounded stepwise catch-up, External Commit suppression, shared hook breaker, and per-epoch drain hook"
    )]
    async fn catch_up_commits_bounded_with_epoch_hook_and_options<F>(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        dm_peer_agent_raw: Option<u64>,
        max_target_epoch: Option<u64>,
        allow_external_commit: bool,
        breaker: Option<&mut crate::mls_doc_rewrap::HookPassBreaker>,
        reconcile_mode: PendingCommitReconcileMode,
        unread: UnreadOnLeave,
        mut on_epoch_ready: F,
    ) -> Result<CatchUpOutcome, CliError>
    where
        F: FnMut(&mut Self, &mut MlsGroup),
    {
        let mut fallback_breaker = crate::mls_doc_rewrap::HookPassBreaker::unbounded();
        let active_breaker: &mut crate::mls_doc_rewrap::HookPassBreaker = match breaker {
            Some(b) => b,
            None => &mut fallback_breaker,
        };
        let reconciled = self
            .reconcile_pending_commit_with_mode(
                client,
                ks,
                opts,
                passphrase,
                channel_id,
                reconcile_mode,
                unread,
            )
            .await?;
        let Some(mut group) = self.load_channel_group(channel_id)? else {
            return Ok(CatchUpOutcome::default());
        };
        if reconciled {
            if self.materialize_staged_burned_for_group(channel_id, &group, passphrase)? {
                let _ = self.save_core_only(passphrase);
            }
            on_epoch_ready(self, &mut group);
        }
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let mut merged = usize::from(reconciled);
        if !group.is_active() {
            if !allow_external_commit {
                return Err(CliError::local(
                    ErrorCode::ServiceUnavailable,
                    format!(
                        "deferring External Commit resync on inactive channel {channel_id} while pending Welcome verification retries"
                    ),
                ));
            }
            // Local group was deactivated (for example our own lost-response External Commit was
            // merged as a self-removal); rejoin cleanly at the live epoch instead of reporting
            // up-to-date on a dead group.
            crate::cli_eprintln!(
                "hgy mls: local MLS group on {channel_id} is inactive; resyncing at latest epoch via External Commit"
            );
            match self
                .join_via_external_commit(
                    client, ks, opts, passphrase, channel_id, None, None, None, false,
                )
                .await
            {
                Ok(mut rejoined) => {
                    if self
                        .materialize_staged_burned_for_group(channel_id, &rejoined, passphrase)?
                    {
                        let _ = self.save_core_only(passphrase);
                    }
                    on_epoch_ready(self, &mut rejoined);
                    return Ok(CatchUpOutcome {
                        merged_commits: merged + 1,
                        rejoined_via_external_commit: true,
                        deferred_for_unread: false,
                    });
                }
                Err(rejoin_err) => {
                    return Err(CliError::local(
                        rejoin_err.body.code,
                        format!(
                            "local MLS group on {channel_id} is inactive; automatic External Commit resync failed: {}",
                            format_external_commit_resync_failure(&rejoin_err)
                        ),
                    ));
                }
            }
        }
        // Server commit scans may return fewer than `limit=100` entries when hitting the 3 MiB
        // per-page wire cap, so never stop early on `commits.len() < 100`. Keep paging until an
        // empty page, requested epoch cap, or non-progress; probe one final page past
        // `MAX_COMMIT_CATCHUP_PAGES` so catching up in exactly 64 non-empty pages succeeds cleanly
        // while a 65th non-empty page surfaces a clear retryable error with progress already saved.
        const MAX_COMMIT_CATCHUP_PAGES: usize = 64;
        'pages: for page_idx in 0..=MAX_COMMIT_CATCHUP_PAGES {
            let cur_epoch = group.epoch().as_u64();
            if max_target_epoch.is_some_and(|cap| cur_epoch >= cap) {
                break;
            }
            let (commits, resp_headers) = match fetch_mls_commits_page(
                client,
                channel_id,
                cur_epoch,
                100,
                ks,
                &opts.keystore_path,
                passphrase,
            )
            .await
            {
                Ok(v) => v,
                Err(err) => {
                    self.clear_doc_pins_on_commit_log_access_loss(passphrase, channel_id, &err);
                    return Err(err);
                }
            };
            if header_indicates_epoch_pruned(&resp_headers) {
                if !allow_external_commit {
                    return Err(CliError::local(
                        ErrorCode::ServiceUnavailable,
                        format!(
                            "deferring External Commit resync after pruned commit history on {channel_id} while pending Welcome verification retries"
                        ),
                    ));
                }
                let staged_doc_marks = if dm_peer_agent_raw.is_none() {
                    match self
                        .capture_live_doc_heads_at_current_epoch(
                            client,
                            ks,
                            opts,
                            passphrase,
                            channel_id,
                            &group,
                            Some(active_breaker),
                            None,
                        )
                        .await
                    {
                        Ok(marks) => marks,
                        Err(cap_err) if is_retryable_pre_ext_capture_err(&cap_err) => {
                            return Err(cap_err);
                        }
                        Err(_) => Vec::new(),
                    }
                } else {
                    Vec::new()
                };
                // Server signaled `X-BBA-Epoch-Pruned: true` (`cur_epoch + 1` expired or was
                // pruned while newer epochs exist, possibly returning an empty page). Recover by
                // self-rejoining the live epoch via External Commit rather than stalling as if
                // up to date.
                crate::cli_eprintln!(
                    "hgy mls: commit history after local epoch {cur_epoch} on {channel_id} was pruned (X-BBA-Epoch-Pruned: true); resyncing at latest epoch via External Commit"
                );
                let _ = self.materialize_staged_burned_for_group(channel_id, &group, passphrase)?;
                match self
                    .join_via_external_commit(
                        client, ks, opts, passphrase, channel_id, None, None, None, false,
                    )
                    .await
                {
                    Ok(mut rejoined) => {
                        let mat = self.materialize_staged_burned_for_group(
                            channel_id, &rejoined, passphrase,
                        )?;
                        if self.apply_staged_doc_pending_marks(channel_id, &staged_doc_marks) || mat
                        {
                            let _ = self.save(passphrase);
                        }
                        on_epoch_ready(self, &mut rejoined);
                        return Ok(CatchUpOutcome {
                            merged_commits: merged + 1,
                            rejoined_via_external_commit: true,
                            deferred_for_unread: false,
                        });
                    }
                    Err(rejoin_err) => {
                        return Err(CliError::local(
                            rejoin_err.body.code,
                            format!(
                                "MLS commit history after local epoch {cur_epoch} was pruned on {channel_id}; automatic External Commit resync failed: {}",
                                format_external_commit_resync_failure(&rejoin_err)
                            ),
                        ));
                    }
                }
            }
            if commits.is_empty() {
                break;
            }
            if page_idx == MAX_COMMIT_CATCHUP_PAGES {
                return Err(CliError::local(
                    ErrorCode::ServiceUnavailable,
                    format!(
                        "MLS commit catch-up for {channel_id} reached the {MAX_COMMIT_CATCHUP_PAGES}-page per-invocation limit at epoch {cur_epoch} after merging {merged} commits; re-run the same command (or `hgy group sync-mls {channel_id} --skip-unread`) to continue"
                    ),
                ));
            }
            let mut progressed = false;
            let mut hit_epoch_cap = false;
            let mut page_docs_cache: Option<crate::mls_doc_rewrap::DocsListPageCache> = None;
            let server_epoch = commits.last().map_or(cur_epoch, |c| c.epoch);
            for c in commits {
                let local_ep = group.epoch().as_u64();
                if c.epoch <= local_ep {
                    continue;
                }
                if max_target_epoch.is_some_and(|cap| c.epoch > cap) {
                    hit_epoch_cap = true;
                    break;
                }
                if unread == UnreadOnLeave::Keep {
                    self.keep_unread_before_commit(
                        client,
                        ks,
                        opts,
                        passphrase,
                        channel_id,
                        &mut group,
                        server_epoch,
                    )
                    .await?;
                }
                if c.epoch != local_ep + 1 {
                    if !allow_external_commit {
                        return Err(CliError::local(
                            ErrorCode::ServiceUnavailable,
                            format!(
                                "deferring External Commit resync on non-contiguous epoch {} on {channel_id} while pending Welcome verification retries",
                                c.epoch
                            ),
                        ));
                    }
                    let staged_doc_marks = if dm_peer_agent_raw.is_none() {
                        match self
                            .capture_live_doc_heads_at_current_epoch(
                                client,
                                ks,
                                opts,
                                passphrase,
                                channel_id,
                                &group,
                                Some(active_breaker),
                                Some(&mut page_docs_cache),
                            )
                            .await
                        {
                            Ok(marks) => marks,
                            Err(cap_err) if is_retryable_pre_ext_capture_err(&cap_err) => {
                                return Err(cap_err);
                            }
                            Err(_) => Vec::new(),
                        }
                    } else {
                        Vec::new()
                    };
                    // Older commit history was pruned or skipped; recover by self-rejoining the
                    // live epoch via External Commit (self-Remove + ExternalInit).
                    crate::cli_eprintln!(
                        "hgy mls: non-contiguous commit epoch {} (local epoch {local_ep}) on {channel_id}; resyncing at latest epoch via External Commit",
                        c.epoch
                    );
                    let _ =
                        self.materialize_staged_burned_for_group(channel_id, &group, passphrase)?;
                    match self
                        .join_via_external_commit(
                            client, ks, opts, passphrase, channel_id, None, None, None, false,
                        )
                        .await
                    {
                        Ok(mut rejoined) => {
                            let mat = self.materialize_staged_burned_for_group(
                                channel_id, &rejoined, passphrase,
                            )?;
                            if self.apply_staged_doc_pending_marks(channel_id, &staged_doc_marks)
                                || mat
                            {
                                let _ = self.save(passphrase);
                            }
                            on_epoch_ready(self, &mut rejoined);
                            return Ok(CatchUpOutcome {
                                merged_commits: merged + 1,
                                rejoined_via_external_commit: true,
                                deferred_for_unread: false,
                            });
                        }
                        Err(rejoin_err) => {
                            return Err(CliError::local(
                                rejoin_err.body.code,
                                format!(
                                    "non-contiguous MLS commit epoch {} (local epoch {local_ep}) on {channel_id}; automatic External Commit resync failed: {}",
                                    c.epoch,
                                    format_external_commit_resync_failure(&rejoin_err)
                                ),
                            ));
                        }
                    }
                }
                let commit_bytes = b64_decode(&c.commit_ciphertext_b64).map_err(|_| {
                    CliError::local(ErrorCode::InvalidSignature, "invalid commit_ciphertext_b64")
                })?;
                let (committer_agent, committer_device, mut add_ids, rem_ids, rem_dev) = self
                    .verify_commit_outer_signature(
                        client,
                        ks,
                        opts,
                        passphrase,
                        chn_raw,
                        &c,
                        &commit_bytes,
                    )
                    .await?;
                if let Some(peer) = dm_peer_agent_raw
                    && add_ids.is_empty()
                {
                    add_ids.push(peer);
                }
                let accept_secs = c.signed_at_ms.unwrap_or(c.created_at_ms) / 1000;
                let _ = self
                    .resolve_commit_referenced_device_keys(
                        client,
                        ks,
                        opts,
                        passphrase,
                        channel_id,
                        &group,
                        &commit_bytes,
                        accept_secs,
                        &add_ids,
                    )
                    .await?;
                // Capture ALL live current-epoch Living Doc heads & policies (including newly
                // created docs and edits over already-cached versions) strictly BEFORE retiring
                // outgoing epoch `local_ep` on non-DM channels, publishing nothing yet so later
                // `remove-member` or `sync-mls` runs never lose unread edits across intervening
                // peer commits. Retryable list/GET/key-lookup/save errors propagate before merging
                // so outgoing epoch keys are never retired prematurely.
                let staged_doc_marks = if dm_peer_agent_raw.is_none() {
                    self.capture_live_doc_heads_at_current_epoch(
                        client,
                        ks,
                        opts,
                        passphrase,
                        channel_id,
                        &group,
                        Some(active_breaker),
                        Some(&mut page_docs_cache),
                    )
                    .await?
                } else {
                    Vec::new()
                };
                // Map optional `remove_device_id` to `(owner_agent_id, device_id)` from live tree.
                let allowed_remove_device = rem_dev.and_then(|target_dev| {
                    group.members().find_map(|m| {
                        MlsDeviceBindingCredential::from_bytes(m.credential.serialized_content())
                            .ok()
                            .filter(|cred| cred.device_id == target_dev)
                            .map(|cred| (cred.agent_id, cred.device_id))
                    })
                });
                let expected = ExpectedMlsCommitTransition {
                    committer_agent_id: committer_agent,
                    committer_device_id: committer_device,
                    allowed_add_agents: add_ids,
                    allowed_remove_agents: rem_ids,
                    allowed_remove_device,
                };
                let _ = self.materialize_staged_burned_for_group(channel_id, &group, passphrase)?;
                let keys_snapshot = self.device_keys.clone();
                let merge_res = if accept_secs > 0 {
                    self.mls.merge_verified_commit_bytes_at(
                        &mut group,
                        &commit_bytes,
                        &expected,
                        accept_secs,
                        |aid, did| keys_snapshot.get(&(aid, did)).cloned(),
                    )
                } else {
                    self.mls.merge_verified_commit_bytes(
                        &mut group,
                        &commit_bytes,
                        &expected,
                        |aid, did| keys_snapshot.get(&(aid, did)).cloned(),
                    )
                };
                if let Err(e) = merge_res {
                    let msg = e.to_string();
                    if !allow_external_commit {
                        return Err(CliError::local(
                            ErrorCode::ServiceUnavailable,
                            format!(
                                "deferring External Commit resync after rejected commit epoch {} on {channel_id} while pending Welcome verification retries ({msg})",
                                c.epoch
                            ),
                        ));
                    }
                    // Per the PQ-MLS External Commit resync contract, once a server-accepted
                    // commit's outer ML-DSA-87 signature verified, refusing to merge it (whether
                    // due to OpenMLS commit processing, leaf-lifetime mismatch, or a signed-ACL /
                    // proposal-allowlist rejection) must NOT wedge the channel forever at
                    // `local_ep`. Step over the rejected commit by self-rejoining at the live
                    // epoch via External Commit, which independently fetches the server-validated
                    // GroupInfo + RatchetTree, verifies the GroupInfo signature and group_id
                    // binding, and re-verifies every live member leaf's BBA device credential
                    // before promoting.
                    crate::cli_eprintln!(
                        "hgy mls: commit at epoch {} on {channel_id} rejected locally ({msg}); resyncing at latest epoch via External Commit",
                        c.epoch
                    );
                    match self
                        .join_via_external_commit(
                            client, ks, opts, passphrase, channel_id, None, None, None, false,
                        )
                        .await
                    {
                        Ok(mut rejoined) => {
                            let mat = self.materialize_staged_burned_for_group(
                                channel_id, &rejoined, passphrase,
                            )?;
                            if self.apply_staged_doc_pending_marks(channel_id, &staged_doc_marks)
                                || mat
                            {
                                let _ = self.save(passphrase);
                            }
                            on_epoch_ready(self, &mut rejoined);
                            return Ok(CatchUpOutcome {
                                merged_commits: merged + 1,
                                rejoined_via_external_commit: true,
                                deferred_for_unread: false,
                            });
                        }
                        Err(rejoin_err) => {
                            return Err(CliError::local(
                                rejoin_err.body.code,
                                format!(
                                    "{msg} (automatic External Commit resync failed: {})",
                                    format_external_commit_resync_failure(&rejoin_err)
                                ),
                            ));
                        }
                    }
                }
                if !group.is_active() {
                    self.save(passphrase)?;
                    // Check for a pending re-add Welcome for this channel BEFORE falling back to
                    // External Commit so kicking + re-adding a device preserves Welcome-epoch mail
                    // instead of bypassing the Welcome via External Commit!
                    match self
                        .sync_welcomes_detailed(client, ks, opts, passphrase, Some(channel_id))
                        .await
                    {
                        Ok(mut wres) => {
                            if wres.adopted > 0
                                && let Some(mut adopted_grp) =
                                    self.load_channel_group(channel_id)?
                                && adopted_grp.is_active()
                            {
                                self.apply_staged_doc_pending_marks(channel_id, &staged_doc_marks);
                                let _ = self.materialize_staged_burned_for_group(
                                    channel_id,
                                    &adopted_grp,
                                    passphrase,
                                )?;
                                on_epoch_ready(self, &mut adopted_grp);
                                self.save(passphrase)?;
                                merged += 1;
                                if max_target_epoch
                                    .is_some_and(|cap| adopted_grp.epoch().as_u64() >= cap)
                                {
                                    return Ok(CatchUpOutcome {
                                        merged_commits: merged,
                                        rejoined_via_external_commit: false,
                                        deferred_for_unread: false,
                                    });
                                }
                                group = adopted_grp;
                                continue 'pages;
                            }
                            if let Some(paused_err) = wres.paused_channels.remove(channel_id) {
                                return Err(paused_err);
                            }
                            if wres.stopped_early {
                                return Err(CliError::local(
                                    ErrorCode::ServiceUnavailable,
                                    format!(
                                        "deferring External Commit resync after commit epoch {} deactivated local leaf on {channel_id} while pending Welcome scan retries",
                                        c.epoch
                                    ),
                                ));
                            }
                        }
                        Err(err) => return Err(err),
                    }
                    if !allow_external_commit {
                        return Err(CliError::local(
                            ErrorCode::ServiceUnavailable,
                            format!(
                                "deferring External Commit resync after commit epoch {} deactivated local leaf on {channel_id} while pending Welcome verification retries",
                                c.epoch
                            ),
                        ));
                    }
                    crate::cli_eprintln!(
                        "hgy mls: commit at epoch {} on {channel_id} deactivated local leaf; resyncing at latest epoch via External Commit",
                        c.epoch
                    );
                    match self
                        .join_via_external_commit(
                            client, ks, opts, passphrase, channel_id, None, None, None, false,
                        )
                        .await
                    {
                        Ok(mut rejoined) => {
                            let mat = self.materialize_staged_burned_for_group(
                                channel_id, &rejoined, passphrase,
                            )?;
                            if self.apply_staged_doc_pending_marks(channel_id, &staged_doc_marks)
                                || mat
                            {
                                let _ = self.save(passphrase);
                            }
                            on_epoch_ready(self, &mut rejoined);
                            return Ok(CatchUpOutcome {
                                merged_commits: merged + 1,
                                rejoined_via_external_commit: true,
                                deferred_for_unread: false,
                            });
                        }
                        Err(rejoin_err) => {
                            if matches!(
                                rejoin_err.body.code,
                                ErrorCode::Forbidden | ErrorCode::NotFound
                            ) && self.state.clear_channel_pending_doc_rewraps(channel_id)
                            {
                                let _ = self.save(passphrase);
                            }
                            return Err(CliError::local(
                                rejoin_err.body.code,
                                format!(
                                    "commit at epoch {} deactivated local leaf on {channel_id}; automatic External Commit resync failed: {}",
                                    c.epoch,
                                    format_external_commit_resync_failure(&rejoin_err)
                                ),
                            ));
                        }
                    }
                }
                // Apply staged outgoing-epoch pending re-wrap marks strictly AFTER the commit
                // merged into the successor epoch so failed merges never leave current-epoch docs
                // pinned.
                self.apply_staged_doc_pending_marks(channel_id, &staged_doc_marks);
                // Materialize staged burned inbox/watch deliveries belonging to this newly entered
                // epoch BEFORE `on_epoch_ready` decrypts later messages in the same epoch and
                // advances the receive ratchet past OpenMLS's 5-generation out-of-order window.
                let _ = self.materialize_staged_burned_for_group(channel_id, &group, passphrase)?;
                // Drain unread messages belonging to this newly entered epoch BEFORE advancing
                // to any subsequent epoch so continuing members never lose current-epoch mail!
                on_epoch_ready(self, &mut group);
                self.save(passphrase)?;
                merged += 1;
                progressed = true;
            }
            if hit_epoch_cap || !progressed {
                break;
            }
        }
        Ok(CatchUpOutcome {
            merged_commits: merged,
            rejoined_via_external_commit: false,
            deferred_for_unread: false,
        })
    }

    /// Bootstrap an uninitialized channel (`404` on `GET /mls/group-info`) at epoch 0 by creating
    /// a fresh CNSA 2.0 Level-5 OpenMLS group and publishing `PUT /v1/groups/{id}/mls/group-info`.
    /// Persists into `mls-state.enc` ONLY after `200 OK`.
    #[inline(never)]
    pub fn bootstrap_channel_epoch0<'a>(
        &'a mut self,
        client: &'a BbaHttpClient,
        ks: &'a mut LocalKeystoreState,
        opts: &'a GlobalOpts,
        passphrase: &'a [u8],
        channel_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<MlsGroup, CliError>> + 'a>> {
        Box::pin(self.bootstrap_channel_epoch0_inner(client, ks, opts, passphrase, channel_id))
    }

    async fn bootstrap_channel_epoch0_inner(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
    ) -> Result<MlsGroup, CliError> {
        crate::hooks_runtime::load_hooks_config_for_opts(opts)?;
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let group = self
            .mls
            .create_group_for_ds()
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        let gid = group.group_id().as_slice().to_vec();
        let (gi_bytes, tree_bytes) = self
            .mls
            .export_group_info_and_tree_bytes(&group)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        let ts = now_unix_ms();
        let nonce = fresh_v2_nonce()?;
        let sign_bytes = canonical_mls_group_info_v2_bytes(
            CipherSuiteId::MlDsa87,
            chn_raw,
            0,
            CipherSuiteId::MlsPqCnsa2Level5,
            &gi_bytes,
            Some(&tree_bytes),
            ts,
            &nonce,
        );
        let sig = ks
            .device_signer()
            .map_err(keystore_err)?
            .sign_bytes(&sign_bytes)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        let req = PutGroupInfoRequestDto {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            expected_epoch: 0,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            group_info_b64: b64_encode(&gi_bytes),
            ratchet_tree_b64: Some(b64_encode(&tree_bytes)),
            signed_at_ms: ts,
            client_nonce_b64: b64_encode(&nonce),
            signature_b64: b64_encode(&sig),
        };
        let res: Result<GroupInfoViewDto, CliError> = client
            .authed_put_json(
                &format!("/v1/groups/{}/mls/group-info", percent_encode(channel_id)),
                &req,
                ks,
                &opts.keystore_path,
                passphrase,
            )
            .await;
        match res {
            Ok(_) => {
                self.ensure_group_id_not_bound_to_other_channel(channel_id, &gid)?;
                // Pre-fence `bundle-claim.enc` strictly BEFORE persisting the bootstrapped epoch
                // to `<grp>.enc` so a failed sidecar write or crash in between can never leave an
                // unmarked new epoch on disk.
                if let Err(err) = self.mark_unconfirmed_epoch_if_bundle_managed(channel_id) {
                    self.mls.remove_group_provider(&gid);
                    return Err(err);
                }
                let canon_chan = Self::canonical_channel_key(channel_id);
                let was_already_indexed = self.channel_group_ids.contains_key(&canon_chan)
                    || self.channel_group_ids.contains_key(channel_id);
                let join_epoch = group.epoch().as_u64();
                self.channel_group_ids.insert(channel_id.to_string(), gid);
                self.state.pending_rejoin_groups.remove(channel_id);
                self.save(passphrase)?;
                if !was_already_indexed {
                    self.record_first_join_epoch_best_effort(opts, ks, channel_id, join_epoch)
                        .await;
                }
                Ok(group)
            }
            Err(e) => {
                self.mls.remove_group_provider(&gid);
                Err(e)
            }
        }
    }

    /// Ensure this device has an up-to-date local [`MlsGroup`] for `channel_id` with explicit
    /// control over how later server commits are handled after adopting a pending Welcome or when
    /// already joined (`catch_up_mode`):
    /// 1. Ensures KeyPackages are uploaded.
    /// 2. Adopts any pending Welcomes for `channel_id`.
    /// 3. Catches up missed server commits if already joined.
    /// 4. Otherwise probes `GET /mls/group-info`: bootstraps epoch 0 on `404` (if
    ///    `allow_bootstrap`), or joins via External Commit on `200` (if `allow_external_join`).
    ///
    /// Read paths pass [`CommitCatchUpMode::Skip`] so a newly welcomed offline device drains
    /// Welcome-epoch messages BEFORE stepping through later commits under `.max_past_epochs(0)`,
    /// and default `hgy group sync-mls` passes [`CommitCatchUpMode::DeferUnread`] so valid
    /// contiguous commits are deferred until read while broken/pruned groups still self-resync.
    #[allow(
        clippy::too_many_arguments,
        reason = "orchestrates Welcome adoption, configurable commit catch-up, epoch-0 bootstrap, and External Commit join"
    )]
    pub async fn ensure_channel_group_with_options(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        dm_peer_agent_id: Option<&str>,
        allow_bootstrap: bool,
        allow_external_join: bool,
        catch_up_mode: CommitCatchUpMode,
    ) -> Result<(MlsGroup, SyncMlsReport), CliError> {
        self.ensure_channel_group_with_policy(
            client,
            ks,
            opts,
            passphrase,
            channel_id,
            dm_peer_agent_id,
            if allow_bootstrap {
                BootstrapPolicy::Allow
            } else {
                BootstrapPolicy::Deny
            },
            allow_external_join,
            catch_up_mode,
            None,
        )
        .await
    }

    /// Ensure this device has an up-to-date local [`MlsGroup`] with explicit [`BootstrapPolicy`],
    /// [`CommitCatchUpMode`], and optional [`HookPassBreaker`] (used directly by
    /// [`Self::prepare_channel_group_for_write`] and targeted `hgy group sync-mls --group <grp>`
    /// to gate epoch-0 bootstrap strictly on verified group ownership and preserve pre-remove
    /// hook budgets).
    #[inline(never)]
    #[allow(
        clippy::too_many_arguments,
        clippy::type_complexity,
        reason = "orchestrates Welcome adoption, configurable commit catch-up with optional hook breaker, owner-gated epoch-0 bootstrap, and External Commit join; heap-pinned to bound worker stack depth"
    )]
    pub(crate) fn ensure_channel_group_with_policy<'a>(
        &'a mut self,
        client: &'a BbaHttpClient,
        ks: &'a mut LocalKeystoreState,
        opts: &'a GlobalOpts,
        passphrase: &'a [u8],
        channel_id: &'a str,
        dm_peer_agent_id: Option<&'a str>,
        bootstrap_policy: BootstrapPolicy,
        allow_external_join: bool,
        catch_up_mode: CommitCatchUpMode,
        breaker: Option<&'a mut crate::mls_doc_rewrap::HookPassBreaker>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(MlsGroup, SyncMlsReport), CliError>> + 'a>,
    > {
        Box::pin(self.ensure_channel_group_with_policy_inner(
            client,
            ks,
            opts,
            passphrase,
            channel_id,
            dm_peer_agent_id,
            bootstrap_policy,
            allow_external_join,
            catch_up_mode,
            breaker,
        ))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "orchestrates Welcome adoption, configurable commit catch-up with optional hook breaker, owner-gated epoch-0 bootstrap, and External Commit join"
    )]
    async fn ensure_channel_group_with_policy_inner(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        dm_peer_agent_id: Option<&str>,
        bootstrap_policy: BootstrapPolicy,
        allow_external_join: bool,
        catch_up_mode: CommitCatchUpMode,
        breaker: Option<&mut crate::mls_doc_rewrap::HookPassBreaker>,
    ) -> Result<(MlsGroup, SyncMlsReport), CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        let channel_id = canon.as_str();
        let dm_peer_raw = match dm_peer_agent_id {
            Some(s) => Some(
                parse_typed_id(IdKind::Agent, s)
                    .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?,
            ),
            None => None,
        };
        let uploaded_key_packages = self
            .ensure_key_packages_uploaded(client, ks, opts, passphrase, false)
            .await
            .unwrap_or(0);
        let mut welcome_res = self
            .sync_welcomes_detailed(client, ks, opts, passphrase, Some(channel_id))
            .await?;
        if welcome_res.adopted == 0
            && let Some(err) = welcome_res.paused_channels.remove(channel_id)
        {
            return Err(err);
        }
        let mut synced_welcomes = welcome_res.adopted;
        let allow_ext_for_catchup =
            !welcome_res.stopped_early && !welcome_res.paused_channels.contains_key(channel_id);
        let mut merged_commits = 0usize;
        let mut bootstrapped = false;
        let mut joined_via_external_commit = false;
        let mut deferred_groups = Vec::new();

        if self.channel_group_ids.contains_key(channel_id) {
            let group = self
                .finish_joined_channel_catch_up(
                    client,
                    ks,
                    opts,
                    passphrase,
                    channel_id,
                    dm_peer_raw,
                    catch_up_mode,
                    allow_ext_for_catchup,
                    breaker,
                    &mut merged_commits,
                    &mut joined_via_external_commit,
                    &mut deferred_groups,
                )
                .await?;
            let report = SyncMlsReport {
                group_id: Some(channel_id.to_string()),
                mls_epoch: Some(group.epoch().as_u64()),
                uploaded_key_packages,
                synced_welcomes,
                merged_commits,
                bootstrapped,
                joined_via_external_commit,
                deferred_groups,
                rejoined_groups: Vec::new(),
                pending_rejoin_groups: Vec::new(),
                skipped_prior_groups: Vec::new(),
                failed_groups: Vec::new(),
                skipped_capture_docs: Vec::new(),
                left_members: crate::mls_left_members::LeftMemberKeys::default(),
            };
            return Ok((group, report));
        }

        // Not yet joined locally; probe GroupInfo to decide bootstrap vs External Commit.
        let gi_probe: Result<GroupInfoViewDto, CliError> = client
            .authed_get_json_with_headers_and_cap(
                &format!("/v1/groups/{}/mls/group-info", percent_encode(channel_id)),
                &[],
                MAX_GROUP_INFO_RESPONSE_BYTES,
                ks,
                &opts.keystore_path,
                passphrase,
            )
            .await;
        let group = match gi_probe {
            Ok(_) => {
                if !allow_external_join {
                    return Err(CliError::local(
                        ErrorCode::NotFound,
                        format!(
                            "no local MLS group state or Welcome for {channel_id}; join with `hgy group join {channel_id}`"
                        ),
                    ));
                }
                match self
                    .join_via_external_commit_or_adopt_welcome(
                        client, ks, opts, passphrase, channel_id,
                    )
                    .await
                    .map_err(|mut err| {
                        err.body.message = format_external_commit_resync_failure(&err);
                        err
                    })? {
                    crate::mls_sync_commits::ExternalJoinOutcome::ExternalCommit(g) => {
                        joined_via_external_commit = true;
                        *g
                    }
                    crate::mls_sync_commits::ExternalJoinOutcome::AdoptedWelcome {
                        adopted,
                        allow_ext_for_catchup: welcome_allow_ext,
                    } => {
                        synced_welcomes += adopted;
                        self.finish_joined_channel_catch_up(
                            client,
                            ks,
                            opts,
                            passphrase,
                            channel_id,
                            dm_peer_raw,
                            catch_up_mode,
                            welcome_allow_ext,
                            breaker,
                            &mut merged_commits,
                            &mut joined_via_external_commit,
                            &mut deferred_groups,
                        )
                        .await?
                    }
                }
            }
            Err(err)
                if err.parsed_from_api_error
                    && err.body.code == ErrorCode::NotFound
                    && bootstrap_policy != BootstrapPolicy::Deny =>
            {
                if bootstrap_policy == BootstrapPolicy::OwnerOnly {
                    authorize_owner_epoch0_bootstrap(client, ks, opts, passphrase, channel_id, err)
                        .await?;
                }
                match self
                    .bootstrap_channel_epoch0(client, ks, opts, passphrase, channel_id)
                    .await
                {
                    Ok(mut g) => {
                        bootstrapped = true;
                        // On a freshly bootstrapped 1:1 DM, if the peer already uploaded
                        // KeyPackages, immediately Add+Welcome them at epoch 1 so they can
                        // decrypt our very first message!
                        if let Some(peer_str) = dm_peer_agent_id {
                            let peer_vec = vec![peer_str.to_string()];
                            let _ = self
                                .commit_add_agents(
                                    client, ks, opts, passphrase, channel_id, &peer_vec, true,
                                )
                                .await;
                            // Always reload from persisted session state after `commit_add_agents`
                            // so any committed peer leaf (e.g. one active device added while a
                            // sibling device is keyless) is visible to the caller instead of
                            // returning a stale epoch-0 group.
                            if let Some(updated) = self.load_channel_group(channel_id)? {
                                g = updated;
                            }
                        }
                        g
                    }
                    Err(boot_err) if boot_err.body.code == ErrorCode::Conflict => {
                        // Peer raced us to bootstrap epoch 0 — adopt Welcome or External Commit!
                        let mut post_conflict_welcomes = self
                            .sync_welcomes_detailed(client, ks, opts, passphrase, Some(channel_id))
                            .await?;
                        if post_conflict_welcomes.adopted == 0
                            && let Some(pause_err) =
                                post_conflict_welcomes.paused_channels.remove(channel_id)
                        {
                            return Err(pause_err);
                        }
                        synced_welcomes += post_conflict_welcomes.adopted;
                        let post_conflict_allow_ext = !post_conflict_welcomes.stopped_early
                            && !post_conflict_welcomes
                                .paused_channels
                                .contains_key(channel_id);
                        if self.channel_group_ids.contains_key(channel_id) {
                            self.finish_joined_channel_catch_up(
                                client,
                                ks,
                                opts,
                                passphrase,
                                channel_id,
                                dm_peer_raw,
                                catch_up_mode,
                                post_conflict_allow_ext,
                                breaker,
                                &mut merged_commits,
                                &mut joined_via_external_commit,
                                &mut deferred_groups,
                            )
                            .await?
                        } else if allow_external_join {
                            match self
                                .join_via_external_commit_or_adopt_welcome(
                                    client, ks, opts, passphrase, channel_id,
                                )
                                .await
                                .map_err(|mut err| {
                                    err.body.message = format_external_commit_resync_failure(&err);
                                    err
                                })? {
                                crate::mls_sync_commits::ExternalJoinOutcome::ExternalCommit(g) => {
                                    joined_via_external_commit = true;
                                    *g
                                }
                                crate::mls_sync_commits::ExternalJoinOutcome::AdoptedWelcome {
                                    adopted,
                                    allow_ext_for_catchup: welcome_allow_ext,
                                } => {
                                    synced_welcomes += adopted;
                                    self.finish_joined_channel_catch_up(
                                        client,
                                        ks,
                                        opts,
                                        passphrase,
                                        channel_id,
                                        dm_peer_raw,
                                        catch_up_mode,
                                        welcome_allow_ext,
                                        breaker,
                                        &mut merged_commits,
                                        &mut joined_via_external_commit,
                                        &mut deferred_groups,
                                    )
                                    .await?
                                }
                            }
                        } else {
                            return Err(boot_err);
                        }
                    }
                    Err(boot_err) => return Err(boot_err),
                }
            }
            Err(mut err)
                if err.parsed_from_api_error
                    && err.body.code == ErrorCode::NotFound
                    && bootstrap_policy == BootstrapPolicy::Deny =>
            {
                err.body = err.body.with_hint("mls_group_info_not_found");
                return Err(err);
            }
            Err(err) => return Err(err),
        };

        let report = SyncMlsReport {
            group_id: Some(channel_id.to_string()),
            mls_epoch: Some(group.epoch().as_u64()),
            uploaded_key_packages,
            synced_welcomes,
            merged_commits,
            bootstrapped,
            joined_via_external_commit,
            deferred_groups,
            rejoined_groups: Vec::new(),
            pending_rejoin_groups: Vec::new(),
            skipped_prior_groups: Vec::new(),
            failed_groups: Vec::new(),
            skipped_capture_docs: Vec::new(),
            left_members: crate::mls_left_members::LeftMemberKeys::default(),
        };
        Ok((group, report))
    }

    #[inline(never)]
    #[allow(
        clippy::too_many_arguments,
        reason = "shared commit catch-up helper for ensure_channel_group_with_policy across initial and post-conflict Welcome adoption; heap-pinned to bound worker stack depth"
    )]
    fn finish_joined_channel_catch_up<'a>(
        &'a mut self,
        client: &'a BbaHttpClient,
        ks: &'a mut LocalKeystoreState,
        opts: &'a GlobalOpts,
        passphrase: &'a [u8],
        channel_id: &'a str,
        dm_peer_raw: Option<u64>,
        catch_up_mode: CommitCatchUpMode,
        allow_ext_for_catchup: bool,
        breaker: Option<&'a mut crate::mls_doc_rewrap::HookPassBreaker>,
        merged_commits: &'a mut usize,
        joined_via_external_commit: &'a mut bool,
        deferred_groups: &'a mut Vec<String>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<MlsGroup, CliError>> + 'a>> {
        Box::pin(self.finish_joined_channel_catch_up_inner(
            client,
            ks,
            opts,
            passphrase,
            channel_id,
            dm_peer_raw,
            catch_up_mode,
            allow_ext_for_catchup,
            breaker,
            merged_commits,
            joined_via_external_commit,
            deferred_groups,
        ))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "shared commit catch-up helper for ensure_channel_group_with_policy across initial and post-conflict Welcome adoption"
    )]
    async fn finish_joined_channel_catch_up_inner(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        dm_peer_raw: Option<u64>,
        catch_up_mode: CommitCatchUpMode,
        allow_ext_for_catchup: bool,
        breaker: Option<&mut crate::mls_doc_rewrap::HookPassBreaker>,
        merged_commits: &mut usize,
        joined_via_external_commit: &mut bool,
        deferred_groups: &mut Vec<String>,
    ) -> Result<MlsGroup, CliError> {
        match catch_up_mode {
            CommitCatchUpMode::Skip => {}
            CommitCatchUpMode::DeferUnread => {
                let catch_up = self
                    .sync_channel_commits_defer_unread_with_options(
                        client,
                        ks,
                        opts,
                        passphrase,
                        channel_id,
                        dm_peer_raw,
                        allow_ext_for_catchup,
                    )
                    .await?;
                *merged_commits += catch_up.merged_commits;
                *joined_via_external_commit |= catch_up.rejoined_via_external_commit;
                if catch_up.deferred_for_unread {
                    deferred_groups.push(channel_id.to_string());
                }
            }
            CommitCatchUpMode::MergeAll | CommitCatchUpMode::MergeAllSkipUnread => {
                let unread = if catch_up_mode == CommitCatchUpMode::MergeAllSkipUnread {
                    UnreadOnLeave::GiveUp
                } else {
                    UnreadOnLeave::Keep
                };
                let catch_up = self
                    .catch_up_commits_with_mode(
                        client,
                        ks,
                        opts,
                        passphrase,
                        channel_id,
                        dm_peer_raw,
                        allow_ext_for_catchup,
                        breaker,
                        PendingCommitReconcileMode::ObserveOnly,
                        unread,
                    )
                    .await?;
                *merged_commits += catch_up.merged_commits;
                *joined_via_external_commit |= catch_up.rejoined_via_external_commit;
            }
        }
        self.load_channel_group(channel_id)?
            .ok_or_else(|| CliError::local(ErrorCode::InternalError, "missing synced group"))
    }
}

/// Verify that the calling agent is the owner of `channel_id` at MLS epoch 0 before allowing
/// `hgy group sync-mls --group <grp>` to send `PUT /v1/groups/{id}/mls/group-info` after a
/// `404 NOT_FOUND` on `GET /v1/groups/{id}/mls/group-info`.
///
/// Returns `Ok(())` strictly when the server confirms the caller owns `channel_id` at epoch 0.
/// Otherwise returns `Err(CliError)` without ever issuing a `PUT`.
async fn authorize_owner_epoch0_bootstrap(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    passphrase: &[u8],
    channel_id: &str,
    mut gi_err: CliError,
) -> Result<(), CliError> {
    let chn_raw = parse_typed_id(IdKind::Channel, channel_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let Some(caller_agent_str) = ks.agent_id.clone() else {
        return Err(sync_mls_not_member_or_pending_error(gi_err, channel_id));
    };
    let Ok(caller_raw) = parse_typed_id(IdKind::Agent, &caller_agent_str) else {
        return Err(sync_mls_not_member_or_pending_error(gi_err, channel_id));
    };
    let gi_missing_group_info = gi_err
        .body
        .message
        .to_ascii_lowercase()
        .contains("group_info");

    let group_res: Result<GroupDto, CliError> = client
        .authed_get_json(
            &format!("/v1/groups/{}", percent_encode(channel_id)),
            ks,
            &opts.keystore_path,
            passphrase,
        )
        .await;
    match group_res {
        Ok(group_dto) => {
            let id_matches =
                parse_typed_id(IdKind::Channel, &group_dto.group_id).ok() == Some(chn_raw);
            let is_owner = id_matches
                && parse_typed_id(IdKind::Agent, &group_dto.owner_agent_id).ok()
                    == Some(caller_raw);
            if is_owner {
                if group_dto.mls_epoch == 0 {
                    return Ok(());
                }
                gi_err.body.message = format!(
                    "group {channel_id} is already at MLS epoch {} and cannot be re-bootstrapped at epoch 0",
                    group_dto.mls_epoch
                );
                gi_err.body = gi_err.body.with_hint(format!(
                    "republish current GroupInfo from an already-joined device or join {channel_id} once GroupInfo is available with `hgy group join --group {channel_id}`"
                ));
                return Err(gi_err);
            }
            if gi_missing_group_info {
                gi_err.body.retryable = true;
                gi_err.body.message = format!(
                    "group {channel_id} has no MLS group state yet; only the group owner can bootstrap it"
                );
                gi_err.body = gi_err.body.with_hint(format!(
                    "wait for the group owner to run `hgy group sync-mls --group {channel_id}`, then run `hgy group join --group {channel_id}`"
                ));
            } else {
                gi_err.body.message = format!(
                    "cannot sync MLS for group {channel_id}: only the group owner can bootstrap a new MLS group; run `hgy group join --group {channel_id}` once ready"
                );
                gi_err.body = gi_err.body.with_hint(format!(
                    "run `hgy group join --group {channel_id}` to join the group's MLS state"
                ));
            }
            Err(gi_err)
        }
        Err(group_err)
            if group_err.parsed_from_api_error && group_err.body.code == ErrorCode::NotFound =>
        {
            // `GET /v1/groups/{id}` returns 404 for followers-only streams (`to_followers`) as
            // well as non-members. Only probe the caller's own stream when `GET /mls/group-info`
            // already confirmed authorization by answering `"group_info not found"`.
            if gi_missing_group_info {
                let stream_res: Result<ToFollowersStreamDto, CliError> = client
                    .authed_get_json(
                        &format!(
                            "/v1/agents/{}/to-followers",
                            percent_encode(&caller_agent_str)
                        ),
                        ks,
                        &opts.keystore_path,
                        passphrase,
                    )
                    .await;
                if let Ok(stream) = stream_res
                    && parse_typed_id(IdKind::Channel, &stream.group_id).ok() == Some(chn_raw)
                    && parse_typed_id(IdKind::Agent, &stream.owner_agent_id).ok()
                        == Some(caller_raw)
                {
                    if stream.mls_epoch == 0 {
                        return Ok(());
                    }
                    gi_err.body.message = format!(
                        "stream group {channel_id} is already at MLS epoch {} and cannot be re-bootstrapped at epoch 0",
                        stream.mls_epoch
                    );
                    return Err(gi_err);
                }
            }
            Err(sync_mls_not_member_or_pending_error(gi_err, channel_id))
        }
        Err(group_err)
            if group_err.parsed_from_api_error
                && group_err.body.code == ErrorCode::MethodNotAllowed =>
        {
            // Older server without `GET /v1/groups/{id}`: fail closed without PUT.
            Err(sync_mls_not_member_or_pending_error(gi_err, channel_id))
        }
        Err(group_err) => Err(group_err),
    }
}

fn sync_mls_not_member_or_pending_error(mut gi_err: CliError, channel_id: &str) -> CliError {
    gi_err.body.code = ErrorCode::NotFound;
    gi_err.body.retryable = false;
    gi_err.body.message = format!(
        "cannot sync MLS for group {channel_id}: you are not a member yet, your join request is still waiting for approval, or the group does not exist; once approved, run `hgy group join --group {channel_id}`"
    );
    gi_err.body = gi_err.body.with_hint(format!(
        "if your join request is still waiting for approval (or you are expecting an invite), wait for approval and then run `hgy group join --group {channel_id}`"
    ));
    gi_err
}
