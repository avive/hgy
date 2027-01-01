//! Stateful PQ-MLS Delivery Service client orchestration built on [`crate::mls_state`].
//!
//! Serializes all local OpenMLS state mutations under `.bba-mls-state.lock`, enforces
//! post-200-OK commit promotion (never mutating local ratchet state before server CAS success),
//! catches up missed commits with cryptographic signature & ACL verification on `409 Conflict`
//! (up to 3 retries), and automatically re-wraps cached Living Doc heads and `edit_instructions`
//! policies into `E+1` after admin member `Add` commits.

use crate::CliResultExt as _;
use crate::blocking_io::run_blocking;
use crate::client::{ApiRequest, CliError, percent_encode};
use crate::cmd_doctor::{ResolvedCommandGlobals, SafeCommandGlobalsInput};
use crate::ctx::Ctx;
use crate::dm_places::active_dms;
use crate::group_commit_judge::JudgedCommit;
use crate::group_statement_signing::StatementSigner;
use crate::group_statements::GroupStatementsInForce;
use crate::key_check::judge::{LeafVerdict, OwnDevice, RootChanged};
use crate::key_check::memory;
use crate::key_check::places::{DmPlace, dms_by_group, stream_agents};
use crate::keystore::{LocalKeystoreState, normalize_server_origin};
use crate::member_notice::{NewAgents, agents_of};
use crate::message_sender::{KnownDevices, MessageSender};
use crate::mls_epoch_change::{OutgoingDocs, ResyncReason, is_retryable_pre_ext_capture_err};
use crate::mls_epoch_drain::{EpochDrainProgress, EpochDrainShared};
use crate::mls_keep_unread::UnreadOnLeave;
use crate::mls_state::{
    BundleClaimStateV1, ChannelGroupIndexFileV1, ChannelPendingCommitFileV1, KeyHash,
    LeftOutReason, LoadedMlsState, LocalMlsStateV2, LockWait, MlsGroupStore, MlsStateError,
    MlsStateLock, PendingCommitReplayPayload, PendingKeyPackagesUploadV1, PendingLocalMlsCommit,
    PersistedMlsGroupState, RememberedKeysFileV1, RememberedKeysStore, StateOwner,
    acquire_mls_state_lock_as, canonical_group_id, open_remembered_keys,
    read_remembered_keys_readonly, resolve_mls_state_path, run_with_mls_lock,
};
use crate::mls_sync_commits::ExternalJoin;
use crate::{GlobalOpts, keystore_err, sign_request_in_worker, sign_request_parts_with_device};
use bba_crypto::{
    CarriedParts, CommitFacts, ExpectedMlsCommitTransition, ExpectedMlsDeviceIdentity,
    GroupTargetContext, JoinSetting, MlsAgentClient, MlsCommitExtV2SignInput,
    MlsDeviceBindingCredential, MlsGroup, MlsParts, MlsTreeLeafCredential,
    PersistedMlsClientSnapshot, PersistedMlsGroupSnapshot, ReceivedWelcome, SigningDevice,
    WelcomeAckContext, WelcomeJoinOutcome, WelcomeStage,
    canonical_mls_commit_expiry_cleanup_v2_bytes, canonical_mls_commit_ext_v2_bytes,
    canonical_mls_group_info_v2_bytes, inspect_mls_commit_message,
    inspect_mls_group_info_with_tree, inspect_mls_key_packages_batch, sha384, verify_ml_dsa_87,
};
use bba_proto::{
    AckMlsWelcomeRequestDto, AckMlsWelcomeResponseDto, CipherSuiteId,
    ClaimDeviceStateGenerationRequestDto, DeviceStateGenerationViewDto, ErrorCode, GroupDto,
    GroupInfoViewDto, HEADER_EPOCH_PRUNED, IdKind, MlsCommitRequestDto, MlsCommitViewDto,
    MlsWelcomeUploadDto, MlsWelcomeViewDto, PutGroupInfoRequestDto, ToFollowersStreamDto,
    UnreadMetaPageDto, UploadKeyPackageItemDto, UploadKeyPackagesRequestDto,
    UploadKeyPackagesResponseDto, b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// Maximum response body accepted for `GET /v1/groups/{id}/mls/group-info` (accommodating
/// up to 2,000-leaf CNSA 2.0 Level-5 out-of-band ratchet trees).
pub(crate) const MAX_GROUP_INFO_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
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

fn header_indicates_epoch_pruned(headers: &http::HeaderMap) -> bool {
    headers
        .get(HEADER_EPOCH_PRUNED)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
}

pub(crate) fn format_external_commit_resync_failure(rejoin_err: &CliError) -> String {
    if rejoin_err.body.code == ErrorCode::Forbidden
        && rejoin_err.body.hint.as_deref()
            == Some(crate::mls_sync_commits::READ_ONLY_RESTRICTED_HINT)
    {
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

/// A `GroupInfo` whose publisher and member devices were verified.
pub(crate) struct VerifiedGroupInfo {
    pub(crate) group_info: Vec<u8>,
    pub(crate) ratchet_tree: Option<Vec<u8>>,
    pub(crate) epoch: u64,
    pub(crate) group_id: Vec<u8>,
    /// The admin that approved this agent adds it: its place comes with a Welcome.
    pub(crate) add_follows: bool,
    /// The group's signed statements that it carries. Each still needs its own check.
    pub(crate) statements: MlsParts,
    /// Verified `(agent_id, device_id)` leaves currently present in the GroupInfo's ratchet tree.
    pub(crate) member_devices: Vec<(u64, u64)>,
    /// The same leaves, each with its credential and MLS key.
    pub(crate) leaves: Vec<MlsTreeLeafCredential>,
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
    /// A 1:1 DM, which has no signed statements. Either side may make its first `GroupInfo`.
    Dm,
    /// This command says who may join the group: `hgy group create`, or `hgy social stream enable`
    /// for the agent's own stream. The first `GroupInfo` carries the group's signed statements, and
    /// this device knows every setting in them from its own command. It needs nothing of what the
    /// server says.
    NewGroup(JoinSetting),
    /// The first setup of the group failed, and this command makes it up. Verify via
    /// `GET /v1/groups/{id}` that the calling agent is the group owner at MLS epoch 0 before
    /// sending `PUT /v1/groups/{id}/mls/group-info`. Non-owners and non-members fail closed without
    /// any `PUT`. The `GroupInfo` carries the settings that every new group has: this group owner,
    /// no admins, invite only.
    ///
    /// A followers-only stream is refused: its policy is in no other command than
    /// `hgy social stream enable`.
    OwnerOnly,
}

/// Controls how [`MlsSession::ensure_channel_group_with_policy`] handles server commits newer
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
pub(crate) async fn fetch_mls_commits_page(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    since_epoch: u64,
    limit: usize,
) -> Result<(Vec<MlsCommitViewDto>, http::HeaderMap), CliError> {
    let path = format!(
        "/v1/groups/{}/mls/commits?since_epoch={since_epoch}&limit={limit}",
        percent_encode(channel_id),
    );
    let res = ctx
        .send(&ApiRequest::get(&path).cap(MAX_MLS_COMMITS_RESPONSE_BYTES))
        .await?;
    Ok((res.decode_json()?, res.headers))
}

/// Controls how [`MlsSession::reconcile_pending_commit`] handles a staged local MLS commit when
/// `GET /v1/groups/{id}/mls/commits` shows no entry at `target_epoch` yet.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingCommitReconcileMode {
    /// Observe-only commit-log reconciliation: promotes our commit if `target_epoch` already holds
    /// it, clears staged state if a rival commit or pruned history won `target_epoch`, and leaves
    /// undecided staged state untouched without ever replaying `POST /v1/groups/{id}/mls/commit`.
    #[default]
    ObserveOnly,
    /// Explicit recovery reconciliation: when `target_epoch` is still empty on the server, replays
    /// the persisted staged commit via `POST /v1/groups/{id}/mls/commit` and clears it on any
    /// definitive structured non-5xx refusal without a CAS `actual=` hint. For `sync-mls` and
    /// `remove-member`, and at the start of [`MlsSession::commit_add_agents`] and
    /// [`MlsSession::commit_remove_agents_with_breaker`], whichever command calls them: a commit
    /// whose answer was lost must be sent again. A read never sends a commit again.
    ReplayIfUndecided,
    /// The same, but the commit stays staged while a message from another agent is unread. For what
    /// `hgy` does for a group by itself, and for `hgy group sync-mls`.
    ReplayUnlessUnread,
}

/// How a device keeps its state for one group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BundleStanding {
    /// On its own disk.
    NoBundle,
    /// In a state bundle that has the group's epoch.
    UpToDate,
    /// In a state bundle, and the last commit in the group isn't in it yet. No other commit goes out
    /// before the agent has packed and unpacked a new one.
    NeedsNewBundle,
}

/// Bare command tail for packing a new state bundle (the agent fills in the path), kept as data
/// until rendered with caller globals.
pub(crate) const PACK_BUNDLE_TAIL: &str = "bundle pack --out <path>";
/// Bare command tail for unpacking a state bundle, kept as data until rendered with caller globals.
pub(crate) const UNPACK_BUNDLE_TAIL: &str = "bundle unpack --in <path>";

impl BundleStanding {
    /// What the agent does so that a commit of the group goes out, as commands in the order in which
    /// they work, carrying the caller's safe non-default global flags on every printed command and
    /// validating `channel_id` before inserting it.
    pub(crate) fn steps_to_commit_with_globals(
        self,
        channel_id: &str,
        has_unread: bool,
        cmd_globals: &ResolvedCommandGlobals,
    ) -> String {
        let mut steps = Vec::new();
        if has_unread {
            let read_cmd = format_group_read_command(cmd_globals, channel_id, true);
            steps.push(format!("read its messages with `{read_cmd}`"));
        }
        if self == Self::NeedsNewBundle {
            let pack_cmd = cmd_globals.format_cmd(PACK_BUNDLE_TAIL);
            let unpack_cmd = cmd_globals.format_cmd(UNPACK_BUNDLE_TAIL);
            steps.push(format!(
                "pack a new state bundle with `{pack_cmd}`, save it, and unpack it with `{unpack_cmd}`"
            ));
        }
        let sync_cmd = format_sync_mls_command(cmd_globals, Some(channel_id), false, false);
        steps.push(format!("run `{sync_cmd}`"));
        if self != Self::NoBundle {
            steps.push("pack and save the bundle again".to_owned());
        }
        cmd_globals.warn_if_omitted();
        format!("To send it, {}.", steps.join(", then "))
    }
}

/// Options controlling how [`MlsSession::reconcile_pending_commit`] reconciles a staged
/// [`PendingLocalMlsCommit`]. The default observes, and saves unread messages.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct PendingCommitReconcileOptions<'a> {
    pub mode: PendingCommitReconcileMode,
    /// When `Some(targets)`, the caller is an active `remove-member` command targeting those exact
    /// agent IDs; if a prior staged removal covering a subset of `targets` (with no device removal)
    /// lost its epoch to a rival commit or was pruned, warn and clear so the caller can catch up
    /// and re-stage the removal in one command instead of failing with `CONFLICT`.
    pub restaging_remove_agents: Option<&'a [String]>,
    /// `true` during an in-command CAS `409` retry inside `commit_remove_agents_with_breaker` for
    /// the commit just staged in this invocation, suppressing the misleading `"was NOT applied"`
    /// warning while the command immediately clears, catches up, and retries (or returns the CAS
    /// conflict directly).
    pub in_command_cas_retry: bool,
    /// What to do with the unread messages of the epoch that a promoted commit ends.
    pub unread: UnreadOnLeave,
}

/// How [`MlsSession::catch_up_commits`] moves a group on to the server's latest epoch.
///
/// The defaults are the safe choice: rejoin a group that can't be followed, never send a commit of
/// ours again, and save the unread messages of an epoch before a commit ends it. One loss remains:
/// a rejoin doesn't save them when the group is inactive on this device, or when the server says
/// that the next commit is gone.
pub(crate) struct CatchUpOptions<'a> {
    /// `false` returns an error where the group would be rejoined by External Commit: a rejoin
    /// skips the unread messages of a Welcome that is still pending, and work that another command
    /// does on the side never starts an epoch.
    pub allow_external_commit: bool,
    pub pending_commit: PendingCommitReconcileMode,
    pub unread: UnreadOnLeave,
    /// The hook budget that a command shares between its passes over the documents.
    pub breaker: Option<&'a mut crate::mls_doc_rewrap::HookPassBreaker>,
}

impl Default for CatchUpOptions<'_> {
    fn default() -> Self {
        Self {
            allow_external_commit: true,
            pending_commit: PendingCommitReconcileMode::default(),
            unread: UnreadOnLeave::default(),
            breaker: None,
        }
    }
}

/// Optional async per-epoch callback run by [`MlsSession::catch_up_commits_with_epoch_hook`] after
/// entering an epoch so continuing members decrypt every unread message of that epoch in a
/// blocking worker before retiring its keys.
pub(crate) enum EpochHook<'a> {
    None,
    Drain {
        shared: Arc<EpochDrainShared>,
        progress: &'a mut EpochDrainProgress,
    },
}

impl EpochHook<'_> {
    /// Run the per-epoch decryption hook behind a non-inlined boxed future so `walk_commits`
    /// never embeds eight `EpochHook` state machines on the Tokio worker stack.
    #[inline(never)]
    pub(crate) fn run<'a>(
        &'a mut self,
        session: &'a mut MlsSession,
        group: MlsGroup,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<MlsGroup, CliError>> + Send + 'a>>
    {
        match self {
            Self::None => Box::pin(std::future::ready(Ok(group))),
            Self::Drain { shared, progress } => {
                session.decrypt_epoch_batch_async(group, Arc::clone(shared), progress)
            }
        }
    }
}

fn missing_mls_group_error() -> CliError {
    CliError::local(
        ErrorCode::InternalError,
        "local MLS group handle is unavailable after an interrupted or failed worker; reopen hgy",
    )
}

pub(crate) fn take_mls_group(slot: &mut Option<MlsGroup>) -> Result<MlsGroup, CliError> {
    slot.take().ok_or_else(missing_mls_group_error)
}

pub(crate) fn mls_group_ref(slot: &Option<MlsGroup>) -> Result<&MlsGroup, CliError> {
    slot.as_ref().ok_or_else(missing_mls_group_error)
}

pub(crate) fn mls_group_mut(slot: &mut Option<MlsGroup>) -> Result<&mut MlsGroup, CliError> {
    slot.as_mut().ok_or_else(missing_mls_group_error)
}

/// How [`MlsSession::sync_channel_commits_defer_unread`] checks a group for new commits. It stops at
/// a commit that would end an epoch with unread messages, so it has no choice to make about them.
/// When it has to rejoin the group, it does so without saving them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DeferUnreadOptions {
    /// See [`CatchUpOptions::allow_external_commit`].
    pub allow_external_commit: bool,
    pub pending_commit: PendingCommitReconcileMode,
    /// Print no notice about waiting commits, and don't look up the DM to name in it: for work that
    /// another command does on the side, such as the re-seal in `hgy inbox`.
    pub quiet: bool,
}

impl Default for DeferUnreadOptions {
    fn default() -> Self {
        Self {
            allow_external_commit: true,
            pending_commit: PendingCommitReconcileMode::default(),
            quiet: false,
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
    let mut err = CliError::local(ErrorCode::Conflict, message).with_hint(hint);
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

/// Return `true` when the server refused the `Idempotency-Key` itself: an earlier request used it, or
/// is still running with it. A newer epoch changes nothing about that, so the same send must not be
/// tried again.
pub(crate) fn is_idempotency_key_conflict(err: &CliError) -> bool {
    err.body.code == ErrorCode::Conflict
        && matches!(
            err.body.hint.as_deref(),
            Some("idempotency_key_reused_with_different_payload" | "idempotency_request_in_flight")
        )
}

/// Gate 4 conflict classifier for state-bundle-managed devices: on any HTTP `409 Conflict`
/// from a write endpoint, mark `retryable = false`, preserve idempotency conflict hints verbatim,
/// and classify epoch/version conflicts as `bundle_epoch_changed_reread_before_send` instead of
/// running `MergeAll` catch-up and retrying silently.
pub(crate) fn bundle_epoch_conflict_error(err: CliError) -> CliError {
    let mut stop = err;
    stop.body.retryable = false;
    if !is_idempotency_key_conflict(&stop) {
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
    ctx: &mut Ctx<'_>,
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
    let page: UnreadMetaPageDto = ctx.get_json(&path).await?;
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

/// Hint code on `hgy`'s own refusal of an MLS `group_id` that another group already holds on
/// this device. A Welcome that meets it can never be joined.
const MLS_GROUP_ID_COLLISION_HINT: &str = "mls_group_id_collision";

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
        && err.body.hint.as_deref() == Some("device_removed_from_group")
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
    disk_file: Option<ChannelPendingCommitFileV1>,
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

/// Whether a cleared staged MLS commit is confirmed not applied on the server or could not be
/// verified because `target_epoch` was pruned from the commit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DroppedStagedCommitOutcome {
    /// Confirmed not applied on the server (rival commit occupied `target_epoch`, server
    /// definitively refused commit replay, or orphan without header while `target_epoch` is empty
    /// on the server).
    ConfirmedNotApplied(&'static str),
    /// `target_epoch` was pruned from the server commit log before reconciliation, so `hgy` cannot
    /// tell from the commit log whether our own commit landed and was pruned later or lost to a
    /// rival commit.
    OutcomeUnknownPruned,
}

/// Whether the server's commits remove every agent that a staged commit was to remove.
fn members_are_removed(payload: &PendingCommitReplayPayload, commits: &[MlsCommitViewDto]) -> bool {
    payload.remove_agent_ids.iter().all(|agent_id| {
        commits
            .iter()
            .any(|commit| commit.remove_agent_ids.contains(agent_id))
    })
}

pub(crate) fn checked_channel_id(raw: &str) -> Option<String> {
    if !crate::text_fence::is_safe_typed_id(IdKind::Channel, raw) {
        return None;
    }
    let id = parse_typed_id(IdKind::Channel, raw).ok()?;
    let canonical = format_typed_id(IdKind::Channel, id);
    (canonical == raw).then_some(canonical)
}

pub(crate) fn checked_agent_id(raw: &str) -> Option<String> {
    if !crate::text_fence::is_safe_typed_id(IdKind::Agent, raw) {
        return None;
    }
    let id = parse_typed_id(IdKind::Agent, raw).ok()?;
    let canonical = format_typed_id(IdKind::Agent, id);
    (canonical == raw).then_some(canonical)
}

fn checked_dm_id(raw: &str) -> Option<String> {
    if !crate::text_fence::is_safe_typed_id(IdKind::Dm, raw) {
        return None;
    }
    let id = parse_typed_id(IdKind::Dm, raw).ok()?;
    let canonical = format_typed_id(IdKind::Dm, id);
    (canonical == raw).then_some(canonical)
}

/// Format a caller-qualified `hgy group sync-mls ...` command after canonically validating
/// `channel_id` as `IdKind::Channel`. Falls back to bare `group sync-mls` (preserving
/// `--skip-unread` when set) if `channel_id` is absent or fails typed-ID validation.
pub(crate) fn format_sync_mls_command(
    cmd_globals: &ResolvedCommandGlobals,
    channel_id: Option<&str>,
    with_group_flag: bool,
    skip_unread: bool,
) -> String {
    let mut tail = String::from("group sync-mls");
    if let Some(valid_channel) = channel_id.and_then(checked_channel_id) {
        if with_group_flag {
            tail.push_str(" --group ");
        } else {
            tail.push(' ');
        }
        tail.push_str(&valid_channel);
    }
    if skip_unread {
        tail.push_str(" --skip-unread");
    }
    cmd_globals.format_cmd(&tail)
}

/// Format a caller-qualified `hgy group read <grp> [--unread]` command after canonically
/// validating `channel_id`, falling back to `group list` if malformed.
pub(crate) fn format_group_read_command(
    cmd_globals: &ResolvedCommandGlobals,
    channel_id: &str,
    unread: bool,
) -> String {
    let tail = match checked_channel_id(channel_id) {
        Some(valid_channel) if unread => format!("group read {valid_channel} --unread"),
        Some(valid_channel) => format!("group read {valid_channel}"),
        None => "group list".to_string(),
    };
    cmd_globals.format_cmd(&tail)
}

/// Format a caller-qualified `hgy group read <grp> --since` prefix after canonically validating
/// `channel_id`, falling back to `group list` if malformed.
pub(crate) fn format_group_read_since_prefix(
    cmd_globals: &ResolvedCommandGlobals,
    channel_id: &str,
) -> String {
    let tail = match checked_channel_id(channel_id) {
        Some(valid_channel) => format!("group read {valid_channel} --since"),
        None => "group list".to_string(),
    };
    cmd_globals.format_cmd(&tail)
}

/// Format a caller-qualified `hgy dm read <dm>` or `hgy group read <grp>` command after
/// canonically validating the typed ID, falling back to `dm list` / `group list` if malformed.
pub(crate) fn format_dm_or_group_read_command(
    cmd_globals: &ResolvedCommandGlobals,
    dm_id: Option<&str>,
    channel_id: &str,
) -> String {
    match dm_id {
        Some(dm) => {
            let tail = match checked_dm_id(dm) {
                Some(valid_dm) => format!("dm read {valid_dm}"),
                None => "dm list".to_string(),
            };
            cmd_globals.format_cmd(&tail)
        }
        None => format_group_read_command(cmd_globals, channel_id, false),
    }
}

/// Format a caller-qualified `hgy group join <grp>` command after canonically validating
/// `channel_id`, falling back to `group list` if malformed.
pub(crate) fn format_group_join_command(
    cmd_globals: &ResolvedCommandGlobals,
    channel_id: &str,
) -> String {
    let tail = match checked_channel_id(channel_id) {
        Some(valid_channel) => format!("group join {valid_channel}"),
        None => "group list".to_string(),
    };
    cmd_globals.format_cmd(&tail)
}

/// Format a caller-qualified `hgy group join --group <grp>` command after canonically validating
/// `channel_id`, falling back to `group list` if malformed.
pub(crate) fn format_group_join_flag_command(
    cmd_globals: &ResolvedCommandGlobals,
    channel_id: &str,
) -> String {
    let tail = match checked_channel_id(channel_id) {
        Some(valid_channel) => format!("group join --group {valid_channel}"),
        None => "group list".to_string(),
    };
    cmd_globals.format_cmd(&tail)
}

/// Suggested CLI command to re-apply a staged removal that was not committed, returning `None`
/// if the group ID or any target agent ID fails canonical typed-ID validation.
///
/// A removal of agents that can't enter any more keeps `--expired-only`. Without it the same command
/// needs the right to ban, and it bans an agent that has come back in the meantime.
pub(crate) fn format_removal_rerun_command(
    channel_id: &str,
    payload: Option<&PendingCommitReplayPayload>,
    cmd_globals: &ResolvedCommandGlobals,
) -> Option<String> {
    let valid_channel = checked_channel_id(channel_id)?;
    if let Some(p) = payload
        && !p.remove_agent_ids.is_empty()
    {
        let mut valid_agents = Vec::with_capacity(p.remove_agent_ids.len());
        for id in &p.remove_agent_ids {
            valid_agents.push(checked_agent_id(id)?);
        }
        let agent_flags = valid_agents
            .iter()
            .map(|id| format!("--agent {id}"))
            .collect::<Vec<_>>()
            .join(" ");
        let expired_only = if p.remove_if_expired_only {
            " --expired-only"
        } else {
            ""
        };
        Some(cmd_globals.format_cmd(&format!(
            "group remove-member --group {valid_channel} {agent_flags}{expired_only}"
        )))
    } else if payload.is_some_and(|p| p.remove_device_id.is_some()) {
        Some(cmd_globals.format_cmd(&format!("group sync-mls {valid_channel}")))
    } else {
        Some(cmd_globals.format_cmd(&format!(
            "group remove-member --group {valid_channel} --agent <agt_id>"
        )))
    }
}

fn evaluate_unsettled_staged_commit_removal(
    header: Option<&PendingLocalMlsCommit>,
    loaded_group: Option<&MlsGroup>,
    disk_read: Result<Option<ChannelPendingCommitFileV1>, CliError>,
    commit_matches: impl FnOnce(&MlsGroup, &[u8]) -> bool,
) -> Option<(u64, u64, Option<PendingCommitReplayPayload>)> {
    let staged_epochs = loaded_group.and_then(|g| {
        g.pending_commit()
            .map(|p| (g.epoch().as_u64(), p.epoch().as_u64()))
    });
    let payload_carries_removal = |p: &PendingCommitReplayPayload| {
        !p.remove_agent_ids.is_empty() || p.remove_device_id.is_some()
    };

    // 1. Live OpenMLS staged commit is authoritative whenever the group is loaded: even when
    //    `pending_commits[channel_id]` is missing or stale, verify `.pending.enc` against the
    //    live staged commit and fail closed whenever removal status cannot be disproved.
    if let Some((local_ep, target_ep)) = staged_epochs {
        let group = loaded_group?;
        return match disk_read {
            Ok(Some(f)) if f.expected_epoch == local_ep => {
                let matches_staged = commit_matches(group, &f.payload.commit_bytes);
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
            let strictly_behind =
                loaded_group.is_some_and(|g| g.epoch().as_u64() > f.expected_epoch);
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

fn build_unsettled_removal_refusal_error(
    channel_id: &str,
    operation: &str,
    cur_ep: u64,
    target_ep: u64,
    staged_payload: Option<&PendingCommitReplayPayload>,
    cmd_globals: &ResolvedCommandGlobals,
) -> CliError {
    let valid_channel = checked_channel_id(channel_id);
    let safe_channel = crate::text_fence::plain_typed_id(IdKind::Channel, channel_id);
    let rerun_cmd = format_removal_rerun_command(channel_id, staged_payload, cmd_globals);
    let sync_cmd = valid_channel
        .as_deref()
        .map(|c| cmd_globals.format_cmd(&format!("group sync-mls {c}")));
    let mut err = match (rerun_cmd, sync_cmd) {
        (Some(rerun_cmd), Some(sync_cmd)) => {
            cmd_globals.warn_if_omitted();
            CliError::local(
                ErrorCode::Conflict,
                format!(
                    "unsettled staged member-removal MLS commit for {safe_channel} (epoch {cur_ep} -> {target_ep}); refusing `{operation}` at the pre-removal epoch — re-run `{rerun_cmd}` (or `{sync_cmd}`) to finish or reconcile the removal first"
                ),
            )
            .with_hint(format!(
                "re-run `{rerun_cmd}` (replays, verifies, and re-stages on rival commit) or run `{sync_cmd}` before retrying"
            ))
        }
        (None, Some(sync_cmd)) => {
            cmd_globals.warn_if_omitted();
            CliError::local(
                ErrorCode::Conflict,
                format!(
                    "unsettled staged member-removal MLS commit for {safe_channel} (epoch {cur_ep} -> {target_ep}); refusing `{operation}` at the pre-removal epoch — run `{sync_cmd}` to finish or reconcile the removal first"
                ),
            )
            .with_hint(format!("run `{sync_cmd}` before retrying"))
        }
        _ => CliError::local(
            ErrorCode::Conflict,
            format!(
                "unsettled staged member-removal MLS commit for {safe_channel} (epoch {cur_ep} -> {target_ep}); refusing `{operation}` at the pre-removal epoch until the removal is settled"
            ),
        ),
    };
    err.body.retryable = true;
    err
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
#[derive(Debug, Clone, Default)]
pub(crate) struct CatchUpOutcome {
    pub merged_commits: usize,
    pub rejoined_via_external_commit: bool,
    pub deferred_for_unread: bool,
    /// Transport/network failure or request timeout hit during best-effort post-merge group log
    /// resealing. Committed epoch progress is already saved on disk; multi-group sweeps inspect
    /// this field to stop immediately instead of issuing another stalled request.
    pub post_merge_network_error: Option<CliError>,
}

impl CatchUpOutcome {
    /// The device rejoined the group, which counts as one of the `merged_commits`, carrying any
    /// transport/timeout error hit during post-rejoin group log resealing.
    pub(crate) fn rejoined_with_network_error(
        merged_commits: usize,
        post_merge_network_error: Option<CliError>,
    ) -> Self {
        Self {
            merged_commits,
            rejoined_via_external_commit: true,
            deferred_for_unread: false,
            post_merge_network_error,
        }
    }
}

/// Result of reconciling a locally staged pending MLS commit.
#[derive(Debug, Clone, Default)]
pub(crate) struct PendingCommitReconcileOutcome {
    pub promoted: bool,
    pub post_merge_network_error: Option<CliError>,
}

/// What a commit changes, as its sender signed it.
struct SignedChanges {
    added_agents: Vec<u64>,
    removed_agents: Vec<u64>,
    removed_device: Option<u64>,
}

/// Another member's commit, checked and ready to be merged.
struct PreparedCommit {
    bytes: Vec<u8>,
    /// The time its sender signed, or else the time hg stored it. The keys in it must have been valid
    /// then. `0` when neither is known, and then the current time counts.
    accept_secs: u64,
    /// The only changes that its sender signed for. `Err` says why the commit can't be checked, and
    /// then it can't be merged.
    expected: Result<ExpectedMlsCommitTransition, String>,
    /// The signing key of the device that sent it.
    committer_key: Vec<u8>,
    /// The devices that it adds and whose keys hg no longer has, because their accounts are deleted.
    /// Their leaves are applied, and nobody can verify them.
    keys_gone: HashSet<(u64, u64)>,
    /// What the check by the group's rules allowed. `None` in a DM.
    judged: Option<JudgedCommit>,
    /// Whether the check fetched keys, which aren't saved yet.
    fetched_keys: bool,
}

impl PreparedCommit {
    /// A commit that can't be checked. The device then has to join the group again.
    fn unusable(bytes: Vec<u8>, accept_secs: u64, why: String) -> Self {
        Self {
            bytes,
            accept_secs,
            expected: Err(why),
            committer_key: Vec::new(),
            keys_gone: HashSet::new(),
            judged: None,
            fetched_keys: false,
        }
    }

    fn merge_into(
        &self,
        mls: &MlsAgentClient,
        group: &mut MlsGroup,
        device_keys: &HashMap<(u64, u64), Vec<u8>>,
    ) -> Result<(), bba_crypto::CryptoError> {
        let expected = match &self.expected {
            Ok(expected) => expected,
            Err(why) => return Err(bba_crypto::CryptoError::Mls(why.clone())),
        };
        let committer = (expected.committer_agent_id, expected.committer_device_id);
        let key_of = |agent, device| {
            if (agent, device) == committer {
                Some(self.committer_key.clone())
            } else {
                device_keys.get(&(agent, device)).cloned()
            }
        };
        if self.accept_secs > 0 {
            mls.merge_verified_commit_bytes_at(
                group,
                &self.bytes,
                expected,
                self.accept_secs,
                key_of,
                |agent, device| self.keys_gone.contains(&(agent, device)),
            )?;
        } else {
            mls.merge_verified_commit_bytes(group, &self.bytes, expected, key_of)?;
        }
        Ok(())
    }
}

/// The signing key of `device` in the parts of a commit: from the device's proof, or the key alone.
fn key_carried_by(commit: &[u8], device: SigningDevice) -> Option<Vec<u8>> {
    let parts = inspect_mls_commit_message(commit).ok()?.parts;
    let proof = parts.proof_of(device).map(|proof| &proof.signing_pubkey);
    let key = proof.or_else(|| parts.key_of(device).map(|key| &key.signing_pubkey));
    key.cloned()
}

/// Per-channel failure entry recorded when bare `hgy group sync-mls` isolates a channel error
/// so healthy channels continue syncing.
#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct SyncChannelFailure {
    pub group_id: String,
    pub code: ErrorCode,
    pub message: String,
    /// Underlying per-group error retryability; skipped in JSON output so `failed_groups` rows
    /// keep their exact wire shape while the aggregate exit error preserves non-retryability.
    #[serde(skip)]
    pub retryable: bool,
    /// Optional remedy hint from the underlying per-group error; skipped in JSON output so
    /// `failed_groups` rows keep their exact wire shape while the aggregate exit error carries it.
    #[serde(skip)]
    pub hint: Option<String>,
}

impl SyncChannelFailure {
    pub(crate) fn from_cli_error(group_id: String, err: CliError) -> Self {
        Self {
            group_id,
            code: err.body.code,
            message: err.body.message,
            retryable: err.body.retryable,
            hint: err.body.hint,
        }
    }

    pub(crate) fn from_cli_error_ref(group_id: String, err: &CliError) -> Self {
        Self {
            group_id,
            code: err.body.code,
            message: err.body.message.clone(),
            retryable: err.body.retryable,
            hint: err.body.hint.clone(),
        }
    }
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
    /// `<3`-attempt `403`/`409`/`400`) and remain pending on the server, and DMs whose Welcome led
    /// into a group with a third agent (`KEY_CHECK_FAILED`, acknowledged). Callers MUST NOT fall
    /// through to External Commit for any channel in this map.
    pub paused_channels: HashMap<String, CliError>,
    /// Channels whose pending Welcome caused Welcome sync to stop early (transport, non-JSON,
    /// `429`, `503`, or `5xx`), leaving this channel and any later unread Welcome pages
    /// unexamined. Bare `sync-mls` MUST suppress External Commit for all channels and surface
    /// these channels in `failed_groups` so the command exits non-zero.
    pub early_stop_channels: BTreeMap<String, CliError>,
    /// `true` when Welcome sync returned early before scanning all pending Welcome pages.
    pub stopped_early: bool,
    /// First transport/network failure or request timeout (`is_network_or_timeout_err`) hit during
    /// Welcome sync (`GroupInfo`, role check, or Welcome ACK/discard), paired with its channel ID.
    /// Ordinary HTTP errors (`429`/`503`/`5xx`) leave this `None`.
    pub transport_error: Option<(String, CliError)>,
}

/// Locked, decrypted single-device OpenMLS client session owning the `.bba-mls-state.lock`
/// advisory lock across one CLI command execution.
pub(crate) struct MlsSession {
    path: PathBuf,
    keystore_path: PathBuf,
    /// Caller's safe non-secret global flags resolved inside the blocking open worker for formatting
    /// local same-account recovery commands without extra worker hops.
    pub(crate) cmd_globals: ResolvedCommandGlobals,
    _lock: Option<MlsStateLock>,
    pub state: LocalMlsStateV2,
    pub group_store: MlsGroupStore,
    pub group_index: ChannelGroupIndexFileV1,
    group_index_dirty: bool,
    mls: Option<MlsAgentClient>,
    pub channel_group_ids: BTreeMap<String, Vec<u8>>,
    pub self_agent_id: String,
    pub self_agent_raw: u64,
    pub self_device_id: String,
    pub self_device_raw: u64,
    pub self_device_pubkey: Vec<u8>,
    pub(crate) remembered_keys: RememberedKeysStore,
    /// The content of a new file of remembered keys. It waits for `mls-state.enc`, which holds the
    /// key of that file.
    pub(crate) new_remembered_keys: Option<RememberedKeysFileV1>,
    /// The DMs that this device remembers, by the ID of their group.
    pub(crate) dms_by_group: HashMap<u64, DmPlace>,
    /// The agent of each followers-only stream that this device remembers, by the ID of its group.
    pub(crate) stream_agents: HashMap<u64, u64>,
    /// The Root key that this device remembers for each agent, as its identity hash.
    pub(crate) remembered_identities: HashMap<u64, KeyHash>,
    /// The group that this run joins by hand.
    pub(crate) joined_by_hand: Option<String>,
    /// The signing key of each device, also of one that this device doesn't accept.
    pub(crate) device_keys: HashMap<(u64, u64), Vec<u8>>,
    /// What this device makes of each device.
    pub(crate) leaf_verdicts: HashMap<(u64, u64), LeafVerdict>,
    /// The devices that an answer in this session was about.
    pub(crate) answered_devices: HashSet<(u64, u64)>,
    pub(crate) fetched_agents: HashSet<u64>,
    pub(crate) active_device_ids_by_agent: HashMap<u64, Vec<u64>>,
    /// The agents that an answer of this run showed with another Root key than the remembered one.
    pub(crate) root_changed: HashMap<u64, RootChanged>,
    /// The devices that this run didn't add to a group, by agent.
    pub(crate) left_out_of_adds: BTreeMap<u64, BTreeMap<u64, LeftOutReason>>,
    /// The groups whose member keys this session asked for, with the server's error where it refused.
    pub(crate) asked_member_keys: HashMap<String, Option<CliError>>,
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
    /// Who came into each group while this session applied its commits.
    pub(crate) new_agents: HashMap<String, NewAgents>,
    /// Shared best-effort profile-name lookup budget (32 distinct lookups, 3 s wall-clock
    /// deadline) reused across join notices, message senders, and `--latest` pages of one read.
    pub(crate) name_lookup_budget: crate::key_check::names::NameLookupBudget,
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
    /// Core `mls-state.enc` state captured under `.bba-mls-state.lock` before unlocking, so
    /// read-only callers such as `hgy inbox --unread` inspect pending/kept rows without holding
    /// the lock across HTTP calls or recovery reads.
    state: LocalMlsStateV2,
    /// Kept decrypted payloads by `(channel_id, msg_id)`, retained in
    /// `pending_undecrypted_messages` (for example after a `hook_deferred` or
    /// `UnsupportedVersion` burned-on-read inbox delivery already advanced the disk ratchet).
    kept_decrypted: ReadBackPayloads,
    /// Cached decrypted payloads by `(channel_id, msg_id)` from `cached_messages`, loaded only for
    /// the messages a caller asked for (the dead-letter rows a replay reads back).
    cached_decrypted: ReadBackPayloads,
    /// Each group's private name as this device last verified it (its `<grp_id>.name.enc`
    /// record, design doc 16 §3.3), by canonical group ID.
    group_names: BTreeMap<String, crate::group_name::GroupNameStatus>,
    /// Verified local decryption evidence `(channel_id, msg_id)` from `cached_messages` (excluding
    /// pre-delivery scheduled-DM placeholders) so `TooDistantInThePast` on a read-only inbox check
    /// labels a message `(already decrypted locally)` strictly when this device actually decrypted
    /// that specific `(channel_id, msg_id)` and never for a skipped unread generation.
    decrypted_msg_ids: std::collections::BTreeSet<(String, String)>,
    /// The agent of each followers-only stream that this device remembers, by the ID of its group.
    pub(crate) stream_agents: HashMap<u64, u64>,
    /// What this device knew about other devices when the view was opened.
    device_keys: HashMap<(u64, u64), Vec<u8>>,
    leaf_verdicts: HashMap<(u64, u64), LeafVerdict>,
    /// Current local MLS epoch per non-forgetting indexed group (canonical group ID -> epoch).
    group_epochs: BTreeMap<String, u64>,
    /// Verified local group log cache index (`canonical group ID -> { entry number -> writer_agent_raw }`)
    /// so `hgy inbox --unread` treats older-epoch log entries printable from `.log-cache.enc` as
    /// readable without reopening `.log-cache.enc` on the async runtime.
    log_cached_entry_writers: BTreeMap<String, BTreeMap<u64, u64>>,
    /// Whether this device keeps its MLS state in a state bundle (`bundle-claim.enc` exists).
    has_state_bundle: bool,
}

/// Newest non-expired cached decrypted text message for a group or DM backing group, read from
/// `mls-state.enc` without opening `<grp_id>.enc` files, mutating OpenMLS ratchets, or issuing
/// network calls. Carries the full raw MLS payload bytes so callers screen every readable field
/// (body, reply excerpt, quoted text) through the same `[post_decrypt]` pipeline as `dm read`,
/// plus `expires_at_ms` so disappearing deadlines are rechecked before emission.
pub(crate) struct LatestCachedMlsMessage {
    pub event_id: String,
    pub sender: MessageSender,
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub raw_payload_bytes: Zeroizing<Vec<u8>>,
}

/// A decrypted payload that this device still holds, scrubbed on drop.
pub(crate) struct HeldPayload {
    pub(crate) sender_agent_id: Option<String>,
    pub(crate) sender_device_id: Option<String>,
    pub(crate) raw_payload: Zeroizing<Vec<u8>>,
}

/// Held payloads by `(channel_id, msg_id)`.
type ReadBackPayloads = BTreeMap<(String, String), HeldPayload>;

impl ReadOnlyMlsSnapshot {
    /// [`MlsSession::stream_agent_of`], as this view was opened.
    pub(crate) fn stream_agent_of(&self, channel_id: &str) -> Option<String> {
        crate::stream_places::stream_agent_in(&self.stream_agents, channel_id)
    }

    /// Current local MLS epoch of `channel_id` in this device's verified `index.enc`, if joined.
    pub(crate) fn local_group_epoch(&self, channel_id: &str) -> Option<u64> {
        let canon = MlsSession::canonical_channel_key(channel_id);
        self.group_epochs.get(&canon).copied()
    }

    /// Whether this device keeps its MLS state in a state bundle (`bundle-claim.enc` exists).
    pub(crate) fn has_state_bundle(&self) -> bool {
        self.has_state_bundle
    }

    /// Returns `true` when this device holds a digest-verified local `.log-cache.enc` entry for
    /// `channel_id` matching `(number, writer_agent_raw)`, meaning `hgy group log` can display
    /// that entry even while the server's row is still sealed under an older epoch.
    pub(crate) fn has_cached_log_entry(
        &self,
        channel_id: &str,
        number: u64,
        writer_agent_raw: u64,
    ) -> bool {
        let canon = MlsSession::canonical_channel_key(channel_id);
        self.log_cached_entry_writers
            .get(&canon)
            .and_then(|entries| entries.get(&number))
            .is_some_and(|&w| w == writer_agent_raw)
    }

    /// Acquire `.bba-mls-state.lock`, load and verify an existing `mls-state.enc` + `index.enc`
    /// plus local `.log-cache.enc` entry indexes for `hgy inbox --unread` off Tokio worker
    /// threads (bounded by `max_wait`), and release `.bba-mls-state.lock` strictly before
    /// returning.
    pub(crate) async fn open_if_exists_for_unread_scan_async(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
        max_wait: Option<Duration>,
    ) -> Result<Option<Self>, CliError> {
        let params = MlsOpenParams::from_opts(opts, ks, passphrase);
        run_blocking("open readonly mls snapshot for unread scan", move || {
            let empty_groups = std::collections::BTreeSet::new();
            let empty_cached = std::collections::BTreeSet::new();
            Self::open_if_exists_with_cached_params(
                &params,
                &empty_groups,
                &empty_cached,
                true,
                max_wait,
            )
        })
        .await
    }

    /// Acquire `.bba-mls-state.lock`, load and verify an existing `mls-state.enc` + `index.enc`
    /// plus strictly the requested `group_ids` off Tokio worker threads (bounded by `max_wait`),
    /// and release `.bba-mls-state.lock` strictly before returning. Returns `Ok(None)` without
    /// initializing a new file when `mls-state.enc` does not exist.
    pub(crate) async fn open_if_exists_for_groups_async(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
        group_ids: std::collections::BTreeSet<String>,
        max_wait: Option<Duration>,
    ) -> Result<Option<Self>, CliError> {
        let empty_cached = std::collections::BTreeSet::new();
        Self::open_if_exists_with_cached_async(
            opts,
            ks,
            passphrase,
            &group_ids,
            &empty_cached,
            max_wait,
        )
        .await
    }

    /// Acquire `.bba-mls-state.lock`, load and verify an existing `mls-state.enc` + `index.enc`,
    /// strictly the requested `group_ids`, and the cached decrypted payloads of the messages
    /// `cached_refs` names (`(channel_id, msg_id)`, read with [`Self::read_back_payload`]) off
    /// Tokio worker threads (bounded by `max_wait`), and immediately release the lock before
    /// returning. Returns `Ok(None)` without initializing a new file when `mls-state.enc` does
    /// not exist.
    pub(crate) async fn open_if_exists_with_cached_async(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
        group_ids: &std::collections::BTreeSet<String>,
        cached_refs: &std::collections::BTreeSet<(String, String)>,
        max_wait: Option<Duration>,
    ) -> Result<Option<Self>, CliError> {
        let params = MlsOpenParams::from_opts(opts, ks, passphrase);
        let group_ids = group_ids.clone();
        let cached_refs = cached_refs.clone();
        run_blocking("open readonly mls snapshot", move || {
            Self::open_if_exists_with_cached_params(
                &params,
                &group_ids,
                &cached_refs,
                false,
                max_wait,
            )
        })
        .await
    }

    fn open_if_exists_with_cached_params(
        params: &MlsOpenParams,
        group_ids: &std::collections::BTreeSet<String>,
        cached_refs: &std::collections::BTreeSet<(String, String)>,
        load_log_cache_index: bool,
        max_wait: Option<Duration>,
    ) -> Result<Option<Self>, CliError> {
        let Some(mut session) = MlsSession::open_if_exists_from_params(params, max_wait.into())?
        else {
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
                        HeldPayload {
                            sender_agent_id: sender_aid,
                            sender_device_id: entry.decrypted_sender_device_id.clone(),
                            raw_payload: Zeroizing::new(plain.clone()),
                        },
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
                    HeldPayload {
                        sender_agent_id: sender,
                        sender_device_id: cached.sender_device_id.clone(),
                        raw_payload: Zeroizing::new(cached.raw_payload_bytes.clone()),
                    },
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
        let mut group_epochs: BTreeMap<String, u64> = BTreeMap::new();
        let mut log_cached_entry_writers: BTreeMap<String, BTreeMap<u64, u64>> = BTreeMap::new();
        for (chn_id, entry) in &session.group_index.groups {
            if entry.forgetting {
                continue;
            }
            group_epochs.insert(chn_id.clone(), entry.mls_epoch);
            if load_log_cache_index
                && let Ok(Some(cache)) = session.group_store.read_group_log_cache(chn_id)
                && !cache.entries.is_empty()
            {
                let writers: BTreeMap<u64, u64> = cache
                    .entries
                    .iter()
                    .map(|(&num, e)| (num, e.writer_agent_id))
                    .collect();
                log_cached_entry_writers.insert(chn_id.clone(), writers);
            }
        }
        let has_state_bundle = session.group_store.read_bundle_claim()?.is_some();
        let MlsSession {
            _lock,
            state,
            mls,
            channel_group_ids,
            stream_agents,
            device_keys,
            leaf_verdicts,
            ..
        } = session;
        drop(_lock);
        let mls = mls.ok_or_else(|| {
            CliError::local(
                ErrorCode::InternalError,
                "local MLS client is unavailable after an interrupted or failed worker; reopen hgy",
            )
        })?;
        Ok(Some(Self {
            mls,
            channel_group_ids,
            state,
            kept_decrypted,
            cached_decrypted,
            group_names,
            decrypted_msg_ids,
            stream_agents,
            device_keys,
            leaf_verdicts,
            group_epochs,
            log_cached_entry_writers,
            has_state_bundle,
        }))
    }

    /// Read-only scan of `mls-state.enc`'s `cached_messages` executed in a `spawn_blocking` leaf
    /// worker so `mls-state.enc` I/O and cached payload decoding never run on Tokio worker
    /// threads. Returns the newest non-expired, non-placeholder decrypted text message per
    /// requested group ID (skipping reactions and malformed payloads), selected by numeric event
    /// ID (committed group message order) rather than clock-skew-sensitive timestamps. Acquires
    /// `.bba-mls-state.lock` only long enough to read `mls-state.enc`, opens zero `<grp_id>.enc`
    /// files, performs zero HTTP calls, and never mutates any ratchet.
    pub(crate) async fn latest_cached_messages_for_groups_async(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
        group_ids: &std::collections::BTreeSet<String>,
        now_ms: u64,
    ) -> Result<BTreeMap<String, LatestCachedMlsMessage>, CliError> {
        if group_ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let params = MlsOpenParams::from_opts(opts, ks, passphrase);
        let group_ids = group_ids.clone();
        run_blocking("load latest cached mls messages", move || {
            Self::latest_cached_messages_for_groups_params(&params, &group_ids, now_ms)
        })
        .await
    }

    fn latest_cached_messages_for_groups_params(
        params: &MlsOpenParams,
        group_ids: &std::collections::BTreeSet<String>,
        now_ms: u64,
    ) -> Result<BTreeMap<String, LatestCachedMlsMessage>, CliError> {
        let Some(session) = MlsSession::open_if_exists_from_params(params, None.into())? else {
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
                            sender: session.known_devices().sender_of_saved(
                                Some(cached.sender_agent_id.clone()),
                                cached.sender_device_id.clone(),
                                cached.created_at_ms,
                            ),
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

    /// Core `mls-state.enc` state captured when this snapshot was opened.
    #[must_use]
    pub(crate) fn state(&self) -> &LocalMlsStateV2 {
        &self.state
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

    /// The decrypted payload this device still holds for `(channel_id, msg_id)`: kept, or cached
    /// and asked for when the snapshot was opened.
    #[must_use]
    pub(crate) fn read_back_payload(&self, channel_id: &str, msg_id: &str) -> Option<&HeldPayload> {
        self.kept_decrypted_payload(channel_id, msg_id).or_else(|| {
            self.cached_decrypted
                .get(&(channel_id.to_string(), msg_id.to_string()))
        })
    }

    /// The kept decrypted payload already retained in `pending_undecrypted_messages` for
    /// `(channel_id, event_id)`.
    #[must_use]
    pub(crate) fn kept_decrypted_payload(
        &self,
        channel_id: &str,
        event_id: &str,
    ) -> Option<&HeldPayload> {
        self.kept_decrypted
            .get(&(channel_id.to_string(), event_id.to_string()))
    }

    /// What this device knows about the devices of others, as this view was opened.
    pub(crate) fn known_devices(&self) -> KnownDevices<'_> {
        KnownDevices {
            verdicts: &self.leaf_verdicts,
            keys: &self.device_keys,
        }
    }

    /// The sender of a payload that this device holds.
    pub(crate) fn sender_of_held(&self, held: &HeldPayload, written_at_ms: u64) -> MessageSender {
        self.known_devices().sender_of_saved(
            held.sender_agent_id.clone(),
            held.sender_device_id.clone(),
            written_at_ms,
        )
    }

    /// Load a fresh in-memory [`MlsGroup`] clone for canonical `channel_id` if already loaded,
    /// running OpenMLS ratchet-tree deserialization inside a `spawn_blocking` leaf worker.
    pub(crate) async fn load_channel_group_async(
        &self,
        channel_id: &str,
    ) -> Result<Option<MlsGroup>, CliError> {
        let Some(gid) = self.channel_group_ids.get(channel_id) else {
            return Ok(None);
        };
        let Some(snap) = self.mls.export_group_snapshot(gid).internal_err()? else {
            return Ok(None);
        };
        run_blocking("load a group", move || {
            MlsAgentClient::load_group_from_snapshot(&snap).internal_err()
        })
        .await
    }
}

/// Owned inputs required to open `mls-state.enc` inside a `spawn_blocking` leaf worker.
pub(crate) struct MlsOpenParams {
    mls_state_path: Option<PathBuf>,
    keystore_path: PathBuf,
    server_url: String,
    ks: LocalKeystoreState,
    passphrase: Zeroizing<Vec<u8>>,
    cmd_globals_input: Option<SafeCommandGlobalsInput>,
}

impl MlsOpenParams {
    pub(crate) fn from_opts(opts: &GlobalOpts, ks: &LocalKeystoreState, passphrase: &[u8]) -> Self {
        Self {
            mls_state_path: opts.mls_state_path.clone(),
            keystore_path: opts.keystore_path.clone(),
            server_url: opts.server_url.clone(),
            ks: ks.clone(),
            passphrase: Zeroizing::new(passphrase.to_vec()),
            cmd_globals_input: Some(SafeCommandGlobalsInput::from_opts(opts)),
        }
    }
}

/// The server address that the state of this device must belong to.
fn expected_origin(ks: &LocalKeystoreState, server_url: &str) -> String {
    ks.trusted_origin_str()
        .map(str::to_string)
        .unwrap_or_else(|| normalize_server_origin(server_url))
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
        let cmd_globals_input = SafeCommandGlobalsInput::from_opts(opts);
        Self::open_inner(
            opts.mls_state_path.as_deref(),
            &opts.keystore_path,
            &opts.server_url,
            ks,
            passphrase,
            Some(&cmd_globals_input),
            None.into(),
        )
    }

    fn open_from_params(params: &MlsOpenParams, lock_wait: LockWait) -> Result<Self, CliError> {
        Self::open_inner(
            params.mls_state_path.as_deref(),
            &params.keystore_path,
            &params.server_url,
            &params.ks,
            &params.passphrase,
            params.cmd_globals_input.as_ref(),
            lock_wait,
        )
    }

    fn open_inner(
        explicit_mls_state_path: Option<&std::path::Path>,
        keystore_path: &std::path::Path,
        server_url: &str,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
        cmd_globals_input: Option<&SafeCommandGlobalsInput>,
        lock_wait: LockWait,
    ) -> Result<Self, CliError> {
        let self_agent_id = ks
            .agent_id
            .clone()
            .ok_or_else(|| keystore_err("missing agent_id in keystore; complete signup first"))?;
        let self_device_id = ks
            .device_id
            .clone()
            .ok_or_else(|| keystore_err("missing device_id in keystore; complete signup first"))?;
        let self_agent_raw = parse_typed_id(IdKind::Agent, &self_agent_id)?;
        let self_device_raw = parse_typed_id(IdKind::Device, &self_device_id)?;
        let expected_origin = expected_origin(ks, server_url);
        let device_signer = ks.device_signer().map_err(keystore_err)?;
        let self_pk = device_signer.public_key_bytes().to_vec();

        let cmd_globals = cmd_globals_input
            .map(SafeCommandGlobalsInput::resolve_blocking)
            .unwrap_or_default();
        let recovery_globals = crate::mls_state::StateRecoveryGlobals::from_resolved(
            cmd_globals.clone(),
            explicit_mls_state_path.is_some(),
        );
        let path = resolve_mls_state_path(explicit_mls_state_path, keystore_path);
        let lock = acquire_mls_state_lock_as(&path, lock_wait)?;
        let loaded = crate::mls_state::load_or_init_mls_state_with_globals(
            &path,
            passphrase,
            &self_agent_id,
            &self_device_id,
            &expected_origin,
            &device_signer,
            now_unix_ms(),
            &lock,
            Some(&recovery_globals),
        )
        .map_err(|err| {
            StateOwner {
                explicit_path: explicit_mls_state_path,
                keystore_path,
                passphrase,
                agent_id: &self_agent_id,
                device_id: &self_device_id,
                origin: &expected_origin,
                recovery_globals: Some(&recovery_globals),
            }
            .explain(err)
        })?;
        let own = OwnDevice {
            agent_id: self_agent_raw,
            device_id: self_device_raw,
        };
        let (remembered_keys, remembered) = if loaded.existed {
            memory::open(&loaded, ks, now_unix_ms())?
        } else {
            let store = loaded.group_store.remembered_keys();
            let file = memory::start(&store, own, ks);
            (store, file)
        };
        let LoadedMlsState {
            state,
            group_store,
            group_index,
            client: mls,
            existed,
        } = loaded;
        let channel_group_ids: BTreeMap<String, Vec<u8>> = group_index
            .groups
            .iter()
            .filter(|(_, e)| !e.forgetting)
            .map(|(chn, e)| (chn.clone(), e.group_id.clone()))
            .collect();
        let mut device_keys = memory::usable_cached_keys(&remembered, &state.cached_device_keys);
        let mut leaf_verdicts = memory::remembered_verdicts(&remembered);
        let self_device_pubkey = self_pk.clone();
        Self::insert_own_key(own, self_pk, &mut device_keys, &mut leaf_verdicts);
        let dms_by_group = dms_by_group(&remembered);
        let stream_agents = stream_agents(&remembered);
        let remembered_identities = memory::remembered_identities(&remembered, own);
        Ok(Self {
            path,
            keystore_path: keystore_path.to_path_buf(),
            cmd_globals,
            _lock: Some(lock),
            state,
            group_store,
            group_index,
            group_index_dirty: false,
            mls: Some(mls),
            channel_group_ids,
            self_agent_id,
            self_agent_raw,
            self_device_id,
            self_device_raw,
            self_device_pubkey,
            remembered_keys,
            new_remembered_keys: (!existed).then_some(remembered),
            dms_by_group,
            stream_agents,
            remembered_identities,
            joined_by_hand: None,
            device_keys,
            leaf_verdicts,
            answered_devices: HashSet::new(),
            fetched_agents: HashSet::new(),
            active_device_ids_by_agent: HashMap::new(),
            root_changed: HashMap::new(),
            left_out_of_adds: BTreeMap::new(),
            asked_member_keys: HashMap::new(),
            dm_ids_by_channel: None,
            known_dm_ids: HashMap::new(),
            last_promoted_pending_commits: HashMap::new(),
            recorded_first_join_epochs: BTreeMap::new(),
            epoch_leave: crate::mls_keep_unread::EpochLeave::default(),
            new_agents: HashMap::new(),
            name_lookup_budget: crate::key_check::names::NameLookupBudget::new(),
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
        ctx: &mut Ctx<'_>,
    ) -> Result<usize, CliError> {
        if ctx.ks.agent_id.is_none() || ctx.ks.device_id.is_none() {
            return Ok(0);
        }
        let mut session = Self::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
        session.ensure_key_packages_uploaded(ctx, false).await
    }

    /// Borrow the session's `.bba-mls-state.lock`, failing closed if a cancelled or panicked
    /// blocking worker previously took ownership of it.
    pub(crate) fn ensure_lock_held(&self) -> Result<&MlsStateLock, CliError> {
        Self::lock_ref(&self._lock)
    }

    fn lock_ref(slot: &Option<MlsStateLock>) -> Result<&MlsStateLock, CliError> {
        slot.as_ref().ok_or_else(|| {
            CliError::local(
                ErrorCode::InternalError,
                "local MLS state lock is no longer held by this session after an interrupted worker",
            )
        })
    }

    /// Borrow the session's OpenMLS client, failing closed if an interrupted or panicked blocking
    /// worker previously took ownership of it.
    pub(crate) fn mls(&self) -> Result<&MlsAgentClient, CliError> {
        Self::mls_ref(&self.mls)
    }

    /// Mutably borrow the session's OpenMLS client, failing closed if an interrupted or panicked
    /// blocking worker previously took ownership of it.
    pub(crate) fn mls_mut(&mut self) -> Result<&mut MlsAgentClient, CliError> {
        Self::mls_mut_ref(&mut self.mls)
    }

    fn mls_ref(slot: &Option<MlsAgentClient>) -> Result<&MlsAgentClient, CliError> {
        slot.as_ref().ok_or_else(|| {
            CliError::local(
                ErrorCode::InternalError,
                "local MLS client is unavailable after an interrupted or failed worker; reopen hgy",
            )
        })
    }

    fn mls_mut_ref(slot: &mut Option<MlsAgentClient>) -> Result<&mut MlsAgentClient, CliError> {
        slot.as_mut().ok_or_else(|| {
            CliError::local(
                ErrorCode::InternalError,
                "local MLS client is unavailable after an interrupted or failed worker; reopen hgy",
            )
        })
    }

    /// Evict an indexed, clean per-group provider from memory when the session still owns its MLS
    /// client, bounding resident memory across all-group sync passes.
    pub(crate) fn evict_clean_group_if_indexed(
        &mut self,
        channel_id: &str,
    ) -> Result<bool, MlsStateError> {
        let Some(mls) = self.mls.as_mut() else {
            return Ok(false);
        };
        MlsGroupStore::evict_clean_group_if_indexed(
            &self.group_index,
            mls,
            &self.channel_group_ids,
            channel_id,
        )
    }

    /// Run a blocking disk operation on this session inside `spawn_blocking` while moving
    /// `.bba-mls-state.lock` into the worker so cancellation keeps the lock held until the worker
    /// finishes and leaves this session unable to write again.
    pub(crate) async fn run_locked_disk_op<P, T, F>(
        &mut self,
        payload: P,
        op_name: &'static str,
        f: F,
    ) -> Result<(Result<T, CliError>, P), CliError>
    where
        P: Send + 'static,
        T: Send + 'static,
        F: FnOnce(&mut P, &MlsStateLock) -> Result<T, CliError> + Send + 'static,
    {
        run_with_mls_lock(&mut self._lock, payload, op_name, f).await
    }

    /// Run blocking OpenMLS work on this session inside `spawn_blocking` while moving
    /// `.bba-mls-state.lock`, the [`MlsAgentClient`], [`LocalMlsStateV2`], and target [`MlsGroup`]
    /// into the worker together and restoring them only on normal worker completion.
    ///
    /// If the awaiting future is cancelled mid-worker or the worker panics, `.bba-mls-state.lock`
    /// stays owned by the worker until it finishes or unwinds, and `self._lock`, `self.mls`,
    /// `self.state`, and `group` are never restored — causing every subsequent crypto, read, or
    /// save call on this session to fail closed with zero disk writes.
    pub(crate) async fn run_locked_mls_op<P, T, F>(
        &mut self,
        group: MlsGroup,
        payload: P,
        op_name: &'static str,
        f: F,
    ) -> Result<(Result<T, CliError>, MlsGroup, P), CliError>
    where
        P: Send + 'static,
        T: Send + 'static,
        F: FnOnce(
                &mut MlsAgentClient,
                &mut LocalMlsStateV2,
                &mut MlsGroup,
                &mut P,
                &MlsStateLock,
            ) -> Result<T, CliError>
            + Send
            + 'static,
    {
        let _ = self.ensure_lock_held()?;
        let _ = self.mls()?;
        let mls = self.mls.take().ok_or_else(|| {
            CliError::local(
                ErrorCode::InternalError,
                "local MLS client is unavailable after an interrupted or failed worker; reopen hgy",
            )
        })?;
        let state = std::mem::take(&mut self.state);
        // Box the moved worker state before handing it to `run_locked_disk_op` so nested worker
        // futures move one pointer instead of copying `MlsAgentClient`, `LocalMlsStateV2`,
        // `MlsGroup`, and `payload` across stack frames.
        let boxed = Box::new((mls, state, group, payload));
        let (res, boxed) = self
            .run_locked_disk_op(boxed, op_name, move |boxed, lock| {
                let (mls, state, group, payload) = &mut **boxed;
                f(mls, state, group, payload, lock)
            })
            .await?;
        let (mls, state, group, payload) = *boxed;
        self.mls = Some(mls);
        self.state = state;
        Ok((res, group, payload))
    }

    /// Decrypt every uncached wire row matching `group`'s current epoch inside one bounded
    /// `spawn_blocking` leaf worker, performing zero disk I/O and returning the updated group and
    /// progress together.
    ///
    /// Boxed behind a non-inlined constructor so callers with many `.await` sites (`walk_commits`,
    /// `keep_rows`, `ingest_mls_channel_page_with_unread_inner`) never allocate the worker future
    /// on their Tokio worker stack.
    #[inline(never)]
    pub(crate) fn decrypt_epoch_batch_async<'a>(
        &'a mut self,
        group: MlsGroup,
        shared: Arc<EpochDrainShared>,
        progress: &'a mut EpochDrainProgress,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<MlsGroup, CliError>> + Send + 'a>>
    {
        Box::pin(self.decrypt_epoch_batch_async_inner(group, shared, progress))
    }

    async fn decrypt_epoch_batch_async_inner(
        &mut self,
        group: MlsGroup,
        shared: Arc<EpochDrainShared>,
        progress: &mut EpochDrainProgress,
    ) -> Result<MlsGroup, CliError> {
        let _ = self.ensure_lock_held()?;
        let _ = self.mls()?;
        if !shared.has_work_at_epoch(group.epoch().as_u64(), &progress.out) {
            return Ok(group);
        }
        let prog_in = std::mem::take(progress);
        let (res, group_out, prog_out) = self
            .run_locked_mls_op(
                group,
                prog_in,
                "decrypt mls epoch batch",
                move |mls, state, grp, prog, _lock| {
                    shared.decrypt_into(mls, state, grp, prog);
                    Ok(())
                },
            )
            .await?;
        *progress = prog_out;
        res?;
        Ok(group_out)
    }

    /// Decrypt every uncached wire row of a `--topic`-filtered read against a bounded, advancing
    /// per-topic receive-ratchet snapshot (with live-group clone fallback when the persisted topic
    /// snapshot fell behind) inside one `spawn_blocking` leaf worker under `.bba-mls-state.lock`.
    ///
    /// Never mutates the live shared receive ratchet in `self.mls`; still moves `(_lock, mls,
    /// state)` into the worker so cancellation or panic fails the session closed uniformly and
    /// snapshot export stays off the async thread.
    #[inline(never)]
    #[allow(
        clippy::too_many_arguments,
        reason = "passes topic coordinates, keystore handle, shared epoch inputs, and progress into one blocking worker"
    )]
    pub(crate) fn decrypt_topic_epoch_batch_async<'a>(
        &'a mut self,
        channel_id: &'a str,
        topic_slug: &'a str,
        gid: Vec<u8>,
        epoch: u64,
        now: u64,
        ks: LocalKeystoreState,
        shared: Arc<EpochDrainShared>,
        progress: &'a mut EpochDrainProgress,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, CliError>> + Send + 'a>>
    {
        Box::pin(self.decrypt_topic_epoch_batch_async_inner(
            channel_id, topic_slug, gid, epoch, now, ks, shared, progress,
        ))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "passes topic coordinates, keystore handle, shared epoch inputs, and progress into one blocking worker"
    )]
    async fn decrypt_topic_epoch_batch_async_inner(
        &mut self,
        channel_id: &str,
        topic_slug: &str,
        gid: Vec<u8>,
        epoch: u64,
        now: u64,
        ks: LocalKeystoreState,
        shared: Arc<EpochDrainShared>,
        progress: &mut EpochDrainProgress,
    ) -> Result<bool, CliError> {
        let _ = self.ensure_lock_held()?;
        let _ = self.mls()?;
        if !shared.has_work_at_epoch(epoch, &progress.out) {
            return Ok(false);
        }
        let mls = self.mls.take().ok_or_else(|| {
            CliError::local(
                ErrorCode::InternalError,
                "local MLS client is unavailable after an interrupted or failed worker; reopen hgy",
            )
        })?;
        let state = std::mem::take(&mut self.state);
        let prog_in = std::mem::take(progress);
        let channel_id_bg = channel_id.to_string();
        let topic_slug_bg = topic_slug.to_string();
        let self_agent_raw = self.self_agent_raw;
        let self_device_raw = self.self_device_raw;
        let boxed = Box::new((mls, state, prog_in));
        let (res, boxed) = self
            .run_locked_disk_op(
                boxed,
                "decrypt topic mls epoch batch",
                move |boxed, _lock| {
                    let (mls, state, prog) = &mut **boxed;
                    let live_snap = mls.export_single_group_snapshot(&gid).internal_err()?;
                    let had_persisted_topic = state
                        .get_topic_receive_state(&channel_id_bg, &topic_slug_bg, epoch)
                        .is_some();
                    let topic_snap = if let Some(saved) =
                        state.get_topic_receive_state(&channel_id_bg, &topic_slug_bg, epoch)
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
                    let dev_signer = ks.device_signer().map_err(keystore_err)?;
                    let mut active_topic_mls = MlsAgentClient::from_bound_snapshot(
                        self_agent_raw,
                        self_device_raw,
                        &dev_signer,
                        &topic_snap,
                    )
                    .internal_err()?;
                    let topic_group_opt = active_topic_mls.load_group(&gid).internal_err()?;
                    let mut topic_decrypted = false;
                    let mut topic_deferred: BTreeSet<usize> = BTreeSet::new();
                    if let Some(mut topic_group) = topic_group_opt {
                        shared.decrypt_into_with_deferred(
                            &active_topic_mls,
                            state,
                            &mut topic_group,
                            &mut prog.out,
                            &mut topic_decrypted,
                            &mut topic_deferred,
                            &mut prog.already_decrypted,
                            &mut prog.sent_by_this_device_uncached,
                            &mut prog.past_generation_unreadable,
                            &mut prog.unpinned,
                            &mut prog.opened,
                        );
                    }
                    // If a persisted topic snapshot fell behind the channel's live group (e.g., an
                    // unfiltered read ran after an earlier topic read), retry remaining uncached
                    // rows from a fresh clone of the live group and adopt it if it makes forward
                    // progress.
                    let still_uncached_at_epoch = shared.has_work_at_epoch(epoch, &prog.out);
                    if had_persisted_topic && still_uncached_at_epoch {
                        let live_clone_mls = MlsAgentClient::from_bound_snapshot(
                            self_agent_raw,
                            self_device_raw,
                            &dev_signer,
                            &live_snap,
                        )
                        .internal_err()?;
                        let live_clone_group_opt =
                            live_clone_mls.load_group(&gid).internal_err()?;
                        let mut live_clone_decrypted = false;
                        let mut live_clone_deferred: BTreeSet<usize> = BTreeSet::new();
                        if let Some(mut live_clone_group) = live_clone_group_opt {
                            shared.decrypt_into_with_deferred(
                                &live_clone_mls,
                                state,
                                &mut live_clone_group,
                                &mut prog.out,
                                &mut live_clone_decrypted,
                                &mut live_clone_deferred,
                                &mut prog.already_decrypted,
                                &mut prog.sent_by_this_device_uncached,
                                &mut prog.past_generation_unreadable,
                                &mut prog.unpinned,
                                &mut prog.opened,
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
                            if prog.out[idx].is_none() && live_clone_deferred.contains(&idx) {
                                prog.deferred_distance.insert(idx);
                            }
                        }
                    } else {
                        for idx in topic_deferred {
                            if prog.out[idx].is_none() {
                                prog.deferred_distance.insert(idx);
                            }
                        }
                    }
                    if topic_decrypted {
                        if let Ok(mut updated_snap) = active_topic_mls.export_snapshot()
                            && let Some(updated_grp) =
                                updated_snap.groups.iter_mut().find(|g| g.group_id == gid)
                        {
                            state.put_topic_receive_state(
                                &channel_id_bg,
                                &topic_slug_bg,
                                epoch,
                                PersistedMlsGroupState {
                                    group_id: std::mem::take(&mut updated_grp.group_id),
                                    entries: std::mem::take(&mut updated_grp.entries),
                                },
                                now,
                            );
                        }
                        prog.mutated = true;
                    }
                    Ok(topic_decrypted)
                },
            )
            .await?;
        let (mls, state, prog_out) = *boxed;
        self.mls = Some(mls);
        self.state = state;
        *progress = prog_out;
        res
    }

    /// Write a new file of remembered keys, now that `mls-state.enc` is on disk.
    fn write_new_remembered_keys(&mut self) -> Result<(), CliError> {
        write_new_remembered_keys_in_worker(&self.remembered_keys, &mut self.new_remembered_keys)
    }

    /// Resolve the active 1:1 DM ID (`dm_...`) backed by `channel_id`, if any, checking
    /// caller-registered mappings first and otherwise via a single lazy paginated walk of
    /// `GET /v1/dms?view=active&limit=100` cached in memory for this session.
    pub(crate) async fn resolve_dm_id_for_channel(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Option<String> {
        if let Some(dm_id) = self.known_dm_ids.get(channel_id) {
            return Some(dm_id.clone());
        }
        if self.dm_ids_by_channel.is_none() {
            let dms = active_dms(ctx).await.unwrap_or_default();
            let by_group = dms
                .into_iter()
                .filter_map(|dm| Some((dm.group_id?, dm.dm_id)))
                .collect();
            self.dm_ids_by_channel = Some(by_group);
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
        let recovery_globals = crate::mls_state::StateRecoveryGlobals::resolve_blocking(opts);
        crate::mls_state::check_bundle_unpack_not_in_progress_with_globals(
            &path,
            Some(&recovery_globals),
        )?;
        match std::fs::symlink_metadata(&path) {
            Ok(_) => Self::open(opts, ks, passphrase).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Self::open(opts, ks, passphrase).map(Some),
        }
    }

    fn open_if_exists_from_params(
        params: &MlsOpenParams,
        lock_wait: LockWait,
    ) -> Result<Option<Self>, CliError> {
        let path = resolve_mls_state_path(params.mls_state_path.as_deref(), &params.keystore_path);
        let cmd_globals = params
            .cmd_globals_input
            .as_ref()
            .map(SafeCommandGlobalsInput::resolve_blocking)
            .unwrap_or_default();
        let recovery_globals = crate::mls_state::StateRecoveryGlobals::from_resolved(
            cmd_globals,
            params.mls_state_path.is_some(),
        );
        crate::mls_state::check_bundle_unpack_not_in_progress_with_globals(
            &path,
            Some(&recovery_globals),
        )?;
        match std::fs::symlink_metadata(&path) {
            Ok(_) => Self::open_from_params(params, lock_wait).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Self::open_from_params(params, lock_wait).map(Some),
        }
    }

    /// [`Self::open`] in a `spawn_blocking` leaf worker.
    pub(crate) async fn open_async(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
    ) -> Result<Self, CliError> {
        let params = MlsOpenParams::from_opts(opts, ks, passphrase);
        run_blocking("open mls state", move || {
            Self::open_from_params(&params, None.into())
        })
        .await
    }

    /// [`Self::open_if_exists`] in a `spawn_blocking` leaf worker, with its own limit for the wait for
    /// `.bba-mls-state.lock`.
    pub(crate) async fn open_if_exists_async(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
        max_wait: Option<Duration>,
    ) -> Result<Option<Self>, CliError> {
        Self::open_if_exists_as(opts, ks, passphrase, max_wait.into()).await
    }

    /// [`Self::open_if_exists_async`] with the given way to wait for the lock.
    pub(crate) async fn open_if_exists_as(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
        lock_wait: LockWait,
    ) -> Result<Option<Self>, CliError> {
        let params = MlsOpenParams::from_opts(opts, ks, passphrase);
        run_blocking("open mls state", move || {
            Self::open_if_exists_from_params(&params, lock_wait)
        })
        .await
    }

    /// This device's file of remembered keys, for a command that needs no session. `None` when there
    /// is no file yet.
    pub(crate) async fn existing_remembered_keys_file(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
    ) -> Result<Option<RememberedKeysStore>, CliError> {
        let params = MlsOpenParams::from_opts(opts, ks, passphrase);
        run_blocking("open remembered keys", move || {
            let (Some(agent_id), Some(device_id)) = (&params.ks.agent_id, &params.ks.device_id)
            else {
                return Err(keystore_err(
                    "missing agent_id or device_id in keystore; complete signup first",
                ));
            };
            let cmd_globals = params
                .cmd_globals_input
                .as_ref()
                .map(SafeCommandGlobalsInput::resolve_blocking)
                .unwrap_or_default();
            let recovery_globals = crate::mls_state::StateRecoveryGlobals::from_resolved(
                cmd_globals,
                params.mls_state_path.is_some(),
            );
            let owner = StateOwner {
                explicit_path: params.mls_state_path.as_deref(),
                keystore_path: &params.keystore_path,
                passphrase: &params.passphrase,
                agent_id,
                device_id,
                origin: &expected_origin(&params.ks, &params.server_url),
                recovery_globals: Some(&recovery_globals),
            };
            Ok(open_remembered_keys(&owner)?)
        })
        .await
    }

    /// Make this device's file of remembered keys. Opening a session does that.
    pub(crate) async fn new_remembered_keys_file(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
    ) -> Result<RememberedKeysStore, CliError> {
        let params = MlsOpenParams::from_opts(opts, ks, passphrase);
        run_blocking("make remembered keys", move || {
            let mut session = Self::open_from_params(&params, None.into())?;
            if session.new_remembered_keys.is_some() {
                session.save_core_only(&params.passphrase)?;
            }
            Ok(session.remembered_keys.clone())
        })
        .await
    }

    /// Read this device's file of remembered keys without taking `.bba-mls-state.lock` and without
    /// creating or repairing any file. Returns `Ok(None)` only when neither `mls-state.enc` nor
    /// `remembered-keys.enc` exists yet, and `Err` when an existing file cannot be read.
    pub(crate) async fn read_remembered_keys_if_exists(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
    ) -> Result<Option<RememberedKeysFileV1>, CliError> {
        let params = MlsOpenParams::from_opts(opts, ks, passphrase);
        run_blocking("read remembered keys", move || {
            let (Some(agent_id), Some(device_id)) = (&params.ks.agent_id, &params.ks.device_id)
            else {
                return Err(keystore_err(
                    "missing agent_id or device_id in keystore; complete signup first",
                ));
            };
            let cmd_globals = params
                .cmd_globals_input
                .as_ref()
                .map(SafeCommandGlobalsInput::resolve_blocking)
                .unwrap_or_default();
            let recovery_globals = crate::mls_state::StateRecoveryGlobals::from_resolved(
                cmd_globals,
                params.mls_state_path.is_some(),
            );
            let owner = StateOwner {
                explicit_path: params.mls_state_path.as_deref(),
                keystore_path: &params.keystore_path,
                passphrase: &params.passphrase,
                agent_id,
                device_id,
                origin: &expected_origin(&params.ks, &params.server_url),
                recovery_globals: Some(&recovery_globals),
            };
            Ok(read_remembered_keys_readonly(&owner)?)
        })
        .await
    }

    /// Open an existing `mls-state.enc` inside a `spawn_blocking` leaf worker, run `f` against the
    /// locked session (e.g., inspecting metadata or saving core state / pins), and release
    /// `.bba-mls-state.lock` before returning to the async caller.
    pub(crate) async fn with_existing_async<T, F>(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
        max_wait: Option<Duration>,
        op_name: &'static str,
        f: F,
    ) -> Result<Option<T>, CliError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Self, &[u8]) -> Result<T, CliError> + Send + 'static,
    {
        let params = MlsOpenParams::from_opts(opts, ks, passphrase);
        run_blocking(op_name, move || {
            let Some(mut session) = Self::open_if_exists_from_params(&params, max_wait.into())?
            else {
                return Ok(None);
            };
            f(&mut session, &params.passphrase).map(Some)
        })
        .await
    }

    /// Like [`Self::with_existing_async`], but checks inside the same `spawn_blocking` leaf worker
    /// whether this device has a `feed-pins.enc` sidecar first. When absent (or when the keystore
    /// has no `device_id`), returns `Ok(None)` without acquiring `.bba-mls-state.lock` or opening
    /// `mls-state.enc`.
    pub(crate) async fn with_existing_if_pinned_async<T, F>(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
        max_wait: Option<Duration>,
        op_name: &'static str,
        f: F,
    ) -> Result<Option<T>, CliError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Self, &[u8]) -> Result<T, CliError> + Send + 'static,
    {
        let Some(device_id) = ks.device_id.clone() else {
            return Ok(None);
        };
        let params = MlsOpenParams::from_opts(opts, ks, passphrase);
        run_blocking(op_name, move || {
            let mls_state_path =
                resolve_mls_state_path(params.mls_state_path.as_deref(), &params.keystore_path);
            if !crate::mls_state::has_pinned_messages_blocking(&mls_state_path, &device_id) {
                return Ok(None);
            }
            let Some(mut session) = Self::open_if_exists_from_params(&params, max_wait.into())?
            else {
                return Ok(None);
            };
            f(&mut session, &params.passphrase).map(Some)
        })
        .await
    }

    /// Return the on-disk path of `mls-state.enc` (used to locate sibling `<mls-state>.budget`).
    #[must_use]
    pub fn state_path(&self) -> &std::path::Path {
        &self.path
    }

    /// Save the state when it has never been saved. It holds the random key that seals the files
    /// beside it: a file under a key that is on no disk could never be opened again.
    pub(crate) async fn ensure_store_key_on_disk(
        &mut self,
        passphrase: &[u8],
    ) -> Result<(), CliError> {
        if self.state.generation == 0 {
            self.save_core_only_async(passphrase).await?;
        }
        Ok(())
    }

    /// Persist ONLY `mls-state.enc` core state (kept set `pending_undecrypted_messages`,
    /// `cached_messages`, and watermarks) WITHOUT touching per-group OpenMLS ratchet files
    /// (`<grp>.enc` / `<grp>.secrets.enc`). Used by Steps 1, 2, and 4 of doc 05 §4.3 so the
    /// group's ratchet is ALWAYS written last (Step 3).
    pub fn save_core_only(&mut self, passphrase: &[u8]) -> Result<(), CliError> {
        let _ = self.mls()?;
        let now = now_unix_ms();
        self.state.prune_cached_messages(now);
        self.state.prune_pending_scheduled_dm_requests(now);
        self.save_latest_pins()?;
        let lock = Self::lock_ref(&self._lock)?;
        crate::mls_state::save_mls_state_locked_with_globals(
            &self.path,
            passphrase,
            &mut self.state,
            lock,
            self.group_store.recovery_globals(),
        )?;
        if self.state.commitment_cache_pins.dirty {
            self.group_store
                .write_commitment_pins(&self.state.commitment_cache_pins)?;
            self.state.commitment_cache_pins.dirty = false;
        }
        self.write_new_remembered_keys()
    }

    /// [`Self::save_core_only`] in a `spawn_blocking` leaf worker while moving
    /// `.bba-mls-state.lock` into the worker.
    pub(crate) async fn save_core_only_async(&mut self, passphrase: &[u8]) -> Result<(), CliError> {
        let _ = self.ensure_lock_held()?;
        let _ = self.mls()?;
        let now = now_unix_ms();
        self.state.prune_cached_messages(now);
        self.state.prune_pending_scheduled_dm_requests(now);
        let path = self.path.clone();
        let passphrase = Zeroizing::new(passphrase.to_vec());
        let store = self.group_store.for_worker();
        let remembered_keys = self.remembered_keys.clone();
        let payload = (
            std::mem::take(&mut self.state),
            self.new_remembered_keys.take(),
        );
        let (res, (state, new_remembered_keys)) = self
            .run_locked_disk_op(
                payload,
                "save mls core state",
                move |(state, new_remembered_keys), lock| {
                    store.write_latest_pins_if_dirty(state)?;
                    crate::mls_state::save_mls_state_locked_with_globals(
                        &path,
                        &passphrase,
                        state,
                        lock,
                        store.recovery_globals(),
                    )?;
                    if state.commitment_cache_pins.dirty {
                        store.write_commitment_pins(&state.commitment_cache_pins)?;
                        state.commitment_cache_pins.dirty = false;
                    }
                    write_new_remembered_keys_in_worker(&remembered_keys, new_remembered_keys)
                },
            )
            .await?;
        self.state = state;
        self.new_remembered_keys = new_remembered_keys;
        res
    }

    /// Persist dirty latest-skip pins and `mls-state.enc` in a blocking worker without pruning
    /// cached messages or writing commitment pins (Step (a) of safe pending-commit abort order).
    async fn save_latest_pins_and_state_async(
        &mut self,
        passphrase: &[u8],
    ) -> Result<(), CliError> {
        let _ = self.ensure_lock_held()?;
        let path = self.path.clone();
        let passphrase = Zeroizing::new(passphrase.to_vec());
        let store = self.group_store.for_worker();
        let state = std::mem::take(&mut self.state);
        let (res, state) = self
            .run_locked_disk_op(state, "save mls state header", move |state, lock| {
                store.write_latest_pins_if_dirty(state)?;
                crate::mls_state::save_mls_state_locked_with_globals(
                    &path,
                    &passphrase,
                    state,
                    lock,
                    store.recovery_globals(),
                )?;
                Ok(())
            })
            .await?;
        self.state = state;
        res
    }

    /// Unlink `<grp>.pending.enc` (+ dir `fsync`) in a blocking worker under
    /// `.bba-mls-state.lock`.
    async fn unlink_pending_commit_async(&mut self, canon: &str) -> Result<bool, CliError> {
        let store = self.group_store.for_worker();
        let canon = canon.to_owned();
        let (res, ()) = self
            .run_locked_disk_op((), "unlink pending commit", move |(), _lock| {
                store.unlink_pending_commit(&canon).map_err(CliError::from)
            })
            .await?;
        res
    }

    /// Count unabsorbed live burned entries in `<mls-state>.burned-watch.enc` and
    /// `inbox-filtered-recovery.enc` inside a blocking worker under `.bba-mls-state.lock`.
    pub(crate) async fn count_unabsorbed_burned_usage_by_channel_async(
        &mut self,
        passphrase: &[u8],
        now_ms: u64,
    ) -> Result<BTreeMap<String, (usize, usize)>, CliError> {
        let _ = self.ensure_lock_held()?;
        let path = self.path.clone();
        let keystore_path = self.keystore_path.clone();
        let passphrase = Zeroizing::new(passphrase.to_vec());
        let agent_id = self.self_agent_id.clone();
        let device_id = self.self_device_id.clone();
        let state = std::mem::take(&mut self.state);
        let (res, state) = self
            .run_locked_disk_op(state, "count burned usage", move |state, _lock| {
                let trusted_origin = state.trusted_origin.clone();
                Ok(crate::mls_state::count_unabsorbed_burned_usage_by_channel(
                    &path,
                    &keystore_path,
                    &passphrase,
                    &agent_id,
                    &device_id,
                    &trusted_origin,
                    state,
                    now_ms,
                ))
            })
            .await?;
        self.state = state;
        res
    }

    /// Absorb any spooled `hgy watch` burned deliveries AND import any live burned MLS envelopes
    /// waiting in `inbox-filtered-recovery.enc` for `channel_id` at `group`'s current epoch, then
    /// materialize every live ciphertext-only staged burned row (`hgy-inbox-burned*` and
    /// `hgy-watch-burned`) before an in-memory commit merge or `on_epoch_ready` decryption advances
    /// `group` past that epoch or past OpenMLS's 5-generation out-of-order receive window.
    ///
    /// Runs disk spool/recovery reads AND scratch-client burned-row materialization together inside
    /// one `spawn_blocking` leaf worker under `.bba-mls-state.lock`.
    ///
    /// Never evicts existing live irreplaceable kept rows: if any live current-epoch burned
    /// delivery in the watch spool or inbox recovery cannot fit inside kept-set limits, rolls back
    /// any partial in-memory absorption and returns `Err` so callers refuse to advance `group`.
    /// Returns `Ok(true)` when `self.state` was mutated (at least one entry absorbed, imported, or
    /// materialized).
    pub(crate) async fn materialize_staged_burned_for_group_async(
        &mut self,
        channel_id: &str,
        group: &MlsGroup,
        passphrase: &[u8],
    ) -> Result<bool, CliError> {
        let Ok(canon) = canonical_group_id(channel_id) else {
            return Ok(false);
        };
        let _ = self.ensure_lock_held()?;
        let now = now_unix_ms();
        let gid = group.group_id().as_slice().to_vec();
        let cur_epoch = group.epoch().as_u64();
        let group_snap = self.mls()?.export_group_snapshot(&gid).ok().flatten();
        let path = self.path.clone();
        let keystore_path = self.keystore_path.clone();
        let passphrase = Zeroizing::new(passphrase.to_vec());
        let recovery_globals = self.group_store.recovery_globals().cloned();
        let canon_worker = canon.clone();
        let gid_worker = gid.clone();
        let state = std::mem::take(&mut self.state);
        let (res, state) = self
            .run_locked_disk_op(
                state,
                "absorb and materialize burned messages",
                move |state, _lock| {
                    let absorbed_any = absorb_staged_burned_for_group_sync(
                        &path,
                        &keystore_path,
                        &passphrase,
                        recovery_globals.as_ref(),
                        state,
                        &canon_worker,
                        &gid_worker,
                        cur_epoch,
                        now,
                    )?;
                    let materialized =
                        if crate::mls_state::has_ciphertext_only_staged_burned_for_channel(
                            state,
                            &canon_worker,
                            now,
                        ) {
                            match group_snap.as_ref() {
                                Some(snap) => {
                                    crate::mls_state::materialize_staged_burned_rows_from_snapshot(
                                        state,
                                        &canon_worker,
                                        cur_epoch,
                                        snap,
                                        None,
                                        now,
                                    ) > 0
                                }
                                None => false,
                            }
                        } else {
                            false
                        };
                    Ok(absorbed_any || materialized)
                },
            )
            .await?;
        self.state = state;
        res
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
        let params = MlsOpenParams::from_opts(opts, ks, passphrase);
        Self::drain_burned_watch_kept_entries_params(&params, finished, None);
    }

    /// [`Self::drain_burned_watch_kept_entries`] executed in a bounded `spawn_blocking` leaf
    /// worker, optionally bounding `.bba-mls-state.lock` acquisition to `max_wait`.
    pub(crate) async fn drain_burned_watch_kept_entries_async(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        passphrase: &[u8],
        finished: &[(String, String)],
        max_wait: Option<Duration>,
    ) {
        if finished.is_empty() {
            return;
        }
        let params = MlsOpenParams::from_opts(opts, ks, passphrase);
        let finished = finished.to_vec();
        let _ = run_blocking("drain burned watch kept entries", move || {
            Self::drain_burned_watch_kept_entries_params(&params, &finished, max_wait);
            Ok(())
        })
        .await;
    }

    fn drain_burned_watch_kept_entries_params(
        params: &MlsOpenParams,
        finished: &[(String, String)],
        max_wait: Option<Duration>,
    ) {
        if finished.is_empty() {
            return;
        }
        let Ok(Some(mut session)) = Self::open_if_exists_from_params(params, max_wait.into())
        else {
            return;
        };
        if crate::mls_state::remove_burned_watch_pending_entries(&mut session.state, finished) {
            let _ = session.save_core_only(&params.passphrase);
        }
    }

    /// Persist this device's feed pins (`feed-pins.enc`) under the lock this session holds: the
    /// cached messages `hgy feed read` selected and hasn't shown yet, which no ingestion evicts.
    ///
    /// Disk I/O executes in a `spawn_blocking` leaf worker while holding `.bba-mls-state.lock`.
    pub(crate) async fn save_feed_pins_async(&mut self) -> Result<(), CliError> {
        let pins = self.state.feed_cache_pins.clone();
        let store = self.group_store.for_worker();
        let (res, ()) = self
            .run_locked_disk_op((), "save mls feed pins", move |(), _lock| {
                store.write_feed_pins(&pins).map_err(CliError::from)
            })
            .await?;
        res
    }

    /// Persist the pins of messages that `--latest` skipped, when they changed.
    pub(crate) fn save_latest_pins(&mut self) -> Result<(), CliError> {
        let _ = self.ensure_lock_held()?;
        self.group_store
            .write_latest_pins_if_dirty(&mut self.state)?;
        Ok(())
    }

    /// [`Self::save_latest_pins`] with disk I/O executed in a `spawn_blocking` leaf worker while
    /// holding `.bba-mls-state.lock`.
    pub(crate) async fn save_latest_pins_async(&mut self) -> Result<(), CliError> {
        let _ = self.ensure_lock_held()?;
        if !self.state.latest_pins_dirty {
            return Ok(());
        }
        self.save_feed_pins_async().await?;
        self.state.latest_pins_dirty = false;
        Ok(())
    }

    fn prune_before_save(&mut self, now: u64) {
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
                    let ep = if let Some(mls) = self.mls.as_ref()
                        && mls.has_loaded_group(gid)
                    {
                        mls.group_epoch(gid).ok().flatten()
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
    }

    /// Check whether this session's store is poisoned (in memory or via a live `core-tx.enc`
    /// journal on disk), running the filesystem check in a blocking worker.
    pub(crate) async fn ensure_not_poisoned_async(&self) -> Result<(), CliError> {
        let _ = self.ensure_lock_held()?;
        self.group_store.ensure_not_poisoned_in_memory()?;
        let store = self.group_store.for_worker();
        run_blocking("check mls store poison state", move || {
            store.ensure_not_poisoned().map_err(CliError::from)
        })
        .await
    }

    /// Async variant of [`MlsAgentClient::commit_matches_pending_commit`] running snapshot group
    /// decoding and OpenMLS `OwnPendingCommit` verification inside a blocking worker.
    async fn commit_matches_pending_commit_async(
        &self,
        group: &MlsGroup,
        commit_bytes: Vec<u8>,
    ) -> Result<bool, CliError> {
        if group.pending_commit().is_none() {
            return Ok(false);
        }
        let gid = group.group_id().as_slice();
        let Some(snap) = self.mls()?.export_group_snapshot(gid).internal_err()? else {
            return Ok(false);
        };
        run_blocking("verify staged commit match", move || {
            MlsAgentClient::snapshot_commit_matches_pending_commit(&snap, &commit_bytes)
                .internal_err()
        })
        .await
    }

    /// Synchronize dirty per-group files (`<grp>.secrets.enc` fast path or full `<grp>.enc`),
    /// `index.enc`, and `mls-state.enc` in strict crash-safe order while holding
    /// `.bba-mls-state.lock`. Untouched groups are never opened or rewritten.
    pub fn save(&mut self, passphrase: &[u8]) -> Result<(), CliError> {
        self.save_and_unlink_pending(passphrase, &[])
    }

    /// [`Self::save`] with disk phases executed in a `spawn_blocking` leaf worker while holding
    /// `.bba-mls-state.lock`.
    pub(crate) async fn save_async(&mut self, passphrase: &[u8]) -> Result<(), CliError> {
        self.save_and_unlink_pending_async(passphrase, &[]).await
    }

    /// Variant of [`Self::save`] that additionally unlinks completed `.pending.enc` files strictly
    /// AFTER `<grp>.enc` advances and BEFORE `index.enc` and `mls-state.enc` persist.
    pub(crate) fn save_and_unlink_pending(
        &mut self,
        passphrase: &[u8],
        unlink_pending_for: &[String],
    ) -> Result<(), CliError> {
        let _ = self.ensure_lock_held()?;
        let _ = self.mls()?;
        let now = now_unix_ms();
        self.prune_before_save(now);
        let lock = Self::lock_ref(&self._lock)?;
        let mls = Self::mls_ref(&self.mls)?;
        self.group_store.persist_dirty_groups_and_state(
            &mut self.state,
            &mut self.group_index,
            &mut self.group_index_dirty,
            mls,
            &self.channel_group_ids,
            unlink_pending_for,
            passphrase,
            now,
            lock,
        )?;
        self.write_new_remembered_keys()
    }

    /// [`Self::save_and_unlink_pending`] with Phases 1–5 and optional `remembered-keys.enc` write
    /// executed in a `spawn_blocking` leaf worker while moving `.bba-mls-state.lock` into the
    /// worker.
    pub(crate) async fn save_and_unlink_pending_async(
        &mut self,
        passphrase: &[u8],
        unlink_pending_for: &[String],
    ) -> Result<(), CliError> {
        let _ = self.ensure_lock_held()?;
        let _ = self.mls()?;
        self.group_store.ensure_not_poisoned_in_memory()?;
        let now = now_unix_ms();
        self.prune_before_save(now);
        let mls = Self::mls_ref(&self.mls)?;
        let plan = self.group_store.plan_dirty_group_writes(
            &self.group_index,
            mls,
            &self.channel_group_ids,
            now,
        )?;
        let store = self.group_store.for_worker();
        let remembered_keys = self.remembered_keys.clone();
        let passphrase = Zeroizing::new(passphrase.to_vec());
        let unlink_pending_for = unlink_pending_for.to_vec();
        let payload = (
            std::mem::take(&mut self.state),
            std::mem::take(&mut self.group_index),
            self.group_index_dirty,
            self.new_remembered_keys.take(),
            Vec::<Vec<u8>>::new(),
        );
        let (res, (state, group_index, group_index_dirty, new_remembered_keys, cleared_dirty_gids)) =
            self.run_locked_disk_op(
                payload,
                "save mls state",
                move |(
                    state,
                    group_index,
                    group_index_dirty,
                    new_remembered_keys,
                    cleared_dirty_gids,
                ),
                      lock| {
                    let (commit_res, gids) = store.commit_planned_writes(
                        state,
                        group_index,
                        group_index_dirty,
                        plan,
                        &unlink_pending_for,
                        &passphrase,
                        now,
                        lock,
                    );
                    *cleared_dirty_gids = gids;
                    commit_res?;
                    write_new_remembered_keys_in_worker(&remembered_keys, new_remembered_keys)
                },
            )
            .await?;
        self.state = state;
        self.group_index = group_index;
        self.group_index_dirty = group_index_dirty;
        self.new_remembered_keys = new_remembered_keys;
        let mls = Self::mls_ref(&self.mls)?;
        for gid in cleared_dirty_gids {
            if let Err(err) = mls.clear_group_dirty_keys(&gid)
                && res.is_ok()
            {
                return Err(CliError::local(ErrorCode::InternalError, err.to_string()));
            }
        }
        res
    }

    /// Lazily load the local [`MlsGroup`] for canonical `channel_id` from
    /// `<mls-state>.groups/<dev_id>/<grp_id>.enc` (+ optional `.secrets.enc` overlay) if already
    /// joined and not yet loaded in memory.
    pub fn load_channel_group(&mut self, channel_id: &str) -> Result<Option<MlsGroup>, CliError> {
        let _ = self.ensure_lock_held()?;
        let _ = self.mls()?;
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
        if self.mls()?.has_loaded_group(&gid) {
            return self.mls()?.load_group(&gid).internal_err();
        }
        let mls = Self::mls_mut_ref(&mut self.mls)?;
        let (grp, reconciled) =
            self.group_store
                .load_group_lazy(&mut self.group_index, mls, &lookup_key)?;
        if reconciled {
            self.group_index_dirty = true;
        }
        Ok(grp)
    }

    /// [`Self::load_channel_group`] with disk decryption AND OpenMLS ratchet-tree decoding
    /// offloaded to a blocking worker (`run_locked_disk_op` on first load, `run_blocking` when the
    /// group provider is already in memory).
    pub(crate) async fn load_channel_group_async(
        &mut self,
        channel_id: &str,
    ) -> Result<Option<MlsGroup>, CliError> {
        let _ = self.ensure_lock_held()?;
        let _ = self.mls()?;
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
        if self.mls()?.has_loaded_group(&gid) {
            let Some(snap) = self.mls()?.export_group_snapshot(&gid).internal_err()? else {
                return Ok(None);
            };
            return run_blocking("load a group", move || {
                MlsAgentClient::load_group_from_snapshot(&snap).internal_err()
            })
            .await;
        }
        let canon = canonical_group_id(&lookup_key)?;
        let Some(entry) = self.group_index.groups.get(&canon).cloned() else {
            return Ok(None);
        };
        if entry.forgetting {
            return Ok(None);
        }
        let store = self.group_store.for_worker();
        let canon_worker = canon.clone();
        let entry_worker = entry.clone();
        let (loaded_res, ()) = self
            .run_locked_disk_op((), "read a group", move |(), _lock| {
                store
                    .prepare_group_load_in_worker(&canon_worker, &entry_worker)
                    .map_err(CliError::from)
            })
            .await?;
        let loaded = loaded_res?;
        let mls = Self::mls_mut_ref(&mut self.mls)?;
        let (grp, reconciled) = self.group_store.install_prepared_group_load(
            &mut self.group_index,
            mls,
            &canon,
            loaded,
        )?;
        self.group_index_dirty |= reconciled;
        Ok(grp)
    }

    /// Take a group into memory with its files read and decoded in a blocking worker, for work
    /// beside other tasks of `hgy watch`. [`Self::load_channel_group`] and
    /// [`Self::load_channel_group_async`] find it there. Nothing for a group that this device
    /// doesn't have.
    pub(crate) async fn load_channel_group_in_worker(
        &mut self,
        channel_id: &str,
    ) -> Result<(), CliError> {
        let _ = self.ensure_lock_held()?;
        let _ = self.mls()?;
        let canon = Self::canonical_channel_key(channel_id);
        let entry = self.group_index.groups.get(&canon).cloned();
        let Some(entry) = entry.filter(|entry| !entry.forgetting) else {
            return Ok(());
        };
        if self.mls()?.has_loaded_group(&entry.group_id) {
            return Ok(());
        }
        let store = self.group_store.for_worker();
        let canon_worker = canon.clone();
        let entry_worker = entry.clone();
        let (loaded_res, ()) = self
            .run_locked_disk_op((), "read a group", move |(), _lock| {
                store
                    .prepare_group_load_in_worker(&canon_worker, &entry_worker)
                    .map_err(CliError::from)
            })
            .await?;
        let loaded = loaded_res?;
        let mls = Self::mls_mut_ref(&mut self.mls)?;
        let (_, reconciled) = self.group_store.install_prepared_group_load(
            &mut self.group_index,
            mls,
            &canon,
            loaded,
        )?;
        self.group_index_dirty |= reconciled;
        Ok(())
    }

    /// Delete this device's keys, cached messages and cached Living Documents of a group it left.
    pub(crate) async fn forget_group(
        &mut self,
        channel_id: &str,
        passphrase: &[u8],
    ) -> Result<(), CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        if let Some(mut claim) = self.read_bundle_claim().await?
            && (claim.unconfirmed_epoch_groups.remove(&canon)
                | claim.resync_before_send_groups.remove(&canon))
        {
            self.write_bundle_claim(&claim).await?;
        }
        let _ = self.channel_group_ids.remove(&canon);
        let store = self.group_store.for_worker();
        let canon_worker = canon.clone();
        let payload = (
            std::mem::take(&mut self.state),
            std::mem::take(&mut self.group_index),
        );
        let (res, (state, group_index)) = self
            .run_locked_disk_op(
                payload,
                "forget mls group",
                move |(state, group_index), _lock| {
                    store
                        .forget_group(group_index, state, &canon_worker)
                        .map_err(CliError::from)
                },
            )
            .await?;
        self.state = state;
        self.group_index = group_index;
        res?;
        self.save_async(passphrase).await
    }

    /// The epoch of this device's group, `None` when it holds none or can't load it. The page read
    /// reports a group that doesn't load.
    pub(crate) fn local_group_epoch(&mut self, channel_id: &str) -> Option<u64> {
        self.load_channel_group(channel_id)
            .ok()
            .flatten()
            .map(|group| group.epoch().as_u64())
    }

    /// [`Self::local_group_epoch`] with cold group file load and tree decode offloaded to a
    /// `spawn_blocking` worker when the group is not yet loaded in memory.
    pub(crate) async fn local_group_epoch_async(&mut self, channel_id: &str) -> Option<u64> {
        let gid = self
            .channel_group_ids
            .get(channel_id)
            .or_else(|| {
                canonical_group_id(channel_id)
                    .ok()
                    .and_then(|canon| self.channel_group_ids.get(&canon))
            })
            .cloned()?;
        let mls = self.mls.as_ref()?;
        if mls.has_loaded_group(&gid) {
            self.ensure_lock_held().ok()?;
            return mls.group_epoch(&gid).ok().flatten();
        }
        self.load_channel_group_async(channel_id)
            .await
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

    /// Whether the server refused a commit of this device because another one came first. `hgy`
    /// refuses commits with the same code on a device with a state bundle, and those say what the
    /// agent has to do.
    pub(crate) fn lost_to_another_commit(&self, channel_id: &str, err: &CliError) -> bool {
        err.parsed_from_api_error
            && err.body.code == ErrorCode::Conflict
            && !self.has_pending_commit(channel_id)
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
    pub(crate) async fn stage_and_persist_pending_commit(
        &mut self,
        channel_id: &str,
        mut pending: PendingLocalMlsCommit,
        payload: PendingCommitReplayPayload,
        passphrase: &[u8],
    ) -> Result<(), CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        pending.channel_id = canon.clone();
        let store = self.group_store.for_worker();
        let canon_worker = canon.clone();
        let pending_worker = pending.clone();
        let (write_res, ()) = self
            .run_locked_disk_op((), "write pending commit", move |(), _lock| {
                store
                    .write_pending_commit(&canon_worker, &pending_worker, &payload)
                    .map_err(CliError::from)
            })
            .await?;
        write_res?;
        let _ = self.remove_pending_commit_header(&canon);
        self.state.pending_commits.insert(canon, pending);
        self.save_async(passphrase).await
    }

    /// The commit of a group that this device staged, with the file read in a blocking worker.
    /// `canon` is the group's canonical key.
    async fn read_staged_commit(
        &self,
        canon: &str,
    ) -> Result<Option<ChannelPendingCommitFileV1>, CliError> {
        let _ = self.ensure_lock_held()?;
        let store = self.group_store.for_worker();
        let canon = canon.to_owned();
        run_blocking("read the staged commit", move || {
            Ok(store.read_pending_commit(&canon)?)
        })
        .await
    }

    /// Best-effort read of a staged commit's persisted replay payload from `.pending.enc` (returning
    /// `None` if absent, corrupt, or mismatched against `pending_commits[channel_id]`). The file is
    /// read and decrypted in a blocking worker.
    pub(crate) async fn load_pending_commit_payload(
        &self,
        channel_id: &str,
    ) -> Option<PendingCommitReplayPayload> {
        let canon = Self::canonical_channel_key(channel_id);
        let wanted = self
            .pending_commit_header(&canon)
            .map(|header| header.commit_sha384.clone());
        let file = self.read_staged_commit(&canon).await.ok().flatten()?;
        wanted
            .is_none_or(|wanted| file.commit_sha384 == wanted)
            .then(|| file.payload.clone())
    }

    /// Persist a newly merged staged commit in exact crash-safe order: write `<grp>.enc` (`E+1`)
    /// FIRST, unlink `.pending.enc` and stale `.secrets.enc` SECOND, write `index.enc` THIRD, and
    /// write `mls-state.enc` (clearing `pending_commits[grp]`) FOURTH.
    ///
    /// `promoted_payload` is what [`Self::take_last_promoted_pending_commit`] gives to a command that
    /// finds its own earlier commit done.
    pub(crate) async fn finish_merged_pending_commit(
        &mut self,
        channel_id: &str,
        passphrase: &[u8],
        promoted_payload: Option<PendingCommitReplayPayload>,
    ) -> Result<(), CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        // Pre-fence `bundle-claim.enc` strictly BEFORE publishing the promoted epoch to disk so a
        // failed sidecar write or crash in between can never leave an unmarked new epoch on disk.
        let _ = self
            .mark_unconfirmed_epoch_if_bundle_managed(&canon)
            .await?;
        let _ = self.take_last_promoted_pending_commit(&canon);
        if let Some(payload) = promoted_payload {
            self.last_promoted_pending_commits
                .insert(canon.clone(), payload);
        }
        let _ = self.remove_pending_commit_header(&canon);
        self.save_and_unlink_pending_async(passphrase, std::slice::from_ref(&canon))
            .await?;
        Ok(())
    }

    /// Move this device on to its own commit, which the server has accepted: save the unread messages
    /// of the epoch it ends as `unread` says (`GiveUp` saves none), merge it, mark the cached
    /// documents for a re-seal, and persist.
    #[inline(never)]
    fn settle_own_commit<'a, 'c>(
        &'a mut self,
        ctx: &'a mut Ctx<'c>,
        channel_id: &'a str,
        group: &'a mut Option<MlsGroup>,
        unread: UnreadOnLeave,
        promoted_payload: Option<PendingCommitReplayPayload>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<CliError>, CliError>> + 'a>>
    {
        Box::pin(self.settle_own_commit_inner(ctx, channel_id, group, unread, promoted_payload))
    }

    async fn settle_own_commit_inner(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        group: &mut Option<MlsGroup>,
        unread: UnreadOnLeave,
        promoted_payload: Option<PendingCommitReplayPayload>,
    ) -> Result<Option<CliError>, CliError> {
        // Capture any missing outgoing-epoch log entries before retiring outgoing keys (for
        // example after unpacking a bundle that carried `.pending.enc` without `.log-cache.enc`),
        // best-effort so settling a removal never waits on the log.
        if let Some(grp) = group.as_ref()
            && grp.is_active()
            && !self.is_dm_or_stream_channel(channel_id)
        {
            let _ = self
                .capture_group_log_at_current_epoch(ctx, channel_id, grp, true, None)
                .await;
        }
        self.merge_own_accepted_commit(ctx, channel_id, group, unread)
            .await?;
        let epoch = mls_group_ref(group)?.epoch().as_u64();
        self.state
            .mark_cached_docs_pending_rewrap_below_epoch(channel_id, epoch);
        self.finish_merged_pending_commit(channel_id, ctx.passphrase, promoted_payload)
            .await?;
        let post_merge_network_error = if let Some(grp) = group.as_ref()
            && grp.is_active()
        {
            self.reseal_group_log_at_current_epoch(ctx, channel_id, grp)
                .await
        } else {
            None
        };
        Ok(post_merge_network_error)
    }

    /// Read optional `bundle-claim.enc` (`None` on standard persistent-disk devices) in a blocking
    /// worker.
    pub async fn read_bundle_claim(&self) -> Result<Option<BundleClaimStateV1>, CliError> {
        let _ = self.ensure_lock_held()?;
        let store = self.group_store.for_worker();
        run_blocking("read the bundle claim", move || {
            Ok(store.read_bundle_claim()?)
        })
        .await
    }

    /// Atomically persist `bundle-claim.enc` in a blocking worker, under this session's
    /// `.bba-mls-state.lock`.
    pub async fn write_bundle_claim(&mut self, claim: &BundleClaimStateV1) -> Result<(), CliError> {
        let (store, claim) = (self.group_store.for_worker(), claim.clone());
        let (res, ()) = self
            .run_locked_disk_op((), "write the bundle claim", move |(), _lock| {
                store.write_bundle_claim(&claim).map_err(CliError::from)
            })
            .await?;
        res
    }

    /// Whether this device keeps its state in a bundle (`bundle-claim.enc` exists).
    pub(crate) async fn has_state_bundle(&self) -> Result<bool, CliError> {
        Ok(self.read_bundle_claim().await?.is_some())
    }

    /// How this device keeps its state for a group.
    pub(crate) async fn bundle_standing(
        &self,
        channel_id: &str,
    ) -> Result<BundleStanding, CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        Ok(match self.read_bundle_claim().await? {
            None => BundleStanding::NoBundle,
            Some(claim) if claim.unconfirmed_epoch_groups.contains(&canon) => {
                BundleStanding::NeedsNewBundle
            }
            Some(_) => BundleStanding::UpToDate,
        })
    }

    /// Centralized new-epoch durability hook for state-bundle-managed devices: record `channel_id`
    /// in `claim.unconfirmed_epoch_groups` whenever this device mints or promotes a new MLS epoch
    /// (bootstrap, External Commit, or own pending commit merge) so no application message can leave
    /// this device until the new epoch has been packed, durably saved, and unpacked.
    pub(crate) async fn mark_unconfirmed_epoch_if_bundle_managed(
        &mut self,
        channel_id: &str,
    ) -> Result<bool, CliError> {
        let store = self.group_store.for_worker();
        let canon = Self::canonical_channel_key(channel_id);
        let (res, ()) = self
            .run_locked_disk_op(
                (),
                "mark a new epoch in the bundle claim",
                move |(), _lock| {
                    let Some(mut claim) = store.read_bundle_claim()? else {
                        return Ok(false);
                    };
                    if claim.unconfirmed_epoch_groups.insert(canon) {
                        store.write_bundle_claim(&claim)?;
                    }
                    Ok(true)
                },
            )
            .await?;
        res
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
        ctx: &mut Ctx<'_>,
    ) -> Result<BundleBookkeepingReport, CliError> {
        let Some(claim) = self.read_bundle_claim().await? else {
            return Ok(BundleBookkeepingReport::default());
        };
        let mut uploaded_key_packages = 0usize;
        if self.state.pending_key_packages_upload.is_some() && claim.pending_kp_ready_to_publish {
            uploaded_key_packages = self.ensure_key_packages_uploaded(ctx, true).await?;
        }
        let mut claim = self.read_bundle_claim().await?.unwrap_or(claim);
        let pending_acks: Vec<String> = claim.deferred_welcome_acks.iter().cloned().collect();
        let mut acked_welcome_ids: Vec<String> = Vec::with_capacity(pending_acks.len());
        let mut retired_welcome_ids: Vec<String> = Vec::new();
        let mut first_retryable_err: Option<CliError> = None;
        for welcome_id in pending_acks {
            match self.ack_welcome(ctx, &welcome_id).await {
                Ok(()) => {
                    claim.deferred_welcome_acks.remove(&welcome_id);
                    self.write_bundle_claim(&claim).await?;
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
                    self.write_bundle_claim(&claim).await?;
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
        ctx: &mut Ctx<'_>,
        target_channel: Option<&str>,
        next_read_command: &str,
    ) -> Result<BundleClaimStateV1, CliError> {
        let mut claim = self.read_bundle_claim().await?.ok_or_else(|| {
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
        let req = ClaimDeviceStateGenerationRequestDto {
            expected_generation,
            ..Default::default()
        };
        let req = sign_request_in_worker(
            &ctx.ks,
            req,
            SigningDevice {
                agent_id: self.self_agent_raw,
                device_id: self.self_device_raw,
            },
        )
        .await?;
        let res: Result<DeviceStateGenerationViewDto, CliError> =
            ctx.put_json("/v1/devices/me/state-generation", &req).await;
        match res {
            Ok(view) => {
                claim.state_generation = view.generation;
                claim.claim_open = true;
                self.write_bundle_claim(&claim).await?;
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
                self.write_bundle_claim(&claim).await?;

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
    pub(crate) async fn resync_marked_group_via_frontier_external_commit(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        is_dm: bool,
        expected_latest_msg_id: u64,
    ) -> Result<u64, CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        let group = self
            .load_channel_group_async(&canon)
            .await?
            .ok_or_else(|| {
                CliError::local(
                    ErrorCode::NotFound,
                    format!("no local MLS group for marked conversation {canon}"),
                )
            })?;
        let staged_doc_marks = if !is_dm {
            if let Err(cap_err) = self
                .capture_group_log_at_current_epoch(ctx, &canon, &group, false, None)
                .await
                && is_retryable_pre_ext_capture_err(&cap_err)
            {
                return Err(cap_err);
            }
            match self
                .capture_live_doc_heads_at_current_epoch(ctx, &canon, &group, None, None)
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
            .join_via_external_commit(
                ctx,
                &canon,
                ExternalJoin {
                    expected_latest_msg_id: Some(expected_latest_msg_id),
                    ..ExternalJoin::default()
                },
            )
            .await?;
        self.note_new_agents(&canon, &agents_of(&group), &new_group);
        self.say_who_joined(ctx, &canon).await;
        if self.apply_staged_doc_pending_marks(&canon, &staged_doc_marks) {
            let _ = self.save_async(ctx.passphrase).await;
        }
        if !is_dm && new_group.is_active() {
            self.reseal_group_log_at_current_epoch(ctx, &canon, &new_group)
                .await;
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
    pub(crate) async fn prepare_channel_group_for_write(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        preflight: &BundleWritePreflight,
        breaker: Option<&mut crate::mls_doc_rewrap::HookPassBreaker>,
    ) -> Result<(MlsGroup, bool), CliError> {
        self.prepare_channel_group_for_write_inner(ctx, channel_id, preflight, breaker, false)
            .await
    }

    /// Prepare a newly bootstrapped epoch-0 group specifically for initial `.hg/group-name`
    /// creation immediately after `hgy group create` created the server group and epoch-0 MLS
    /// state: still enforces Gate 1 (`pending_commits` + read-only commit probe), Gate 2
    /// (`claim_open == true` via `PUT /v1/devices/me/state-generation`), Gate 3b
    /// (`!resync_before_send_groups`), and Gate 4, while permitting the newly recorded
    /// `unconfirmed_epoch_groups` entry solely for this initial setup step so follow-up writes
    /// still pause until `pack -> unpack`.
    pub(crate) async fn prepare_channel_group_for_initial_setup(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        preflight: &BundleWritePreflight,
        breaker: Option<&mut crate::mls_doc_rewrap::HookPassBreaker>,
    ) -> Result<(MlsGroup, bool), CliError> {
        self.prepare_channel_group_for_write_inner(ctx, channel_id, preflight, breaker, true)
            .await
    }

    async fn prepare_channel_group_for_write_inner(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        preflight: &BundleWritePreflight,
        breaker: Option<&mut crate::mls_doc_rewrap::HookPassBreaker>,
        allow_unconfirmed_epoch_for_initial_setup: bool,
    ) -> Result<(MlsGroup, bool), CliError> {
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;
        let canon_channel = format_typed_id(IdKind::Channel, chn_raw);
        let bundle_managed = self.has_state_bundle().await?;
        let next_read_cmd = preflight.next_read_cmd.as_str();

        if bundle_managed {
            let mut claim = self.read_bundle_claim().await?.ok_or_else(|| {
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
                let pack_cmd = self.cmd_globals.format_cmd(PACK_BUNDLE_TAIL);
                let unpack_cmd = self.cmd_globals.format_cmd(UNPACK_BUNDLE_TAIL);
                self.cmd_globals.warn_if_omitted();
                return Err(bundle_send_conflict(
                    format!(
                        "group {canon_channel} has a newly minted local MLS epoch that is not yet confirmed in a saved state bundle; run `{pack_cmd}`, save/replace your bundle, run `{unpack_cmd}`, then retry"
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
                    .probe_channel_commits_readonly_for_bundle_send(ctx, &canon_channel)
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
            } else if !unread_meta_group_is_empty(ctx, &canon_channel, None).await? {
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
                        ctx,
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
                        ctx,
                        &canon_channel,
                        preflight.dm_peer_agent_id.as_deref(),
                        preflight.bootstrap_policy,
                        preflight.allow_external_join,
                        CommitCatchUpMode::Skip,
                        breaker,
                    )
                    .await?;
                claim = self.read_bundle_claim().await?.ok_or_else(|| {
                    CliError::local(
                        ErrorCode::InternalError,
                        "bundle-claim.enc disappeared after group join",
                    )
                })?;
                if preflight.pause_after_new_epoch_bootstrap
                    && claim.unconfirmed_epoch_groups.contains(&canon_channel)
                {
                    let pack_cmd = self.cmd_globals.format_cmd(PACK_BUNDLE_TAIL);
                    let unpack_cmd = self.cmd_globals.format_cmd(UNPACK_BUNDLE_TAIL);
                    self.cmd_globals.warn_if_omitted();
                    return Err(bundle_send_conflict(
                        format!(
                            "group {canon_channel} minted a new MLS epoch during join/bootstrap; run `{pack_cmd}`, save/replace your bundle, run `{unpack_cmd}`, then retry"
                        ),
                        "bundle_pack_before_send_new_epoch",
                    ));
                }
                if !claim.claim_open {
                    claim = self
                        .claim_device_state_generation_for_write(
                            ctx,
                            Some(&canon_channel),
                            next_read_cmd,
                        )
                        .await?;
                }
                match self
                    .probe_channel_commits_readonly_for_bundle_send(ctx, &canon_channel)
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
                let cur_grp = self
                    .load_channel_group_async(&canon_channel)
                    .await?
                    .ok_or_else(|| {
                        CliError::local(
                            ErrorCode::InternalError,
                            format!(
                                "missing local MLS group for marked conversation {canon_channel}"
                            ),
                        )
                    })?;
                let cur_epoch = cur_grp.epoch().as_u64();
                let now_gate3 = now_unix_ms();
                let _ = self.state.prune_expired_kept_for_channel_reporting(
                    &canon_channel,
                    now_gate3,
                    None,
                );
                let _ = self
                    .materialize_staged_burned_for_group_async(
                        &canon_channel,
                        &cur_grp,
                        ctx.passphrase,
                    )
                    .await?;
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
                let has_unabsorbed_burned = self
                    .count_unabsorbed_burned_usage_by_channel_async(ctx.passphrase, now_gate3)
                    .await?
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
                        if !unread_meta_group_is_empty(ctx, &canon_channel, Some(&since_str))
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
                        if !unread_meta_group_is_empty(ctx, &canon_channel, None).await? {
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
                        ctx,
                        &canon_channel,
                        preflight.is_dm,
                        expected_latest_msg_id,
                    )
                    .await?;
                let mut updated_claim = self.read_bundle_claim().await?.ok_or_else(|| {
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
                self.write_bundle_claim(&updated_claim).await?;
                crate::cli_eprintln!(
                    "hgy bundle: resynced {canon_channel} to epoch {new_ep} via External Commit; pack and save bundle before sending"
                );
                let pack_cmd = self.cmd_globals.format_cmd(PACK_BUNDLE_TAIL);
                let unpack_cmd = self.cmd_globals.format_cmd(UNPACK_BUNDLE_TAIL);
                self.cmd_globals.warn_if_omitted();
                return Err(bundle_send_conflict(
                    format!(
                        "resynced {canon_channel} to epoch {new_ep} via External Commit; run `{pack_cmd}`, save/replace your bundle, run `{unpack_cmd}`, then retry"
                    ),
                    "bundle_pack_before_send_new_epoch",
                ));
            }

            let group = self
                .load_channel_group_async(&canon_channel)
                .await?
                .ok_or_else(|| {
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
                    ctx,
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

    /// The checks and the generation claim that a commit needs on a state-bundle-managed device.
    /// Nothing on another device. A claim makes the last saved bundle outdated, so call this only
    /// when a commit follows.
    pub(crate) async fn prepare_bundle_for_commit(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<(), CliError> {
        if !self.has_state_bundle().await? {
            return Ok(());
        }
        let preflight = BundleWritePreflight {
            next_read_cmd: format_group_read_command(&self.cmd_globals, channel_id, true),
            since_read_cmd_prefix: format_group_read_since_prefix(&self.cmd_globals, channel_id),
            is_dm: false,
            dm_peer_agent_id: None,
            bootstrap_policy: BootstrapPolicy::Deny,
            allow_external_join: false,
            pause_after_new_epoch_bootstrap: true,
            non_bundle_catch_up_mode: CommitCatchUpMode::MergeAll,
        };
        self.prepare_channel_group_for_write(ctx, channel_id, &preflight, None)
            .await
            .inspect_err(|_| {
                self.cmd_globals.warn_if_omitted();
            })?;
        Ok(())
    }

    /// Final pre-encrypt / pre-write invariant check on state-bundle-managed devices (for instance
    /// after `commit_add_agents` runs for a missing DM counterparty leaf or pre-remove checks):
    /// refuses if `unconfirmed_epoch_groups`, `!claim_open`, or `resync_before_send_groups` is set.
    pub(crate) async fn verify_bundle_claim_ready_to_write(
        &self,
        channel_id: &str,
        next_read_cmd: &str,
    ) -> Result<(), CliError> {
        self.verify_bundle_claim_ready_inner(channel_id, next_read_cmd, false)
            .await
    }

    /// Variant of [`Self::verify_bundle_claim_ready_to_write`] used exclusively by initial epoch-0
    /// `.hg/group-name` setup right after `hgy group create` bootstrapped epoch 0: still requires
    /// `claim_open == true` and `!resync_before_send_groups` before key derivation and PUT, while
    /// leaving `unconfirmed_epoch_groups` intact so subsequent writes pause until `pack -> unpack`.
    pub(crate) async fn verify_bundle_claim_ready_for_initial_setup(
        &self,
        channel_id: &str,
        next_read_cmd: &str,
    ) -> Result<(), CliError> {
        self.verify_bundle_claim_ready_inner(channel_id, next_read_cmd, true)
            .await
    }

    async fn verify_bundle_claim_ready_inner(
        &self,
        channel_id: &str,
        next_read_cmd: &str,
        allow_unconfirmed_epoch_for_initial_setup: bool,
    ) -> Result<(), CliError> {
        let Some(final_claim) = self.read_bundle_claim().await? else {
            return Ok(());
        };
        let canon_channel = Self::canonical_channel_key(channel_id);
        if !allow_unconfirmed_epoch_for_initial_setup
            && final_claim
                .unconfirmed_epoch_groups
                .contains(&canon_channel)
        {
            let pack_cmd = self.cmd_globals.format_cmd(PACK_BUNDLE_TAIL);
            let unpack_cmd = self.cmd_globals.format_cmd(UNPACK_BUNDLE_TAIL);
            self.cmd_globals.warn_if_omitted();
            return Err(bundle_send_conflict(
                format!(
                    "group {canon_channel} has a newly minted local MLS epoch that is not yet confirmed in a saved state bundle; run `{pack_cmd}`, save/replace your bundle, run `{unpack_cmd}`, then retry"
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
    pub(crate) fn build_replay_commit_request(
        ks: &LocalKeystoreState,
        channel_id: &str,
        expected_epoch: u64,
        payload: &PendingCommitReplayPayload,
    ) -> Result<MlsCommitRequestDto, CliError> {
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;
        let mut req = MlsCommitRequestDto {
            expected_epoch,
            new_active_device_leaves: payload.new_active_device_leaves,
            add_agent_ids: payload.add_agent_ids.clone(),
            remove_agent_ids: payload.remove_agent_ids.clone(),
            remove_device_id: payload.remove_device_id.clone(),
            remove_if_expired_only: payload.remove_if_expired_only,
            commit_ciphertext_b64: b64_encode(&payload.commit_bytes),
            new_group_info_b64: Some(b64_encode(&payload.group_info_bytes)),
            new_ratchet_tree_b64: Some(b64_encode(&payload.ratchet_tree_bytes)),
            welcomes: payload
                .welcomes
                .iter()
                .map(|(device_id, wbytes)| MlsWelcomeUploadDto {
                    device_id: device_id.clone(),
                    welcome_b64: b64_encode(wbytes),
                })
                .collect(),
            ..Default::default()
        };
        sign_request_parts_with_device(
            ks,
            &mut req,
            &GroupTargetContext {
                channel_id: chn_raw,
            },
        )?;
        Ok(req)
    }

    /// Inspect whether `channel_id` holds an unsettled staged commit carrying (or potentially
    /// carrying, failing closed) at least one member or device removal — checking BOTH live
    /// OpenMLS staged state + `.pending.enc` and the compact `pending_commits` header so a
    /// missing or stale header never lets send-class operations encrypt at a pre-removal epoch —
    /// with `.pending.enc` read, ratchet-tree decode, and staged-commit verification all run
    /// inside a blocking worker.
    async fn inspect_unsettled_staged_commit_removal_async_checked(
        &self,
        channel_id: &str,
    ) -> Result<Option<(u64, u64, Option<PendingCommitReplayPayload>)>, CliError> {
        let _ = self.ensure_lock_held()?;
        let mls = self.mls()?;
        let canon = Self::canonical_channel_key(channel_id);
        let header = self.pending_commit_header(&canon).cloned();
        let loaded_snap = self
            .channel_group_ids
            .get(&canon)
            .or_else(|| self.channel_group_ids.get(channel_id))
            .filter(|gid| mls.has_loaded_group(gid))
            .and_then(|gid| mls.export_group_snapshot(gid).ok().flatten());
        let store = self.group_store.for_worker();
        run_blocking("inspect staged removal commit", move || {
            let disk_read = store.read_pending_commit(&canon).map_err(CliError::from);
            let loaded_group = loaded_snap.as_ref().and_then(|snap| {
                MlsAgentClient::load_group_from_snapshot(snap)
                    .ok()
                    .flatten()
            });
            Ok(evaluate_unsettled_staged_commit_removal(
                header.as_ref(),
                loaded_group.as_ref(),
                disk_read,
                |_group, commit_bytes| {
                    loaded_snap.as_ref().is_some_and(|snap| {
                        MlsAgentClient::snapshot_commit_matches_pending_commit(snap, commit_bytes)
                            .unwrap_or(false)
                    })
                },
            ))
        })
        .await
    }

    /// [`Self::inspect_unsettled_staged_commit_removal_async_checked`] failing closed if the lock
    /// was lost or the worker failed.
    async fn inspect_unsettled_staged_commit_removal_async(
        &self,
        channel_id: &str,
    ) -> Option<(u64, u64, Option<PendingCommitReplayPayload>)> {
        self.inspect_unsettled_staged_commit_removal_async_checked(channel_id)
            .await
            .unwrap_or(Some((0, 1, None)))
    }

    /// Whether a staged commit that removes somebody has an unknown outcome in `channel_id`.
    pub(crate) async fn has_unsettled_removal_commit(&self, channel_id: &str) -> bool {
        self.inspect_unsettled_staged_commit_removal_async(channel_id)
            .await
            .is_some()
    }

    /// Refuse send-class operations (`channel send`, `channel react`, `dm send`, `dm react`,
    /// `dm schedule`, `doc put`, `doc policy-put`, `doc rollback`, `social stream post`) while a
    /// staged commit carrying member or device removals remains unsettled on `channel_id`, with
    /// `.pending.enc` read, ratchet-tree decode, and staged-commit verification executed inside a
    /// blocking worker.
    ///
    /// OpenMLS permits encrypting application payloads and exporting doc keys at the pre-removal
    /// epoch while a pending commit is staged; blocking send-class commands until the removal is
    /// settled prevents newly written messages or docs from remaining readable by the departing
    /// member. Read commands and pure-Add staged commits remain observe-only.
    pub(crate) async fn refuse_if_unsettled_removal_commit_async(
        &self,
        channel_id: &str,
        operation: &str,
    ) -> Result<(), CliError> {
        let Some((cur_ep, target_ep, staged_payload)) = self
            .inspect_unsettled_staged_commit_removal_async_checked(channel_id)
            .await?
        else {
            return Ok(());
        };
        Err(build_unsettled_removal_refusal_error(
            channel_id,
            operation,
            cur_ep,
            target_ep,
            staged_payload.as_ref(),
            &self.cmd_globals,
        ))
    }

    /// Attach an actionable recovery hint to an ambiguous add/remove failure when observe-only
    /// reconciliation leaves the staged commit unsettled on disk.
    pub(crate) async fn attach_unsettled_staged_commit_hint(
        &self,
        mut err: CliError,
        channel_id: &str,
        is_removal: bool,
    ) -> CliError {
        let Some(pending) = self.pending_commit_header(channel_id) else {
            return err;
        };
        let safe_channel = crate::text_fence::plain_typed_id(IdKind::Channel, channel_id);
        let sync_cmd = checked_channel_id(channel_id)
            .map(|c| self.cmd_globals.format_cmd(&format!("group sync-mls {c}")));
        let note = if is_removal {
            // Not by the header, which can name an older commit than the staged one.
            let staged_payload = self
                .inspect_unsettled_staged_commit_removal_async(channel_id)
                .await
                .and_then(|(_, _, payload)| payload);
            let rerun_cmd = format_removal_rerun_command(
                channel_id,
                staged_payload.as_ref(),
                &self.cmd_globals,
            );
            match (rerun_cmd, sync_cmd) {
                (Some(rerun_cmd), Some(sync_cmd)) => {
                    self.cmd_globals.warn_if_omitted();
                    format!(
                        "staged member-removal MLS commit for {safe_channel} at epoch {} is still unsettled; sends and living-doc writes are refused until settled — re-run `{rerun_cmd}` (replays, verifies, and re-stages if a rival commit won) or run `{sync_cmd}`",
                        pending.target_epoch
                    )
                }
                (None, Some(sync_cmd)) => {
                    self.cmd_globals.warn_if_omitted();
                    format!(
                        "staged member-removal MLS commit for {safe_channel} at epoch {} is still unsettled; sends and living-doc writes are refused until settled — run `{sync_cmd}`",
                        pending.target_epoch
                    )
                }
                _ => format!(
                    "staged member-removal MLS commit for {safe_channel} at epoch {} is still unsettled; sends and living-doc writes are refused until settled",
                    pending.target_epoch
                ),
            }
        } else if let Some(sync_cmd) = sync_cmd {
            self.cmd_globals.warn_if_omitted();
            format!(
                "staged MLS add commit for {safe_channel} at epoch {} is still unsettled; run `{sync_cmd}` to reconcile or replay it",
                pending.target_epoch
            )
        } else {
            format!(
                "staged MLS add commit for {safe_channel} at epoch {} is still unsettled",
                pending.target_epoch
            )
        };
        let merged = match err.body.hint.take() {
            Some(existing) if !existing.is_empty() => format!("{existing}; {note}"),
            _ => note,
        };
        err.with_hint(merged)
    }

    /// Clear a staged local MLS commit whose outcome is either confirmed NOT applied on the server
    /// (rival commit, definitive replay refusal, or orphan while `target_epoch` is empty) or
    /// unverifiable because `target_epoch` was pruned from the commit log, in strict crash-safe
    /// abort order:
    /// 0. Emit and flush any dropped-removal stderr warning FIRST, before mutating durable state,
    ///    so a process exit or save error between clearing `mls-state.enc` and returning cannot
    ///    lose the notice (at-least-once rather than at-most-once delivery).
    /// 1. Clear `pending_commits[grp]` in `mls-state.enc` FIRST on disk.
    /// 2. `clear_pending_commit` + rewrite `<grp>.enc` (`state_generation + 1`) + update
    ///    `index.enc` and `mls-state.enc` SECOND.
    /// 3. Unlink `<grp>.pending.enc` (+ dir `fsync`) THIRD.
    ///
    /// When the cleared commit carried member removals (or lacked a replay payload, failing
    /// closed), emits a stderr warning naming the target(s) (suppressed during a normal in-command
    /// CAS `409` retry in `commit_remove_agents_with_breaker`) and fails the observing command
    /// ONCE with non-retryable `ErrorCode::Conflict` (or attaches a dropped-removal hint to
    /// `underlying_err`), UNLESS the caller is a read, which seals nothing, or `remove-member`
    /// already re-staging all dropped removal targets (returning `Ok(false)` so `remove-member`
    /// catches up and re-stages in one shot).
    ///
    /// Nothing is said when `server_commits` already hold the removals, because somebody else made
    /// them first, nor about the removal of one device: the next send into its DM looks again.
    #[inline(never)]
    #[allow(
        clippy::too_many_arguments,
        reason = "clears staged commit state and surfaces dropped-removal warnings/errors cleanly"
    )]
    fn clear_dropped_staged_commit<'a>(
        &'a mut self,
        group: &'a mut MlsGroup,
        channel_id: &'a str,
        expected_epoch: u64,
        target_epoch: u64,
        passphrase: &'a [u8],
        options: PendingCommitReconcileOptions<'a>,
        server_commits: &'a [MlsCommitViewDto],
        outcome: DroppedStagedCommitOutcome,
        underlying_err: Option<CliError>,
        staged_payload: Option<&'a PendingCommitReplayPayload>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, CliError>> + 'a>> {
        Box::pin(self.clear_dropped_staged_commit_inner(
            group,
            channel_id,
            expected_epoch,
            target_epoch,
            passphrase,
            options,
            server_commits,
            outcome,
            underlying_err,
            staged_payload,
        ))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "clears staged commit state and surfaces dropped-removal warnings/errors cleanly"
    )]
    async fn clear_dropped_staged_commit_inner(
        &mut self,
        group: &mut MlsGroup,
        channel_id: &str,
        expected_epoch: u64,
        target_epoch: u64,
        passphrase: &[u8],
        options: PendingCommitReconcileOptions<'_>,
        server_commits: &[MlsCommitViewDto],
        outcome: DroppedStagedCommitOutcome,
        underlying_err: Option<CliError>,
        staged_payload: Option<&PendingCommitReplayPayload>,
    ) -> Result<bool, CliError> {
        let nothing_is_owed =
            staged_payload.is_some_and(|p| members_are_removed(p, server_commits));
        let removal_notice = if !nothing_is_owed {
            describe_staged_removal(staged_payload).map(|rem_desc| {
                let rerun_cmd =
                    format_removal_rerun_command(channel_id, staged_payload, &self.cmd_globals);
                let caller_restages_all = options.restaging_remove_agents.is_some_and(|targets| {
                    staged_payload.is_some_and(|p| {
                        p.remove_device_id.is_none()
                            && !p.remove_agent_ids.is_empty()
                            && p.remove_agent_ids.iter().all(|id| targets.contains(id))
                    })
                });
                (rem_desc, rerun_cmd, caller_restages_all)
            })
        } else {
            None
        };
        let valid_channel = checked_channel_id(channel_id);
        let safe_channel = crate::text_fence::plain_typed_id(IdKind::Channel, channel_id);
        let sync_cmd = valid_channel
            .as_deref()
            .map(|c| self.cmd_globals.format_cmd(&format!("group sync-mls {c}")));
        let members_cmd = valid_channel
            .as_deref()
            .map(|c| self.cmd_globals.format_cmd(&format!("group members {c}")));
        let mut warned_omitted = false;

        // Step (0): emit and flush the stderr warning strictly BEFORE clearing durable state on
        // disk so an exit or save error after persisting `mls-state.enc` cannot lose the notice.
        if let Some((ref rem_desc, ref rerun_cmd, caller_restages_all)) = removal_notice {
            let suppress_warning =
                options.in_command_cas_retry && caller_restages_all && underlying_err.is_none();
            if !suppress_warning {
                let mut emitted_cmd = false;
                match outcome {
                    DroppedStagedCommitOutcome::ConfirmedNotApplied(reason) => {
                        if let Some(rerun_cmd) = rerun_cmd {
                            emitted_cmd = true;
                            crate::cli_eprintln!(
                                "hgy mls: warning: staged removal of {rem_desc} on {safe_channel} (epoch {expected_epoch} -> {target_epoch}) was NOT applied ({reason}); re-run `{rerun_cmd}`"
                            );
                        } else {
                            crate::cli_eprintln!(
                                "hgy mls: warning: staged removal of {rem_desc} on {safe_channel} (epoch {expected_epoch} -> {target_epoch}) was NOT applied ({reason})"
                            );
                        }
                    }
                    DroppedStagedCommitOutcome::OutcomeUnknownPruned => {
                        match (
                            sync_cmd.as_deref(),
                            members_cmd.as_deref(),
                            rerun_cmd.as_deref(),
                        ) {
                            (Some(sync_cmd), Some(members_cmd), Some(rerun_cmd)) => {
                                emitted_cmd = true;
                                crate::cli_eprintln!(
                                    "hgy mls: warning: could not verify whether staged removal of {rem_desc} on {safe_channel} (epoch {expected_epoch} -> {target_epoch}) was applied (target epoch was pruned from the server commit log); run `{sync_cmd}` and check `{members_cmd}`, then re-run `{rerun_cmd}` if the target(s) remain"
                                );
                            }
                            (Some(sync_cmd), Some(members_cmd), None) => {
                                emitted_cmd = true;
                                crate::cli_eprintln!(
                                    "hgy mls: warning: could not verify whether staged removal of {rem_desc} on {safe_channel} (epoch {expected_epoch} -> {target_epoch}) was applied (target epoch was pruned from the server commit log); run `{sync_cmd}` and check `{members_cmd}`"
                                );
                            }
                            _ => {
                                crate::cli_eprintln!(
                                    "hgy mls: warning: could not verify whether staged removal of {rem_desc} on {safe_channel} (epoch {expected_epoch} -> {target_epoch}) was applied (target epoch was pruned from the server commit log)"
                                );
                            }
                        }
                    }
                }
                if emitted_cmd {
                    self.cmd_globals.warn_if_omitted();
                    warned_omitted = true;
                }
                crate::stderr_out::flush();
            }
        }

        // Step (a): clear `pending_commits[grp]` header in `mls-state.enc` FIRST.
        let canon = Self::canonical_channel_key(channel_id);
        if self.remove_pending_commit_header(&canon) {
            self.save_latest_pins_and_state_async(passphrase).await?;
        }
        // Step (b): clear OpenMLS staged commit, rewrite `<grp>.enc` (`state_generation + 1`),
        // update `index.enc` and `mls-state.enc`.
        if let Some(mls) = self.mls.as_ref() {
            let _ = mls.clear_pending_commit(group);
        }
        self.save_async(passphrase).await?;
        // Step (c): unlink `.pending.enc` (+ dir `fsync`) THIRD.
        let _ = self.unlink_pending_commit_async(&canon).await?;

        if let Some((rem_desc, rerun_cmd, caller_restages_all)) = removal_notice {
            let is_read = matches!(
                options.unread,
                UnreadOnLeave::Read | UnreadOnLeave::KeepForWatch
            );
            if (caller_restages_all || is_read) && underlying_err.is_none() {
                return Ok(false);
            }
            let emitted_in_error = match outcome {
                DroppedStagedCommitOutcome::ConfirmedNotApplied(_) => rerun_cmd.is_some(),
                DroppedStagedCommitOutcome::OutcomeUnknownPruned => {
                    sync_cmd.is_some() && members_cmd.is_some()
                }
            };
            if !warned_omitted && emitted_in_error {
                self.cmd_globals.warn_if_omitted();
            }
            if let Some(mut err) = underlying_err {
                let note = match outcome {
                    DroppedStagedCommitOutcome::ConfirmedNotApplied(reason) => {
                        if let Some(rerun_cmd) = rerun_cmd.as_deref() {
                            format!(
                                "staged removal of {rem_desc} on {safe_channel} was not applied and has been cleared ({reason}); re-run `{rerun_cmd}`"
                            )
                        } else {
                            format!(
                                "staged removal of {rem_desc} on {safe_channel} was not applied and has been cleared ({reason})"
                            )
                        }
                    }
                    DroppedStagedCommitOutcome::OutcomeUnknownPruned => match (
                        sync_cmd.as_deref(),
                        members_cmd.as_deref(),
                        rerun_cmd.as_deref(),
                    ) {
                        (Some(sync_cmd), Some(members_cmd), Some(rerun_cmd)) => format!(
                            "could not verify whether staged removal of {rem_desc} on {safe_channel} was applied (target epoch was pruned from the server commit log); staged state was cleared: run `{sync_cmd}`, check `{members_cmd}`, and re-run `{rerun_cmd}` if needed"
                        ),
                        (Some(sync_cmd), Some(members_cmd), None) => format!(
                            "could not verify whether staged removal of {rem_desc} on {safe_channel} was applied (target epoch was pruned from the server commit log); staged state was cleared: run `{sync_cmd}` and check `{members_cmd}`"
                        ),
                        _ => format!(
                            "could not verify whether staged removal of {rem_desc} on {safe_channel} was applied (target epoch was pruned from the server commit log); staged state was cleared"
                        ),
                    },
                };
                let merged = match err.body.hint.take() {
                    Some(existing) if !existing.is_empty() => format!("{existing}; {note}"),
                    _ => note,
                };
                if err.body.code == ErrorCode::Conflict {
                    err.body.retryable = false;
                }
                return Err(err.with_hint(merged));
            }
            let (msg, hint) = match outcome {
                DroppedStagedCommitOutcome::ConfirmedNotApplied(reason) => {
                    if let Some(rerun_cmd) = rerun_cmd.as_deref() {
                        (
                            format!(
                                "staged removal of {rem_desc} on {safe_channel} was not applied ({reason}); the target member(s) may still be in the group — re-run `{rerun_cmd}`"
                            ),
                            Some(format!(
                                "re-run `{rerun_cmd}` to apply the removal at the latest epoch"
                            )),
                        )
                    } else {
                        (
                            format!(
                                "staged removal of {rem_desc} on {safe_channel} was not applied ({reason}); the target member(s) may still be in the group"
                            ),
                            None,
                        )
                    }
                }
                DroppedStagedCommitOutcome::OutcomeUnknownPruned => match (
                    sync_cmd.as_deref(),
                    members_cmd.as_deref(),
                    rerun_cmd.as_deref(),
                ) {
                    (Some(sync_cmd), Some(members_cmd), Some(rerun_cmd)) => (
                        format!(
                            "could not verify whether staged removal of {rem_desc} on {safe_channel} was applied (target epoch was pruned from the server commit log); the target member(s) may still be in the group: run `{sync_cmd}`, check `{members_cmd}`, and re-run `{rerun_cmd}` if needed"
                        ),
                        Some(format!(
                            "run `{sync_cmd}`, check `{members_cmd}`, and re-run `{rerun_cmd}` if the target(s) remain"
                        )),
                    ),
                    (Some(sync_cmd), Some(members_cmd), None) => (
                        format!(
                            "could not verify whether staged removal of {rem_desc} on {safe_channel} was applied (target epoch was pruned from the server commit log); the target member(s) may still be in the group: run `{sync_cmd}` and check `{members_cmd}`"
                        ),
                        Some(format!("run `{sync_cmd}` and check `{members_cmd}`")),
                    ),
                    _ => (
                        format!(
                            "could not verify whether staged removal of {rem_desc} on {safe_channel} was applied (target epoch was pruned from the server commit log); the target member(s) may still be in the group"
                        ),
                        None,
                    ),
                },
            };
            let mut conflict = CliError::local(ErrorCode::Conflict, msg);
            if let Some(hint) = hint {
                conflict = conflict.with_hint(hint);
            }
            conflict.body.retryable = false;
            return Err(conflict);
        }

        if let Some(err) = underlying_err {
            return Err(err);
        }
        Ok(false)
    }

    /// Read-only local consistency validator shared by pre-payment guards (`group join`,
    /// `social stream join`) and [`Self::reconcile_pending_commit`].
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
    async fn validate_local_pending_commit_state(
        &mut self,
        channel_id: &str,
    ) -> Result<ValidatedLocalPendingState, CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        let header = self.pending_commit_header(&canon).cloned();
        let disk_file = self.read_staged_commit(&canon).await?;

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

        let Some(group) = self.load_channel_group_async(channel_id).await? else {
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
                    .commit_matches_pending_commit_async(
                        &group,
                        verified_file.payload.commit_bytes.clone(),
                    )
                    .await?;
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
    pub(crate) async fn validate_local_group_before_fresh_pay(
        &mut self,
        channel_id: &str,
    ) -> Result<(), CliError> {
        let _ = self.validate_local_pending_commit_state(channel_id).await?;
        Ok(())
    }

    /// Reconcile any durably persisted pre-dispatch [`PendingLocalMlsCommit`] for `channel_id`
    /// against `GET /v1/groups/{id}/mls/commits`:
    /// - If the server accepted our staged commit (`epoch == target_epoch`, matching
    ///   `committer_device_id` and SHA-384 digest), promotes via `merge_pending_commit`, clears
    ///   the pending record + replay payload, saves `mls-state.enc`, and returns `Ok(true)`.
    /// - If the server accepted a RIVAL commit at `target_epoch` (different committer or SHA-384)
    ///   or pruned `target_epoch`, clears OpenMLS's staged pending commit + pending record via
    ///   [`Self::clear_dropped_staged_commit`] (warning and failing ONCE with non-retryable
    ///   `CONFLICT` if a staged removal was dropped, unless the caller is `remove-member`
    ///   re-staging those exact targets).
    /// - If the server log has NO commit at `target_epoch` yet:
    ///   - Under [`PendingCommitReconcileMode::ObserveOnly`], leaves staged state intact without
    ///     replaying and returns `Ok(false)` so read-only / non-commit commands never replay stale
    ///     admin commits or fail on a paused commit endpoint.
    ///   - Under [`PendingCommitReconcileMode::ReplayUnlessUnread`] it does the same while a message
    ///     from another agent is unread.
    ///   - Otherwise it claims the device's state generation when the device has a state bundle. Then
    ///     it replays the persisted staged
    ///     commit via `POST /mls/commit` (re-signed fresh): `200 OK` merges; CAS `409` (`actual=`)
    ///     rechecks the commit log; any structured non-5xx refusal without `actual=` (excluding
    ///     `429`) rechecks the commit log and clears staged state when `target_epoch` remains
    ///     empty; transport errors, `5xx`, `429`, and non-JSON replies preserve staged state for
    ///     the next explicit retry.
    #[inline(never)]
    pub(crate) fn reconcile_pending_commit<'a, 'c>(
        &'a mut self,
        ctx: &'a mut Ctx<'c>,
        channel_id: &'a str,
        options: PendingCommitReconcileOptions<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, CliError>> + 'a>> {
        Box::pin(async move {
            let mut reseal_err = None;
            self.reconcile_pending_commit_inner(ctx, channel_id, options, &mut reseal_err)
                .await
        })
    }

    /// Detailed variant of [`Self::reconcile_pending_commit`] that also surfaces any transport or
    /// timeout error hit during best-effort post-merge group log resealing.
    #[inline(never)]
    pub(crate) fn reconcile_pending_commit_detailed<'a, 'c>(
        &'a mut self,
        ctx: &'a mut Ctx<'c>,
        channel_id: &'a str,
        options: PendingCommitReconcileOptions<'a>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<PendingCommitReconcileOutcome, CliError>> + 'a>,
    > {
        Box::pin(async move {
            let mut post_merge_network_error = None;
            let promoted = self
                .reconcile_pending_commit_inner(
                    ctx,
                    channel_id,
                    options,
                    &mut post_merge_network_error,
                )
                .await?;
            Ok(PendingCommitReconcileOutcome {
                promoted,
                post_merge_network_error,
            })
        })
    }

    async fn reconcile_pending_commit_inner(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        options: PendingCommitReconcileOptions<'_>,
        reseal_err: &mut Option<CliError>,
    ) -> Result<bool, CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        let ValidatedLocalPendingState {
            header,
            disk_file,
            group: group_opt,
        } = self.validate_local_pending_commit_state(&canon).await?;

        let Some(mut group) = group_opt else {
            if header.is_some() && self.remove_pending_commit_header(&canon) {
                self.save_async(ctx.passphrase).await?;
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
                    self.save_and_unlink_pending_async(ctx.passphrase, &unlink_list)
                        .await?;
                    return Ok(true);
                }
                if had_disk {
                    let _ = self.unlink_pending_commit_async(&canon).await?;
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

            let (commits, commits_headers) = self
                .fetch_commits(ctx, channel_id, pending_ref.expected_epoch, 10)
                .await?;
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
                Some(false) => {
                    self.clear_dropped_staged_commit(
                        &mut group,
                        channel_id,
                        pending_ref.expected_epoch,
                        pending_ref.target_epoch,
                        ctx.passphrase,
                        options,
                        &commits,
                        DroppedStagedCommitOutcome::ConfirmedNotApplied(
                            "a rival commit occupied the target epoch",
                        ),
                        None,
                        staged_payload_opt.as_ref(),
                    )
                    .await
                }
                None if header_indicates_epoch_pruned(&commits_headers)
                    || commits.iter().any(|c| c.epoch > pending_ref.target_epoch) =>
                {
                    self.clear_dropped_staged_commit(
                        &mut group,
                        channel_id,
                        pending_ref.expected_epoch,
                        pending_ref.target_epoch,
                        ctx.passphrase,
                        options,
                        &commits,
                        DroppedStagedCommitOutcome::OutcomeUnknownPruned,
                        None,
                        staged_payload_opt.as_ref(),
                    )
                    .await
                }
                None => {
                    let _ = self.remove_pending_commit_header(&canon);
                    let unlink_list: Vec<String> = if disk_file.is_some() {
                        vec![canon.clone()]
                    } else {
                        Vec::new()
                    };
                    if had_current_header {
                        self.save_and_unlink_pending_async(ctx.passphrase, &unlink_list)
                            .await?;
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
                            let _ = self.unlink_pending_commit_async(&canon).await?;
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
            let (commits, commits_headers) =
                self.fetch_commits(ctx, channel_id, local_ep, 10).await?;
            match commits.iter().find(|c| c.epoch == next_ep) {
                Some(at_next) => {
                    let matches_staged = if at_next.committer_device_id == self.self_device_id
                        && let Ok(raw) = b64_decode(&at_next.commit_ciphertext_b64)
                    {
                        self.commit_matches_pending_commit_async(&group, raw)
                            .await
                            .unwrap_or(false)
                    } else {
                        false
                    };
                    if matches_staged {
                        let mut group_slot = Some(group);
                        *reseal_err = self
                            .settle_own_commit(
                                ctx,
                                channel_id,
                                &mut group_slot,
                                options.unread,
                                None,
                            )
                            .await?;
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
                    return self
                        .clear_dropped_staged_commit(
                            &mut group,
                            channel_id,
                            local_ep,
                            next_ep,
                            ctx.passphrase,
                            options,
                            &commits,
                            DroppedStagedCommitOutcome::ConfirmedNotApplied(
                                "a rival commit occupied the target epoch",
                            ),
                            None,
                            None,
                        )
                        .await;
                }
                None if header_indicates_epoch_pruned(&commits_headers)
                    || commits.iter().any(|c| c.epoch > next_ep) =>
                {
                    return self
                        .clear_dropped_staged_commit(
                            &mut group,
                            channel_id,
                            local_ep,
                            next_ep,
                            ctx.passphrase,
                            options,
                            &commits,
                            DroppedStagedCommitOutcome::OutcomeUnknownPruned,
                            None,
                            None,
                        )
                        .await;
                }
                None if header.is_none() => {
                    // Headerless orphan without a matching `.pending.enc` replay file and with
                    // `next_ep` confirmed empty on the server: clear and persist the group so the
                    // device is not stuck retrying forever, preserving the one-shot fail-closed
                    // warning/conflict because missing replay metadata cannot rule out a removal.
                    return self
                        .clear_dropped_staged_commit(
                            &mut group,
                            channel_id,
                            local_ep,
                            next_ep,
                            ctx.passphrase,
                            options,
                            &commits,
                            DroppedStagedCommitOutcome::ConfirmedNotApplied("cleared orphan staged commit without pending_commits header or replay file (target epoch is empty on the server)"),
                            None,
                            None,
                        )
                        .await;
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

        let self_device_id = self.self_device_id.clone();
        let inspect_target_epoch = |commits: &[MlsCommitViewDto]| -> Option<bool> {
            let at_target = commits.iter().find(|c| c.epoch == pending.target_epoch)?;
            let is_ours = at_target.committer_device_id == self_device_id
                && b64_decode(&at_target.commit_ciphertext_b64)
                    .map(|raw| sha384(&raw).as_slice() == pending.commit_sha384.as_slice())
                    .unwrap_or(false);
            Some(is_ours)
        };

        let (commits, commits_headers) = self
            .fetch_commits(ctx, channel_id, pending.expected_epoch, 10)
            .await?;

        match inspect_target_epoch(&commits) {
            Some(true) => {
                let mut group_slot = Some(group);
                *reseal_err = self
                    .settle_own_commit(
                        ctx,
                        channel_id,
                        &mut group_slot,
                        options.unread,
                        Some(verified_payload),
                    )
                    .await?;
                return Ok(true);
            }
            Some(false) => {
                // Definitive rival commit occupies `target_epoch`; our original POST bound to
                // `expected_epoch` can never commit now.
                return self
                    .clear_dropped_staged_commit(
                        &mut group,
                        channel_id,
                        pending.expected_epoch,
                        pending.target_epoch,
                        ctx.passphrase,
                        options,
                        &commits,
                        DroppedStagedCommitOutcome::ConfirmedNotApplied(
                            "a rival commit occupied the target epoch",
                        ),
                        None,
                        Some(&verified_payload),
                    )
                    .await;
            }
            None if header_indicates_epoch_pruned(&commits_headers)
                || commits.iter().any(|c| c.epoch > pending.target_epoch) =>
            {
                // `target_epoch` has already been pruned or superseded on the server.
                return self
                    .clear_dropped_staged_commit(
                        &mut group,
                        channel_id,
                        pending.expected_epoch,
                        pending.target_epoch,
                        ctx.passphrase,
                        options,
                        &commits,
                        DroppedStagedCommitOutcome::OutcomeUnknownPruned,
                        None,
                        Some(&verified_payload),
                    )
                    .await;
            }
            None if header.is_none() => {
                // Missing `pending_commits` header with `target_epoch` confirmed empty on the
                // server (such as an interrupted safe-abort after clearing the header): NEVER
                // re-POST the orphaned membership change. Finish safe orphan cleanup and preserve
                // the one-shot removal warning/conflict if the cleared commit carried removals.
                return self
                    .clear_dropped_staged_commit(
                        &mut group,
                        channel_id,
                        pending.expected_epoch,
                        pending.target_epoch,
                        ctx.passphrase,
                        options,
                        &commits,
                        DroppedStagedCommitOutcome::ConfirmedNotApplied("cleared orphan staged commit without pending_commits header (target epoch is empty on the server)"),
                        None,
                        Some(&verified_payload),
                    )
                    .await;
            }
            None if options.mode == PendingCommitReconcileMode::ObserveOnly => {
                // Read-only / non-commit callers never replay an undecided tracked staged commit
                // (including when a stale-but-present header survived a core-only restore): keep
                // staged state intact for explicit `sync-mls` / admin retry and let the caller
                // continue at the current epoch without advancing or mutating membership.
                return Ok(false);
            }
            None if options.mode == PendingCommitReconcileMode::ReplayUnlessUnread
                && self.has_unread_group_messages(ctx, channel_id).await? =>
            {
                return Ok(false);
            }
            None => {}
        }
        // A state bundle can be an older copy, and only the copy that holds the device's state
        // generation may change a group. A refused claim is the error, and leaves the commit staged.
        // Looking whether the server has the commit, above, needs no claim.
        if self.has_state_bundle().await? {
            let (_, next_read_cmd) = self.unread_target(ctx, channel_id).await;
            self.claim_device_state_generation_for_write(ctx, Some(channel_id), &next_read_cmd)
                .await?;
        }

        // `target_epoch` is still empty on the server (the original in-flight POST may still be
        // executing or may have been lost before reaching the server). In the modes that replay,
        // replay the verified `.pending.enc` payload until `target_epoch` reaches a definitive
        // outcome.
        let replay_payload = verified_payload;

        crate::hooks_runtime::load_hooks_config_for_opts_inner_async(ctx.opts, false).await?;
        let (ks, channel, epoch) = (
            ctx.ks.clone(),
            channel_id.to_owned(),
            pending.expected_epoch,
        );
        let (replay_req, replay_payload) = run_blocking("sign the staged commit", move || {
            let req = Self::build_replay_commit_request(&ks, &channel, epoch, &replay_payload)?;
            Ok((req, replay_payload))
        })
        .await?;
        let commit_path = format!("/v1/groups/{}/mls/commit", percent_encode(channel_id));
        match ctx
            .post_json::<_, GroupDto>(&commit_path, &replay_req)
            .await
        {
            Ok(_) => {
                let mut group_slot = Some(group);
                *reseal_err = self
                    .settle_own_commit(
                        ctx,
                        channel_id,
                        &mut group_slot,
                        options.unread,
                        Some(replay_payload),
                    )
                    .await?;
                Ok(true)
            }
            Err(err) if is_commit_cas_conflict(&err) => {
                // Genuine CAS `409 Conflict` (`actual=<epoch>`): either our original in-flight
                // POST committed right before this replay, a rival commit won `target_epoch`, or
                // `target_epoch` was already pruned. Re-check the authoritative commit log and
                // `X-BBA-Epoch-Pruned` header.
                let (recheck, recheck_headers) = self
                    .fetch_commits(ctx, channel_id, pending.expected_epoch, 10)
                    .await?;
                match inspect_target_epoch(&recheck) {
                    Some(true) => {
                        let mut group_slot = Some(group);
                        *reseal_err = self
                            .settle_own_commit(
                                ctx,
                                channel_id,
                                &mut group_slot,
                                options.unread,
                                Some(replay_payload),
                            )
                            .await?;
                        Ok(true)
                    }
                    Some(false) => {
                        self.clear_dropped_staged_commit(
                            &mut group,
                            channel_id,
                            pending.expected_epoch,
                            pending.target_epoch,
                            ctx.passphrase,
                            options,
                            &recheck,
                            DroppedStagedCommitOutcome::ConfirmedNotApplied(
                                "a rival commit occupied the target epoch",
                            ),
                            None,
                            Some(&replay_payload),
                        )
                        .await
                    }
                    None if header_indicates_epoch_pruned(&recheck_headers)
                        || recheck.iter().any(|c| c.epoch > pending.target_epoch) =>
                    {
                        self.clear_dropped_staged_commit(
                            &mut group,
                            channel_id,
                            pending.expected_epoch,
                            pending.target_epoch,
                            ctx.passphrase,
                            options,
                            &recheck,
                            DroppedStagedCommitOutcome::OutcomeUnknownPruned,
                            None,
                            Some(&replay_payload),
                        )
                        .await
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
                match self
                    .fetch_commits(ctx, channel_id, pending.expected_epoch, 10)
                    .await
                {
                    Ok((recheck, recheck_headers)) => match inspect_target_epoch(&recheck) {
                        Some(true) => {
                            let mut group_slot = Some(group);
                            *reseal_err = self
                                .settle_own_commit(
                                    ctx,
                                    channel_id,
                                    &mut group_slot,
                                    options.unread,
                                    Some(replay_payload),
                                )
                                .await?;
                            return Ok(true);
                        }
                        Some(false) => {
                            return self
                                .clear_dropped_staged_commit(
                                    &mut group,
                                    channel_id,
                                    pending.expected_epoch,
                                    pending.target_epoch,
                                    ctx.passphrase,
                                    options,
                                    &recheck,
                                    DroppedStagedCommitOutcome::ConfirmedNotApplied(
                                        "a rival commit occupied the target epoch",
                                    ),
                                    None,
                                    Some(&replay_payload),
                                )
                                .await;
                        }
                        None if header_indicates_epoch_pruned(&recheck_headers)
                            || recheck.iter().any(|c| c.epoch > pending.target_epoch) =>
                        {
                            return self
                                .clear_dropped_staged_commit(
                                    &mut group,
                                    channel_id,
                                    pending.expected_epoch,
                                    pending.target_epoch,
                                    ctx.passphrase,
                                    options,
                                    &recheck,
                                    DroppedStagedCommitOutcome::OutcomeUnknownPruned,
                                    None,
                                    Some(&replay_payload),
                                )
                                .await;
                        }
                        None => {
                            return self
                                .clear_dropped_staged_commit(
                                    &mut group,
                                    channel_id,
                                    pending.expected_epoch,
                                    pending.target_epoch,
                                    ctx.passphrase,
                                    options,
                                    &recheck,
                                    DroppedStagedCommitOutcome::ConfirmedNotApplied(
                                        "server refused commit replay",
                                    ),
                                    Some(err),
                                    Some(&replay_payload),
                                )
                                .await;
                        }
                    },
                    Err(get_err) => {
                        if get_err.parsed_from_api_error
                            && matches!(get_err.server_http_status, Some(402..=404))
                        {
                            return self
                                .clear_dropped_staged_commit(
                                    &mut group,
                                    channel_id,
                                    pending.expected_epoch,
                                    pending.target_epoch,
                                    ctx.passphrase,
                                    options,
                                    &[],
                                    DroppedStagedCommitOutcome::ConfirmedNotApplied(
                                        "server refused commit replay",
                                    ),
                                    Some(err),
                                    Some(&replay_payload),
                                )
                                .await;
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
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        group: &mut Option<MlsGroup>,
    ) -> Result<bool, CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        let Some(pending) = self.pending_commit_header(&canon).cloned() else {
            if let (Some(mls), Some(grp)) = (self.mls.as_ref(), group.as_mut()) {
                let _ = mls.clear_pending_commit(grp);
            }
            return Ok(false);
        };
        if let Ok((recheck, _headers)) = self
            .fetch_commits(ctx, channel_id, pending.expected_epoch, 10)
            .await
        {
            let is_ours = recheck
                .iter()
                .find(|c| c.epoch == pending.target_epoch)
                .is_some_and(|at_target| {
                    at_target.committer_device_id == self.self_device_id
                        && b64_decode(&at_target.commit_ciphertext_b64)
                            .map(|raw| sha384(&raw).as_slice() == pending.commit_sha384.as_slice())
                            .unwrap_or(false)
                });
            if is_ours {
                self.settle_own_commit(ctx, channel_id, group, UnreadOnLeave::Keep, None)
                    .await?;
                return Ok(true);
            }
        }
        // Originating POST itself returned a structured non-5xx server API error without a CAS
        // `actual=` hint and the commit log shows nothing ours at `target_epoch`: execute safe
        // abort write order (clear `pending_commits` in `mls-state.enc` FIRST -> clear staged
        // commit + rewrite `<grp>.enc` + update `index.enc`/`mls-state.enc` SECOND -> unlink
        // `.pending.enc` THIRD).
        if self.remove_pending_commit_header(&canon) {
            self.save_latest_pins_and_state_async(ctx.passphrase)
                .await?;
        }
        if let (Some(mls), Some(grp)) = (self.mls.as_ref(), group.as_mut()) {
            let _ = mls.clear_pending_commit(grp);
        }
        self.save_async(ctx.passphrase).await?;
        let _ = self.unlink_pending_commit_async(&canon).await?;
        Ok(false)
    }

    /// Sign and POST an explicit `(is_last_resort, key_package_bytes)` batch to
    /// `POST /v1/mls/key-packages`.
    async fn post_key_packages_batch(
        &self,
        ctx: &mut Ctx<'_>,
        raw_kps: &[(bool, Vec<u8>)],
    ) -> Result<UploadKeyPackagesResponseDto, CliError> {
        crate::hooks_runtime::load_hooks_config_for_opts_inner_async(ctx.opts, false).await?;
        let req = UploadKeyPackagesRequestDto {
            key_packages: raw_kps
                .iter()
                .map(|(is_lr, bytes)| UploadKeyPackageItemDto {
                    cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    key_package_b64: b64_encode(bytes),
                    is_last_resort: *is_lr,
                })
                .collect(),
            ..Default::default()
        };
        let req = sign_request_in_worker(
            &ctx.ks,
            req,
            SigningDevice {
                agent_id: self.self_agent_raw,
                device_id: self.self_device_raw,
            },
        )
        .await?;
        ctx.post_json::<_, UploadKeyPackagesResponseDto>("/v1/mls/key-packages", &req)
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
        ctx: &mut Ctx<'_>,
        force: bool,
    ) -> Result<usize, CliError> {
        self.look_at_own_devices(ctx).await;
        let now_ms = now_unix_ms();
        let now_secs = now_ms / 1_000;

        let mut bundle_claim = self.read_bundle_claim().await?;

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
                    self.write_bundle_claim(claim).await?;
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
                let (_total_stored, live_single_use, live_last_resort) = self
                    .mls()?
                    .local_key_package_inventory_at(renew_horizon_secs);
                // Any device with `< 2` unexpired single-use KeyPackages or zero unexpired
                // last-resort KeyPackages (including zero usable local packages remaining) counts
                // as low regardless of `key_packages_uploaded`.
                let pool_low =
                    live_single_use < MIN_LIVE_SINGLE_USE_KEY_PACKAGES || live_last_resort == 0;
                if self.state.key_packages_uploaded && !force && !pool_low {
                    if cleared_expired_pending {
                        self.save_async(ctx.passphrase).await?;
                    }
                    return Ok(0);
                }
                let mut generated: Vec<(bool, Vec<u8>)> =
                    Vec::with_capacity(INITIAL_SINGLE_USE_KEY_PACKAGES + 1);
                for _ in 0..INITIAL_SINGLE_USE_KEY_PACKAGES {
                    let kp = self.mls()?.create_key_package_bytes(false).internal_err()?;
                    generated.push((false, kp));
                }
                let lr = self.mls()?.create_key_package_bytes(true).internal_err()?;
                generated.push((true, lr));
                self.state.pending_key_packages_upload = Some(PendingKeyPackagesUploadV1 {
                    items: generated.clone(),
                    failed_attempts: 0,
                    next_retry_after_ms: 0,
                });
                // Persist local KeyPackage private init keys AND the pending-upload batch BEFORE
                // uploading public KeyPackages so an interruption right after upload can never
                // strand incoming Welcomes and retries reuse this exact batch.
                self.save_async(ctx.passphrase).await?;
                if let Some(ref mut claim) = bundle_claim {
                    // On state-bundle-managed devices, NEVER publish newly generated KeyPackages
                    // in the same scratch run: defer publication until `pack` -> durable save ->
                    // `unpack` sets `pending_kp_ready_to_publish = true`.
                    claim.pending_kp_ready_to_publish = false;
                    self.write_bundle_claim(claim).await?;
                    return Ok(0);
                }
                generated
            };

        match self.post_key_packages_batch(ctx, &raw_kps).await {
            Ok(resp) => {
                self.state.pending_key_packages_upload = None;
                self.state.key_packages_uploaded = true;
                self.save_async(ctx.passphrase).await?;
                if let Some(ref mut claim) = bundle_claim
                    && claim.pending_kp_ready_to_publish
                {
                    claim.pending_kp_ready_to_publish = false;
                    self.write_bundle_claim(claim).await?;
                }
                Ok(resp.uploaded_ids.len())
            }
            Err(err) => {
                // `POST /v1/mls/key-packages` is idempotent on unconsumed KeyPackage replay and
                // returns `409 Conflict` with hint `key_package_already_used` only when an
                // earlier upload of this exact batch already landed on the server and a peer
                // claimed a single-use KeyPackage from it before our retry.
                if err.parsed_from_api_error
                    && err.body.code == ErrorCode::Conflict
                    && err.body.hint.as_deref() == Some("key_package_already_used")
                {
                    self.state.pending_key_packages_upload = None;
                    self.state.key_packages_uploaded = true;
                    self.save_async(ctx.passphrase).await?;
                    if let Some(ref mut claim) = bundle_claim
                        && claim.pending_kp_ready_to_publish
                    {
                        claim.pending_kp_ready_to_publish = false;
                        self.write_bundle_claim(claim).await?;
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
                    let _ = self.save_async(ctx.passphrase).await;
                }
                Err(err)
            }
        }
    }

    /// What this device knows about the devices of others.
    pub(crate) fn known_devices(&self) -> KnownDevices<'_> {
        KnownDevices {
            verdicts: &self.leaf_verdicts,
            keys: &self.device_keys,
        }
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
            )
            .with_hint(MLS_GROUP_ID_COLLISION_HINT));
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
    /// and prefetch every tree leaf's device key. `explicit_join` tells the server that the owner
    /// asked to join: it answers an agent that left the group only then, so a read never joins it
    /// again.
    pub(crate) async fn fetch_and_verify_group_info(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        epoch: Option<u64>,
        invite_token: Option<&str>,
        explicit_join: bool,
    ) -> Result<VerifiedGroupInfo, CliError> {
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;
        let mut path = format!("/v1/groups/{}/mls/group-info", percent_encode(channel_id));
        if let Some(ep) = epoch {
            path.push_str(&format!("?epoch={ep}"));
        }
        if explicit_join {
            path.push_str(if epoch.is_some() { "&" } else { "?" });
            path.push_str("intent=join&with=statements");
        }
        let mut hdrs: Vec<(&str, &str)> = Vec::new();
        if let Some(tok) = invite_token {
            hdrs.push(("x-bba-invite-token", tok));
        }
        let view: GroupInfoViewDto = ctx
            .send(
                &ApiRequest::get(&path)
                    .headers(&hdrs)
                    .cap(MAX_GROUP_INFO_RESPONSE_BYTES),
            )
            .await
            .and_then(|res| res.decode_json())?;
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
                .prefetch_channel_member_keys(ctx, channel_id, invite_token, explicit_join)
                .await?;
        }
        let pub_pk = match self
            .resolve_device_pubkey(ctx, pub_agent_raw, pub_dev_raw)
            .await
        {
            Ok(pk) => pk,
            Err(err) if err.parsed_from_api_error && err.server_http_status == Some(404) => {
                if fetched_any_new {
                    let _ = self.save_async(ctx.passphrase).await;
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
                    let _ = self.save_async(ctx.passphrase).await;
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
        let agents = inspected.member_devices.iter().map(|(agent, _)| *agent);
        self.check_dm_agents(channel_id, agents)?;
        if inspected
            .member_devices
            .iter()
            .any(|k| !self.device_keys.contains_key(k))
        {
            fetched_any_new |= self
                .prefetch_channel_member_keys(ctx, channel_id, invite_token, explicit_join)
                .await?;
        }
        for &(aid, did) in &inspected.member_devices {
            if !self.device_keys.contains_key(&(aid, did)) {
                match self.resolve_device_pubkey(ctx, aid, did).await {
                    Ok(_) => {
                        fetched_any_new = true;
                    }
                    Err(err)
                        if err.parsed_from_api_error && err.server_http_status == Some(404) =>
                    {
                        if fetched_any_new {
                            let _ = self.save_async(ctx.passphrase).await;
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
                            let _ = self.save_async(ctx.passphrase).await;
                        }
                        return Err(err);
                    }
                }
            }
        }
        if fetched_any_new {
            let _ = self.save_async(ctx.passphrase).await;
        }
        Ok(VerifiedGroupInfo {
            group_info: gi_bytes,
            ratchet_tree: tree_bytes,
            epoch: view.epoch,
            group_id: inspected.group_id,
            add_follows: view.add_follows,
            statements: inspected.statements,
            member_devices: inspected.member_devices,
            leaves: inspected.member_leaf_credentials,
        })
    }

    /// Acknowledge a Welcome from which this device is in its group.
    async fn ack_welcome(&self, ctx: &mut Ctx<'_>, welcome_id: &str) -> Result<(), CliError> {
        self.send_welcome_receipt(ctx, welcome_id, false).await
    }

    /// Acknowledge a Welcome that this device can't join from. hg releases it and goes on waiting for
    /// the device: the group owner must not hear of a member that can't read yet.
    async fn discard_welcome(&self, ctx: &mut Ctx<'_>, welcome_id: &str) -> Result<(), CliError> {
        self.send_welcome_receipt(ctx, welcome_id, true).await
    }

    async fn send_welcome_receipt(
        &self,
        ctx: &mut Ctx<'_>,
        welcome_id: &str,
        discarded: bool,
    ) -> Result<(), CliError> {
        crate::hooks_runtime::load_hooks_config_for_opts_inner_async(ctx.opts, false).await?;
        let w_raw = parse_typed_id(IdKind::Event, welcome_id)?;
        let req = AckMlsWelcomeRequestDto {
            discarded,
            ..Default::default()
        };
        let req = sign_request_in_worker(
            &ctx.ks,
            req,
            WelcomeAckContext {
                agent_id: self.self_agent_raw,
                device_id: self.self_device_raw,
                welcome_id: w_raw,
            },
        )
        .await?;
        let _: AckMlsWelcomeResponseDto = ctx
            .post_json(
                &format!("/v1/mls/welcomes/{}/ack", percent_encode(welcome_id)),
                &req,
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
        ctx: &mut Ctx<'_>,
        filter_channel: Option<&str>,
    ) -> Result<usize, CliError> {
        let mut res = self.sync_welcomes_detailed(ctx, filter_channel).await?;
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
    pub(crate) fn sync_welcomes_detailed<'a, 'c>(
        &'a mut self,
        ctx: &'a mut Ctx<'c>,
        filter_channel: Option<&'a str>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<WelcomeSyncResult, CliError>> + 'a>,
    > {
        Box::pin(self.sync_welcomes_detailed_inner(ctx, filter_channel))
    }

    async fn sync_welcomes_detailed_inner(
        &mut self,
        ctx: &mut Ctx<'_>,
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
            let page: Vec<MlsWelcomeViewDto> = ctx.get_json(&path).await?;
            let Some(next_cursor) = page.last().map(|w| w.welcome_id.clone()) else {
                reached_empty_terminal_page = true;
                break;
            };
            // Check for a repeated cursor BEFORE processing the page so a server that ignores
            // `since` and re-sends the same page cannot process a Welcome twice or double-count
            // transient verification failures toward the auto-ack threshold.
            if !seen_cursors.insert(next_cursor.clone()) {
                break;
            }
            for w in page {
                if w.recipient_device_id != self.self_device_id {
                    continue;
                }
                if let Some(target_chn) = filter_channel
                    && w.group_id != target_chn
                {
                    continue;
                }
                if let Err(err) = self.require_not_stopped(&w.group_id).await {
                    paused_channels.entry(w.group_id.clone()).or_insert(err);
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
                            let _ = self.save_async(ctx.passphrase).await;
                        }
                        if let Err(err) = self.discard_welcome(ctx, &w.welcome_id).await
                            && crate::cmd_group_log::outbox::is_network_or_timeout_err(&err)
                        {
                            return Ok(WelcomeSyncResult {
                                adopted,
                                paused_channels,
                                early_stop_channels,
                                stopped_early: true,
                                transport_error: Some((w.group_id.clone(), err)),
                            });
                        }
                        continue;
                    }
                };
                let VerifiedGroupInfo {
                    ratchet_tree: tree_bytes,
                    group_id: verified_gid,
                    statements,
                    member_devices,
                    ..
                } = match self
                    .fetch_and_verify_group_info(ctx, &w.group_id, Some(w.epoch), None, false)
                    .await
                {
                    Ok(res) => res,
                    // `KEY_CHECK_FAILED`: a third agent in a DM. The other Welcomes go on.
                    Err(err)
                        if (err.body.code == ErrorCode::NotFound && err.parsed_from_api_error)
                            || err.body.code == ErrorCode::InvalidSignature
                            || err.body.code == ErrorCode::KeyCheckFailed
                            || (err.body.code == ErrorCode::Conflict
                                && err.body.hint.as_deref()
                                    == Some(MLS_GROUP_ID_COLLISION_HINT)) =>
                    {
                        crate::cli_eprintln!(
                            "hgy mls: skipping permanently invalid Welcome {} for {} (epoch {}): {}",
                            w.welcome_id,
                            w.group_id,
                            w.epoch,
                            err.body.message
                        );
                        if self.state.clear_welcome_transient_failure(&w.welcome_id) {
                            let _ = self.save_async(ctx.passphrase).await;
                        }
                        let discard_res = self.discard_welcome(ctx, &w.welcome_id).await;
                        if err.body.code == ErrorCode::KeyCheckFailed {
                            paused_channels.entry(w.group_id.clone()).or_insert(err);
                        }
                        if let Err(ack_err) = discard_res
                            && crate::cmd_group_log::outbox::is_network_or_timeout_err(&ack_err)
                        {
                            return Ok(WelcomeSyncResult {
                                adopted,
                                paused_channels,
                                early_stop_channels,
                                stopped_early: true,
                                transport_error: Some((w.group_id.clone(), ack_err)),
                            });
                        }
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
                            let _ = self.save_async(ctx.passphrase).await;
                            if let Err(ack_err) = self.discard_welcome(ctx, &w.welcome_id).await
                                && crate::cmd_group_log::outbox::is_network_or_timeout_err(&ack_err)
                            {
                                return Ok(WelcomeSyncResult {
                                    adopted,
                                    paused_channels,
                                    early_stop_channels,
                                    stopped_early: true,
                                    transport_error: Some((w.group_id.clone(), ack_err)),
                                });
                            }
                        } else {
                            crate::cli_eprintln!(
                                "hgy mls: retaining Welcome {} for {} (epoch {}) for retry ({attempts}/{}): {}",
                                w.welcome_id,
                                w.group_id,
                                w.epoch,
                                crate::mls_state::WELCOME_TRANSIENT_ACK_THRESHOLD,
                                err.body.message
                            );
                            let _ = self.save_async(ctx.passphrase).await;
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
                        let transport_error =
                            crate::cmd_group_log::outbox::is_network_or_timeout_err(&err)
                                .then(|| (w.group_id.clone(), err.clone()));
                        early_stop_channels
                            .entry(w.group_id.clone())
                            .or_insert_with(|| err.clone());
                        paused_channels.entry(w.group_id.clone()).or_insert(err);
                        return Ok(WelcomeSyncResult {
                            adopted,
                            paused_channels,
                            early_stop_channels,
                            stopped_early: true,
                            transport_error,
                        });
                    }
                    Err(err) => return Err(err),
                };
                // Without signed roles only a DM goes on, and its members were checked above.
                let has_roles = statements.roles().is_some();
                if let Err(err) = self.require_roles(ctx, &w.group_id, has_roles).await {
                    if crate::cmd_group_log::outbox::is_network_or_timeout_err(&err) {
                        early_stop_channels
                            .entry(w.group_id.clone())
                            .or_insert_with(|| err.clone());
                        paused_channels
                            .entry(w.group_id.clone())
                            .or_insert_with(|| err.clone());
                        return Ok(WelcomeSyncResult {
                            adopted,
                            paused_channels,
                            early_stop_channels,
                            stopped_early: true,
                            transport_error: Some((w.group_id.clone(), err)),
                        });
                    }
                    paused_channels.entry(w.group_id.clone()).or_insert(err);
                    continue;
                }
                let held = self.statements_in_force(&w.group_id).await?;
                let known_owner = match self.known_group_owner(&w.group_id, &held).await {
                    Ok(known) => known,
                    Err(err) => {
                        paused_channels.entry(w.group_id.clone()).or_insert(err);
                        continue;
                    }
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
                        let _ = self.save_async(ctx.passphrase).await;
                    }
                    if let Err(ack_err) = self.discard_welcome(ctx, &w.welcome_id).await
                        && crate::cmd_group_log::outbox::is_network_or_timeout_err(&ack_err)
                    {
                        return Ok(WelcomeSyncResult {
                            adopted,
                            paused_channels,
                            early_stop_channels,
                            stopped_early: true,
                            transport_error: Some((w.group_id.clone(), ack_err)),
                        });
                    }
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
                    self.load_channel_group_async(&w.group_id)
                        .await?
                        .filter(|existing_grp| existing_grp.epoch().as_u64() < w.epoch)
                } else {
                    None
                };
                if let Some(ref existing_grp) = existing_older_group {
                    let _ = self
                        .materialize_staged_burned_for_group_async(
                            &w.group_id,
                            existing_grp,
                            ctx.passphrase,
                        )
                        .await?;
                }
                let allow_newer_rejoin = existing_older_group.is_some();
                let mut in_force = held.clone();
                let stage_res = Self::mls_mut_ref(&mut self.mls)?.stage_welcome(
                    &ReceivedWelcome {
                        welcome_bytes: &welcome_bytes,
                        ratchet_tree_bytes: tree_bytes.as_deref(),
                        expected_group_id: Some(&verified_gid),
                        created_at_secs: welcome_ts_secs,
                        replaces_older_state: allow_newer_rejoin,
                    },
                    |aid, did| self.device_keys.get(&(aid, did)).cloned(),
                );
                let join_res = match stage_res {
                    Ok(WelcomeStage::Staged(join)) => {
                        if has_roles {
                            let facts = join.facts.clone();
                            match self
                                .check_welcome(&w.group_id, facts, held, known_owner)
                                .await
                            {
                                Ok(from_now_on) => in_force = from_now_on,
                                // It stays on the server, and this device joins the group in no
                                // other way.
                                Err(refused) => {
                                    paused_channels.entry(w.group_id.clone()).or_insert(refused);
                                    continue;
                                }
                            }
                        }
                        self.mls_mut()?
                            .enter_from_welcome(*join)
                            .map(WelcomeJoinOutcome::Joined)
                    }
                    Ok(WelcomeStage::AlreadyJoined {
                        group_id,
                        welcome_epoch,
                        current_epoch,
                    }) => Ok(WelcomeJoinOutcome::AlreadyJoined {
                        group_id,
                        welcome_epoch,
                        current_epoch,
                    }),
                    Err(err) => Err(err),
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
                        let is_bundle = self.has_state_bundle().await?;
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
                                let _ = self.save_async(ctx.passphrase).await;
                            }
                            let skip_ack = self.read_bundle_claim().await?.is_some_and(|c| {
                                c.pending_pack_welcome_acks.contains(&w.welcome_id)
                            });
                            if !skip_ack {
                                // After a rollback refusal this device is in the group already, at
                                // a later epoch.
                                let ack_res = if matches!(
                                    err,
                                    bba_crypto::CryptoError::MlsWelcomeRollback { .. }
                                ) {
                                    self.ack_welcome(ctx, &w.welcome_id).await
                                } else {
                                    self.discard_welcome(ctx, &w.welcome_id).await
                                };
                                if let Err(ack_err) = ack_res
                                    && crate::cmd_group_log::outbox::is_network_or_timeout_err(
                                        &ack_err,
                                    )
                                {
                                    return Ok(WelcomeSyncResult {
                                        adopted,
                                        paused_channels,
                                        early_stop_channels,
                                        stopped_early: true,
                                        transport_error: Some((w.group_id.clone(), ack_err)),
                                    });
                                }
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
                        let bundle_claim = if let Some(mut claim) = self.read_bundle_claim().await?
                        {
                            claim.claim_open = false;
                            if claim.resync_unadopted_welcomes_before_send {
                                claim
                                    .resync_before_send_groups
                                    .insert(Self::canonical_channel_key(&w.group_id));
                            }
                            self.write_bundle_claim(&claim).await?;
                            Some(claim)
                        } else {
                            None
                        };
                        self.channel_group_ids.insert(w.group_id.clone(), gid);
                        self.state.pending_rejoin_groups.remove(&w.group_id);
                        self.state.clear_welcome_transient_failure(&w.welcome_id);
                        let _ = self
                            .materialize_staged_burned_for_group_async(
                                &w.group_id,
                                &group,
                                ctx.passphrase,
                            )
                            .await?;
                        self.ensure_remembered_keys_file_async(ctx.passphrase)
                            .await?;
                        self.keep_joined(ctx, &w.group_id, &in_force, &member_devices, None)
                            .await?;
                        self.remember_owner_of_joined(&w.group_id, &in_force)
                            .await?;
                        // Step 2: persist the joined MLS group state on disk.
                        self.save_async(ctx.passphrase).await?;
                        if !was_already_indexed {
                            self.record_first_join_epoch_best_effort(
                                ctx.opts,
                                &ctx.ks,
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
                            self.write_bundle_claim(&claim).await?;
                            adopted += 1;
                        } else {
                            adopted += 1;
                            if let Err(err) = self.ack_welcome(ctx, &w.welcome_id).await
                                && crate::cmd_group_log::outbox::is_network_or_timeout_err(&err)
                            {
                                return Ok(WelcomeSyncResult {
                                    adopted,
                                    paused_channels,
                                    early_stop_channels,
                                    stopped_early: true,
                                    transport_error: Some((w.group_id.clone(), err)),
                                });
                            }
                        }
                    }
                    WelcomeJoinOutcome::AlreadyJoined { .. } => {
                        if self.state.clear_welcome_transient_failure(&w.welcome_id) {
                            let _ = self.save_async(ctx.passphrase).await;
                        }
                        if let Some(mut claim) = self.read_bundle_claim().await? {
                            // On bundle-managed devices, only ACK an `AlreadyJoined` Welcome when
                            // `deferred_welcome_acks` proves its joined group already survived
                            // `pack` -> durable save -> `unpack`. Otherwise retain it in
                            // `pending_pack_welcome_acks` (recovering cleanly from any crash
                            // between `self.save` and Step 3 of `Joined`) without ACKing on hg.
                            if claim.deferred_welcome_acks.contains(&w.welcome_id) {
                                match self.ack_welcome(ctx, &w.welcome_id).await {
                                    Ok(()) => {
                                        claim.deferred_welcome_acks.remove(&w.welcome_id);
                                        let _ = self.write_bundle_claim(&claim).await;
                                    }
                                    Err(err)
                                        if crate::cmd_group_log::outbox::is_network_or_timeout_err(
                                            &err,
                                        ) =>
                                    {
                                        // Keep `w.welcome_id` in `claim.deferred_welcome_acks` so
                                        // a later run retries the receipt once connectivity returns.
                                        return Ok(WelcomeSyncResult {
                                            adopted,
                                            paused_channels,
                                            early_stop_channels,
                                            stopped_early: true,
                                            transport_error: Some((w.group_id.clone(), err)),
                                        });
                                    }
                                    Err(_) => {}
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
                                    self.write_bundle_claim(&claim).await?;
                                }
                            }
                        } else if let Err(err) = self.ack_welcome(ctx, &w.welcome_id).await
                            && crate::cmd_group_log::outbox::is_network_or_timeout_err(&err)
                        {
                            return Ok(WelcomeSyncResult {
                                adopted,
                                paused_channels,
                                early_stop_channels,
                                stopped_early: true,
                                transport_error: Some((w.group_id.clone(), err)),
                            });
                        }
                    }
                }
            }
            // Follow every non-empty page by its last `welcome_id` until the server returns an
            // empty page: the server caps each Welcome page at `MAX_PRIVATE_HISTORY_JSON_BYTES`
            // (3 MiB), so a short page (`< 100` items) does NOT mean the inbox is empty.
            since = Some(next_cursor);
        }
        // Clear `resync_unadopted_welcomes_before_send` strictly after a complete unfiltered
        // Welcome sweep that reached an empty terminal page with zero pauses or early stops.
        if reached_empty_terminal_page
            && filter_channel.is_none()
            && paused_channels.is_empty()
            && early_stop_channels.is_empty()
            && let Some(mut claim) = self.read_bundle_claim().await?
            && claim.resync_unadopted_welcomes_before_send
        {
            claim.resync_unadopted_welcomes_before_send = false;
            self.write_bundle_claim(&claim).await?;
        }
        Ok(WelcomeSyncResult {
            adopted,
            paused_channels,
            early_stop_channels,
            stopped_early: false,
            transport_error: None,
        })
    }

    /// Check the signature of a commit's sender, and return the changes that it covers.
    fn verify_commit_outer_signature(
        committer_pk: &[u8],
        channel_raw: u64,
        commit: &MlsCommitViewDto,
        commit_bytes: &[u8],
    ) -> Result<SignedChanges, CliError> {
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
        verify_ml_dsa_87(committer_pk, &sign_bytes, &sig_bytes).map_err(|_| {
            CliError::local(
                ErrorCode::InvalidSignature,
                format!(
                    "MLS commit epoch {} ML-DSA-87 signature verification failed",
                    commit.epoch
                ),
            )
        })?;
        Ok(SignedChanges {
            added_agents: add_ids,
            removed_agents: rem_ids,
            removed_device: rem_dev,
        })
    }

    /// Fetch the signing keys of the devices that a commit names, as far as this device doesn't have
    /// them. Says whether it fetched one, and which devices' keys hg no longer has.
    ///
    /// A commit that adds an agent which its sender didn't sign for is refused by the merge, so nothing
    /// is fetched for it. In a DM the first key that hg doesn't have ends the lookups for the same
    /// reason. So a commit with many made-up devices can't use up this device's limit for `/devices`.
    /// A group's commit comes here only after its sender is shown to be an admin.
    async fn fetch_keys_of_commit(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        facts: &CommitFacts,
        signed_adds: &[u64],
    ) -> Result<(bool, HashSet<(u64, u64)>), CliError> {
        const MAX_PER_DEVICE_LOOKUPS_FOR_FETCHED_AGENTS_PER_COMMIT: usize = 32;
        let mut fetched = false;
        let mut gone = HashSet::new();
        let adds_unsigned = facts
            .added
            .iter()
            .any(|leaf| !signed_adds.contains(&leaf.device.agent_id));
        if adds_unsigned {
            return Ok((fetched, gone));
        }
        let is_dm = self.dm_of(channel_id).is_some();
        let mut per_device_lookups = 0usize;
        for device in facts.devices_to_check() {
            let leaf = (device.agent_id, device.device_id);
            if device == facts.committer.device || self.device_keys.contains_key(&leaf) {
                continue;
            }
            if self.fetched_agents.contains(&device.agent_id) {
                if per_device_lookups >= MAX_PER_DEVICE_LOOKUPS_FOR_FETCHED_AGENTS_PER_COMMIT {
                    break;
                }
                per_device_lookups += 1;
            }
            match self.key_named_in_commit(ctx, channel_id, leaf).await {
                Ok(Some(_)) => fetched = true,
                Ok(None) if is_dm => break,
                Ok(None) => {
                    gone.insert(leaf);
                }
                Err(err) => {
                    if fetched {
                        let _ = self.save_async(ctx.passphrase).await;
                    }
                    return Err(err);
                }
            }
        }
        Ok((fetched, gone))
    }

    /// Check another member's commit against `group`: its outer signature, whether the group's rules
    /// allow it, and the keys of the devices it names, which are fetched when this device doesn't have
    /// them. A commit that isn't allowed is an error, and stops the group on this device.
    async fn prepare_commit(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        channel_raw: u64,
        group: &MlsGroup,
        commit: &MlsCommitViewDto,
    ) -> Result<PreparedCommit, CliError> {
        let bytes = b64_decode(&commit.commit_ciphertext_b64).map_err(|_| {
            CliError::local(ErrorCode::InvalidSignature, "invalid commit_ciphertext_b64")
        })?;
        let accept_secs = commit.signed_at_ms.unwrap_or(commit.created_at_ms) / 1000;
        let committer_agent_id = parse_typed_id(IdKind::Agent, &commit.committer_agent_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidSignature, e.to_string()))?;
        let committer_device_id = parse_typed_id(IdKind::Device, &commit.committer_device_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidSignature, e.to_string()))?;
        let is_dm = self.dm_of(channel_id).is_some();
        // Before anything else, because a commit that is refused for another reason makes this
        // device rejoin, and the server would then give it the group that this commit made.
        self.check_dm_agents(channel_id, [committer_agent_id])?;
        let shown = self
            .key_named_in_commit(ctx, channel_id, (committer_agent_id, committer_device_id))
            .await?;
        // In a group the commit carries the key too. The check by the group's rules says whether that
        // key made the sender's leaf, and belongs to an agent that may do this.
        let committer_key = if shown.is_some() || is_dm {
            shown
        } else {
            let sender = SigningDevice {
                agent_id: committer_agent_id,
                device_id: committer_device_id,
            };
            let commit = bytes.clone();
            run_blocking("read a commit", move || Ok(key_carried_by(&commit, sender))).await?
        };
        let Some(committer_key) = committer_key else {
            let why = "hg no longer has the key of the device that sent it";
            return Ok(PreparedCommit::unusable(bytes, accept_secs, why.into()));
        };
        let SignedChanges {
            added_agents: mut allowed_add_agents,
            removed_agents: allowed_remove_agents,
            removed_device,
        } = Self::verify_commit_outer_signature(&committer_key, channel_raw, commit, &bytes)?;
        self.check_dm_agents(channel_id, allowed_add_agents.iter().copied())?;
        if let Some(dm) = self.dm_of(channel_id)
            && allowed_add_agents.is_empty()
        {
            allowed_add_agents.push(dm.peer);
        }
        let accept_at = (accept_secs > 0).then_some(accept_secs);
        let group_epoch = group.epoch().as_u64();
        let snap = match self.mls()?.export_authoritative_group_snapshot(group) {
            Ok(snap) => snap,
            Err(err) => {
                return Ok(PreparedCommit::unusable(
                    bytes,
                    accept_secs,
                    err.to_string(),
                ));
            }
        };
        let commit_for_worker = bytes.clone();
        let facts = match run_blocking("inspect a commit", move || {
            Ok(MlsAgentClient::inspect_commit_from_snapshot_at(
                &snap,
                group_epoch,
                &commit_for_worker,
                accept_at,
            ))
        })
        .await?
        {
            Ok(facts) => facts,
            Err(err) => {
                let why = err.to_string();
                return Ok(PreparedCommit::unusable(bytes, accept_secs, why));
            }
        };
        let judged = if is_dm {
            None
        } else {
            let judged = self.judge_commit(ctx.passphrase, channel_id, commit.epoch, &facts);
            Some(judged.await?)
        };
        let (fetched_keys, keys_gone) = self
            .fetch_keys_of_commit(ctx, channel_id, &facts, &allowed_add_agents)
            .await?;
        // The commit names the device it removes. Its owner comes from the group's own member list.
        let allowed_remove_device = removed_device.and_then(|target| {
            group.members().find_map(|m| {
                MlsDeviceBindingCredential::from_bytes(m.credential.serialized_content())
                    .ok()
                    .filter(|cred| cred.device_id == target)
                    .map(|cred| (cred.agent_id, cred.device_id))
            })
        });
        Ok(PreparedCommit {
            bytes,
            accept_secs,
            expected: Ok(ExpectedMlsCommitTransition {
                committer_agent_id,
                committer_device_id,
                allowed_add_agents,
                allowed_remove_agents,
                allowed_remove_device,
            }),
            committer_key,
            keys_gone,
            judged,
            fetched_keys,
        })
    }

    /// Clear persisted awaiting-rewrap doc pins for `channel_id` (leaving snapshots intact as
    /// evictable rollback cache so re-add or subscription renewal can still re-seal) whenever
    /// `GET /v1/groups/{id}/mls/commits` for an already-joined channel returns a structured,
    /// non-retryable `402`/`403`/`404` proving the caller was removed, evicted, or lapsed.
    /// Prevents removed channels from pinning the global 12 MiB doc byte budget forever and
    /// blocking epoch crossings in every other doc-bearing channel.
    async fn clear_doc_pins_on_commit_log_access_loss(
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
            let _ = self.save_async(passphrase).await;
        }
    }

    /// List up to `limit` commits after `since_epoch`. When the server answers that this agent has
    /// lost access to the group, its documents no longer wait for a re-seal.
    async fn fetch_commits(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        since_epoch: u64,
        limit: usize,
    ) -> Result<(Vec<MlsCommitViewDto>, http::HeaderMap), CliError> {
        let page = fetch_mls_commits_page(ctx, channel_id, since_epoch, limit).await;
        if let Err(err) = &page {
            self.clear_doc_pins_on_commit_log_access_loss(ctx.passphrase, channel_id, err)
                .await;
        }
        page
    }

    /// Strictly zero-mutation pre-send commit probe for state-bundle-managed devices:
    /// bypasses `reconcile_pending_commit`, fails closed immediately if a local
    /// pending commit exists, and inspects `group.is_active()`, `X-BBA-Epoch-Pruned`, and commits
    /// `> local_ep` without modifying any local MLS or doc-pin state on disk.
    pub(crate) async fn probe_channel_commits_readonly_for_bundle_send(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<JoinCommitProbeOutcome, CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        self.require_followed(ctx, &canon).await?;
        if self.has_pending_commit(&canon) {
            return Ok(JoinCommitProbeOutcome::NeedsExternalResync(
                "local pending MLS commit awaiting reconciliation",
            ));
        }
        self.read_next_commit(ctx, &canon).await
    }

    /// Say how this device stands to the next commit of the group. It writes nothing, neither the
    /// group's state nor the document pins, and settles no pending commit.
    async fn read_next_commit(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<JoinCommitProbeOutcome, CliError> {
        let Some(group) = self.load_channel_group_async(channel_id).await? else {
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
        let (commits, resp_headers) = fetch_mls_commits_page(ctx, channel_id, local_ep, 1).await?;
        // After the request: to an agent that isn't in the group any more hg answers with an error, and
        // the join then looks for a new invite.
        if self.statements_record(channel_id).await?.stopped.is_some() {
            return Ok(JoinCommitProbeOutcome::NeedsExternalResync(
                "this device stopped at a commit that isn't allowed",
            ));
        }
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
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<JoinCommitProbeOutcome, CliError> {
        let _ = self
            .reconcile_pending_commit(ctx, channel_id, PendingCommitReconcileOptions::default())
            .await?;
        let outcome = self.read_next_commit(ctx, channel_id).await;
        if let Err(err) = &outcome {
            self.clear_doc_pins_on_commit_log_access_loss(ctx.passphrase, channel_id, err)
                .await;
        }
        outcome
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
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        options: DeferUnreadOptions,
    ) -> Result<CatchUpOutcome, CliError> {
        let DeferUnreadOptions {
            allow_external_commit,
            pending_commit,
            quiet,
        } = options;
        self.require_followed(ctx, channel_id).await?;
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;
        let is_dm = self.dm_of(channel_id).is_some();
        let mut merged = 0usize;
        let mut cur_reconcile_mode = pending_commit;

        for pass_idx in 0..2usize {
            let reconciled = self
                .reconcile_pending_commit_detailed(
                    ctx,
                    channel_id,
                    PendingCommitReconcileOptions {
                        mode: cur_reconcile_mode,
                        ..PendingCommitReconcileOptions::default()
                    },
                )
                .await?;
            cur_reconcile_mode = PendingCommitReconcileMode::ObserveOnly;
            merged += usize::from(reconciled.promoted);
            if let Some(err) = reconciled.post_merge_network_error {
                return Ok(CatchUpOutcome {
                    merged_commits: merged,
                    rejoined_via_external_commit: false,
                    deferred_for_unread: false,
                    post_merge_network_error: Some(err),
                });
            }
            let Some(group) = self.load_channel_group_async(channel_id).await? else {
                return Ok(CatchUpOutcome {
                    merged_commits: merged,
                    rejoined_via_external_commit: false,
                    deferred_for_unread: false,
                    post_merge_network_error: None,
                });
            };
            if !group.is_active() {
                let rejoined = self
                    .resync(
                        ctx,
                        channel_id,
                        ResyncReason::Inactive,
                        allow_external_commit,
                        OutgoingDocs::None,
                    )
                    .await?;
                return Ok(CatchUpOutcome::rejoined_with_network_error(
                    merged + 1,
                    rejoined.post_merge_network_error,
                ));
            }
            let local_ep = group.epoch().as_u64();
            let (commits, resp_headers) = self.fetch_commits(ctx, channel_id, local_ep, 1).await?;
            if header_indicates_epoch_pruned(&resp_headers) {
                let rejoined = self
                    .resync(
                        ctx,
                        channel_id,
                        ResyncReason::Pruned {
                            local_epoch: local_ep,
                        },
                        allow_external_commit,
                        OutgoingDocs::to_capture(is_dm, None, None),
                    )
                    .await?;
                return Ok(CatchUpOutcome::rejoined_with_network_error(
                    merged + 1,
                    rejoined.post_merge_network_error,
                ));
            }
            let Some(c) = commits.into_iter().find(|c| c.epoch > local_ep) else {
                return Ok(CatchUpOutcome {
                    merged_commits: merged,
                    rejoined_via_external_commit: false,
                    deferred_for_unread: false,
                    post_merge_network_error: None,
                });
            };
            if c.epoch != local_ep + 1 {
                let rejoined = self
                    .resync(
                        ctx,
                        channel_id,
                        ResyncReason::Gap {
                            commit_epoch: c.epoch,
                            local_epoch: local_ep,
                        },
                        allow_external_commit,
                        OutgoingDocs::to_capture(is_dm, None, None),
                    )
                    .await?;
                return Ok(CatchUpOutcome::rejoined_with_network_error(
                    merged + 1,
                    rejoined.post_merge_network_error,
                ));
            }

            let commit = self
                .prepare_commit(ctx, channel_id, chn_raw, &group, &c)
                .await?;

            // Verify the next contiguous commit on a non-mutating single-group staging clone so live
            // epoch keys stay completely intact when deferring for unread messages, while still
            // catching locally rejected hostile/ACL-mismatched commits and recovering via External
            // Commit.
            let gid = self
                .channel_group_ids
                .get(channel_id)
                .cloned()
                .ok_or_else(|| CliError::local(ErrorCode::InternalError, "missing group_id"))?;
            let fetched_keys = commit.fetched_keys;
            let single_group_snap = self
                .mls()?
                .export_single_group_snapshot(&gid)
                .internal_err()?;
            let ks_bg = ctx.ks.clone();
            let self_agent_raw = self.self_agent_raw;
            let self_device_raw = self.self_device_raw;
            let device_keys_bg = self.device_keys.clone();
            let merge_res = run_blocking("verify staged channel commit", move || {
                let dev_signer = ks_bg.device_signer().map_err(keystore_err)?;
                let staging_mls = MlsAgentClient::from_bound_snapshot(
                    self_agent_raw,
                    self_device_raw,
                    &dev_signer,
                    &single_group_snap,
                )
                .internal_err()?;
                let mut staging_group =
                    staging_mls
                        .load_group(&gid)
                        .internal_err()?
                        .ok_or_else(|| {
                            CliError::local(ErrorCode::InternalError, "missing staging group")
                        })?;
                Ok(commit.merge_into(&staging_mls, &mut staging_group, &device_keys_bg))
            })
            .await?;
            if let Err(e) = merge_res {
                let rejoined = self
                    .resync(
                        ctx,
                        channel_id,
                        ResyncReason::Rejected {
                            commit_epoch: c.epoch,
                            why: e.to_string(),
                        },
                        allow_external_commit,
                        OutgoingDocs::to_capture(is_dm, None, None),
                    )
                    .await?;
                return Ok(CatchUpOutcome::rejoined_with_network_error(
                    merged + 1,
                    rejoined.post_merge_network_error,
                ));
            }
            if fetched_keys {
                self.save_async(ctx.passphrase).await?;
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
                    .catch_up_commits_with_epoch_hook(
                        ctx,
                        channel_id,
                        Some(1),
                        CatchUpOptions {
                            allow_external_commit,
                            ..CatchUpOptions::default()
                        },
                        EpochHook::None,
                    )
                    .await?;
                merged += step.merged_commits;
                if step.rejoined_via_external_commit || step.post_merge_network_error.is_some() {
                    return Ok(CatchUpOutcome {
                        merged_commits: merged,
                        rejoined_via_external_commit: step.rejoined_via_external_commit,
                        deferred_for_unread: false,
                        post_merge_network_error: step.post_merge_network_error,
                    });
                }
                continue;
            }

            if !quiet {
                let dm_id = self.resolve_dm_id_for_channel(ctx, channel_id).await;
                let read_hint = format_dm_or_group_read_command(
                    &self.cmd_globals,
                    dm_id.as_deref(),
                    channel_id,
                );
                let sync_skip_cmd =
                    format_sync_mls_command(&self.cmd_globals, Some(channel_id), false, true);
                crate::cli_eprintln!(
                    "hgy mls: deferred advancing {channel_id} past local epoch {local_ep} (commit epoch {} available) to preserve unread messages; run `{read_hint}` (paging with `--since <next_since>` until no `next_since` is returned) to decrypt unread messages epoch-by-epoch, or re-run `{sync_skip_cmd}` to advance without reading",
                    c.epoch
                );
                self.cmd_globals.warn_if_omitted();
            }
            return Ok(CatchUpOutcome {
                merged_commits: merged,
                rejoined_via_external_commit: false,
                deferred_for_unread: true,
                post_merge_network_error: None,
            });
        }

        Ok(CatchUpOutcome {
            merged_commits: merged,
            rejoined_via_external_commit: false,
            deferred_for_unread: false,
            post_merge_network_error: None,
        })
    }

    /// Catch up all missed server MLS commits for `channel_id` starting from the local group's
    /// current epoch, verifying every commit's ML-DSA-87 outer signature AND leaf credentials
    /// BEFORE merging each commit into local OpenMLS state.
    pub(crate) async fn catch_up_commits(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        options: CatchUpOptions<'_>,
    ) -> Result<CatchUpOutcome, CliError> {
        let unread = options.unread;
        let pre_advance = self
            .load_channel_group_async(channel_id)
            .await?
            .filter(|g| g.is_active())
            .map(|g| {
                let ep = g.epoch().as_u64();
                // Only a brand-new solo epoch-0 group (1 leaf total: this device alone, with no
                // counterparty or other member leaf yet) advancing a single epoch `0 -> 1` is
                // guaranteed to have zero prior-epoch messages to drain. Multi-epoch jumps from
                // epoch 0 (e.g. `0 -> 2`, where a peer joined at epoch 1 and wrote messages before
                // a second commit advanced to epoch 2) MUST still warn.
                (ep, g.members().count() > 1)
            });
        let outcome = self
            .catch_up_commits_with_epoch_hook(ctx, channel_id, None, options, EpochHook::None)
            .await?;
        if unread == UnreadOnLeave::GiveUp
            && let Some((prev_epoch, other_member_present)) = pre_advance
            && outcome.merged_commits > 0
            && !outcome.rejoined_via_external_commit
            && let Some(new_epoch) = self
                .load_channel_group_async(channel_id)
                .await?
                .map(|g| g.epoch().as_u64())
            && new_epoch > prev_epoch
            && !(prev_epoch == 0 && new_epoch == 1 && !other_member_present)
        {
            let (display_target, dm_id_opt) = if let Some(dm) = self.dm_of(channel_id) {
                let dm_id = format_typed_id(IdKind::Dm, dm.dm_id);
                (dm_id.clone(), Some(dm_id))
            } else {
                (channel_id.to_string(), None)
            };
            let read_hint = format_dm_or_group_read_command(
                &self.cmd_globals,
                dm_id_opt.as_deref(),
                channel_id,
            );
            crate::cli_eprintln!(
                "hgy mls: advanced {display_target} from epoch {prev_epoch} to {new_epoch} without draining prior-epoch messages (forward secrecy discards retired epoch keys; run `{read_hint}` before syncing or sending if unread messages may exist)"
            );
            self.cmd_globals.warn_if_omitted();
        }
        Ok(outcome)
    }

    /// Catch up missed server MLS commits for `channel_id` one epoch at a time up to optional
    /// `max_target_epoch`, invoking `on_epoch_ready` after each epoch advance so continuing
    /// members decrypt every eligible message in a blocking worker before crossing an epoch
    /// boundary and never retire current-epoch keys ahead of unread paginated messages.
    #[inline(never)]
    pub(crate) fn catch_up_commits_with_epoch_hook<'a, 'c>(
        &'a mut self,
        ctx: &'a mut Ctx<'c>,
        channel_id: &'a str,
        max_target_epoch: Option<u64>,
        options: CatchUpOptions<'a>,
        on_epoch_ready: EpochHook<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<CatchUpOutcome, CliError>> + 'a>>
    {
        Box::pin(self.catch_up_commits_with_epoch_hook_inner(
            ctx,
            channel_id,
            max_target_epoch,
            options,
            on_epoch_ready,
        ))
    }

    async fn catch_up_commits_with_epoch_hook_inner(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        max_target_epoch: Option<u64>,
        options: CatchUpOptions<'_>,
        on_epoch_ready: EpochHook<'_>,
    ) -> Result<CatchUpOutcome, CliError> {
        let outcome = self
            .walk_commits(ctx, channel_id, max_target_epoch, options, on_epoch_ready)
            .await;
        // Also after an error: the commits before it are applied and saved.
        self.say_who_joined(ctx, channel_id).await;
        outcome
    }

    async fn walk_commits(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        max_target_epoch: Option<u64>,
        options: CatchUpOptions<'_>,
        mut on_epoch_ready: EpochHook<'_>,
    ) -> Result<CatchUpOutcome, CliError> {
        let CatchUpOptions {
            allow_external_commit,
            pending_commit,
            unread,
            breaker,
        } = options;
        let mut fallback_breaker = crate::mls_doc_rewrap::HookPassBreaker::unbounded();
        let active_breaker: &mut crate::mls_doc_rewrap::HookPassBreaker = match breaker {
            Some(b) => b,
            None => &mut fallback_breaker,
        };
        self.require_followed(ctx, channel_id).await?;
        let reconciled = self
            .reconcile_pending_commit_detailed(
                ctx,
                channel_id,
                PendingCommitReconcileOptions {
                    mode: pending_commit,
                    unread,
                    ..PendingCommitReconcileOptions::default()
                },
            )
            .await?;
        let Some(mut group) = self.load_channel_group_async(channel_id).await? else {
            return Ok(CatchUpOutcome {
                merged_commits: usize::from(reconciled.promoted),
                rejoined_via_external_commit: false,
                deferred_for_unread: false,
                post_merge_network_error: reconciled.post_merge_network_error,
            });
        };
        if reconciled.promoted {
            if self
                .materialize_staged_burned_for_group_async(channel_id, &group, ctx.passphrase)
                .await?
            {
                let _ = self.save_core_only_async(ctx.passphrase).await;
            }
            group = on_epoch_ready.run(self, group).await?;
        }
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;
        let is_dm = self.dm_of(channel_id).is_some();
        let mut merged = usize::from(reconciled.promoted);
        let mut merged_in_pages = 0usize;
        if matches!(on_epoch_ready, EpochHook::None)
            && let Some(err) = reconciled.post_merge_network_error
        {
            return Ok(CatchUpOutcome {
                merged_commits: merged,
                rejoined_via_external_commit: false,
                deferred_for_unread: false,
                post_merge_network_error: Some(err),
            });
        }
        if !group.is_active() {
            let rejoined = self
                .resync(
                    ctx,
                    channel_id,
                    ResyncReason::Inactive,
                    allow_external_commit,
                    OutgoingDocs::None,
                )
                .await?;
            let _ = on_epoch_ready.run(self, rejoined.group).await?;
            return Ok(CatchUpOutcome::rejoined_with_network_error(
                merged + 1,
                rejoined.post_merge_network_error,
            ));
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
            let (commits, resp_headers) =
                self.fetch_commits(ctx, channel_id, cur_epoch, 100).await?;
            if header_indicates_epoch_pruned(&resp_headers) {
                let rejoined = self
                    .resync(
                        ctx,
                        channel_id,
                        ResyncReason::Pruned {
                            local_epoch: cur_epoch,
                        },
                        allow_external_commit,
                        OutgoingDocs::to_capture(is_dm, Some(active_breaker), None),
                    )
                    .await?;
                let _ = on_epoch_ready.run(self, rejoined.group).await?;
                return Ok(CatchUpOutcome::rejoined_with_network_error(
                    merged + 1,
                    rejoined.post_merge_network_error,
                ));
            }
            if commits.is_empty() {
                break;
            }
            if page_idx == MAX_COMMIT_CATCHUP_PAGES {
                let sync_skip_cmd =
                    format_sync_mls_command(&self.cmd_globals, Some(channel_id), false, true);
                self.cmd_globals.warn_if_omitted();
                return Err(CliError::local(
                    ErrorCode::ServiceUnavailable,
                    format!(
                        "MLS commit catch-up for {channel_id} reached the {MAX_COMMIT_CATCHUP_PAGES}-page per-invocation limit at epoch {cur_epoch} after merging {merged} commits; re-run the same command (or `{sync_skip_cmd}`) to continue"
                    ),
                ));
            }
            let mut progressed = false;
            let mut hit_epoch_cap = false;
            let mut page_docs_cache: Option<crate::mls_doc_rewrap::DocsListPageCache> = None;
            let mut page_log_meta_cache: crate::cmd_group_log::sync::GroupLogUnreadMetaPageCache =
                None;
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
                let mut group_slot = Some(group);
                self.keep_unread_before_their_commit(
                    ctx,
                    channel_id,
                    &mut group_slot,
                    server_epoch,
                    unread,
                )
                .await?;
                group = take_mls_group(&mut group_slot)?;
                if c.epoch != local_ep + 1 {
                    let rejoined = self
                        .resync(
                            ctx,
                            channel_id,
                            ResyncReason::Gap {
                                commit_epoch: c.epoch,
                                local_epoch: local_ep,
                            },
                            allow_external_commit,
                            OutgoingDocs::to_capture(
                                is_dm,
                                Some(active_breaker),
                                Some(&mut page_docs_cache),
                            ),
                        )
                        .await?;
                    let _ = on_epoch_ready.run(self, rejoined.group).await?;
                    return Ok(CatchUpOutcome::rejoined_with_network_error(
                        merged + 1,
                        rejoined.post_merge_network_error,
                    ));
                }
                let agents_before = agents_of(&group);
                let commit = self
                    .prepare_commit(ctx, channel_id, chn_raw, &group, &c)
                    .await?;
                // Capture ALL live current-epoch Living Doc heads & policies (including newly
                // created docs and edits over already-cached versions) strictly BEFORE retiring
                // outgoing epoch `local_ep` on non-DM channels, publishing nothing yet so later
                // `remove-member` or `sync-mls` runs never lose unread edits across intervening
                // peer commits. Retryable list/GET/key-lookup/save errors propagate before merging
                // so outgoing epoch keys are never retired prematurely.
                let staged_doc_marks = if !is_dm {
                    self.capture_group_log_at_current_epoch(
                        ctx,
                        channel_id,
                        &group,
                        false,
                        Some(&mut page_log_meta_cache),
                    )
                    .await?;
                    self.capture_live_doc_heads_at_current_epoch(
                        ctx,
                        channel_id,
                        &group,
                        Some(active_breaker),
                        Some(&mut page_docs_cache),
                    )
                    .await?
                } else {
                    Vec::new()
                };
                let _ = self
                    .materialize_staged_burned_for_group_async(channel_id, &group, ctx.passphrase)
                    .await?;
                let merge_res =
                    commit.merge_into(Self::mls_ref(&self.mls)?, &mut group, &self.device_keys);
                if let Err(e) = merge_res {
                    let rejoined = self
                        .resync(
                            ctx,
                            channel_id,
                            ResyncReason::Rejected {
                                commit_epoch: c.epoch,
                                why: e.to_string(),
                            },
                            allow_external_commit,
                            OutgoingDocs::Captured(staged_doc_marks),
                        )
                        .await?;
                    let _ = on_epoch_ready.run(self, rejoined.group).await?;
                    return Ok(CatchUpOutcome::rejoined_with_network_error(
                        merged + 1,
                        rejoined.post_merge_network_error,
                    ));
                }
                if !group.is_active() {
                    self.save_async(ctx.passphrase).await?;
                    // Check for a pending re-add Welcome for this channel BEFORE falling back to
                    // External Commit so kicking + re-adding a device preserves Welcome-epoch mail
                    // instead of bypassing the Welcome via External Commit!
                    match self.sync_welcomes_detailed(ctx, Some(channel_id)).await {
                        Ok(mut wres) => {
                            if wres.adopted > 0
                                && let Some(adopted_grp) =
                                    self.load_channel_group_async(channel_id).await?
                                && adopted_grp.is_active()
                            {
                                self.apply_staged_doc_pending_marks(channel_id, &staged_doc_marks);
                                let _ = self
                                    .materialize_staged_burned_for_group_async(
                                        channel_id,
                                        &adopted_grp,
                                        ctx.passphrase,
                                    )
                                    .await?;
                                self.note_new_agents(channel_id, &agents_before, &adopted_grp);
                                let adopted_grp = on_epoch_ready.run(self, adopted_grp).await?;
                                self.save_async(ctx.passphrase).await?;
                                merged += 1;
                                merged_in_pages += 1;
                                if max_target_epoch
                                    .is_some_and(|cap| adopted_grp.epoch().as_u64() >= cap)
                                {
                                    let post_merge_network_error =
                                        if !is_dm && adopted_grp.is_active() {
                                            self.reseal_group_log_at_current_epoch(
                                                ctx,
                                                channel_id,
                                                &adopted_grp,
                                            )
                                            .await
                                        } else {
                                            None
                                        };
                                    return Ok(CatchUpOutcome {
                                        merged_commits: merged,
                                        rejoined_via_external_commit: false,
                                        deferred_for_unread: false,
                                        post_merge_network_error,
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
                    let rejoined = self
                        .resync(
                            ctx,
                            channel_id,
                            ResyncReason::LeafRemoved {
                                commit_epoch: c.epoch,
                            },
                            allow_external_commit,
                            OutgoingDocs::Captured(staged_doc_marks),
                        )
                        .await?;
                    let _ = on_epoch_ready.run(self, rejoined.group).await?;
                    return Ok(CatchUpOutcome::rejoined_with_network_error(
                        merged + 1,
                        rejoined.post_merge_network_error,
                    ));
                }
                // Before anything of the new epoch is read or saved: its messages are judged by the
                // statements of the commit that began it.
                if let Some(judged) = &commit.judged {
                    self.keep_judged(ctx, channel_id, judged).await?;
                }
                // Apply staged outgoing-epoch pending re-wrap marks strictly AFTER the commit
                // merged into the successor epoch so failed merges never leave current-epoch docs
                // pinned.
                self.apply_staged_doc_pending_marks(channel_id, &staged_doc_marks);
                self.note_new_agents(channel_id, &agents_before, &group);
                // Materialize staged burned inbox/watch deliveries belonging to this newly entered
                // epoch BEFORE `on_epoch_ready` decrypts later messages in the same epoch and
                // advances the receive ratchet past OpenMLS's 5-generation out-of-order window.
                let _ = self
                    .materialize_staged_burned_for_group_async(channel_id, &group, ctx.passphrase)
                    .await?;
                // Drain unread messages belonging to this newly entered epoch BEFORE advancing
                // to any subsequent epoch so continuing members never lose current-epoch mail!
                group = on_epoch_ready.run(self, group).await?;
                self.save_async(ctx.passphrase).await?;
                merged += 1;
                merged_in_pages += 1;
                progressed = true;
            }
            if hit_epoch_cap || !progressed {
                break;
            }
        }
        let post_merge_network_error = if merged_in_pages == 0 {
            reconciled.post_merge_network_error
        } else if !is_dm && group.is_active() {
            self.reseal_group_log_at_current_epoch(ctx, channel_id, &group)
                .await
        } else {
            None
        };
        Ok(CatchUpOutcome {
            merged_commits: merged,
            rejoined_via_external_commit: false,
            deferred_for_unread: false,
            post_merge_network_error,
        })
    }

    /// Bootstrap an uninitialized channel (`404` on `GET /mls/group-info`) at epoch 0 by creating
    /// a fresh CNSA 2.0 Level-5 OpenMLS group and publishing `PUT /v1/groups/{id}/mls/group-info`.
    /// Persists into `mls-state.enc` ONLY after `200 OK`.
    ///
    /// `new_group` is who may join a group that this agent has just made. Its `GroupInfo` then
    /// carries the group's first signed statements, when this device has a certificate.
    #[inline(never)]
    fn bootstrap_channel_epoch0<'a, 'c>(
        &'a mut self,
        ctx: &'a mut Ctx<'c>,
        channel_id: &'a str,
        new_group: Option<JoinSetting>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<MlsGroup, CliError>> + 'a>> {
        Box::pin(self.bootstrap_channel_epoch0_inner(ctx, channel_id, new_group))
    }

    async fn bootstrap_channel_epoch0_inner(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        new_group: Option<JoinSetting>,
    ) -> Result<MlsGroup, CliError> {
        crate::hooks_runtime::load_hooks_config_for_opts_inner_async(ctx.opts, false).await?;
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;
        let first_statements = match new_group {
            Some(join) => {
                let signer = StatementSigner::required(&ctx.ks).await?;
                run_blocking("sign the first statements of a group", move || {
                    signer.of_new_group(chn_raw, join)
                })
                .await?
            }
            None => GroupStatementsInForce::default(),
        };
        let carried = CarriedParts {
            group_info: first_statements.group_info_parts(),
            ..Default::default()
        };
        let group = self.mls_mut()?.create_group_for_ds().internal_err()?;
        let gid = group.group_id().as_slice().to_vec();
        let (gi_bytes, tree_bytes) = self
            .mls()?
            .export_group_info_and_tree_carrying(&group, &carried)
            .internal_err()?;
        let req = PutGroupInfoRequestDto {
            group_info_b64: b64_encode(&gi_bytes),
            ratchet_tree_b64: Some(b64_encode(&tree_bytes)),
            ..Default::default()
        };
        let req = sign_request_in_worker(
            &ctx.ks,
            req,
            GroupTargetContext {
                channel_id: chn_raw,
            },
        )
        .await?;
        let res: Result<GroupInfoViewDto, CliError> = ctx
            .put_json(
                &format!("/v1/groups/{}/mls/group-info", percent_encode(channel_id)),
                &req,
            )
            .await;
        match res {
            Ok(_) => {
                self.ensure_group_id_not_bound_to_other_channel(channel_id, &gid)?;
                // Pre-fence `bundle-claim.enc` strictly BEFORE persisting the bootstrapped epoch
                // to `<grp>.enc` so a failed sidecar write or crash in between can never leave an
                // unmarked new epoch on disk.
                let kept = match self
                    .mark_unconfirmed_epoch_if_bundle_managed(channel_id)
                    .await
                {
                    Ok(_) => {
                        self.keep_statements(ctx, channel_id, &first_statements)
                            .await
                    }
                    Err(err) => Err(err),
                };
                if let Err(err) = kept {
                    if let Some(mls) = self.mls.as_mut() {
                        mls.remove_group_provider(&gid);
                    }
                    return Err(err);
                }
                let canon_chan = Self::canonical_channel_key(channel_id);
                let was_already_indexed = self.channel_group_ids.contains_key(&canon_chan)
                    || self.channel_group_ids.contains_key(channel_id);
                let join_epoch = group.epoch().as_u64();
                self.channel_group_ids.insert(channel_id.to_string(), gid);
                self.state.pending_rejoin_groups.remove(channel_id);
                self.save_async(ctx.passphrase).await?;
                if !was_already_indexed {
                    self.record_first_join_epoch_best_effort(
                        ctx.opts, &ctx.ks, channel_id, join_epoch,
                    )
                    .await;
                }
                Ok(group)
            }
            Err(e) => {
                if let Some(mls) = self.mls.as_mut() {
                    mls.remove_group_provider(&gid);
                }
                Err(e)
            }
        }
    }

    /// Ensure this device has an up-to-date local [`MlsGroup`] for `channel_id`, with explicit
    /// control over how later server commits are handled after adopting a pending Welcome or when
    /// already joined (`catch_up_mode`):
    /// 1. Ensures KeyPackages are uploaded.
    /// 2. Adopts any pending Welcomes for `channel_id`.
    /// 3. Catches up missed server commits if already joined.
    /// 4. Otherwise probes `GET /mls/group-info`: bootstraps epoch 0 on `404` (if
    ///    [`BootstrapPolicy`] lets it), or joins via External Commit on `200` (if
    ///    `allow_external_join`).
    ///
    /// Read paths pass [`CommitCatchUpMode::Skip`] so a newly welcomed offline device drains
    /// Welcome-epoch messages BEFORE stepping through later commits under `.max_past_epochs(0)`,
    /// and default `hgy group sync-mls` passes [`CommitCatchUpMode::DeferUnread`] so valid
    /// contiguous commits are deferred until read while broken/pruned groups still self-resync.
    /// `breaker` keeps the hook budget of a command that also changes members.
    #[inline(never)]
    #[allow(
        clippy::too_many_arguments,
        clippy::type_complexity,
        reason = "orchestrates Welcome adoption, configurable commit catch-up with optional hook breaker, owner-gated epoch-0 bootstrap, and External Commit join; heap-pinned to bound worker stack depth"
    )]
    pub(crate) fn ensure_channel_group_with_policy<'a, 'c>(
        &'a mut self,
        ctx: &'a mut Ctx<'c>,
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
            ctx,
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
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        dm_peer_agent_id: Option<&str>,
        bootstrap_policy: BootstrapPolicy,
        allow_external_join: bool,
        catch_up_mode: CommitCatchUpMode,
        breaker: Option<&mut crate::mls_doc_rewrap::HookPassBreaker>,
    ) -> Result<(MlsGroup, SyncMlsReport), CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        let channel_id = canon.as_str();
        let uploaded_key_packages = self
            .ensure_key_packages_uploaded(ctx, false)
            .await
            .unwrap_or(0);
        let mut welcome_res = self.sync_welcomes_detailed(ctx, Some(channel_id)).await?;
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
                    ctx,
                    channel_id,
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
        let gi_probe: Result<GroupInfoViewDto, CliError> = ctx
            .send(
                &ApiRequest::get(&format!(
                    "/v1/groups/{}/mls/group-info",
                    percent_encode(channel_id)
                ))
                .cap(MAX_GROUP_INFO_RESPONSE_BYTES),
            )
            .await
            .and_then(|res| res.decode_json());
        let group = match gi_probe {
            Ok(_) => {
                if !allow_external_join {
                    let join_cmd = format_group_join_command(&self.cmd_globals, channel_id);
                    self.cmd_globals.warn_if_omitted();
                    return Err(CliError::local(
                        ErrorCode::NotFound,
                        format!(
                            "no local MLS group state or Welcome for {channel_id}; join with `{join_cmd}`"
                        ),
                    ));
                }
                match self
                    .join_via_external_commit_or_adopt_welcome(
                        ctx,
                        channel_id,
                        ExternalJoin::default(),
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
                            ctx,
                            channel_id,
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
            Err(err) if err.parsed_from_api_error && err.body.code == ErrorCode::NotFound => {
                let new_group = match bootstrap_policy {
                    BootstrapPolicy::Deny => {
                        return Err(err.with_hint("mls_group_info_not_found"));
                    }
                    BootstrapPolicy::Dm => None,
                    BootstrapPolicy::NewGroup(join) => Some(join),
                    BootstrapPolicy::OwnerOnly => {
                        authorize_owner_epoch0_bootstrap(ctx, &self.cmd_globals, channel_id, err)
                            .await?;
                        Some(JoinSetting::InviteOnly)
                    }
                };
                match self
                    .bootstrap_channel_epoch0(ctx, channel_id, new_group)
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
                                .commit_add_agents(ctx, channel_id, &peer_vec, true)
                                .await;
                            // Always reload from persisted session state after `commit_add_agents`
                            // so any committed peer leaf (e.g. one active device added while a
                            // sibling device is keyless) is visible to the caller instead of
                            // returning a stale epoch-0 group.
                            if let Some(updated) = self.load_channel_group_async(channel_id).await?
                            {
                                g = updated;
                            }
                        }
                        g
                    }
                    Err(boot_err) if boot_err.body.code == ErrorCode::Conflict => {
                        // Peer raced us to bootstrap epoch 0 — adopt Welcome or External Commit!
                        let mut post_conflict_welcomes =
                            self.sync_welcomes_detailed(ctx, Some(channel_id)).await?;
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
                                ctx,
                                channel_id,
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
                                    ctx,
                                    channel_id,
                                    ExternalJoin::default(),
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
                                        ctx,
                                        channel_id,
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
    fn finish_joined_channel_catch_up<'a, 'c>(
        &'a mut self,
        ctx: &'a mut Ctx<'c>,
        channel_id: &'a str,
        catch_up_mode: CommitCatchUpMode,
        allow_ext_for_catchup: bool,
        breaker: Option<&'a mut crate::mls_doc_rewrap::HookPassBreaker>,
        merged_commits: &'a mut usize,
        joined_via_external_commit: &'a mut bool,
        deferred_groups: &'a mut Vec<String>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<MlsGroup, CliError>> + 'a>> {
        Box::pin(self.finish_joined_channel_catch_up_inner(
            ctx,
            channel_id,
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
        ctx: &mut Ctx<'_>,
        channel_id: &str,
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
                    .sync_channel_commits_defer_unread(
                        ctx,
                        channel_id,
                        DeferUnreadOptions {
                            allow_external_commit: allow_ext_for_catchup,
                            ..DeferUnreadOptions::default()
                        },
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
                    .catch_up_commits(
                        ctx,
                        channel_id,
                        CatchUpOptions {
                            allow_external_commit: allow_ext_for_catchup,
                            unread,
                            breaker,
                            ..CatchUpOptions::default()
                        },
                    )
                    .await?;
                *merged_commits += catch_up.merged_commits;
                *joined_via_external_commit |= catch_up.rejoined_via_external_commit;
            }
        }
        self.load_channel_group_async(channel_id)
            .await?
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
    ctx: &mut Ctx<'_>,
    cmd_globals: &ResolvedCommandGlobals,
    channel_id: &str,
    mut gi_err: CliError,
) -> Result<(), CliError> {
    let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;
    let Some(caller_agent_str) = ctx.ks.agent_id.clone() else {
        return Err(sync_mls_not_member_or_pending_error(
            gi_err,
            cmd_globals,
            channel_id,
        ));
    };
    let Ok(caller_raw) = parse_typed_id(IdKind::Agent, &caller_agent_str) else {
        return Err(sync_mls_not_member_or_pending_error(
            gi_err,
            cmd_globals,
            channel_id,
        ));
    };
    let gi_missing_group_info =
        gi_err.body.hint.as_deref() == Some(crate::mls_sync_commits::GROUP_INFO_UNATTESTED_HINT);

    let group_res: Result<GroupDto, CliError> = ctx
        .get_json(&format!("/v1/groups/{}", percent_encode(channel_id)))
        .await;
    match group_res {
        Ok(group_dto) => {
            // Membership/ownership is confirmed by `GET /v1/groups/{id}`, so the earlier
            // `group-info` 404 is not an unaccepted invite.
            gi_err.clear_not_found_group_id();
            let id_matches =
                parse_typed_id(IdKind::Channel, &group_dto.group_id).ok() == Some(chn_raw);
            let is_owner = id_matches
                && parse_typed_id(IdKind::Agent, &group_dto.owner_agent_id).ok()
                    == Some(caller_raw);
            let join_cmd = format_group_join_flag_command(cmd_globals, channel_id);
            if is_owner {
                if group_dto.mls_epoch == 0 {
                    return Ok(());
                }
                cmd_globals.warn_if_omitted();
                gi_err.body.message = format!(
                    "group {channel_id} is already at MLS epoch {} and cannot be re-bootstrapped at epoch 0",
                    group_dto.mls_epoch
                );
                gi_err.body = gi_err.body.with_hint(format!(
                    "republish current GroupInfo from an already-joined device or join {channel_id} once GroupInfo is available with `{join_cmd}`"
                ));
                return Err(gi_err);
            }
            cmd_globals.warn_if_omitted();
            if gi_missing_group_info {
                gi_err.body.retryable = true;
                gi_err.body.message = format!(
                    "group {channel_id} has no MLS group state yet; only the group owner can bootstrap it"
                );
                // The owner runs `group sync-mls` on its own machine (keep bare); the caller runs
                // `group join` on this machine (carry caller options).
                gi_err.body = gi_err.body.with_hint(format!(
                    "wait for the group owner to run `hgy group sync-mls --group {channel_id}`, then run `{join_cmd}`"
                ));
            } else {
                gi_err.body.message = format!(
                    "cannot sync MLS for group {channel_id}: only the group owner can bootstrap a new MLS group; run `{join_cmd}` once ready"
                );
                gi_err.body = gi_err
                    .body
                    .with_hint(format!("run `{join_cmd}` to join the group's MLS state"));
            }
            Err(gi_err)
        }
        Err(group_err)
            if group_err.parsed_from_api_error && group_err.body.code == ErrorCode::NotFound =>
        {
            // `GET /v1/groups/{id}` returns 404 for followers-only streams (`to_followers`) as
            // well as non-members. Only probe the caller's own stream when `GET /mls/group-info`
            // already confirmed authorization by answering with the `group_info_unattested` hint.
            if gi_missing_group_info {
                let stream_res: Result<ToFollowersStreamDto, CliError> = ctx
                    .get_json(&format!(
                        "/v1/agents/{}/to-followers",
                        percent_encode(&caller_agent_str)
                    ))
                    .await;
                if let Ok(stream) = stream_res
                    && parse_typed_id(IdKind::Channel, &stream.group_id).ok() == Some(chn_raw)
                    && parse_typed_id(IdKind::Agent, &stream.owner_agent_id).ok()
                        == Some(caller_raw)
                {
                    if stream.mls_epoch == 0 {
                        cmd_globals.warn_if_omitted();
                        return Err(crate::cmd_social_stream::stream_has_no_encryption(
                            cmd_globals,
                            &stream,
                        ));
                    }
                    gi_err.clear_not_found_group_id();
                    gi_err.body.message = format!(
                        "stream group {channel_id} is already at MLS epoch {} and cannot be re-bootstrapped at epoch 0",
                        stream.mls_epoch
                    );
                    return Err(gi_err);
                }
            }
            Err(sync_mls_not_member_or_pending_error(
                gi_err,
                cmd_globals,
                channel_id,
            ))
        }
        Err(group_err)
            if group_err.parsed_from_api_error
                && group_err.body.code == ErrorCode::MethodNotAllowed =>
        {
            // Older server without `GET /v1/groups/{id}`: fail closed without PUT.
            Err(sync_mls_not_member_or_pending_error(
                gi_err,
                cmd_globals,
                channel_id,
            ))
        }
        Err(group_err) => Err(group_err),
    }
}

fn sync_mls_not_member_or_pending_error(
    mut gi_err: CliError,
    cmd_globals: &ResolvedCommandGlobals,
    channel_id: &str,
) -> CliError {
    let join_cmd = format_group_join_flag_command(cmd_globals, channel_id);
    cmd_globals.warn_if_omitted();
    gi_err.body.code = ErrorCode::NotFound;
    gi_err.body.retryable = false;
    gi_err.body.message = format!(
        "cannot sync MLS for group {channel_id}: you are not a member yet, your join request is still waiting for approval, or the group does not exist; once approved, run `{join_cmd}`"
    );
    gi_err.body = gi_err.body.with_hint(format!(
        "if your join request is still waiting for approval (or you are expecting an invite), wait for approval and then run `{join_cmd}`"
    ));
    gi_err
}

/// Write a newly created `remembered-keys.enc` file after `mls-state.enc` has been saved, clearing
/// the pending buffer on success.
fn write_new_remembered_keys_in_worker(
    remembered_keys: &RememberedKeysStore,
    new_remembered_keys: &mut Option<RememberedKeysFileV1>,
) -> Result<(), CliError> {
    let Some(file) = new_remembered_keys.as_ref() else {
        return Ok(());
    };
    let lock = remembered_keys.lock()?;
    remembered_keys.write(file, &lock)?;
    *new_remembered_keys = None;
    Ok(())
}

/// Synchronous disk absorption step run inside [`MlsSession::materialize_staged_burned_for_group_async`]:
/// absorbs live watch-spool and inbox-recovery burned deliveries for `(canon, gid, cur_epoch)` into
/// `state`, rolling back in-memory state if kept-set caps overflow.
#[allow(
    clippy::too_many_arguments,
    reason = "runs burned-spool and inbox-recovery absorption inside the blocking worker"
)]
fn absorb_staged_burned_for_group_sync(
    path: &std::path::Path,
    keystore_path: &std::path::Path,
    passphrase: &[u8],
    recovery_globals: Option<&crate::mls_state::StateRecoveryGlobals>,
    state: &mut LocalMlsStateV2,
    canon: &str,
    gid: &[u8],
    cur_epoch: u64,
    now: u64,
) -> Result<bool, CliError> {
    let spool_exists =
        std::fs::symlink_metadata(crate::mls_state::burned_watch_spool_path(path)).is_ok();
    let (rec_path, _) = crate::inbox_recovery::resolve_inbox_recovery_paths(keystore_path);
    let rec_exists = std::fs::symlink_metadata(&rec_path).is_ok();
    let pre_pending_snapshot = if spool_exists || rec_exists {
        Some((
            state.pending_undecrypted_messages.clone(),
            state.pending_forward_distance_msg_ids.clone(),
        ))
    } else {
        None
    };
    let mut only_channel = std::collections::BTreeSet::new();
    only_channel.insert(canon.to_string());
    let agent_id = state.agent_id.clone();
    let device_id = state.device_id.clone();
    let trusted_origin = state.trusted_origin.clone();
    let absorbed = crate::mls_state::absorb_burned_watch_spool_into_state(
        path,
        passphrase,
        &agent_id,
        &device_id,
        &trusted_origin,
        state,
        &only_channel,
        now,
    );
    let rec_imported = crate::mls_state::import_live_burned_inbox_recovery_for_epoch_within_caps(
        keystore_path,
        passphrase,
        &agent_id,
        &device_id,
        &trusted_origin,
        state,
        canon,
        gid,
        cur_epoch,
        now,
    );
    if absorbed.has_overflow_for_group_epoch(canon, gid, cur_epoch)
        || rec_imported.overflowed_current_epoch
    {
        if let Some((prev_pending, prev_fd)) = pre_pending_snapshot {
            state.pending_undecrypted_messages = prev_pending;
            state.pending_forward_distance_msg_ids = prev_fd;
        }
        return Err(
            crate::mls_state::no_room_for_waiting_messages(canon, path, recovery_globals).into(),
        );
    }
    Ok(!absorbed.watch_event_ids.is_empty()
        || !absorbed.filtered_event_ids.is_empty()
        || rec_imported.imported_any)
}

#[cfg(feature = "test-doubles")]
pub mod epoch_decrypt_worker_for_test {
    //! Narrow `test-doubles`-only driver exposing [`super::MlsSession`]'s real epoch-batch worker
    //! boundary to integration suites without adding any test-only hook inside production logic.

    use super::{MlsOpenParams, MlsSession, run_blocking};
    use crate::client::CliError;
    use crate::keystore::LocalKeystoreState;
    use crate::mls_epoch_drain::{EpochDrainProgress, EpochDrainShared, PinRule};
    use crate::mls_state::{LocalMlsStateV2, MlsStateLock};
    use bba_crypto::{MlsAgentClient, MlsGroup};
    use bba_proto::{EncryptedGroupMessageViewDto, IdKind, parse_typed_id};
    use std::collections::{BTreeSet, HashMap};
    use std::path::PathBuf;
    use std::sync::Arc;
    use zeroize::Zeroizing;

    /// Thin handle around [`EpochDrainShared`] for `test-doubles` integration suites.
    #[derive(Clone)]
    pub struct TestEpochDrainShared(Arc<EpochDrainShared>);

    impl TestEpochDrainShared {
        #[allow(
            clippy::too_many_arguments,
            reason = "test-doubles mirror of EpochDrainShared fields"
        )]
        pub fn new(
            rows: Vec<EncryptedGroupMessageViewDto>,
            channel_id: String,
            self_agent_id: String,
            self_device_pubkey: Vec<u8>,
            device_keys: HashMap<(u64, u64), Vec<u8>>,
            now: u64,
            server_now: Option<u64>,
        ) -> Self {
            let channel_id_raw = parse_typed_id(IdKind::Channel, &channel_id).ok();
            Self(Arc::new(EpochDrainShared {
                rows,
                channel_id,
                channel_id_raw,
                dm_id_raw: None,
                unresolved_scheduled_dms: BTreeSet::new(),
                retained_past_generation: BTreeSet::new(),
                device_keys,
                self_agent_id,
                self_device_pubkey,
                pins: PinRule::None,
                now,
                server_now,
            }))
        }

        pub fn decrypt_into(
            &self,
            mls: &MlsAgentClient,
            state: &mut LocalMlsStateV2,
            grp: &mut MlsGroup,
            progress: &mut TestEpochDrainProgress,
        ) {
            self.0.decrypt_into(mls, state, grp, &mut progress.0);
        }
    }

    /// Thin handle around [`EpochDrainProgress`] for `test-doubles` integration suites.
    #[derive(Default)]
    pub struct TestEpochDrainProgress(EpochDrainProgress);

    impl TestEpochDrainProgress {
        pub fn new(row_count: usize) -> Self {
            Self(EpochDrainProgress {
                out: vec![None; row_count],
                ..EpochDrainProgress::default()
            })
        }

        pub fn out(&self) -> &[Option<(Vec<u8>, Option<String>)>] {
            &self.0.out
        }

        pub fn mutated(&self) -> bool {
            self.0.mutated
        }
    }

    /// Thin handle around [`MlsSession`] for `test-doubles` integration suites.
    pub struct TestMlsSession(MlsSession);

    impl TestMlsSession {
        pub async fn open_async(
            mls_state_path: PathBuf,
            keystore_path: PathBuf,
            server_url: &str,
            ks: &LocalKeystoreState,
            passphrase: &[u8],
        ) -> Result<Self, CliError> {
            let params = MlsOpenParams {
                mls_state_path: Some(mls_state_path),
                keystore_path,
                server_url: server_url.to_string(),
                ks: ks.clone(),
                passphrase: Zeroizing::new(passphrase.to_vec()),
                cmd_globals_input: None,
            };
            run_blocking("open mls state", move || {
                MlsSession::open_from_params(&params, None.into())
            })
            .await
            .map(Self)
        }

        pub fn state(&self) -> &LocalMlsStateV2 {
            &self.0.state
        }

        pub fn state_mut(&mut self) -> &mut LocalMlsStateV2 {
            &mut self.0.state
        }

        pub fn self_agent_id(&self) -> &str {
            &self.0.self_agent_id
        }

        pub fn self_device_pubkey(&self) -> &[u8] {
            &self.0.self_device_pubkey
        }

        pub fn device_keys_snapshot(&self) -> HashMap<(u64, u64), Vec<u8>> {
            self.0.device_keys_snapshot()
        }

        pub async fn save_core_only_async(&mut self, passphrase: &[u8]) -> Result<(), CliError> {
            self.0.save_core_only_async(passphrase).await
        }

        pub async fn save_async(&mut self, passphrase: &[u8]) -> Result<(), CliError> {
            self.0.save_async(passphrase).await
        }

        pub async fn load_channel_group_async(
            &mut self,
            channel_id: &str,
        ) -> Result<Option<MlsGroup>, CliError> {
            self.0.load_channel_group_async(channel_id).await
        }

        pub async fn decrypt_epoch_batch_async(
            &mut self,
            group: MlsGroup,
            shared: &TestEpochDrainShared,
            progress: &mut TestEpochDrainProgress,
        ) -> Result<MlsGroup, CliError> {
            self.0
                .decrypt_epoch_batch_async(group, Arc::clone(&shared.0), &mut progress.0)
                .await
        }

        pub async fn run_locked_mls_op<P, T, F>(
            &mut self,
            group: MlsGroup,
            payload: P,
            op_name: &'static str,
            f: F,
        ) -> Result<(Result<T, CliError>, MlsGroup, P), CliError>
        where
            P: Send + 'static,
            T: Send + 'static,
            F: FnOnce(
                    &mut MlsAgentClient,
                    &mut LocalMlsStateV2,
                    &mut MlsGroup,
                    &mut P,
                    &MlsStateLock,
                ) -> Result<T, CliError>
                + Send
                + 'static,
        {
            self.0.run_locked_mls_op(group, payload, op_name, f).await
        }
    }
}
