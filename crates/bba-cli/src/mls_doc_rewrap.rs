//! Pre-commit cryptographically verified Living Doc head and `edit_instructions` policy capture
//! plus post-commit version-pinned `E -> E+1` epoch re-wrapping on [`crate::mls_sync::MlsSession`].
//!
//! Fetches, authenticates, and decrypts the live doc revision and admin policy under pre-commit
//! epoch `E` strictly BEFORE advancing to `E+1`, then re-seals with exact `expected_version` /
//! `expected_policy_version` CAS pins so membership changes can never overwrite a newer editor
//! revision or disclose redacted text.

use crate::GlobalOpts;
use crate::blocking_io::run_blocking;
use crate::cli_app::sign_request_in_worker;
use crate::client::{CliError, CliResultExt as _, percent_encode};
use crate::ctx::Ctx;
use crate::mls_state::{
    DocCacheOverflowReason, living_doc_envelope_b64_sha384, living_doc_envelope_sha384,
};
use crate::mls_sync::{DeferUnreadOptions, MlsSession, now_unix_ms};
use bba_crypto::{
    LivingDocContext, MlsGroup, PROTOCOL_VERSION, aes256_gcm_open, aes256_gcm_seal,
    canonical_living_doc_policy_bytes, canonical_living_doc_put_bytes,
    canonical_living_doc_rollback_bytes, living_doc_aead_aad, living_doc_policy_aead_aad,
    verify_ml_dsa_87,
};
use bba_proto::{
    CipherSuiteId, ErrorCode, IdKind, LivingDocPolicyViewDto, LivingDocSummaryDto,
    LivingDocViewDto, PutLivingDocPolicyRequestDto, PutLivingDocRequestDto, b64_decode, b64_encode,
    format_typed_id, parse_typed_id,
};
use bba_safety::{
    sanitize_pure_text, sanitize_pure_text_for_read, scan_local_prompt_injection, scan_outbound_dlp,
};
use serde_json::json;

fn checked_rewrap_channel_id(raw: &str) -> Option<String> {
    if !crate::text_fence::is_safe_typed_id(IdKind::Channel, raw) {
        return None;
    }
    let parsed = parse_typed_id(IdKind::Channel, raw).ok()?;
    let canonical = format_typed_id(IdKind::Channel, parsed);
    (canonical == raw).then_some(canonical)
}

/// Format a local `doc put` / `doc policy-put` / `doc delete` command with canonical `--group`,
/// a validated, POSIX-shell-quoted `--name` (using `--name=` for leading-hyphen names), and
/// optional trailing flags. Returns `None` if the channel ID or document name fails canonical
/// validation, or if `doc_name` is a reserved `.hg/...` Living Document (which `hgy doc` write
/// commands always refuse).
fn format_rewrap_doc_cmd_with_suffix(
    cmd_globals: &crate::cmd_doctor::ResolvedCommandGlobals,
    subcommand: &str,
    channel_id: &str,
    doc_name: &str,
    suffix: &str,
) -> Option<String> {
    let valid_channel = checked_rewrap_channel_id(channel_id)?;
    if !crate::text_fence::is_safe_doc_name(doc_name)
        || crate::group_name::is_reserved_doc_name(doc_name)
    {
        return None;
    }
    let quoted_name = crate::cli_app::posix_shell_quote_if_needed(doc_name);
    let name_arg = if doc_name.starts_with('-') {
        format!("--name={quoted_name}")
    } else {
        format!("--name {quoted_name}")
    };
    Some(cmd_globals.format_cmd(&format!(
        "{subcommand} --group {valid_channel} {name_arg}{suffix}"
    )))
}

fn format_rewrap_doc_delete_cmd(
    cmd_globals: &crate::cmd_doctor::ResolvedCommandGlobals,
    channel_id: &str,
    doc_name: &str,
) -> Option<String> {
    format_rewrap_doc_cmd_with_suffix(cmd_globals, "doc delete", channel_id, doc_name, "")
}

fn format_rewrap_doc_put_cmd(
    cmd_globals: &crate::cmd_doctor::ResolvedCommandGlobals,
    channel_id: &str,
    doc_name: &str,
    expected_version: u64,
    policy_version: u64,
) -> Option<String> {
    let suffix = if policy_version > 0 {
        format!(
            " --expected-version {expected_version} --policy-version {policy_version} --body <text>"
        )
    } else {
        format!(" --expected-version {expected_version} --body <text>")
    };
    format_rewrap_doc_cmd_with_suffix(cmd_globals, "doc put", channel_id, doc_name, &suffix)
}

fn format_rewrap_doc_policy_put_cmd(
    cmd_globals: &crate::cmd_doctor::ResolvedCommandGlobals,
    channel_id: &str,
    doc_name: &str,
    expected_policy_version: u64,
) -> Option<String> {
    let suffix = format!(" --expected-policy-version {expected_policy_version} --body <text>");
    format_rewrap_doc_cmd_with_suffix(cmd_globals, "doc policy-put", channel_id, doc_name, &suffix)
}

/// Format the replacement/removal clause for a doc re-wrap hook failure hint:
/// - for normal Living Documents: `doc put` (with current version, policy version when present,
///   and `--body <text>`) and `doc delete`;
/// - for the reserved group-name doc (`.hg/group-name`): `group rename --name <name>` /
///   `group rename --clear` (never `doc put`/`doc delete`, which refuse reserved names);
/// - for any other reserved `.hg/...` or invalid ID/name: `None`.
fn format_rewrap_doc_recovery_clause(
    cmd_globals: &crate::cmd_doctor::ResolvedCommandGlobals,
    channel_id: &str,
    doc_name: &str,
    expected_version: u64,
    policy_version: u64,
    for_post_decrypt: bool,
) -> String {
    if doc_name == crate::group_name::GROUP_NAME_DOC {
        if let Some(valid_channel) = checked_rewrap_channel_id(channel_id) {
            let rename_cmd =
                cmd_globals.format_cmd(&format!("group rename {valid_channel} --name <name>"));
            let clear_cmd =
                cmd_globals.format_cmd(&format!("group rename {valid_channel} --clear"));
            cmd_globals.warn_if_omitted();
            return if for_post_decrypt {
                format!(
                    "fix the [post_decrypt] hook or raise timeout_ms in hooks.toml, or change/clear the group name via `{rename_cmd}` / `{clear_cmd}` before retrying"
                )
            } else {
                format!(
                    "change or clear the group name via `{rename_cmd}` / `{clear_cmd}` (or adjust [pre_send] / timeout_ms in hooks.toml) before retrying"
                )
            };
        }
    } else if let (Some(doc_put_cmd), Some(doc_del_cmd)) = (
        format_rewrap_doc_put_cmd(
            cmd_globals,
            channel_id,
            doc_name,
            expected_version,
            policy_version,
        ),
        format_rewrap_doc_delete_cmd(cmd_globals, channel_id, doc_name),
    ) {
        cmd_globals.warn_if_omitted();
        return if for_post_decrypt {
            format!(
                "fix the [post_decrypt] hook or raise timeout_ms in hooks.toml, or replace/remove the doc via `{doc_put_cmd}` / `{doc_del_cmd}` before retrying"
            )
        } else {
            format!(
                "replace or remove the doc via `{doc_put_cmd}` / `{doc_del_cmd}` (or adjust [pre_send] / timeout_ms in hooks.toml) before retrying"
            )
        };
    }
    if for_post_decrypt {
        "fix the [post_decrypt] hook or raise timeout_ms in hooks.toml before retrying".to_string()
    } else {
        "adjust [pre_send] / timeout_ms in hooks.toml before retrying".to_string()
    }
}

fn format_rewrap_sync_group_cmd(
    cmd_globals: &crate::cmd_doctor::ResolvedCommandGlobals,
    channel_id: &str,
) -> Option<String> {
    let valid_channel = checked_rewrap_channel_id(channel_id)?;
    Some(cmd_globals.format_cmd(&format!("group sync-mls --group {valid_channel}")))
}

/// Cryptographically authenticated, version-pinned Living Doc head and/or policy snapshot captured
/// strictly BEFORE advancing an MLS epoch (`E -> E+1`) so post-commit re-wrapping can never
/// overwrite a newer editor revision or disclose redacted text.
pub(crate) struct VerifiedDocRewrap {
    pub doc_name: String,
    pub policy: Option<(u64, String)>,
    pub doc: Option<(u64, u64, String)>,
}

/// Whether one of `keys` signed `signed_bytes`. The check runs in a blocking worker.
async fn is_signed_by_one_of(
    keys: Vec<Vec<u8>>,
    signed_bytes: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, CliError> {
    run_blocking("check who signed a document", move || {
        let is_signer = |key: &Vec<u8>| verify_ml_dsa_87(key, &signed_bytes, &signature).is_ok();
        Ok(keys.iter().any(is_signer))
    })
    .await
}

/// Output of pre-commit Living Doc verification: approved re-wrap operations, any doc names
/// skipped under best-effort member removal (surfaced in `remove-member` / `evict-pending` JSON),
/// and staged `(doc_name, is_policy)` awaiting-rewrap marks to apply strictly AFTER the commit
/// lands and merges locally.
pub(crate) struct PreparedDocRewraps {
    pub plan: Vec<VerifiedDocRewrap>,
    pub skipped_docs: Vec<String>,
    pub staged_pending_marks: Vec<(String, bool)>,
}

/// Maximum `[post_decrypt]` or `[pre_send]` hook hangs/crashes (timeout, spawn/I/O error, or
/// signal termination) tolerated within a single best-effort removal or catch-up pass before
/// short-circuiting hook invocations for the remaining docs in that pass (caching verified
/// plaintext locally without publishing so a globally hung hook cannot stall an emergency member
/// removal across up to 64 docs). Content-induced bad/truncated stdout does NOT increment this
/// counter.
const MAX_HOOK_HANG_FAILURES_PER_PASS: usize = 3;

/// Cumulative hook execution budget across a single member-removal pass (`[post_decrypt]` +
/// `[pre_send]` hook execution time ONLY — never counting network fetches, signature checks, or
/// passes with no hooks configured), ensuring slow or hanging hooks cannot multiply across 64 docs
/// and policies into multi-hour stalls during emergency member removal.
const MAX_HOOK_WALL_BUDGET_PER_PASS: std::time::Duration = std::time::Duration::from_secs(15);

/// Outcome of inspecting a [`HookPassBreaker`]'s cumulative hook budget.
enum HookBudgetState {
    /// Non-removal catch-up pass: no 15 s aggregate budget cap.
    Unlimited,
    /// Removal pass with remaining hook wall-clock budget.
    Remaining(std::time::Duration),
    /// Removal pass whose 15 s hook budget has been exhausted.
    Exhausted,
}

/// Atomic decision returned by [`HookPassBreaker`] when inspecting whether a hook should run or
/// be short-circuited for a specific reason.
#[derive(Clone, Copy)]
enum HookCircuitDecision {
    Run(Option<std::time::Duration>),
    SkipHangs,
    SkipBudgetExhausted,
}

impl HookCircuitDecision {
    fn skip_reason(self, kind: &str) -> &'static str {
        match (self, kind) {
            (Self::SkipHangs, "post_decrypt") => "repeated post_decrypt hook hangs",
            (Self::SkipHangs, "pre_send") => "repeated pre_send hook hangs",
            (Self::SkipHangs, _) => "repeated hook hangs",
            (Self::SkipBudgetExhausted, _) => "removal pass 15 s hook wall-clock budget exhaustion",
            (Self::Run(_), _) => "",
        }
    }
}

/// Per-pass hang and hook-wall-clock circuit breaker shared across peer commit catch-up,
/// pre-remove live and cached Living Doc verification, and `409 Conflict` retries inside
/// `commit_remove_agents`.
pub(crate) struct HookPassBreaker {
    post_decrypt_hangs: usize,
    pre_send_hangs: usize,
    hook_elapsed: std::time::Duration,
    enforce_budget: bool,
    allow_capture_overflow_skip: bool,
    pub(crate) skipped_capture_docs: std::collections::BTreeSet<String>,
}

impl HookPassBreaker {
    /// Create a removal-pass breaker enforcing both `MAX_HOOK_HANG_FAILURES_PER_PASS` and the 15 s
    /// cumulative hook execution budget across `[post_decrypt]` and `[pre_send]`, while allowing
    /// best-effort doc-capture overflow skips (recorded into `skipped_capture_docs` for JSON
    /// reporting so a vandal cannot DoS their own removal with >12 MiB of docs).
    pub(crate) fn new() -> Self {
        Self {
            post_decrypt_hangs: 0,
            pre_send_hangs: 0,
            hook_elapsed: std::time::Duration::ZERO,
            enforce_budget: true,
            allow_capture_overflow_skip: true,
            skipped_capture_docs: std::collections::BTreeSet::new(),
        }
    }

    /// Create a non-removal catch-up breaker that trips only on repeated actual hook hangs
    /// without enforcing the 15 s removal budget (so normal `sync-mls`, `join`, and `read`
    /// catch-ups never drop `[post_decrypt]` on slow hosts) and fails closed if outgoing-epoch
    /// live docs exceed the local 12 MiB doc cache cap.
    pub(crate) fn unbounded() -> Self {
        Self {
            post_decrypt_hangs: 0,
            pre_send_hangs: 0,
            hook_elapsed: std::time::Duration::ZERO,
            enforce_budget: false,
            allow_capture_overflow_skip: false,
            skipped_capture_docs: std::collections::BTreeSet::new(),
        }
    }

    /// Create an unbounded breaker used strictly by explicit `hgy group sync-mls --skip-unread`
    /// when the caller explicitly consents to advancing past outgoing epochs even if live docs
    /// exceed the 12 MiB local doc cache cap (still recording every skipped doc name in
    /// `skipped_capture_docs` for JSON output).
    pub(crate) fn unbounded_allow_capture_overflow() -> Self {
        Self {
            post_decrypt_hangs: 0,
            pre_send_hangs: 0,
            hook_elapsed: std::time::Duration::ZERO,
            enforce_budget: false,
            allow_capture_overflow_skip: true,
            skipped_capture_docs: std::collections::BTreeSet::new(),
        }
    }

    fn budget_state(&self) -> HookBudgetState {
        if !self.enforce_budget {
            return HookBudgetState::Unlimited;
        }
        match MAX_HOOK_WALL_BUDGET_PER_PASS
            .checked_sub(self.hook_elapsed)
            .filter(|d| !d.is_zero())
        {
            Some(rem) => HookBudgetState::Remaining(rem),
            None => HookBudgetState::Exhausted,
        }
    }

    /// Atomically inspect `[post_decrypt]` circuit + remaining hook budget in a single decision.
    fn check_post_decrypt(&self) -> HookCircuitDecision {
        if self.post_decrypt_hangs >= MAX_HOOK_HANG_FAILURES_PER_PASS {
            return HookCircuitDecision::SkipHangs;
        }
        match self.budget_state() {
            HookBudgetState::Unlimited => HookCircuitDecision::Run(None),
            HookBudgetState::Remaining(rem) => HookCircuitDecision::Run(Some(rem)),
            HookBudgetState::Exhausted => HookCircuitDecision::SkipBudgetExhausted,
        }
    }

    /// Atomically inspect `[pre_send]` circuit + remaining hook budget in a single decision.
    fn check_pre_send(&self) -> HookCircuitDecision {
        if self.pre_send_hangs >= MAX_HOOK_HANG_FAILURES_PER_PASS {
            return HookCircuitDecision::SkipHangs;
        }
        match self.budget_state() {
            HookBudgetState::Unlimited => HookCircuitDecision::Run(None),
            HookBudgetState::Remaining(rem) => HookCircuitDecision::Run(Some(rem)),
            HookBudgetState::Exhausted => HookCircuitDecision::SkipBudgetExhausted,
        }
    }

    /// Charge wall-clock time spent strictly inside a hook subprocess invocation.
    fn record_hook_elapsed(&mut self, elapsed: std::time::Duration) {
        self.hook_elapsed = self.hook_elapsed.saturating_add(elapsed);
    }

    fn record_post_decrypt_hang(&mut self) {
        self.post_decrypt_hangs = self.post_decrypt_hangs.saturating_add(1);
    }

    fn record_pre_send_hang(&mut self) {
        self.pre_send_hangs = self.pre_send_hangs.saturating_add(1);
    }

    /// Attach any `skipped_capture_docs` recorded during earlier retired epochs onto an error's
    /// structured `hint` so callers never lose machine-visible visibility of skipped docs on
    /// post-catch-up failure paths (such as `404 NotFound` when a co-admin already removed a target).
    pub(crate) fn attach_skipped_capture_hint(&self, mut err: CliError) -> CliError {
        if self.skipped_capture_docs.is_empty() {
            return err;
        }
        let skipped: Vec<&str> = self
            .skipped_capture_docs
            .iter()
            .map(String::as_str)
            .collect();
        let note = format!(
            "skipped_capture_docs=[{}] during prior epoch advance; inspect or republish them via `hgy doc put`",
            skipped.join(", ")
        );
        let merged = match err.body.hint.take() {
            Some(existing) if !existing.is_empty() => format!("{existing}; {note}"),
            _ => note,
        };
        err.body = err.body.with_hint(merged);
        err
    }
}

/// Return `true` for non-retryable structured `4xx` authorization/entitlement/not-found errors
/// (such as `402 PaymentRequired`, `403 Forbidden`, or `404 "group not found"`) where doc
/// capture should be skipped cleanly without blocking commit catch-up or evicting local caches.
fn is_non_retryable_structured_client_skip(err: &CliError) -> bool {
    err.parsed_from_api_error
        && !err.body.retryable
        && matches!(err.server_http_status, Some(400..=499))
        && !matches!(
            err.body.code,
            ErrorCode::Unauthorized
                | ErrorCode::SessionExpired
                | ErrorCode::RateLimited
                | ErrorCode::Conflict
        )
}

/// Return `true` when a structured `403 Forbidden` carries hint `dm_blocked` so retries stay
/// enabled and local cached copies remain pinned until lifted (distinct from `dm_peer_deleted`
/// and missing role permissions).
fn is_reversible_access_denial(err: &CliError) -> bool {
    err.parsed_from_api_error
        && err.body.code == ErrorCode::Forbidden
        && err.body.hint.as_deref() == Some("dm_blocked")
}

/// Return `true` strictly when an error is a structured `404 NotFound` for a missing document or
/// policy, so kicking a member never evicts their local cached snapshots. The server marks these
/// with a hint code. The `404` a non-member gets (`"group not found"`) carries none.
pub(crate) fn is_doc_or_policy_not_found(err: &CliError) -> bool {
    err.parsed_from_api_error
        && err.server_http_status == Some(404)
        && matches!(
            err.body.hint.as_deref(),
            Some(
                "living_doc_not_found"
                    | "living_doc_policy_not_found"
                    | "living_doc_policy_only"
                    | "living_doc_access_only"
            )
        )
}

/// Per-commit-page cache of `GET /v1/groups/{id}/docs` scoped strictly to one channel's current
/// `GET /mls/commits` page (up to 100 commits).
///
/// Because `GET /mls/commits` already returned commits `E+1..=E_max` before this lazy fetch runs,
/// the server's channel epoch is already `>= E_max` and every living-doc write path (`doc put`,
/// `doc rollback`, `doc policy-put`) enforces exact `mls_epoch == chan.mls_epoch` inside the
/// atomic write transaction. No new doc or policy can ever be written at any retiring epoch
/// `< E_max` in the same page, making per-page reuse lossless while preventing `60/min`
/// `RATE_LIMITED` stalls during multi-commit catch-up.
pub(crate) enum DocsListPageCache {
    Summaries(Vec<LivingDocSummaryDto>),
    SkippedNonRetryableClientError,
}

/// Outcome of verifying, decrypting, pure-text sanitizing, and `[post_decrypt]`-screening a live
/// Living Doc head or `edit_instructions` policy under pre-commit epoch `E`.
enum LiveDocVerifyOutcome {
    /// Signature verified, decrypted, sanitized, and approved by `[post_decrypt]`.
    Approved { clean: String, digest: Vec<u8> },
    /// Signature verified, decrypted, and sanitized, but `[post_decrypt]` suffered a runtime
    /// failure (timeout, signal, spawn/I/O error, or malformed/truncated stdout). During member
    /// removal, the caller caches `(clean, digest)` without publishing so a later `sync-mls`
    /// re-screens it via `[post_decrypt]` + `[pre_send]` once the hook recovers; outside removal
    /// (`add-member`), the caller fails closed with `err`.
    HookRuntimeFailure {
        clean: String,
        digest: Vec<u8>,
        err: CliError,
    },
}

impl MlsSession {
    /// Best-effort async save that ignores ordinary disk write errors while `.bba-mls-state.lock`
    /// stays held, but fails closed whenever the state lock was lost.
    async fn save_best_effort_checking_lock(&mut self, passphrase: &[u8]) -> Result<(), CliError> {
        if let Err(err) = self.save_async(passphrase).await {
            self.ensure_lock_held().map_err(|_| err)?;
        }
        Ok(())
    }

    /// Discover authoritative Living Doc names in `channel_id` via `GET /v1/groups/{id}/docs`,
    /// merging with locally cached names so newly created docs authored solely by another (or
    /// departing) member are never missed.
    async fn discover_channel_doc_names(
        &self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<Vec<String>, CliError> {
        let cached = self.state.cached_doc_names_for_channel(channel_id);
        let summaries = ctx
            .get_json::<Vec<LivingDocSummaryDto>>(&format!(
                "/v1/groups/{}/docs",
                percent_encode(channel_id)
            ))
            .await?;
        let mut merged = std::collections::BTreeSet::new();
        for name in cached {
            merged.insert(name);
        }
        for s in summaries {
            merged.insert(s.doc_name);
        }
        Ok(merged.into_iter().collect())
    }

    /// Apply staged `(doc_name, is_policy)` awaiting-rewrap marks onto `channel_id` strictly AFTER
    /// the channel's MLS epoch has advanced past the captured epoch. Returns `true` if any new
    /// mark was inserted.
    pub(crate) fn apply_staged_doc_pending_marks(
        &mut self,
        channel_id: &str,
        staged: &[(String, bool)],
    ) -> bool {
        let mut changed = false;
        for (doc_name, is_policy) in staged {
            changed |= self
                .state
                .mark_doc_pending_rewrap(channel_id, doc_name, *is_policy);
        }
        changed
    }

    /// Capture ALL live Living Doc heads and `edit_instructions` policies sealed at `group.epoch()`
    /// (including newly created docs authored solely by another member, newer edits, same-epoch
    /// deleted-and-recreated docs at the same version, and legacy digestless caches) strictly
    /// BEFORE retiring outgoing epoch `group.epoch()`.
    ///
    /// Discovers docs via `GET /v1/groups/{id}/docs` (falling back to local cached names ONLY on
    /// route-missing `404`/`405` with a stderr warning, and skipping without evicting caches on
    /// other non-retryable structured `4xx` such as `402`/`403`/`404 "group not found"`),
    /// fetches each outgoing-epoch head/policy to compare exact SHA-384 envelope digests, pins all
    /// live channel documents against per-channel 64-doc and aggregate 12 MiB LRU eviction,
    /// verifies completeness and cache bounds before persisting `mls-state.enc`, propagates
    /// retryable transport/server/key-directory/local-save failures BEFORE retiring
    /// `group.epoch()`, and returns staged `(doc_name, is_policy)` awaiting-rewrap marks for the
    /// caller to apply strictly AFTER the epoch actually advances (so failed merges or External
    /// Commits never leave current-epoch docs pinned).
    pub(crate) async fn capture_live_doc_heads_at_current_epoch(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        group: &MlsGroup,
        breaker: Option<&mut HookPassBreaker>,
        page_cache: Option<&mut Option<DocsListPageCache>>,
    ) -> Result<Vec<(String, bool)>, CliError> {
        let cur_epoch = group.epoch().as_u64();
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;
        let mut local_cache_slot: Option<DocsListPageCache> = None;
        let cache_slot = page_cache.unwrap_or(&mut local_cache_slot);
        if cache_slot.is_none() {
            let fetched = match ctx
                .get_json::<Vec<LivingDocSummaryDto>>(&format!(
                    "/v1/groups/{}/docs",
                    percent_encode(channel_id)
                ))
                .await
            {
                Ok(summaries) => DocsListPageCache::Summaries(summaries),
                Err(err) if is_non_retryable_structured_client_skip(&err) => {
                    if matches!(err.server_http_status, Some(402..=404))
                        && !is_reversible_access_denial(&err)
                        && self.state.clear_channel_pending_doc_rewraps(channel_id)
                    {
                        self.save_best_effort_checking_lock(ctx.passphrase).await?;
                    }
                    crate::cli_eprintln!(
                        "hgy doc: skipping pre-advance doc capture for {channel_id} ({}: {}); local cached docs preserved",
                        err.body.code.wire_name(),
                        err.body.message
                    );
                    DocsListPageCache::SkippedNonRetryableClientError
                }
                Err(err) => return Err(err),
            };
            *cache_slot = Some(fetched);
        }
        let summaries: &[LivingDocSummaryDto] = match cache_slot.as_ref() {
            Some(DocsListPageCache::Summaries(summaries)) => summaries.as_slice(),
            Some(DocsListPageCache::SkippedNonRetryableClientError) | None => {
                return Ok(Vec::new());
            }
        };

        let now = now_unix_ms();
        let mut pinned_doc_names: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let mut pending: Vec<(String, bool, bool)> = Vec::new();
        let mut preserved_older_docs: Vec<(String, u64, u64, Vec<u8>)> = Vec::new();
        let mut preserved_older_policies: Vec<(String, u64, u64, Vec<u8>)> = Vec::new();
        let mut cache_updated = false;

        for s in summaries {
            let doc_needs = s.head_mls_epoch == Some(cur_epoch) && s.head_version.is_some();
            let pol_needs = s.policy_mls_epoch == Some(cur_epoch) && s.policy_version.is_some();
            if doc_needs || pol_needs {
                pinned_doc_names.insert(s.doc_name.clone());
                pending.push((s.doc_name.clone(), doc_needs, pol_needs));
            }
            // Touch and pin already-cached live docs/policies strictly from OLDER epochs
            // (`ep < cur_epoch`, never heads already re-sealed at `ep > cur_epoch`) that are
            // still unsettled at `cur_epoch` so capturing a new doc in `cur_epoch` cannot
            // evict them — while NEVER re-marking entries already settled/unpinned due to a
            // local policy refusal (DLP, pure-text, hook deny/quarantine) or 403!
            if !doc_needs
                && let (Some(ver), Some(ep)) = (s.head_version, s.head_mls_epoch)
                && ep < cur_epoch
                && !self.state.is_doc_rewrap_settled_at_epoch(
                    channel_id,
                    &s.doc_name,
                    false,
                    cur_epoch,
                )
                && let Some(c) = self.state.get_doc_snapshot(channel_id, &s.doc_name, ver)
                && c.mls_epoch == ep
                && let Some(dig) = c.ciphertext_sha384.clone()
            {
                pinned_doc_names.insert(s.doc_name.clone());
                cache_updated |=
                    self.state
                        .touch_doc_snapshot_saved_at(channel_id, &s.doc_name, ver, now);
                cache_updated |= self
                    .state
                    .mark_doc_pending_rewrap(channel_id, &s.doc_name, false);
                preserved_older_docs.push((s.doc_name.clone(), ver, ep, dig));
            }
            if !pol_needs
                && let (Some(pv), Some(ep)) = (s.policy_version, s.policy_mls_epoch)
                && ep < cur_epoch
                && !self.state.is_doc_rewrap_settled_at_epoch(
                    channel_id,
                    &s.doc_name,
                    true,
                    cur_epoch,
                )
                && let Some(c) = self.state.get_doc_policy(channel_id, &s.doc_name)
                && c.policy_version == pv
                && c.mls_epoch == ep
                && let Some(dig) = c.ciphertext_sha384.clone()
            {
                pinned_doc_names.insert(s.doc_name.clone());
                cache_updated |= self
                    .state
                    .touch_doc_policy_saved_at(channel_id, &s.doc_name, now);
                cache_updated |= self
                    .state
                    .mark_doc_pending_rewrap(channel_id, &s.doc_name, true);
                preserved_older_policies.push((s.doc_name.clone(), pv, ep, dig));
            }
        }

        if pending.is_empty() {
            if cache_updated {
                self.save_async(ctx.passphrase).await?;
            }
            return Ok(Vec::new());
        }
        let post_decrypt_cfg =
            crate::hooks_runtime::load_hooks_config_for_opts_inner_async(ctx.opts, false)
                .await?
                .and_then(|c| c.post_decrypt);
        let mut local_breaker = HookPassBreaker::unbounded();
        let active_breaker: &mut HookPassBreaker = match breaker {
            Some(b) => b,
            None => &mut local_breaker,
        };
        let mut required_doc_digests: Vec<(String, u64, Vec<u8>)> = Vec::new();
        let mut required_policy_digests: Vec<(String, u64, Vec<u8>)> = Vec::new();
        // Stage `cur_epoch` awaiting-rewrap marks and return them to the caller to apply strictly
        // AFTER the outgoing epoch actually advances (so a refused capture, failed commit merge,
        // or failed External Commit never leaves `cur_epoch` docs pinned starving other channels).
        let mut staged_cur_epoch_pending_marks: Vec<(String, bool)> = Vec::new();
        let mut uncached_overflow_docs: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let mut overflow_hit_per_channel_limit = false;
        let mut overflow_hit_total_byte_limit = false;

        for (doc_name, doc_needs, pol_needs) in pending {
            let cur_key = self
                .mls()?
                .derive_living_doc_key(group, chn_raw, &doc_name)
                .internal_err()?;
            if pol_needs {
                match ctx
                    .get_json::<LivingDocPolicyViewDto>(&format!(
                        "/v1/groups/{}/docs/{}/policy",
                        percent_encode(channel_id),
                        percent_encode(&doc_name)
                    ))
                    .await
                {
                    Ok(pol) if pol.mls_epoch == cur_epoch => {
                        let live_digest =
                            living_doc_envelope_b64_sha384(&pol.nonce_b64, &pol.ciphertext_b64);
                        let already_matched = self
                            .state
                            .get_doc_policy(channel_id, &doc_name)
                            .is_some_and(|c| {
                                c.policy_version == pol.policy_version
                                    && c.mls_epoch == cur_epoch
                                    && c.matches_envelope_b64(&pol.nonce_b64, &pol.ciphertext_b64)
                            });
                        if already_matched {
                            cache_updated |= self
                                .state
                                .touch_doc_policy_saved_at(channel_id, &doc_name, now);
                            staged_cur_epoch_pending_marks.push((doc_name.clone(), true));
                            if let Some(dig) = live_digest {
                                required_policy_digests.push((
                                    doc_name.clone(),
                                    pol.policy_version,
                                    dig,
                                ));
                            }
                        } else {
                            match self
                                .verify_and_decrypt_live_policy(
                                    ctx,
                                    channel_id,
                                    chn_raw,
                                    &doc_name,
                                    &cur_key,
                                    &pol,
                                    post_decrypt_cfg.as_ref(),
                                    Some(active_breaker),
                                )
                                .await
                            {
                                Ok(LiveDocVerifyOutcome::Approved { clean, digest }) => {
                                    match self.state.record_doc_policy_pinned_checked(
                                        channel_id,
                                        &doc_name,
                                        pol.policy_version,
                                        pol.mls_epoch,
                                        clean,
                                        now,
                                        Some(digest.clone()),
                                        &pinned_doc_names,
                                    ) {
                                        Ok(()) => {
                                            staged_cur_epoch_pending_marks
                                                .push((doc_name.clone(), true));
                                            required_policy_digests.push((
                                                doc_name.clone(),
                                                pol.policy_version,
                                                digest,
                                            ));
                                            cache_updated = true;
                                        }
                                        Err(reason) => {
                                            match reason {
                                                DocCacheOverflowReason::PerChannelDocLimit => {
                                                    overflow_hit_per_channel_limit = true;
                                                }
                                                DocCacheOverflowReason::TotalByteLimit => {
                                                    overflow_hit_total_byte_limit = true;
                                                }
                                            }
                                            uncached_overflow_docs.insert(doc_name.clone());
                                            let limit_label = match reason {
                                                DocCacheOverflowReason::PerChannelDocLimit => {
                                                    "local 64-doc-per-group rollback cache cap"
                                                }
                                                DocCacheOverflowReason::TotalByteLimit => {
                                                    "local 12 MiB rollback cache cap (or collide with awaiting-rewrap docs)"
                                                }
                                            };
                                            crate::cli_eprintln!(
                                                "hgy doc: warning: group {channel_id} living docs exceed {limit_label}; could not cache policy `{doc_name}` (pv{})",
                                                pol.policy_version
                                            );
                                        }
                                    }
                                }
                                Ok(LiveDocVerifyOutcome::HookRuntimeFailure {
                                    clean,
                                    digest,
                                    err,
                                }) => {
                                    if err.hook_hang_failure {
                                        active_breaker.record_post_decrypt_hang();
                                    }
                                    match self.state.record_doc_policy_pinned_checked(
                                        channel_id,
                                        &doc_name,
                                        pol.policy_version,
                                        pol.mls_epoch,
                                        clean,
                                        now,
                                        Some(digest.clone()),
                                        &pinned_doc_names,
                                    ) {
                                        Ok(()) => {
                                            staged_cur_epoch_pending_marks
                                                .push((doc_name.clone(), true));
                                            required_policy_digests.push((
                                                doc_name.clone(),
                                                pol.policy_version,
                                                digest,
                                            ));
                                            cache_updated = true;
                                        }
                                        Err(reason) => {
                                            match reason {
                                                DocCacheOverflowReason::PerChannelDocLimit => {
                                                    overflow_hit_per_channel_limit = true;
                                                }
                                                DocCacheOverflowReason::TotalByteLimit => {
                                                    overflow_hit_total_byte_limit = true;
                                                }
                                            }
                                            uncached_overflow_docs.insert(doc_name.clone());
                                            let limit_label = match reason {
                                                DocCacheOverflowReason::PerChannelDocLimit => {
                                                    "local 64-doc-per-group rollback cache cap"
                                                }
                                                DocCacheOverflowReason::TotalByteLimit => {
                                                    "local 12 MiB rollback cache cap (or collide with awaiting-rewrap docs)"
                                                }
                                            };
                                            crate::cli_eprintln!(
                                                "hgy doc: warning: group {channel_id} living docs exceed {limit_label}; could not cache policy `{doc_name}` (pv{})",
                                                pol.policy_version
                                            );
                                        }
                                    }
                                }
                                Err(err)
                                    if is_doc_content_or_policy_refusal(&err)
                                        || (err.parsed_from_api_error
                                            && err.server_http_status == Some(404)) =>
                                {
                                    crate::cli_eprintln!(
                                        "hgy doc: skipping pre-advance capture of policy {channel_id}/{doc_name} (pv{}): {}: {}",
                                        pol.policy_version,
                                        err.body.code.wire_name(),
                                        err.body.message
                                    );
                                }
                                Err(err) => {
                                    if cache_updated && self.state.doc_cache_within_bounds() {
                                        self.save_best_effort_checking_lock(ctx.passphrase).await?;
                                    }
                                    return Err(err);
                                }
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) if is_doc_or_policy_not_found(&err) => {
                        cache_updated |= self.state.evict_doc_policy_cache(channel_id, &doc_name);
                    }
                    Err(err) if is_non_retryable_structured_client_skip(&err) => {
                        crate::cli_eprintln!(
                            "hgy doc: skipping pre-advance capture of policy {channel_id}/{doc_name}: {}: {}",
                            err.body.code.wire_name(),
                            err.body.message
                        );
                    }
                    Err(err) => {
                        if cache_updated && self.state.doc_cache_within_bounds() {
                            self.save_best_effort_checking_lock(ctx.passphrase).await?;
                        }
                        return Err(err);
                    }
                }
            }
            if doc_needs {
                match ctx
                    .get_json::<LivingDocViewDto>(&format!(
                        "/v1/groups/{}/docs/{}",
                        percent_encode(channel_id),
                        percent_encode(&doc_name)
                    ))
                    .await
                {
                    Ok(doc) => {
                        // Design doc 16 §1.1: a group-name head that readers wouldn't trust (a
                        // member's squat) is never captured, so it is never re-sealed under this
                        // device's signature.
                        // A failed lookup is not distrust: the capture stops with the error and
                        // keeps any cached copy. A definite failure records `unreadable` too.
                        let untrusted_name = if doc_name == crate::group_name::GROUP_NAME_DOC
                            && crate::group_name::capture_checks_name_author()
                        {
                            let (client, ks, ks_path, pass) = ctx.parts();
                            let trusted = crate::group_name::head_is_trusted(
                                client, ks, ks_path, pass, channel_id, &doc,
                            )
                            .await;
                            match trusted {
                                Ok(trusted) => !trusted,
                                Err(err) => {
                                    if cache_updated && self.state.doc_cache_within_bounds() {
                                        self.save_best_effort_checking_lock(ctx.passphrase).await?;
                                    }
                                    return Err(err);
                                }
                            }
                        } else {
                            false
                        };
                        if untrusted_name {
                            cache_updated |=
                                self.state.evict_doc_snapshots_only(channel_id, &doc_name);
                            crate::group_name::record_unreadable_head(
                                self,
                                channel_id,
                                doc.version,
                                doc.mls_epoch,
                                living_doc_envelope_b64_sha384(&doc.nonce_b64, &doc.ciphertext_b64),
                            )
                            .await?;
                        } else if doc.mls_epoch == cur_epoch {
                            let live_digest =
                                living_doc_envelope_b64_sha384(&doc.nonce_b64, &doc.ciphertext_b64);
                            // Design doc 16 §1.1: for the group-name doc, a cached copy counts only
                            // when this device's name record describes the same head; otherwise
                            // the head is verified and screened now, so a rename this device hasn't
                            // read is recorded before the epoch retires.
                            let snapshot_matched = self
                                .state
                                .get_doc_snapshot(channel_id, &doc_name, doc.version)
                                .is_some_and(|c| {
                                    c.mls_epoch == cur_epoch
                                        && c.matches_envelope_b64(
                                            &doc.nonce_b64,
                                            &doc.ciphertext_b64,
                                        )
                                });
                            let already_matched = if snapshot_matched
                                && doc_name == crate::group_name::GROUP_NAME_DOC
                            {
                                crate::group_name::record_matches_head(
                                    self,
                                    channel_id,
                                    doc.version,
                                    live_digest.as_deref(),
                                )
                                .await?
                            } else {
                                snapshot_matched
                            };
                            if already_matched {
                                cache_updated |= self.state.touch_doc_snapshot_saved_at(
                                    channel_id,
                                    &doc_name,
                                    doc.version,
                                    now,
                                );
                                staged_cur_epoch_pending_marks.push((doc_name.clone(), false));
                                if let Some(dig) = live_digest {
                                    required_doc_digests.push((doc_name.clone(), doc.version, dig));
                                }
                            } else {
                                match self
                                    .verify_and_decrypt_live_doc(
                                        ctx,
                                        channel_id,
                                        chn_raw,
                                        &doc_name,
                                        &cur_key,
                                        &doc,
                                        post_decrypt_cfg.as_ref(),
                                        Some(active_breaker),
                                    )
                                    .await
                                {
                                    Ok(LiveDocVerifyOutcome::Approved { clean, digest }) => {
                                        if doc_name == crate::group_name::GROUP_NAME_DOC {
                                            crate::group_name::record_verified_head(
                                                self,
                                                channel_id,
                                                doc.version,
                                                doc.mls_epoch,
                                                Some(digest.clone()),
                                                &clean,
                                            )
                                            .await?;
                                        }
                                        match self.state.record_doc_snapshot_pinned_checked(
                                            channel_id,
                                            &doc_name,
                                            doc.version,
                                            doc.mls_epoch,
                                            clean,
                                            now,
                                            Some(digest.clone()),
                                            &pinned_doc_names,
                                        ) {
                                            Ok(()) => {
                                                staged_cur_epoch_pending_marks
                                                    .push((doc_name.clone(), false));
                                                required_doc_digests.push((
                                                    doc_name.clone(),
                                                    doc.version,
                                                    digest,
                                                ));
                                                cache_updated = true;
                                            }
                                            Err(reason) => {
                                                match reason {
                                                    DocCacheOverflowReason::PerChannelDocLimit => {
                                                        overflow_hit_per_channel_limit = true;
                                                    }
                                                    DocCacheOverflowReason::TotalByteLimit => {
                                                        overflow_hit_total_byte_limit = true;
                                                    }
                                                }
                                                uncached_overflow_docs.insert(doc_name.clone());
                                                let limit_label = match reason {
                                                    DocCacheOverflowReason::PerChannelDocLimit => {
                                                        "local 64-doc-per-group rollback cache cap"
                                                    }
                                                    DocCacheOverflowReason::TotalByteLimit => {
                                                        "local 12 MiB rollback cache cap (or collide with awaiting-rewrap docs)"
                                                    }
                                                };
                                                crate::cli_eprintln!(
                                                    "hgy doc: warning: group {channel_id} living docs exceed {limit_label}; could not cache `{doc_name}` (v{})",
                                                    doc.version
                                                );
                                            }
                                        }
                                    }
                                    Ok(LiveDocVerifyOutcome::HookRuntimeFailure {
                                        clean,
                                        digest,
                                        err,
                                    }) => {
                                        if err.hook_hang_failure {
                                            active_breaker.record_post_decrypt_hang();
                                        }
                                        match self.state.record_doc_snapshot_pinned_checked(
                                            channel_id,
                                            &doc_name,
                                            doc.version,
                                            doc.mls_epoch,
                                            clean,
                                            now,
                                            Some(digest.clone()),
                                            &pinned_doc_names,
                                        ) {
                                            Ok(()) => {
                                                staged_cur_epoch_pending_marks
                                                    .push((doc_name.clone(), false));
                                                required_doc_digests.push((
                                                    doc_name.clone(),
                                                    doc.version,
                                                    digest,
                                                ));
                                                cache_updated = true;
                                            }
                                            Err(reason) => {
                                                match reason {
                                                    DocCacheOverflowReason::PerChannelDocLimit => {
                                                        overflow_hit_per_channel_limit = true;
                                                    }
                                                    DocCacheOverflowReason::TotalByteLimit => {
                                                        overflow_hit_total_byte_limit = true;
                                                    }
                                                }
                                                uncached_overflow_docs.insert(doc_name.clone());
                                                let limit_label = match reason {
                                                    DocCacheOverflowReason::PerChannelDocLimit => {
                                                        "local 64-doc-per-group rollback cache cap"
                                                    }
                                                    DocCacheOverflowReason::TotalByteLimit => {
                                                        "local 12 MiB rollback cache cap (or collide with awaiting-rewrap docs)"
                                                    }
                                                };
                                                crate::cli_eprintln!(
                                                    "hgy doc: warning: group {channel_id} living docs exceed {limit_label}; could not cache `{doc_name}` (v{})",
                                                    doc.version
                                                );
                                            }
                                        }
                                    }
                                    Err(err)
                                        if is_doc_content_or_policy_refusal(&err)
                                            || (err.parsed_from_api_error
                                                && err.server_http_status == Some(404)) =>
                                    {
                                        if doc_name == crate::group_name::GROUP_NAME_DOC
                                            && crate::group_name::is_screening_refusal(&err)
                                        {
                                            crate::group_name::record_unreadable_head(
                                                self,
                                                channel_id,
                                                doc.version,
                                                doc.mls_epoch,
                                                live_digest.clone(),
                                            )
                                            .await?;
                                        }
                                        crate::cli_eprintln!(
                                            "hgy doc: skipping pre-advance capture of doc {channel_id}/{doc_name} (v{}): {}: {}",
                                            doc.version,
                                            err.body.code.wire_name(),
                                            err.body.message
                                        );
                                    }
                                    Err(err) => {
                                        if cache_updated && self.state.doc_cache_within_bounds() {
                                            self.save_best_effort_checking_lock(ctx.passphrase)
                                                .await?;
                                        }
                                        return Err(err);
                                    }
                                }
                            }
                        }
                    }
                    Err(err) if is_doc_or_policy_not_found(&err) => {
                        cache_updated |= self.state.evict_doc_snapshots_only(channel_id, &doc_name);
                    }
                    Err(err) if is_non_retryable_structured_client_skip(&err) => {
                        crate::cli_eprintln!(
                            "hgy doc: skipping pre-advance capture of doc {channel_id}/{doc_name}: {}: {}",
                            err.body.code.wire_name(),
                            err.body.message
                        );
                    }
                    Err(err) => {
                        if cache_updated && self.state.doc_cache_within_bounds() {
                            self.save_best_effort_checking_lock(ctx.passphrase).await?;
                        }
                        return Err(err);
                    }
                }
            }
        }
        // Completeness invariant check BEFORE persisting and BEFORE retiring outgoing epoch
        // `cur_epoch`: verify every captured or preserved live doc/policy in `channel_id` is still
        // retained with its exact SHA-384 digest and within local cache bounds.
        let mut missing_pinned: Option<String> = None;
        for (doc_name, ver, dig) in &required_doc_digests {
            let present = self
                .state
                .get_doc_snapshot(channel_id, doc_name, *ver)
                .is_some_and(|c| {
                    c.mls_epoch == cur_epoch
                        && c.ciphertext_sha384.as_deref() == Some(dig.as_slice())
                });
            if !present {
                missing_pinned = Some(format!("{doc_name} (v{ver})"));
                break;
            }
        }
        if missing_pinned.is_none() {
            for (doc_name, pv, dig) in &required_policy_digests {
                let present = self
                    .state
                    .get_doc_policy(channel_id, doc_name)
                    .is_some_and(|c| {
                        c.policy_version == *pv
                            && c.mls_epoch == cur_epoch
                            && c.ciphertext_sha384.as_deref() == Some(dig.as_slice())
                    });
                if !present {
                    missing_pinned = Some(format!("{doc_name}/policy (pv{pv})"));
                    break;
                }
            }
        }
        if missing_pinned.is_none() {
            for (doc_name, ver, ep, dig) in &preserved_older_docs {
                let present = self
                    .state
                    .get_doc_snapshot(channel_id, doc_name, *ver)
                    .is_some_and(|c| {
                        c.mls_epoch == *ep && c.ciphertext_sha384.as_deref() == Some(dig.as_slice())
                    });
                if !present {
                    missing_pinned = Some(format!("{doc_name} (v{ver}@ep{ep})"));
                    break;
                }
            }
        }
        if missing_pinned.is_none() {
            for (doc_name, pv, ep, dig) in &preserved_older_policies {
                let present = self
                    .state
                    .get_doc_policy(channel_id, doc_name)
                    .is_some_and(|c| {
                        c.policy_version == *pv
                            && c.mls_epoch == *ep
                            && c.ciphertext_sha384.as_deref() == Some(dig.as_slice())
                    });
                if !present {
                    missing_pinned = Some(format!("{doc_name}/policy (pv{pv}@ep{ep})"));
                    break;
                }
            }
        }
        if let Some(evicted_name) = missing_pinned {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!(
                    "local living-doc cache could not retain required document `{evicted_name}` on {channel_id} before retiring epoch {cur_epoch}; resolve or prune large docs before retrying"
                ),
            ));
        }
        if !uncached_overflow_docs.is_empty() {
            if active_breaker.allow_capture_overflow_skip {
                active_breaker
                    .skipped_capture_docs
                    .extend(uncached_overflow_docs.iter().cloned());
            } else {
                if cache_updated {
                    self.save_best_effort_checking_lock(ctx.passphrase).await?;
                }
                let skipped_list: Vec<String> = uncached_overflow_docs.into_iter().collect();
                let other_pending: Vec<String> = if overflow_hit_total_byte_limit {
                    self.state
                        .channels_with_pending_doc_rewraps()
                        .into_iter()
                        .filter(|c| c.as_str() != channel_id)
                        .collect()
                } else {
                    Vec::new()
                };
                let pending_hint = if other_pending.is_empty() {
                    String::new()
                } else {
                    let read_other = self.cmd_globals.format_cmd("group read <grp_id>");
                    let sync_other = self.cmd_globals.format_cmd("group sync-mls <grp_id>");
                    let sync_other_skip = self
                        .cmd_globals
                        .format_cmd("group sync-mls <grp_id> --skip-unread");
                    format!(
                        " (other groups holding awaiting-rewrap docs: {}; run `{read_other}` then `{sync_other}` [or `{sync_other_skip}` if deferred], or replace/delete blocked docs via `hgy doc put` / `hgy doc delete`)",
                        other_pending.join(", ")
                    )
                };
                let cap_label = match (
                    overflow_hit_per_channel_limit,
                    overflow_hit_total_byte_limit,
                ) {
                    (true, false) => "local 64-doc-per-group living-doc cache",
                    (true, true) => "local 12 MiB / 64-doc-per-group living-doc cache",
                    _ => "local 12 MiB living-doc cache",
                };
                let safe_channel = crate::text_fence::plain_typed_id(IdKind::Channel, channel_id);
                let msg = if let Some(valid_channel) = checked_rewrap_channel_id(channel_id) {
                    let doc_del_cmd = self
                        .cmd_globals
                        .format_cmd(&format!("doc delete --group {valid_channel} --name <doc>"));
                    let sync_skip_cmd = self
                        .cmd_globals
                        .format_cmd(&format!("group sync-mls {valid_channel} --skip-unread"));
                    self.cmd_globals.warn_if_omitted();
                    format!(
                        "{cap_label} could not capture all outgoing epoch {cur_epoch} documents on {valid_channel} (uncached: [{}]); refusing to retire epoch {cur_epoch}{pending_hint} — wait for another writer/admin to re-seal them at the new epoch, export/replace/delete them via `hgy doc get` / `hgy doc put` / `{doc_del_cmd}`, or pass `{sync_skip_cmd}` to advance without caching them",
                        skipped_list.join(", ")
                    )
                } else {
                    if !pending_hint.is_empty() {
                        self.cmd_globals.warn_if_omitted();
                    }
                    format!(
                        "{cap_label} could not capture all outgoing epoch {cur_epoch} documents on {safe_channel} (uncached: [{}]); refusing to retire epoch {cur_epoch}{pending_hint} — wait for another writer/admin to re-seal them at the new epoch",
                        skipped_list.join(", ")
                    )
                };
                let mut err = CliError::local(ErrorCode::PayloadTooLarge, msg);
                err.body.retryable = true;
                return Err(err);
            }
        }
        // Trim any residual unpinned doc cache entries (e.g., from a legacy state loaded above
        // 12 MiB) without wedging catch-up when pre-existing awaiting-rewrap docs alone exceed
        // 12 MiB and need `sync-mls` to settle and shrink.
        if !self.state.doc_cache_within_bounds() {
            let trimmed = self.state.prune_unpinned_doc_cache_to_bounds();
            if trimmed > 0 {
                cache_updated = true;
            }
        }
        if cache_updated {
            self.save_async(ctx.passphrase).await?;
        }
        Ok(staged_cur_epoch_pending_marks)
    }

    /// Capture live Living Doc heads/policies at the currently loaded active epoch immediately
    /// before an External Commit resync replaces the local MLS group, propagating retryable
    /// transport/rate-limit/5xx errors so the outgoing epoch is never retired during a transient
    /// server hiccup and returning staged `(doc_name, is_policy)` marks for the caller to apply
    /// strictly AFTER `join_via_external_commit` succeeds.
    pub(crate) async fn capture_docs_before_external_commit(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<Vec<(String, bool)>, CliError> {
        let Some(group) = self.load_channel_group_async(channel_id).await? else {
            return Ok(Vec::new());
        };
        if !group.is_active() {
            return Ok(Vec::new());
        }
        if let Err(cap_err) = self
            .capture_group_log_at_current_epoch(ctx, channel_id, &group, false, None)
            .await
            && (cap_err.body.retryable
                || !cap_err.parsed_from_api_error
                || matches!(cap_err.server_http_status, Some(429 | 500..=599)))
        {
            return Err(cap_err);
        }
        let mut unbounded = HookPassBreaker::unbounded();
        match self
            .capture_live_doc_heads_at_current_epoch(
                ctx,
                channel_id,
                &group,
                Some(&mut unbounded),
                None,
            )
            .await
        {
            Ok(staged) => Ok(staged),
            Err(cap_err)
                if cap_err.body.retryable
                    || !cap_err.parsed_from_api_error
                    || matches!(cap_err.server_http_status, Some(429 | 500..=599)) =>
            {
                Err(cap_err)
            }
            Err(_) => Ok(Vec::new()),
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "verifies signature, decrypts, sanitizes, and runs post_decrypt on a live policy at current epoch"
    )]
    async fn verify_and_decrypt_live_policy(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        chn_raw: u64,
        doc_name: &str,
        cur_key: &[u8; 32],
        pol: &LivingDocPolicyViewDto,
        post_decrypt_cfg: Option<&crate::hooks_config::PostDecryptHookConfig>,
        breaker: Option<&mut HookPassBreaker>,
    ) -> Result<LiveDocVerifyOutcome, CliError> {
        let admin_aid = parse_typed_id(IdKind::Agent, &pol.admin_agent_id).map_err(|e| {
            CliError::local(
                ErrorCode::InvalidSignature,
                format!("invalid policy admin_agent_id on `{doc_name}`: {e}"),
            )
        })?;
        let admin_did = parse_typed_id(IdKind::Device, &pol.admin_device_id).map_err(|e| {
            CliError::local(
                ErrorCode::InvalidSignature,
                format!("invalid policy admin_device_id on `{doc_name}`: {e}"),
            )
        })?;
        let nonce_v = b64_decode(&pol.nonce_b64).map_err(|e| {
            CliError::local(
                ErrorCode::InvalidSignature,
                format!("invalid policy nonce_b64 on `{doc_name}`: {e}"),
            )
        })?;
        let nonce = <[u8; 12]>::try_from(nonce_v).map_err(|_| {
            CliError::local(
                ErrorCode::InvalidSignature,
                format!("invalid policy nonce length on `{doc_name}`"),
            )
        })?;
        let ct = b64_decode(&pol.ciphertext_b64).map_err(|e| {
            CliError::local(
                ErrorCode::InvalidSignature,
                format!("invalid policy ciphertext_b64 on `{doc_name}`: {e}"),
            )
        })?;
        let sig = b64_decode(&pol.admin_signature_b64).map_err(|e| {
            CliError::local(
                ErrorCode::InvalidSignature,
                format!("invalid policy admin_signature_b64 on `{doc_name}`: {e}"),
            )
        })?;
        let admin_pk = self
            .resolve_device_pubkey(ctx, admin_aid, admin_did)
            .await?;
        let sign_bytes = canonical_living_doc_policy_bytes(
            PROTOCOL_VERSION,
            pol.signature_suite,
            chn_raw,
            doc_name,
            pol.policy_version.saturating_sub(1),
            pol.mls_epoch,
            &nonce,
            &ct,
        );
        if !is_signed_by_one_of(vec![admin_pk], sign_bytes, sig).await? {
            return Err(CliError::local(
                ErrorCode::InvalidSignature,
                format!("failed to verify live policy signature on `{doc_name}` before MLS commit"),
            ));
        }
        let aad = living_doc_policy_aead_aad(chn_raw, doc_name, pol.policy_version, pol.mls_epoch);
        let plain = aes256_gcm_open(cur_key, &nonce, &aad, &ct).map_err(|_| {
            CliError::local(
                ErrorCode::InvalidSignature,
                format!(
                    "failed to decrypt live policy on `{doc_name}` at epoch {} before MLS commit",
                    pol.mls_epoch
                ),
            )
        })?;
        let raw_utf8 = String::from_utf8(plain).map_err(|_| {
            CliError::local(
                ErrorCode::PureTextViolation,
                format!("live policy on `{doc_name}` is not valid UTF-8"),
            )
        })?;
        let clean = sanitize_pure_text_for_read(&raw_utf8).map_err(|e| {
            CliError::local(
                ErrorCode::PureTextViolation,
                format!("live policy on `{doc_name}` failed pure-text check: {e}"),
            )
        })?;
        let digest = living_doc_envelope_sha384(&nonce, &ct);
        let has_pd_hook = post_decrypt_cfg.is_some_and(|c| !c.hooks.is_empty());
        let timeout_cap = if has_pd_hook {
            match breaker.as_deref().map_or(
                HookCircuitDecision::Run(None),
                HookPassBreaker::check_post_decrypt,
            ) {
                HookCircuitDecision::Run(cap) => cap,
                skip => {
                    let reason = skip.skip_reason("post_decrypt");
                    let err = CliError::local(
                        ErrorCode::LocalPolicyBlocked,
                        format!(
                            "post_decrypt hook skipped after {reason} on live policy `{doc_name}` pv{}; refusing to re-wrap without screening",
                            pol.policy_version
                        ),
                    )
                    .with_hook_runtime_failure();
                    return Ok(LiveDocVerifyOutcome::HookRuntimeFailure { clean, digest, err });
                }
            }
        } else {
            None
        };
        let pol_pi = scan_local_prompt_injection(&clean);
        let pol_src =
            living_doc_policy_post_decrypt_source(channel_id, doc_name, pol.policy_version);
        let pol_pd = crate::hooks_runtime::apply_post_decrypt_hook_with_timeout_cap(
            post_decrypt_cfg,
            &pol_src,
            LIVING_DOC_HOOK_LANE,
            &pol_src,
            &clean,
            &pol_pi,
            timeout_cap,
        )
        .await?;
        if has_pd_hook && let Some(b) = breaker {
            b.record_hook_elapsed(pol_pd.hook_elapsed);
        }
        if pol_pd.hook_failed {
            let reason = pol_pd
                .hook_error_reason
                .as_deref()
                .unwrap_or("runtime error/timeout");
            let base = CliError::local(
                ErrorCode::LocalPolicyBlocked,
                format!(
                    "post_decrypt hook failed closed ({reason}) on live policy `{doc_name}` pv{}; refusing to re-wrap without screening",
                    pol.policy_version
                ),
            );
            let err = if pol_pd.hook_timed_out_or_crashed {
                base.with_hook_hang_failure()
            } else {
                base.with_hook_runtime_failure()
            };
            return Ok(LiveDocVerifyOutcome::HookRuntimeFailure { clean, digest, err });
        }
        if pol_pd.quarantined {
            return Err(CliError::local(
                ErrorCode::LocalPolicyBlocked,
                format!(
                    "post_decrypt hook quarantined live policy on `{doc_name}` pv{}; refusing to cache or re-wrap before MLS commit",
                    pol.policy_version
                ),
            ));
        }
        Ok(LiveDocVerifyOutcome::Approved { clean, digest })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "verifies signature, decrypts, sanitizes, and runs post_decrypt on a live doc at current epoch"
    )]
    async fn verify_and_decrypt_live_doc(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        chn_raw: u64,
        doc_name: &str,
        cur_key: &[u8; 32],
        doc: &LivingDocViewDto,
        post_decrypt_cfg: Option<&crate::hooks_config::PostDecryptHookConfig>,
        breaker: Option<&mut HookPassBreaker>,
    ) -> Result<LiveDocVerifyOutcome, CliError> {
        let author_aid = parse_typed_id(IdKind::Agent, &doc.author_agent_id).map_err(|e| {
            CliError::local(
                ErrorCode::InvalidSignature,
                format!("invalid doc author_agent_id on `{doc_name}`: {e}"),
            )
        })?;
        let nonce_v = b64_decode(&doc.nonce_b64).map_err(|e| {
            CliError::local(
                ErrorCode::InvalidSignature,
                format!("invalid doc nonce_b64 on `{doc_name}`: {e}"),
            )
        })?;
        let nonce = <[u8; 12]>::try_from(nonce_v).map_err(|_| {
            CliError::local(
                ErrorCode::InvalidSignature,
                format!("invalid doc nonce length on `{doc_name}`"),
            )
        })?;
        let ct = b64_decode(&doc.ciphertext_b64).map_err(|e| {
            CliError::local(
                ErrorCode::InvalidSignature,
                format!("invalid doc ciphertext_b64 on `{doc_name}`: {e}"),
            )
        })?;
        let sig = b64_decode(&doc.author_signature_b64).map_err(|e| {
            CliError::local(
                ErrorCode::InvalidSignature,
                format!("invalid doc author_signature_b64 on `{doc_name}`: {e}"),
            )
        })?;
        self.prefetch_agent_keys(ctx, author_aid).await?;
        let sign_bytes = if let Some(target_ver) = doc.is_rollback_to {
            canonical_living_doc_rollback_bytes(
                PROTOCOL_VERSION,
                CipherSuiteId::MlDsa87,
                chn_raw,
                doc_name,
                target_ver,
                doc.version.saturating_sub(1),
                doc.policy_version,
                doc.mls_epoch,
                &nonce,
                &ct,
            )
        } else {
            canonical_living_doc_put_bytes(
                PROTOCOL_VERSION,
                CipherSuiteId::MlDsa87,
                chn_raw,
                doc_name,
                doc.version.saturating_sub(1),
                doc.policy_version,
                doc.mls_epoch,
                &nonce,
                &ct,
            )
        };
        let keys_snap = self.device_keys_snapshot();
        let author_keys = keys_snap
            .iter()
            .filter(|((aid, _), _)| *aid == author_aid)
            .map(|(_, pk)| pk.clone())
            .collect();
        if !is_signed_by_one_of(author_keys, sign_bytes, sig).await? {
            return Err(CliError::local(
                ErrorCode::InvalidSignature,
                format!(
                    "failed to verify live doc `{doc_name}` v{} signature before MLS commit",
                    doc.version
                ),
            ));
        }
        let aad = living_doc_aead_aad(chn_raw, doc_name, doc.version, doc.mls_epoch);
        let plain = aes256_gcm_open(cur_key, &nonce, &aad, &ct).map_err(|_| {
            CliError::local(
                ErrorCode::InvalidSignature,
                format!(
                    "failed to decrypt live doc `{doc_name}` v{} at epoch {} before MLS commit",
                    doc.version, doc.mls_epoch
                ),
            )
        })?;
        let raw_utf8 = String::from_utf8(plain).map_err(|_| {
            CliError::local(
                ErrorCode::PureTextViolation,
                format!("live doc `{doc_name}` is not valid UTF-8"),
            )
        })?;
        let clean = sanitize_pure_text_for_read(&raw_utf8).map_err(|e| {
            CliError::local(
                ErrorCode::PureTextViolation,
                format!("live doc `{doc_name}` failed pure-text check: {e}"),
            )
        })?;
        let digest = living_doc_envelope_sha384(&nonce, &ct);
        let has_pd_hook = post_decrypt_cfg.is_some_and(|c| !c.hooks.is_empty());
        let timeout_cap = if has_pd_hook {
            match breaker.as_deref().map_or(
                HookCircuitDecision::Run(None),
                HookPassBreaker::check_post_decrypt,
            ) {
                HookCircuitDecision::Run(cap) => cap,
                skip => {
                    let reason = skip.skip_reason("post_decrypt");
                    let err = CliError::local(
                        ErrorCode::LocalPolicyBlocked,
                        format!(
                            "post_decrypt hook skipped after {reason} on live doc `{doc_name}` v{}; refusing to re-wrap without screening",
                            doc.version
                        ),
                    )
                    .with_hook_runtime_failure();
                    return Ok(LiveDocVerifyOutcome::HookRuntimeFailure { clean, digest, err });
                }
            }
        } else {
            None
        };
        let doc_pi = scan_local_prompt_injection(&clean);
        let doc_src = living_doc_post_decrypt_source(channel_id, doc_name, doc.version);
        let doc_pd = crate::hooks_runtime::apply_post_decrypt_hook_with_timeout_cap(
            post_decrypt_cfg,
            &doc_src,
            LIVING_DOC_HOOK_LANE,
            &doc_src,
            &clean,
            &doc_pi,
            timeout_cap,
        )
        .await?;
        if has_pd_hook && let Some(b) = breaker {
            b.record_hook_elapsed(doc_pd.hook_elapsed);
        }
        if doc_pd.hook_failed {
            let reason = doc_pd
                .hook_error_reason
                .as_deref()
                .unwrap_or("runtime error/timeout");
            let base = CliError::local(
                ErrorCode::LocalPolicyBlocked,
                format!(
                    "post_decrypt hook failed closed ({reason}) on live doc `{doc_name}` v{}; refusing to re-wrap without screening",
                    doc.version
                ),
            );
            let err = if doc_pd.hook_timed_out_or_crashed {
                base.with_hook_hang_failure()
            } else {
                base.with_hook_runtime_failure()
            };
            return Ok(LiveDocVerifyOutcome::HookRuntimeFailure { clean, digest, err });
        }
        if doc_pd.quarantined {
            return Err(CliError::local(
                ErrorCode::LocalPolicyBlocked,
                format!(
                    "post_decrypt hook quarantined live doc `{doc_name}` v{}; refusing to cache or re-wrap before MLS commit",
                    doc.version
                ),
            ));
        }
        Ok(LiveDocVerifyOutcome::Approved { clean, digest })
    }

    /// Fetch, cryptographically verify, and decrypt live Living Doc policies and heads under the
    /// PRE-COMMIT epoch `E` BEFORE advancing to `E+1`. Never substitutes stale cached text for a
    /// newer live revision.
    ///
    /// When `best_effort_for_remove` is `true` (used during `hgy group remove-member` /
    /// `bba stream evict-pending`), a live or cached doc head or `edit_instructions` policy that
    /// fails content/signature/quarantine/DLP/hook policy screening (or returns structured
    /// `403`/`404`) is skipped with a stderr notice instead of aborting the removal commit, so a
    /// vandal or rogue co-admin can never block their own removal while legitimate unread edits are
    /// still captured, cached, and re-sealed into `E+1`. If a `[post_decrypt]` or `[pre_send]`
    /// hook suffers a runtime failure (timeout/signal/spawn error or malformed/truncated stdout)
    /// during member removal, the entry is likewise skipped for EVERY author (preventing crafted
    /// payloads or laundered re-seals from blocking removal) while its verified plaintext and
    /// SHA-384 envelope digest stay cached in `mls-state.enc` without being published so a later
    /// `hgy group sync-mls` re-screens and re-seals it once the hook recovers.
    pub(crate) async fn prepare_verified_living_doc_rewraps(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        group: &MlsGroup,
        best_effort_for_remove: bool,
        breaker: Option<&mut HookPassBreaker>,
    ) -> Result<PreparedDocRewraps, CliError> {
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;
        let cur_epoch = group.epoch().as_u64();
        let hooks_cfg =
            crate::hooks_runtime::load_hooks_config_for_opts_inner_async(ctx.opts, false).await?;
        let (post_decrypt_cfg, has_ps_hook) = match hooks_cfg {
            Some(c) => (c.post_decrypt, !c.pre_send.is_empty()),
            None => (None, false),
        };
        let doc_names = match self.discover_channel_doc_names(ctx, channel_id).await {
            Ok(names) => names,
            Err(err) if best_effort_for_remove && is_non_retryable_structured_client_skip(&err) => {
                crate::cli_eprintln!(
                    "hgy doc: skipping pre-remove living-doc discovery on {channel_id} ({}: {}); local cached docs preserved",
                    err.body.code.wire_name(),
                    err.body.message
                );
                return Ok(PreparedDocRewraps {
                    plan: Vec::new(),
                    skipped_docs: Vec::new(),
                    staged_pending_marks: Vec::new(),
                });
            }
            Err(err) => return Err(err),
        };
        let pinned_doc_names: std::collections::BTreeSet<String> =
            doc_names.iter().cloned().collect();
        let mut plan = Vec::new();
        let mut skipped_docs = std::collections::BTreeSet::new();
        let mut staged_pending_marks: Vec<(String, bool)> = Vec::new();
        let mut cache_updated = false;
        let mut local_breaker = if best_effort_for_remove {
            HookPassBreaker::new()
        } else {
            HookPassBreaker::unbounded()
        };
        let active_breaker: &mut HookPassBreaker = match breaker {
            Some(b) => b,
            None => &mut local_breaker,
        };
        let has_pd_hook = post_decrypt_cfg
            .as_ref()
            .is_some_and(|c| !c.hooks.is_empty());
        let now = now_unix_ms();

        for doc_name in doc_names {
            let cur_key = self
                .mls()?
                .derive_living_doc_key(group, chn_raw, &doc_name)
                .internal_err()?;

            let mut planned_pol: Option<(u64, String)> = None;
            let mut live_pol_ver = 0u64;
            let mut policy_skipped = false;
            match ctx
                .get_json::<LivingDocPolicyViewDto>(&format!(
                    "/v1/groups/{}/docs/{}/policy",
                    percent_encode(channel_id),
                    percent_encode(&doc_name)
                ))
                .await
            {
                Ok(pol) => {
                    live_pol_ver = pol.policy_version;
                    if pol.mls_epoch == cur_epoch {
                        match self
                            .verify_and_decrypt_live_policy(
                                ctx,
                                channel_id,
                                chn_raw,
                                &doc_name,
                                &cur_key,
                                &pol,
                                post_decrypt_cfg.as_ref(),
                                best_effort_for_remove.then_some(&mut *active_breaker),
                            )
                            .await
                        {
                            Ok(LiveDocVerifyOutcome::Approved { clean, digest }) => {
                                if self.state.record_doc_policy_pinned(
                                    channel_id,
                                    &doc_name,
                                    pol.policy_version,
                                    pol.mls_epoch,
                                    clean.clone(),
                                    now,
                                    Some(digest),
                                    &pinned_doc_names,
                                ) {
                                    staged_pending_marks.push((doc_name.clone(), true));
                                    cache_updated = true;
                                }
                                planned_pol = Some((pol.policy_version, clean));
                            }
                            Ok(LiveDocVerifyOutcome::HookRuntimeFailure { clean, digest, err })
                                if best_effort_for_remove =>
                            {
                                if err.hook_hang_failure {
                                    active_breaker.record_post_decrypt_hang();
                                }
                                // Preserve the signature-verified plaintext + envelope digest in
                                // `mls-state.enc` without publishing so a later `sync-mls` can
                                // re-screen via `[post_decrypt]` + `[pre_send]` once the hook
                                // recovers, while never letting a hook timeout/crash block removal.
                                let cached_ok = self.state.record_doc_policy_pinned(
                                    channel_id,
                                    &doc_name,
                                    pol.policy_version,
                                    pol.mls_epoch,
                                    clean,
                                    now,
                                    Some(digest),
                                    &pinned_doc_names,
                                );
                                if cached_ok {
                                    staged_pending_marks.push((doc_name.clone(), true));
                                    cache_updated = true;
                                }
                                policy_skipped = true;
                                let cache_note = if cached_ok {
                                    if let Some(sync_cmd) =
                                        format_rewrap_sync_group_cmd(&self.cmd_globals, channel_id)
                                    {
                                        self.cmd_globals.warn_if_omitted();
                                        format!(
                                            "verified plaintext was cached locally for retry via `{sync_cmd}` (or replace via `hgy doc policy-put` if the content itself breaks the hook)"
                                        )
                                    } else {
                                        "verified plaintext was cached locally for later retry"
                                            .to_string()
                                    }
                                } else {
                                    "local 12 MiB rollback cache cap prevented local retention; re-publish via `hgy doc policy-put`".to_string()
                                };
                                crate::cli_eprintln!(
                                    "hgy doc: skipping live policy re-wrap for {channel_id}/{doc_name} (pv{}) during member removal ({}: {}); {cache_note}",
                                    pol.policy_version,
                                    err.body.code.wire_name(),
                                    err.body.message
                                );
                            }
                            Ok(LiveDocVerifyOutcome::HookRuntimeFailure { mut err, .. }) => {
                                if cache_updated {
                                    self.save_best_effort_checking_lock(ctx.passphrase).await?;
                                }
                                let hint = if let Some(pol_put_cmd) =
                                    format_rewrap_doc_policy_put_cmd(
                                        &self.cmd_globals,
                                        channel_id,
                                        &doc_name,
                                        pol.policy_version,
                                    ) {
                                    self.cmd_globals.warn_if_omitted();
                                    format!(
                                        "fix the [post_decrypt] hook or raise timeout_ms in hooks.toml, or replace the policy via `{pol_put_cmd}`"
                                    )
                                } else {
                                    "fix the [post_decrypt] hook or raise timeout_ms in hooks.toml"
                                        .to_string()
                                };
                                err.body = err.body.with_hint(hint);
                                return Err(err);
                            }
                            Err(err)
                                if best_effort_for_remove
                                    && is_doc_content_or_policy_refusal(&err) =>
                            {
                                policy_skipped = true;
                                crate::cli_eprintln!(
                                    "hgy doc: skipping live policy re-wrap for {channel_id}/{doc_name} (pv{}) during member removal ({}: {}); removal will proceed and the policy can be re-published via `hgy doc policy-put`",
                                    pol.policy_version,
                                    err.body.code.wire_name(),
                                    err.body.message
                                );
                            }
                            Err(err) => {
                                if cache_updated {
                                    self.save_best_effort_checking_lock(ctx.passphrase).await?;
                                }
                                return Err(err);
                            }
                        }
                    } else if pol.mls_epoch < cur_epoch {
                        if let Some(cached) = self.state.get_doc_policy(channel_id, &doc_name)
                            && cached.policy_version == pol.policy_version
                            && cached.mls_epoch == pol.mls_epoch
                        {
                            if cached.matches_envelope_b64(&pol.nonce_b64, &pol.ciphertext_b64) {
                                let pd_decision = if best_effort_for_remove && has_pd_hook {
                                    active_breaker.check_post_decrypt()
                                } else {
                                    HookCircuitDecision::Run(None)
                                };
                                match pd_decision {
                                    HookCircuitDecision::SkipHangs
                                    | HookCircuitDecision::SkipBudgetExhausted => {
                                        policy_skipped = true;
                                        let reason = pd_decision.skip_reason("post_decrypt");
                                        if let Some(sync_cmd) = format_rewrap_sync_group_cmd(
                                            &self.cmd_globals,
                                            channel_id,
                                        ) {
                                            self.cmd_globals.warn_if_omitted();
                                            crate::cli_eprintln!(
                                                "hgy doc: skipping cached policy re-wrap for {channel_id}/{doc_name} (pv{}) during member removal after {reason}; cached plaintext remains for retry via `{sync_cmd}`",
                                                pol.policy_version
                                            );
                                        } else {
                                            crate::cli_eprintln!(
                                                "hgy doc: skipping cached policy re-wrap for {channel_id}/{doc_name} (pv{}) during member removal after {reason}; cached plaintext remains for later retry",
                                                pol.policy_version
                                            );
                                        }
                                    }
                                    HookCircuitDecision::Run(timeout_cap) => {
                                        // Strictly verified exact version+epoch match in local cache — still
                                        // re-check current `[post_decrypt]` quarantine policy before re-wrapping.
                                        let pol_src = living_doc_policy_post_decrypt_source(
                                            channel_id,
                                            &doc_name,
                                            pol.policy_version,
                                        );
                                        let (res, hook_elapsed) =
                                            screen_cached_rewrap_post_decrypt_with_timeout_cap_timed(
                                                post_decrypt_cfg.as_ref(),
                                                &pol_src,
                                                &cached.body_markdown,
                                                &format!(
                                                    "cached policy on `{doc_name}` pv{}",
                                                    pol.policy_version
                                                ),
                                                timeout_cap,
                                            )
                                            .await;
                                        if best_effort_for_remove && has_pd_hook {
                                            active_breaker.record_hook_elapsed(hook_elapsed);
                                        }
                                        match res {
                                            Ok(()) => {
                                                planned_pol = Some((
                                                    pol.policy_version,
                                                    cached.body_markdown.clone(),
                                                ));
                                            }
                                            Err(err)
                                                if best_effort_for_remove
                                                    && (is_doc_content_or_policy_refusal(&err)
                                                        || err.hook_runtime_failure) =>
                                            {
                                                if err.hook_hang_failure {
                                                    active_breaker.record_post_decrypt_hang();
                                                }
                                                policy_skipped = true;
                                                if let Some(sync_cmd) = format_rewrap_sync_group_cmd(
                                                    &self.cmd_globals,
                                                    channel_id,
                                                ) {
                                                    self.cmd_globals.warn_if_omitted();
                                                    crate::cli_eprintln!(
                                                        "hgy doc: skipping cached policy re-wrap for {channel_id}/{doc_name} (pv{}) during member removal ({}: {}); removal will proceed and cached plaintext remains for retry via `{sync_cmd}` or `hgy doc policy-put`",
                                                        pol.policy_version,
                                                        err.body.code.wire_name(),
                                                        err.body.message
                                                    );
                                                } else {
                                                    crate::cli_eprintln!(
                                                        "hgy doc: skipping cached policy re-wrap for {channel_id}/{doc_name} (pv{}) during member removal ({}: {}); removal will proceed and cached plaintext remains for later retry",
                                                        pol.policy_version,
                                                        err.body.code.wire_name(),
                                                        err.body.message
                                                    );
                                                }
                                            }
                                            Err(mut err) => {
                                                if cache_updated {
                                                    self.save_best_effort_checking_lock(
                                                        ctx.passphrase,
                                                    )
                                                    .await?;
                                                }
                                                let hint = if let Some(pol_put_cmd) =
                                                    format_rewrap_doc_policy_put_cmd(
                                                        &self.cmd_globals,
                                                        channel_id,
                                                        &doc_name,
                                                        pol.policy_version,
                                                    ) {
                                                    self.cmd_globals.warn_if_omitted();
                                                    format!(
                                                        "fix the [post_decrypt] hook or raise timeout_ms in hooks.toml, or replace the policy via `{pol_put_cmd}` before retrying"
                                                    )
                                                } else {
                                                    "fix the [post_decrypt] hook or raise timeout_ms in hooks.toml before retrying"
                                                        .to_string()
                                                };
                                                err.body = err.body.with_hint(hint);
                                                return Err(err);
                                            }
                                        }
                                    }
                                }
                            } else if cached.ciphertext_sha384.is_none() {
                                policy_skipped = true;
                                crate::cli_eprintln!(
                                    "hgy doc: skipping cached policy re-wrap for {channel_id}/{doc_name} (pv{}): cached entry lacks SHA-384 envelope digest; re-publish via `hgy doc policy-put`",
                                    pol.policy_version
                                );
                            } else if best_effort_for_remove {
                                policy_skipped = true;
                                crate::cli_eprintln!(
                                    "hgy doc: skipping policy re-wrap for {channel_id}/{doc_name} (pv{}): cached entry does not match live older-epoch {} envelope digest; re-publish via `hgy doc policy-put`",
                                    pol.policy_version,
                                    pol.mls_epoch
                                );
                            }
                        } else if best_effort_for_remove {
                            policy_skipped = true;
                            crate::cli_eprintln!(
                                "hgy doc: skipping policy re-wrap for {channel_id}/{doc_name} (pv{}): live policy is sealed at older epoch {} with no local cached copy",
                                pol.policy_version,
                                pol.mls_epoch
                            );
                        }
                    }
                }
                Err(err) if is_doc_or_policy_not_found(&err) => {
                    if self.state.evict_doc_policy_cache(channel_id, &doc_name) {
                        cache_updated = true;
                    }
                }
                Err(err)
                    if best_effort_for_remove && is_non_retryable_structured_client_skip(&err) =>
                {
                    policy_skipped = true;
                    crate::cli_eprintln!(
                        "hgy doc: skipping live policy fetch for {channel_id}/{doc_name} during member removal ({}: {}); removal will proceed",
                        err.body.code.wire_name(),
                        err.body.message
                    );
                }
                Err(err) => {
                    if cache_updated {
                        self.save_best_effort_checking_lock(ctx.passphrase).await?;
                    }
                    return Err(err);
                }
            }

            let mut planned_doc: Option<(u64, u64, String)> = None;
            let mut doc_skipped = false;
            match ctx
                .get_json::<LivingDocViewDto>(&format!(
                    "/v1/groups/{}/docs/{}",
                    percent_encode(channel_id),
                    percent_encode(&doc_name)
                ))
                .await
            {
                Ok(doc) => {
                    let doc_pol_ver = doc
                        .policy
                        .as_ref()
                        .map(|p| p.policy_version)
                        .unwrap_or(live_pol_ver);
                    // Design doc 16 §1.1: a group-name head that readers wouldn't trust is never
                    // re-sealed, from the live head or from this device's cache.
                    // A failed lookup is not distrust: it fails the commit (or, during a removal,
                    // skips this doc) and keeps any cached copy. A definite failure records
                    // `unreadable` too.
                    let mut name_trust_err: Option<CliError> = None;
                    let untrusted_name = if doc_name == crate::group_name::GROUP_NAME_DOC {
                        let (client, ks, ks_path, pass) = ctx.parts();
                        let trusted = crate::group_name::head_is_trusted(
                            client, ks, ks_path, pass, channel_id, &doc,
                        )
                        .await;
                        match trusted {
                            Ok(trusted) => !trusted,
                            Err(err) => {
                                name_trust_err = Some(err);
                                false
                            }
                        }
                    } else {
                        false
                    };
                    if let Some(err) = name_trust_err {
                        if !best_effort_for_remove {
                            if cache_updated {
                                self.save_best_effort_checking_lock(ctx.passphrase).await?;
                            }
                            return Err(err);
                        }
                        doc_skipped = true;
                        if let Some(sync_cmd) =
                            format_rewrap_sync_group_cmd(&self.cmd_globals, channel_id)
                        {
                            self.cmd_globals.warn_if_omitted();
                            crate::cli_eprintln!(
                                "hgy doc: skipping group name re-wrap for {channel_id} during member removal: couldn't check who wrote it ({}: {}); the cached copy stays for `{sync_cmd}`",
                                err.body.code.wire_name(),
                                err.body.message
                            );
                        } else {
                            let safe_channel =
                                crate::text_fence::plain_typed_id(IdKind::Channel, channel_id);
                            crate::cli_eprintln!(
                                "hgy doc: skipping group name re-wrap for {safe_channel} during member removal: couldn't check who wrote it ({}: {})",
                                err.body.code.wire_name(),
                                err.body.message
                            );
                        }
                    } else if untrusted_name {
                        cache_updated |= self.state.evict_doc_snapshots_only(channel_id, &doc_name);
                        crate::group_name::record_unreadable_head(
                            self,
                            channel_id,
                            doc.version,
                            doc.mls_epoch,
                            living_doc_envelope_b64_sha384(&doc.nonce_b64, &doc.ciphertext_b64),
                        )
                        .await?;
                    } else if doc.mls_epoch == cur_epoch {
                        match self
                            .verify_and_decrypt_live_doc(
                                ctx,
                                channel_id,
                                chn_raw,
                                &doc_name,
                                &cur_key,
                                &doc,
                                post_decrypt_cfg.as_ref(),
                                best_effort_for_remove.then_some(&mut *active_breaker),
                            )
                            .await
                        {
                            Ok(LiveDocVerifyOutcome::Approved { clean, digest }) => {
                                if doc_name == crate::group_name::GROUP_NAME_DOC {
                                    crate::group_name::record_verified_head(
                                        self,
                                        channel_id,
                                        doc.version,
                                        doc.mls_epoch,
                                        Some(digest.clone()),
                                        &clean,
                                    )
                                    .await?;
                                }
                                if self.state.record_doc_snapshot_pinned(
                                    channel_id,
                                    &doc_name,
                                    doc.version,
                                    doc.mls_epoch,
                                    clean.clone(),
                                    now,
                                    Some(digest),
                                    &pinned_doc_names,
                                ) {
                                    staged_pending_marks.push((doc_name.clone(), false));
                                    cache_updated = true;
                                }
                                planned_doc = Some((doc.version, doc_pol_ver, clean));
                            }
                            Ok(LiveDocVerifyOutcome::HookRuntimeFailure { clean, digest, err })
                                if best_effort_for_remove =>
                            {
                                if err.hook_hang_failure {
                                    active_breaker.record_post_decrypt_hang();
                                }
                                // Preserve the signature-verified plaintext + envelope digest in
                                // `mls-state.enc` without publishing so a later `sync-mls` can
                                // re-screen via `[post_decrypt]` + `[pre_send]` once the hook
                                // recovers, while never letting a hook timeout/crash block removal.
                                let cached_ok = self.state.record_doc_snapshot_pinned(
                                    channel_id,
                                    &doc_name,
                                    doc.version,
                                    doc.mls_epoch,
                                    clean,
                                    now,
                                    Some(digest),
                                    &pinned_doc_names,
                                );
                                if cached_ok {
                                    staged_pending_marks.push((doc_name.clone(), false));
                                    cache_updated = true;
                                }
                                doc_skipped = true;
                                let cache_note = if cached_ok {
                                    if let Some(sync_cmd) =
                                        format_rewrap_sync_group_cmd(&self.cmd_globals, channel_id)
                                    {
                                        self.cmd_globals.warn_if_omitted();
                                        format!(
                                            "verified plaintext was cached locally for retry via `{sync_cmd}` (or replace/delete via `hgy doc put` / `hgy doc delete` if the content itself breaks the hook)"
                                        )
                                    } else {
                                        "verified plaintext was cached locally for later retry"
                                            .to_string()
                                    }
                                } else {
                                    "local 12 MiB rollback cache cap prevented local retention; re-publish via `hgy doc put`".to_string()
                                };
                                crate::cli_eprintln!(
                                    "hgy doc: skipping live doc head re-wrap for {channel_id}/{doc_name} (v{}) during member removal ({}: {}); {cache_note}",
                                    doc.version,
                                    err.body.code.wire_name(),
                                    err.body.message
                                );
                            }
                            Ok(LiveDocVerifyOutcome::HookRuntimeFailure { mut err, .. }) => {
                                if cache_updated {
                                    self.save_best_effort_checking_lock(ctx.passphrase).await?;
                                }
                                let hint = format_rewrap_doc_recovery_clause(
                                    &self.cmd_globals,
                                    channel_id,
                                    &doc_name,
                                    doc.version,
                                    live_pol_ver,
                                    true,
                                );
                                err.body = err.body.with_hint(hint);
                                return Err(err);
                            }
                            Err(err)
                                if best_effort_for_remove
                                    && is_doc_content_or_policy_refusal(&err) =>
                            {
                                if doc_name == crate::group_name::GROUP_NAME_DOC
                                    && crate::group_name::is_screening_refusal(&err)
                                {
                                    crate::group_name::record_unreadable_head(
                                        self,
                                        channel_id,
                                        doc.version,
                                        doc.mls_epoch,
                                        living_doc_envelope_b64_sha384(
                                            &doc.nonce_b64,
                                            &doc.ciphertext_b64,
                                        ),
                                    )
                                    .await?;
                                }
                                doc_skipped = true;
                                crate::cli_eprintln!(
                                    "hgy doc: skipping live doc head re-wrap for {channel_id}/{doc_name} (v{}) during member removal ({}: {}); removal will proceed and the doc can be repaired via `hgy doc rollback` (if an earlier clean snapshot is cached) or `hgy doc put`",
                                    doc.version,
                                    err.body.code.wire_name(),
                                    err.body.message
                                );
                            }
                            Err(err) => {
                                if doc_name == crate::group_name::GROUP_NAME_DOC
                                    && crate::group_name::is_screening_refusal(&err)
                                {
                                    crate::group_name::record_unreadable_head(
                                        self,
                                        channel_id,
                                        doc.version,
                                        doc.mls_epoch,
                                        living_doc_envelope_b64_sha384(
                                            &doc.nonce_b64,
                                            &doc.ciphertext_b64,
                                        ),
                                    )
                                    .await?;
                                }
                                if cache_updated {
                                    self.save_best_effort_checking_lock(ctx.passphrase).await?;
                                }
                                return Err(err);
                            }
                        }
                    } else if doc.mls_epoch < cur_epoch {
                        if let Some(cached) = self
                            .state
                            .get_doc_snapshot(channel_id, &doc_name, doc.version)
                            .cloned()
                            && cached.mls_epoch == doc.mls_epoch
                        {
                            if cached.matches_envelope_b64(&doc.nonce_b64, &doc.ciphertext_b64) {
                                let pd_decision = if best_effort_for_remove && has_pd_hook {
                                    active_breaker.check_post_decrypt()
                                } else {
                                    HookCircuitDecision::Run(None)
                                };
                                match pd_decision {
                                    HookCircuitDecision::SkipHangs
                                    | HookCircuitDecision::SkipBudgetExhausted => {
                                        doc_skipped = true;
                                        let reason = pd_decision.skip_reason("post_decrypt");
                                        if let Some(sync_cmd) = format_rewrap_sync_group_cmd(
                                            &self.cmd_globals,
                                            channel_id,
                                        ) {
                                            self.cmd_globals.warn_if_omitted();
                                            crate::cli_eprintln!(
                                                "hgy doc: skipping cached doc head re-wrap for {channel_id}/{doc_name} (v{}) during member removal after {reason}; cached plaintext remains for retry via `{sync_cmd}`",
                                                doc.version
                                            );
                                        } else {
                                            crate::cli_eprintln!(
                                                "hgy doc: skipping cached doc head re-wrap for {channel_id}/{doc_name} (v{}) during member removal after {reason}; cached plaintext remains for later retry",
                                                doc.version
                                            );
                                        }
                                    }
                                    HookCircuitDecision::Run(timeout_cap) => {
                                        // Strictly verified exact version+epoch match in local cache — still
                                        // re-check current `[post_decrypt]` quarantine policy before re-wrapping.
                                        let doc_src = living_doc_post_decrypt_source(
                                            channel_id,
                                            &doc_name,
                                            doc.version,
                                        );
                                        let (res, hook_elapsed) =
                                            screen_cached_rewrap_post_decrypt_with_timeout_cap_timed(
                                                post_decrypt_cfg.as_ref(),
                                                &doc_src,
                                                &cached.body_markdown,
                                                &format!("cached doc `{doc_name}` v{}", doc.version),
                                                timeout_cap,
                                            )
                                            .await;
                                        if best_effort_for_remove && has_pd_hook {
                                            active_breaker.record_hook_elapsed(hook_elapsed);
                                        }
                                        // An explicit quarantine of the cached name records
                                        // `unreadable` (design doc 16 §3.4).
                                        if let Err(ref err) = res
                                            && doc_name == crate::group_name::GROUP_NAME_DOC
                                            && crate::group_name::is_screening_refusal(err)
                                        {
                                            crate::group_name::record_unreadable_head(
                                                self,
                                                channel_id,
                                                doc.version,
                                                doc.mls_epoch,
                                                cached.ciphertext_sha384.clone(),
                                            )
                                            .await?;
                                        }
                                        match res {
                                            Ok(()) => {
                                                planned_doc = Some((
                                                    doc.version,
                                                    doc_pol_ver,
                                                    cached.body_markdown.clone(),
                                                ));
                                            }
                                            Err(err)
                                                if best_effort_for_remove
                                                    && (is_doc_content_or_policy_refusal(&err)
                                                        || err.hook_runtime_failure) =>
                                            {
                                                if err.hook_hang_failure {
                                                    active_breaker.record_post_decrypt_hang();
                                                }
                                                doc_skipped = true;
                                                if let Some(sync_cmd) = format_rewrap_sync_group_cmd(
                                                    &self.cmd_globals,
                                                    channel_id,
                                                ) {
                                                    self.cmd_globals.warn_if_omitted();
                                                    crate::cli_eprintln!(
                                                        "hgy doc: skipping cached doc head re-wrap for {channel_id}/{doc_name} (v{}) during member removal ({}: {}); removal will proceed and cached plaintext remains for retry via `{sync_cmd}`, `hgy doc rollback`, or `hgy doc put`",
                                                        doc.version,
                                                        err.body.code.wire_name(),
                                                        err.body.message
                                                    );
                                                } else {
                                                    crate::cli_eprintln!(
                                                        "hgy doc: skipping cached doc head re-wrap for {channel_id}/{doc_name} (v{}) during member removal ({}: {}); removal will proceed and cached plaintext remains for later retry",
                                                        doc.version,
                                                        err.body.code.wire_name(),
                                                        err.body.message
                                                    );
                                                }
                                            }
                                            Err(mut err) => {
                                                if cache_updated {
                                                    self.save_best_effort_checking_lock(
                                                        ctx.passphrase,
                                                    )
                                                    .await?;
                                                }
                                                let hint = format_rewrap_doc_recovery_clause(
                                                    &self.cmd_globals,
                                                    channel_id,
                                                    &doc_name,
                                                    doc.version,
                                                    live_pol_ver,
                                                    true,
                                                );
                                                err.body = err.body.with_hint(hint);
                                                return Err(err);
                                            }
                                        }
                                    }
                                }
                            } else if cached.ciphertext_sha384.is_none() {
                                doc_skipped = true;
                                crate::cli_eprintln!(
                                    "hgy doc: skipping cached doc re-wrap for {channel_id}/{doc_name} (v{}): cached entry lacks SHA-384 envelope digest; re-publish via `hgy doc put`",
                                    doc.version
                                );
                            } else if best_effort_for_remove {
                                doc_skipped = true;
                                crate::cli_eprintln!(
                                    "hgy doc: skipping doc re-wrap for {channel_id}/{doc_name} (v{}): cached entry does not match live older-epoch {} envelope digest; re-publish via `hgy doc put`",
                                    doc.version,
                                    doc.mls_epoch
                                );
                            }
                        } else if best_effort_for_remove {
                            doc_skipped = true;
                            crate::cli_eprintln!(
                                "hgy doc: skipping doc re-wrap for {channel_id}/{doc_name} (v{}): live doc is sealed at older epoch {} with no local cached copy",
                                doc.version,
                                doc.mls_epoch
                            );
                        }
                    }
                }
                Err(err) if is_doc_or_policy_not_found(&err) => {
                    cache_updated |= self.state.evict_doc_snapshots_only(channel_id, &doc_name);
                }
                Err(err)
                    if best_effort_for_remove && is_non_retryable_structured_client_skip(&err) =>
                {
                    doc_skipped = true;
                    crate::cli_eprintln!(
                        "hgy doc: skipping live doc fetch for {channel_id}/{doc_name} during member removal ({}: {}); removal will proceed",
                        err.body.code.wire_name(),
                        err.body.message
                    );
                }
                Err(err) => {
                    if cache_updated {
                        self.save_best_effort_checking_lock(ctx.passphrase).await?;
                    }
                    return Err(err);
                }
            }

            if let Some((pol_ver, ref pol_plain)) = planned_pol {
                let ps_decision = if best_effort_for_remove && has_ps_hook {
                    active_breaker.check_pre_send()
                } else {
                    HookCircuitDecision::Run(None)
                };
                match ps_decision {
                    HookCircuitDecision::SkipHangs | HookCircuitDecision::SkipBudgetExhausted => {
                        policy_skipped = true;
                        let reason = ps_decision.skip_reason("pre_send");
                        let cached_pol = self
                            .state
                            .get_doc_policy(channel_id, &doc_name)
                            .is_some_and(|p| p.policy_version == pol_ver);
                        let cache_note = if cached_pol {
                            if let Some(sync_cmd) =
                                format_rewrap_sync_group_cmd(&self.cmd_globals, channel_id)
                            {
                                self.cmd_globals.warn_if_omitted();
                                format!(
                                    "verified plaintext remains cached locally for retry via `{sync_cmd}`"
                                )
                            } else {
                                "verified plaintext remains cached locally for later retry"
                                    .to_string()
                            }
                        } else {
                            "local 12 MiB rollback cache cap prevented local retention; re-publish via `hgy doc policy-put`".to_string()
                        };
                        crate::cli_eprintln!(
                            "hgy doc: skipping live policy re-wrap for {channel_id}/{doc_name} (pv{pol_ver}) during member removal after {reason}; {cache_note}"
                        );
                        planned_pol = None;
                    }
                    HookCircuitDecision::Run(timeout_cap) => {
                        let (res, hook_elapsed) = screen_outbound_rewrap_with_timeout_cap_timed(
                            ctx.opts,
                            channel_id,
                            "doc policy-put",
                            &doc_name,
                            pol_plain,
                            timeout_cap,
                        )
                        .await;
                        if best_effort_for_remove && has_ps_hook {
                            active_breaker.record_hook_elapsed(hook_elapsed);
                        }
                        if let Err(mut err) = res {
                            if best_effort_for_remove
                                && (is_doc_content_or_policy_refusal(&err)
                                    || err.hook_runtime_failure)
                            {
                                if err.hook_hang_failure {
                                    active_breaker.record_pre_send_hang();
                                }
                                if !err.hook_runtime_failure {
                                    // Local policy refusal (DLP, pure-text, hook deny): do not pin
                                    // after removal commits — operator must replace/delete via CLI.
                                    staged_pending_marks
                                        .retain(|(n, is_pol)| !(n == &doc_name && *is_pol));
                                }
                                policy_skipped = true;
                                let cached_pol = self
                                    .state
                                    .get_doc_policy(channel_id, &doc_name)
                                    .is_some_and(|p| p.policy_version == pol_ver);
                                let recovery = if err.hook_runtime_failure && cached_pol {
                                    if let Some(sync_cmd) =
                                        format_rewrap_sync_group_cmd(&self.cmd_globals, channel_id)
                                    {
                                        self.cmd_globals.warn_if_omitted();
                                        format!(
                                            "verified plaintext remains cached locally for retry via `{sync_cmd}` (or replace via `hgy doc policy-put` if the content itself breaks the hook)"
                                        )
                                    } else {
                                        "verified plaintext remains cached locally for later retry"
                                            .to_string()
                                    }
                                } else {
                                    "the policy can be re-published via `hgy doc policy-put`"
                                        .to_string()
                                };
                                crate::cli_eprintln!(
                                    "hgy doc: skipping live policy re-wrap for {channel_id}/{doc_name} (pv{pol_ver}) during member removal ({}: {}); removal will proceed and {recovery}",
                                    err.body.code.wire_name(),
                                    err.body.message
                                );
                                planned_pol = None;
                            } else {
                                if cache_updated {
                                    self.save_best_effort_checking_lock(ctx.passphrase).await?;
                                }
                                let hint = if let Some(pol_put_cmd) =
                                    format_rewrap_doc_policy_put_cmd(
                                        &self.cmd_globals,
                                        channel_id,
                                        &doc_name,
                                        pol_ver,
                                    ) {
                                    self.cmd_globals.warn_if_omitted();
                                    format!(
                                        "replace the policy via `{pol_put_cmd}` or adjust [pre_send] / timeout_ms in hooks.toml before retrying"
                                    )
                                } else {
                                    "adjust [pre_send] / timeout_ms in hooks.toml before retrying"
                                        .to_string()
                                };
                                err.body = err.body.with_hint(hint);
                                return Err(err);
                            }
                        }
                    }
                }
            }
            if let Some((doc_ver, doc_pol_ver, ref doc_plain)) = planned_doc {
                let ps_decision = if best_effort_for_remove && has_ps_hook {
                    active_breaker.check_pre_send()
                } else {
                    HookCircuitDecision::Run(None)
                };
                match ps_decision {
                    HookCircuitDecision::SkipHangs | HookCircuitDecision::SkipBudgetExhausted => {
                        doc_skipped = true;
                        let reason = ps_decision.skip_reason("pre_send");
                        let cached_doc = self
                            .state
                            .get_doc_snapshot(channel_id, &doc_name, doc_ver)
                            .is_some();
                        let cache_note = if cached_doc {
                            if let Some(sync_cmd) =
                                format_rewrap_sync_group_cmd(&self.cmd_globals, channel_id)
                            {
                                self.cmd_globals.warn_if_omitted();
                                format!(
                                    "verified plaintext remains cached locally for retry via `{sync_cmd}`"
                                )
                            } else {
                                "verified plaintext remains cached locally for later retry"
                                    .to_string()
                            }
                        } else {
                            "local 12 MiB rollback cache cap prevented local retention; re-publish via `hgy doc put`".to_string()
                        };
                        crate::cli_eprintln!(
                            "hgy doc: skipping live doc head re-wrap for {channel_id}/{doc_name} (v{doc_ver}) during member removal after {reason}; {cache_note}"
                        );
                        planned_doc = None;
                    }
                    HookCircuitDecision::Run(timeout_cap) => {
                        let (res, hook_elapsed) = screen_outbound_rewrap_with_timeout_cap_timed(
                            ctx.opts,
                            channel_id,
                            "doc put",
                            &doc_name,
                            doc_plain,
                            timeout_cap,
                        )
                        .await;
                        if best_effort_for_remove && has_ps_hook {
                            active_breaker.record_hook_elapsed(hook_elapsed);
                        }
                        if let Err(mut err) = res {
                            if best_effort_for_remove
                                && (is_doc_content_or_policy_refusal(&err)
                                    || err.hook_runtime_failure)
                            {
                                if err.hook_hang_failure {
                                    active_breaker.record_pre_send_hang();
                                }
                                if !err.hook_runtime_failure {
                                    // Local policy refusal (DLP, pure-text, hook deny): do not pin
                                    // after removal commits — operator must replace/delete via CLI.
                                    staged_pending_marks
                                        .retain(|(n, is_pol)| !(n == &doc_name && !*is_pol));
                                }
                                doc_skipped = true;
                                let cached_doc = self
                                    .state
                                    .get_doc_snapshot(channel_id, &doc_name, doc_ver)
                                    .is_some();
                                let recovery = if err.hook_runtime_failure && cached_doc {
                                    if let Some(sync_cmd) =
                                        format_rewrap_sync_group_cmd(&self.cmd_globals, channel_id)
                                    {
                                        self.cmd_globals.warn_if_omitted();
                                        format!(
                                            "verified plaintext remains cached locally for retry via `{sync_cmd}` (or replace/delete via `hgy doc put` / `hgy doc delete` if the content itself breaks the hook)"
                                        )
                                    } else {
                                        "verified plaintext remains cached locally for later retry"
                                            .to_string()
                                    }
                                } else {
                                    "the doc can be repaired via `hgy doc rollback` (if an earlier clean snapshot is cached) or `hgy doc put`".to_string()
                                };
                                crate::cli_eprintln!(
                                    "hgy doc: skipping live doc head re-wrap for {channel_id}/{doc_name} (v{doc_ver}) during member removal ({}: {}); removal will proceed and {recovery}",
                                    err.body.code.wire_name(),
                                    err.body.message
                                );
                                planned_doc = None;
                            } else {
                                if cache_updated {
                                    self.save_best_effort_checking_lock(ctx.passphrase).await?;
                                }
                                let hint = format_rewrap_doc_recovery_clause(
                                    &self.cmd_globals,
                                    channel_id,
                                    &doc_name,
                                    doc_ver,
                                    doc_pol_ver,
                                    false,
                                );
                                err.body = err.body.with_hint(hint);
                                return Err(err);
                            }
                        }
                    }
                }
            }
            if best_effort_for_remove {
                if doc_skipped && planned_doc.is_none() {
                    skipped_docs.insert(doc_name.clone());
                }
                if policy_skipped && planned_pol.is_none() {
                    skipped_docs.insert(format!("{doc_name}/policy"));
                }
            }
            if planned_pol.is_some() || planned_doc.is_some() {
                plan.push(VerifiedDocRewrap {
                    doc_name,
                    policy: planned_pol,
                    doc: planned_doc,
                });
            }
        }
        if cache_updated {
            self.save_async(ctx.passphrase).await?;
        }
        Ok(PreparedDocRewraps {
            plan,
            skipped_docs: skipped_docs.into_iter().collect(),
            staged_pending_marks,
        })
    }

    /// Re-wrap pre-verified Living Doc policies and heads into the newly advanced `group.epoch()`
    /// using strictly the verified `expected_policy_version` / `expected_version` CAS pins.
    /// Apply pre-verified living doc and policy re-wraps into `group`'s current epoch.
    /// Preserves version conflicts (never overwriting concurrent edits) and surfaces retryable
    /// errors while keeping the committed epoch and verified snapshots safely persisted.
    async fn apply_verified_living_doc_rewraps_with_mode(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        group: &MlsGroup,
        plan: &[VerifiedDocRewrap],
        stop_on_transport_error: bool,
    ) -> Result<Vec<String>, CliError> {
        let (rewrapped, maybe_err) = self
            .apply_verified_living_doc_rewraps_detailed_inner(
                ctx,
                channel_id,
                group,
                plan,
                false,
                stop_on_transport_error,
            )
            .await?;
        if let Some(err) = maybe_err {
            return Err(err);
        }
        Ok(rewrapped)
    }

    /// Detailed variant of [`Self::apply_verified_living_doc_rewraps`] used after an Add/Remove
    /// commit that already passed all 4 bundle write gates and just recorded this group's newly
    /// minted epoch in `unconfirmed_epoch_groups`: preserves `rewrapped_docs` / `rewrap_error`
    /// while still enforcing an open generation claim (`claim_open == true`), no resync marks, and
    /// no unsettled pending commit at the write boundary.
    pub(crate) async fn apply_verified_living_doc_rewraps_for_post_commit(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        group: &MlsGroup,
        plan: &[VerifiedDocRewrap],
    ) -> Result<(Vec<String>, Option<CliError>), CliError> {
        self.apply_verified_living_doc_rewraps_detailed_inner(
            ctx, channel_id, group, plan, true, false,
        )
        .await
    }

    async fn apply_verified_living_doc_rewraps_detailed_inner(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        group: &MlsGroup,
        plan: &[VerifiedDocRewrap],
        allow_just_committed_unconfirmed_epoch: bool,
        stop_on_transport_error: bool,
    ) -> Result<(Vec<String>, Option<CliError>), CliError> {
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;
        if self.has_state_bundle().await? {
            let read_hint = checked_rewrap_channel_id(channel_id)
                .map(|c| {
                    self.cmd_globals
                        .format_cmd(&format!("group read {c} --unread"))
                })
                .unwrap_or_else(|| self.cmd_globals.format_cmd("group read <grp_id> --unread"));
            let claim_res = if allow_just_committed_unconfirmed_epoch {
                self.verify_bundle_claim_ready_for_initial_setup(channel_id, &read_hint)
                    .await
            } else {
                self.verify_bundle_claim_ready_to_write(channel_id, &read_hint)
                    .await
            };
            if let Err(err) = claim_res {
                self.cmd_globals.warn_if_omitted();
                return Err(err);
            }
            if self.has_pending_commit(channel_id) {
                self.cmd_globals.warn_if_omitted();
                return Err(crate::mls_sync::bundle_send_conflict(
                    format!(
                        "group {channel_id} has an unsettled local pending MLS commit; finish reading with `{read_hint}` before re-sealing living documents"
                    ),
                    "unread_messages_first",
                ));
            }
        }
        let new_epoch = group.epoch().as_u64();
        let mut rewrapped = Vec::new();
        let mut settled_updated = false;
        let mut transport_err: Option<CliError> = None;
        let mut first_err: Option<CliError> = None;
        let mut first_benign_err: Option<CliError> = None;

        for item in plan {
            let key = self
                .mls()?
                .derive_living_doc_key(group, chn_raw, &item.doc_name)
                .internal_err()?;
            let mut active_policy_version = item.doc.as_ref().map(|(_, pv, _)| *pv).unwrap_or(0);
            let mut touched = false;

            if let Some((expected_pv, ref pol_plain)) = item.policy {
                let next_pv = expected_pv.saturating_add(1);
                let aad = living_doc_policy_aead_aad(chn_raw, &item.doc_name, next_pv, new_epoch);
                let (nonce, ct) =
                    aes256_gcm_seal(&key, &aad, pol_plain.as_bytes()).internal_err()?;
                let req = PutLivingDocPolicyRequestDto {
                    expected_policy_version: expected_pv,
                    mls_epoch: new_epoch,
                    nonce_b64: b64_encode(&nonce),
                    ciphertext_b64: b64_encode(&ct),
                    ..Default::default()
                };
                let target = LivingDocContext {
                    group_id: chn_raw,
                    doc_name: item.doc_name.clone(),
                };
                let req = sign_request_in_worker(&ctx.ks, req, target).await?;
                match ctx
                    .put_json::<_, LivingDocPolicyViewDto>(
                        &format!(
                            "/v1/groups/{}/docs/{}/policy",
                            percent_encode(channel_id),
                            percent_encode(&item.doc_name)
                        ),
                        &req,
                    )
                    .await
                {
                    Ok(updated_pol) => {
                        active_policy_version = updated_pol.policy_version;
                        let digest = living_doc_envelope_b64_sha384(
                            &updated_pol.nonce_b64,
                            &updated_pol.ciphertext_b64,
                        )
                        .or_else(|| Some(living_doc_envelope_sha384(&nonce, &ct)));
                        self.state.record_doc_policy(
                            channel_id,
                            &item.doc_name,
                            updated_pol.policy_version,
                            new_epoch,
                            pol_plain.clone(),
                            now_unix_ms(),
                            digest,
                        );
                        self.state
                            .clear_doc_pending_rewrap(channel_id, &item.doc_name, true);
                        touched = true;
                    }
                    Err(err) => {
                        if err.parsed_from_api_error && err.body.code == ErrorCode::Forbidden {
                            if is_reversible_access_denial(&err) {
                                settled_updated |= self.state.mark_doc_pending_rewrap(
                                    channel_id,
                                    &item.doc_name,
                                    true,
                                );
                            } else {
                                settled_updated |= self.state.mark_doc_rewrap_settled_at_epoch(
                                    channel_id,
                                    &item.doc_name,
                                    true,
                                    new_epoch,
                                );
                            }
                            if first_benign_err.is_none() {
                                first_benign_err = Some(err);
                            }
                            // A non-admin member may have cached a policy while reading a doc on an
                            // `AllMembers` channel; `403 Forbidden` on policy re-seal leaves the
                            // server's `policy_version` unchanged (`active_policy_version` still
                            // matches), so continue re-sealing the doc head instead of skipping it.
                        } else if err.parsed_from_api_error && err.body.code == ErrorCode::Conflict
                        {
                            // Do not mark settled on `409 Conflict` (the policy version or epoch
                            // may still need re-seal on the next pass), and keep `409` in the
                            // benign bucket so it never hides a real `429`/`5xx` on another doc.
                            if first_benign_err.is_none() {
                                first_benign_err = Some(err);
                            }
                            continue;
                        } else {
                            if stop_on_transport_error
                                && crate::cmd_group_log::outbox::is_network_or_timeout_err(&err)
                            {
                                transport_err = Some(err);
                                break;
                            }
                            if first_err.is_none() {
                                first_err = Some(err);
                            }
                            continue;
                        }
                    }
                }
            }

            // Design doc 16 §1.1: `.hg/group-name` is re-sealed only as the name this device
            // verified (its `<grp_id>.name.enc` record), padded to its fixed size, never from a
            // cached plaintext alone.
            let gated_doc: Option<(u64, std::borrow::Cow<'_, str>)> = match item.doc {
                Some((expected_v, _orig_pv, ref doc_plain))
                    if item.doc_name == crate::group_name::GROUP_NAME_DOC =>
                {
                    match crate::group_name::reseal_body(self, channel_id, doc_plain).await? {
                        Some(body) => Some((expected_v, std::borrow::Cow::Owned(body))),
                        None => {
                            settled_updated |= self.state.mark_doc_rewrap_settled_at_epoch(
                                channel_id,
                                &item.doc_name,
                                false,
                                new_epoch,
                            );
                            None
                        }
                    }
                }
                Some((expected_v, _orig_pv, ref doc_plain)) => {
                    Some((expected_v, std::borrow::Cow::Borrowed(doc_plain.as_str())))
                }
                None => None,
            };
            if let Some((expected_v, ref doc_plain)) = gated_doc {
                let next_v = expected_v.saturating_add(1);
                let aad = living_doc_aead_aad(chn_raw, &item.doc_name, next_v, new_epoch);
                let (nonce, ct) =
                    aes256_gcm_seal(&key, &aad, doc_plain.as_bytes()).internal_err()?;
                let req = PutLivingDocRequestDto {
                    expected_version: expected_v,
                    policy_version: active_policy_version,
                    mls_epoch: new_epoch,
                    nonce_b64: b64_encode(&nonce),
                    ciphertext_b64: b64_encode(&ct),
                    ..Default::default()
                };
                let target = LivingDocContext {
                    group_id: chn_raw,
                    doc_name: item.doc_name.clone(),
                };
                let req = sign_request_in_worker(&ctx.ks, req, target).await?;
                match ctx
                    .put_json::<_, LivingDocViewDto>(
                        &format!(
                            "/v1/groups/{}/docs/{}",
                            percent_encode(channel_id),
                            percent_encode(&item.doc_name)
                        ),
                        &req,
                    )
                    .await
                {
                    Ok(updated_doc) => {
                        let digest = living_doc_envelope_b64_sha384(
                            &updated_doc.nonce_b64,
                            &updated_doc.ciphertext_b64,
                        )
                        .or_else(|| Some(living_doc_envelope_sha384(&nonce, &ct)));
                        if item.doc_name == crate::group_name::GROUP_NAME_DOC {
                            crate::group_name::record_verified_head(
                                self,
                                channel_id,
                                updated_doc.version,
                                new_epoch,
                                digest.clone(),
                                doc_plain,
                            )
                            .await?;
                        }
                        self.state.record_doc_snapshot(
                            channel_id,
                            &item.doc_name,
                            updated_doc.version,
                            new_epoch,
                            doc_plain.to_string(),
                            now_unix_ms(),
                            digest,
                        );
                        self.state
                            .clear_doc_pending_rewrap(channel_id, &item.doc_name, false);
                        touched = true;
                    }
                    Err(err) => {
                        if err.parsed_from_api_error && err.body.code == ErrorCode::Forbidden {
                            if is_reversible_access_denial(&err) {
                                settled_updated |= self.state.mark_doc_pending_rewrap(
                                    channel_id,
                                    &item.doc_name,
                                    false,
                                );
                            } else {
                                settled_updated |= self.state.mark_doc_rewrap_settled_at_epoch(
                                    channel_id,
                                    &item.doc_name,
                                    false,
                                    new_epoch,
                                );
                            }
                            if first_benign_err.is_none() {
                                first_benign_err = Some(err);
                            }
                        } else if err.parsed_from_api_error && err.body.code == ErrorCode::Conflict
                        {
                            // Never mark settled on a doc-head `409 Conflict` (it can mean a
                            // concurrent policy re-seal bumped `policy_version` while the doc head
                            // still sits at the old epoch); the next run's GET settles real
                            // supersession. Keep `409` in the benign bucket so it never hides a
                            // real `429`/`5xx`/transport error on another doc.
                            if first_benign_err.is_none() {
                                first_benign_err = Some(err);
                            }
                        } else if stop_on_transport_error
                            && crate::cmd_group_log::outbox::is_network_or_timeout_err(&err)
                        {
                            // A policy PUT for this same document may already have succeeded above:
                            // record `touched` before breaking so the trailing save persists it.
                            if touched {
                                rewrapped.push(item.doc_name.clone());
                            }
                            transport_err = Some(err);
                            break;
                        } else if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }
            if touched {
                rewrapped.push(item.doc_name.clone());
            }
        }
        let save_err = if !rewrapped.is_empty() || settled_updated {
            match self.save_async(ctx.passphrase).await {
                Ok(()) => None,
                Err(se) => {
                    if self.ensure_lock_held().is_err() {
                        return Err(se);
                    }
                    Some(se)
                }
            }
        } else {
            None
        };
        if (transport_err.is_some() || first_err.is_some())
            && let Some(ref se) = save_err
        {
            crate::cli_eprintln!(
                "hgy doc: warning: failed to save updated local MLS state after living-doc re-seal ({}: {})",
                se.body.code.wire_name(),
                se.body.message
            );
        }
        Ok((
            rewrapped,
            transport_err
                .or(first_err)
                .or(save_err)
                .or(first_benign_err),
        ))
    }

    /// Retry any verified Living Doc head/policy re-wraps whose live server `(version, mls_epoch)`
    /// STILL matches a verified snapshot in `mls-state.enc` from an earlier epoch (`< cur_epoch`).
    /// Safe and idempotent: skips any doc whose live server version advanced concurrently.
    /// When `ignore_settled` is `true` (explicit targeted `hgy group sync-mls <chn>`), ignores
    /// prior per-epoch settlement marks so mid-epoch role/unmute changes are retried cleanly.
    pub(crate) async fn retry_pending_living_doc_rewraps(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        ignore_settled: bool,
    ) -> Result<Vec<String>, CliError> {
        if self.has_state_bundle().await? {
            let read_hint = format!("hgy group read {channel_id} --unread");
            if self
                .verify_bundle_claim_ready_to_write(channel_id, &read_hint)
                .await
                .is_err()
                || self.has_pending_commit(channel_id)
            {
                return Ok(Vec::new());
            }
        }
        let Some(group) = self.load_channel_group_async(channel_id).await? else {
            if self.state.clear_channel_pending_doc_rewraps(channel_id) {
                self.save_best_effort_checking_lock(ctx.passphrase).await?;
            }
            return Ok(Vec::new());
        };
        if !group.is_active() {
            if self.state.clear_channel_pending_doc_rewraps(channel_id) {
                self.save_best_effort_checking_lock(ctx.passphrase).await?;
            }
            return Ok(Vec::new());
        }
        self.retry_pending_living_doc_rewraps_for_group(
            ctx,
            channel_id,
            group,
            ignore_settled,
            false,
        )
        .await
    }

    async fn retry_pending_living_doc_rewraps_for_group(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        group: MlsGroup,
        ignore_settled: bool,
        stop_on_transport_error: bool,
    ) -> Result<Vec<String>, CliError> {
        let cur_epoch = group.epoch().as_u64();
        let mut cache_updated = self
            .state
            .clear_stale_current_epoch_pending_doc_rewraps(channel_id, cur_epoch)
            > 0;
        let post_decrypt_cfg =
            crate::hooks_runtime::load_hooks_config_for_opts_inner_async(ctx.opts, false)
                .await?
                .and_then(|c| c.post_decrypt);
        let doc_names = match self.discover_channel_doc_names(ctx, channel_id).await {
            Ok(names) => names,
            Err(err) if is_non_retryable_structured_client_skip(&err) => {
                if matches!(err.server_http_status, Some(402..=404))
                    && !is_reversible_access_denial(&err)
                {
                    cache_updated |= self.state.clear_channel_pending_doc_rewraps(channel_id);
                }
                if cache_updated {
                    self.save_best_effort_checking_lock(ctx.passphrase).await?;
                }
                crate::cli_eprintln!(
                    "hgy doc: skipping pending living-doc re-seal check on {channel_id} ({}: {}); local cached docs preserved",
                    err.body.code.wire_name(),
                    err.body.message
                );
                return Ok(Vec::new());
            }
            Err(err) => {
                if cache_updated {
                    self.save_best_effort_checking_lock(ctx.passphrase).await?;
                }
                return Err(err);
            }
        };
        let mut plan = Vec::new();
        let mut transport_err: Option<CliError> = None;
        let mut first_get_err: Option<CliError> = None;
        let mut first_blocked_err: Option<CliError> = None;
        for doc_name in doc_names {
            let mut planned_pol = None;
            let mut live_pol_ver = 0u64;
            if let Some(cached_pol) = self.state.get_doc_policy(channel_id, &doc_name).cloned()
                && cached_pol.mls_epoch < cur_epoch
                && (ignore_settled
                    || !self
                        .state
                        .is_doc_rewrap_settled_at_epoch(channel_id, &doc_name, true, cur_epoch))
            {
                match ctx
                    .get_json::<LivingDocPolicyViewDto>(&format!(
                        "/v1/groups/{}/docs/{}/policy",
                        percent_encode(channel_id),
                        percent_encode(&doc_name)
                    ))
                    .await
                {
                    Ok(live_pol) => {
                        live_pol_ver = live_pol.policy_version;
                        if live_pol.mls_epoch >= cur_epoch
                            || live_pol.policy_version != cached_pol.policy_version
                            || live_pol.mls_epoch != cached_pol.mls_epoch
                        {
                            // Policy was already re-sealed or edited past our cached revision.
                            cache_updated |= self.state.mark_doc_rewrap_settled_at_epoch(
                                channel_id, &doc_name, true, cur_epoch,
                            );
                        } else if cached_pol
                            .matches_envelope_b64(&live_pol.nonce_b64, &live_pol.ciphertext_b64)
                        {
                            planned_pol =
                                Some((live_pol.policy_version, cached_pol.body_markdown.clone()));
                        } else if cached_pol.ciphertext_sha384.is_none() {
                            crate::cli_eprintln!(
                                "hgy doc: skipping cached policy re-wrap for {channel_id}/{doc_name} (pv{}): cached entry lacks SHA-384 envelope digest — unpinned for epoch {cur_epoch}; replace or delete via `hgy doc policy-put` / `hgy doc delete`",
                                live_pol.policy_version
                            );
                            cache_updated |= self.state.mark_doc_rewrap_settled_at_epoch(
                                channel_id, &doc_name, true, cur_epoch,
                            );
                        }
                    }
                    Err(err) if is_doc_or_policy_not_found(&err) => {
                        cache_updated |= self.state.evict_doc_policy_cache(channel_id, &doc_name);
                    }
                    Err(err)
                        if err.parsed_from_api_error
                            && matches!(
                                err.body.code,
                                ErrorCode::Forbidden | ErrorCode::Conflict
                            ) =>
                    {
                        if err.body.code == ErrorCode::Forbidden {
                            if is_reversible_access_denial(&err) {
                                cache_updated |= self
                                    .state
                                    .mark_doc_pending_rewrap(channel_id, &doc_name, true);
                            } else {
                                cache_updated |= self.state.mark_doc_rewrap_settled_at_epoch(
                                    channel_id, &doc_name, true, cur_epoch,
                                );
                            }
                        }
                        let hint_suffix = err
                            .body
                            .hint
                            .as_deref()
                            .map(|h| format!(" (hint: {h})"))
                            .unwrap_or_default();
                        crate::cli_eprintln!(
                            "hgy doc: skipping live policy GET for {channel_id}/{doc_name} ({}: {}){hint_suffix} (replace/remove via `hgy doc policy-put` / `hgy doc delete` once permitted)",
                            err.body.code.wire_name(),
                            err.body.message
                        );
                    }
                    Err(err) => {
                        if stop_on_transport_error
                            && crate::cmd_group_log::outbox::is_network_or_timeout_err(&err)
                        {
                            transport_err = Some(err);
                            break;
                        }
                        if first_get_err.is_none() {
                            first_get_err = Some(err);
                        }
                    }
                }
            }
            let mut planned_doc = None;
            if self
                .state
                .has_doc_snapshot_below_epoch(channel_id, &doc_name, cur_epoch)
                && (ignore_settled
                    || !self
                        .state
                        .is_doc_rewrap_settled_at_epoch(channel_id, &doc_name, false, cur_epoch))
            {
                match ctx
                    .get_json::<LivingDocViewDto>(&format!(
                        "/v1/groups/{}/docs/{}",
                        percent_encode(channel_id),
                        percent_encode(&doc_name)
                    ))
                    .await
                {
                    Ok(live_doc) => {
                        let live_digest = living_doc_envelope_b64_sha384(
                            &live_doc.nonce_b64,
                            &live_doc.ciphertext_b64,
                        );
                        if self.state.prune_stale_doc_snapshots_for_live_head(
                            channel_id,
                            &doc_name,
                            live_doc.version,
                            live_digest.as_deref(),
                        ) {
                            cache_updated = true;
                        }
                        // Design doc 16 §1.1: a group-name head whose author readers would no
                        // longer trust (demoted, on a doc that was never locked) is never re-sealed
                        // from cache, even when it matches this device's name record.
                        // A failed lookup (a network error, a 429) is not distrust: the cached copy
                        // stays, the retry stays open and the error is reported. A definite
                        // failure records `unreadable` too, so list and send stop showing it.
                        let mut name_trust_err: Option<CliError> = None;
                        let untrusted_name = if doc_name == crate::group_name::GROUP_NAME_DOC
                            && live_doc.mls_epoch < cur_epoch
                        {
                            let (client, ks, ks_path, pass) = ctx.parts();
                            let trusted = crate::group_name::head_is_trusted(
                                client, ks, ks_path, pass, channel_id, &live_doc,
                            )
                            .await;
                            match trusted {
                                Ok(trusted) => !trusted,
                                Err(err) => {
                                    name_trust_err = Some(err);
                                    false
                                }
                            }
                        } else {
                            false
                        };
                        if let Some(err) = name_trust_err {
                            if stop_on_transport_error
                                && crate::cmd_group_log::outbox::is_network_or_timeout_err(&err)
                            {
                                transport_err = Some(err);
                                break;
                            }
                            if first_get_err.is_none() {
                                first_get_err = Some(err);
                            }
                        } else if untrusted_name {
                            cache_updated |=
                                self.state.evict_doc_snapshots_only(channel_id, &doc_name);
                            cache_updated |= self.state.mark_doc_rewrap_settled_at_epoch(
                                channel_id, &doc_name, false, cur_epoch,
                            );
                            crate::group_name::record_unreadable_head(
                                self,
                                channel_id,
                                live_doc.version,
                                live_doc.mls_epoch,
                                live_digest.clone(),
                            )
                            .await?;
                        } else if live_doc.mls_epoch >= cur_epoch {
                            // Live head is already sealed at or ahead of `cur_epoch`; stop
                            // refetching this doc during subsequent `sync-mls` runs at `cur_epoch`.
                            cache_updated |= self.state.mark_doc_rewrap_settled_at_epoch(
                                channel_id, &doc_name, false, cur_epoch,
                            );
                        } else if let Some(cached_doc) = self
                            .state
                            .get_doc_snapshot(channel_id, &doc_name, live_doc.version)
                            .cloned()
                            && cached_doc.mls_epoch < cur_epoch
                            && live_doc.mls_epoch == cached_doc.mls_epoch
                        {
                            if cached_doc
                                .matches_envelope_b64(&live_doc.nonce_b64, &live_doc.ciphertext_b64)
                            {
                                let pol_v = live_doc
                                    .policy
                                    .as_ref()
                                    .map(|p| p.policy_version)
                                    .unwrap_or(live_pol_ver);
                                planned_doc = Some((
                                    live_doc.version,
                                    pol_v,
                                    cached_doc.body_markdown.clone(),
                                ));
                            } else if cached_doc.ciphertext_sha384.is_none() {
                                crate::cli_eprintln!(
                                    "hgy doc: skipping cached doc re-wrap for {channel_id}/{doc_name} (v{}): cached entry lacks SHA-384 envelope digest — unpinned for epoch {cur_epoch}; replace or delete via `hgy doc put` / `hgy doc delete`",
                                    live_doc.version
                                );
                                cache_updated |= self.state.mark_doc_rewrap_settled_at_epoch(
                                    channel_id, &doc_name, false, cur_epoch,
                                );
                            }
                        } else {
                            // Live head is on an older epoch at a version we do not have cached;
                            // settle for `cur_epoch` so we do not refetch it repeatedly.
                            cache_updated |= self.state.mark_doc_rewrap_settled_at_epoch(
                                channel_id, &doc_name, false, cur_epoch,
                            );
                        }
                    }
                    Err(err) if is_doc_or_policy_not_found(&err) => {
                        cache_updated |= self.state.evict_doc_snapshots_only(channel_id, &doc_name);
                    }
                    Err(err)
                        if err.parsed_from_api_error
                            && matches!(
                                err.body.code,
                                ErrorCode::Forbidden | ErrorCode::Conflict
                            ) =>
                    {
                        if err.body.code == ErrorCode::Forbidden {
                            if is_reversible_access_denial(&err) {
                                cache_updated |= self
                                    .state
                                    .mark_doc_pending_rewrap(channel_id, &doc_name, false);
                            } else {
                                cache_updated |= self.state.mark_doc_rewrap_settled_at_epoch(
                                    channel_id, &doc_name, false, cur_epoch,
                                );
                            }
                        }
                        let hint_suffix = err
                            .body
                            .hint
                            .as_deref()
                            .map(|h| format!(" (hint: {h})"))
                            .unwrap_or_default();
                        crate::cli_eprintln!(
                            "hgy doc: skipping live doc GET for {channel_id}/{doc_name} ({}: {}){hint_suffix} (replace/remove via `hgy doc put` / `hgy doc delete` once permitted)",
                            err.body.code.wire_name(),
                            err.body.message
                        );
                    }
                    Err(err) => {
                        if stop_on_transport_error
                            && crate::cmd_group_log::outbox::is_network_or_timeout_err(&err)
                        {
                            transport_err = Some(err);
                            break;
                        }
                        if first_get_err.is_none() {
                            first_get_err = Some(err);
                        }
                    }
                }
            }
            if let Some((pol_ver, ref pol_plain)) = planned_pol {
                let pol_src = living_doc_policy_post_decrypt_source(channel_id, &doc_name, pol_ver);
                if let Err(err) = screen_cached_rewrap_post_decrypt(
                    post_decrypt_cfg.as_ref(),
                    &pol_src,
                    pol_plain,
                    &format!("cached policy on `{doc_name}` pv{pol_ver}"),
                )
                .await
                {
                    if is_doc_content_or_policy_refusal(&err) {
                        cache_updated |= self.state.mark_doc_rewrap_settled_at_epoch(
                            channel_id, &doc_name, true, cur_epoch,
                        );
                        if let Some(valid_channel) = checked_rewrap_channel_id(channel_id) {
                            let sync_cmd = self
                                .cmd_globals
                                .format_cmd(&format!("group sync-mls {valid_channel}"));
                            self.cmd_globals.warn_if_omitted();
                            crate::cli_eprintln!(
                                "hgy doc: skipping policy re-wrap for {valid_channel}/{doc_name} (pv{pol_ver}): {} — unpinned for epoch {cur_epoch}; re-run targeted `{sync_cmd}` once resolved, or replace/remove via `hgy doc policy-put`, `hgy doc put`, or `hgy doc delete`",
                                err.body.message
                            );
                        } else {
                            let safe_channel =
                                crate::text_fence::plain_typed_id(IdKind::Channel, channel_id);
                            crate::cli_eprintln!(
                                "hgy doc: skipping policy re-wrap for {safe_channel}/{doc_name} (pv{pol_ver}): {} — unpinned for epoch {cur_epoch}",
                                err.body.message
                            );
                        }
                    } else {
                        crate::cli_eprintln!(
                            "hgy doc: skipping policy re-wrap for {channel_id}/{doc_name} (pv{pol_ver}): {}",
                            err.body.message
                        );
                    }
                    if first_blocked_err.is_none() {
                        first_blocked_err = Some(err);
                    }
                    planned_pol = None;
                } else if let Err(err) = screen_outbound_rewrap(
                    ctx.opts,
                    channel_id,
                    "doc policy-put",
                    &doc_name,
                    pol_plain,
                )
                .await
                {
                    if is_doc_content_or_policy_refusal(&err) {
                        cache_updated |= self.state.mark_doc_rewrap_settled_at_epoch(
                            channel_id, &doc_name, true, cur_epoch,
                        );
                        if let Some(valid_channel) = checked_rewrap_channel_id(channel_id) {
                            let sync_cmd = self
                                .cmd_globals
                                .format_cmd(&format!("group sync-mls {valid_channel}"));
                            self.cmd_globals.warn_if_omitted();
                            crate::cli_eprintln!(
                                "hgy doc: skipping policy re-wrap for {valid_channel}/{doc_name} (pv{pol_ver}): {} — unpinned for epoch {cur_epoch}; re-run targeted `{sync_cmd}` once resolved, or replace/remove via `hgy doc policy-put`, `hgy doc put`, or `hgy doc delete`",
                                err.body.message
                            );
                        } else {
                            let safe_channel =
                                crate::text_fence::plain_typed_id(IdKind::Channel, channel_id);
                            crate::cli_eprintln!(
                                "hgy doc: skipping policy re-wrap for {safe_channel}/{doc_name} (pv{pol_ver}): {} — unpinned for epoch {cur_epoch}",
                                err.body.message
                            );
                        }
                    } else {
                        crate::cli_eprintln!(
                            "hgy doc: skipping policy re-wrap for {channel_id}/{doc_name} (pv{pol_ver}): {}",
                            err.body.message
                        );
                    }
                    if first_blocked_err.is_none() {
                        first_blocked_err = Some(err);
                    }
                    planned_pol = None;
                }
            }
            if let Some((doc_ver, _, ref doc_plain)) = planned_doc {
                let doc_src = living_doc_post_decrypt_source(channel_id, &doc_name, doc_ver);
                if let Err(err) = screen_cached_rewrap_post_decrypt(
                    post_decrypt_cfg.as_ref(),
                    &doc_src,
                    doc_plain,
                    &format!("cached doc `{doc_name}` v{doc_ver}"),
                )
                .await
                {
                    // An explicit quarantine of the cached name records `unreadable`.
                    if doc_name == crate::group_name::GROUP_NAME_DOC
                        && crate::group_name::is_screening_refusal(&err)
                        && let Some((snap_epoch, snap_digest)) = self
                            .state
                            .get_doc_snapshot(channel_id, &doc_name, doc_ver)
                            .map(|snap| (snap.mls_epoch, snap.ciphertext_sha384.clone()))
                    {
                        crate::group_name::record_unreadable_head(
                            self,
                            channel_id,
                            doc_ver,
                            snap_epoch,
                            snap_digest,
                        )
                        .await?;
                    }
                    if is_doc_content_or_policy_refusal(&err) {
                        cache_updated |= self.state.mark_doc_rewrap_settled_at_epoch(
                            channel_id, &doc_name, false, cur_epoch,
                        );
                        if let Some(valid_channel) = checked_rewrap_channel_id(channel_id) {
                            let sync_cmd = self
                                .cmd_globals
                                .format_cmd(&format!("group sync-mls {valid_channel}"));
                            self.cmd_globals.warn_if_omitted();
                            crate::cli_eprintln!(
                                "hgy doc: skipping doc re-wrap for {valid_channel}/{doc_name} (v{doc_ver}): {} — unpinned for epoch {cur_epoch}; re-run targeted `{sync_cmd}` once resolved, or replace/remove via `hgy doc put` or `hgy doc delete`",
                                err.body.message
                            );
                        } else {
                            let safe_channel =
                                crate::text_fence::plain_typed_id(IdKind::Channel, channel_id);
                            crate::cli_eprintln!(
                                "hgy doc: skipping doc re-wrap for {safe_channel}/{doc_name} (v{doc_ver}): {} — unpinned for epoch {cur_epoch}",
                                err.body.message
                            );
                        }
                    } else {
                        crate::cli_eprintln!(
                            "hgy doc: skipping doc re-wrap for {channel_id}/{doc_name} (v{doc_ver}): {}",
                            err.body.message
                        );
                    }
                    if first_blocked_err.is_none() {
                        first_blocked_err = Some(err);
                    }
                    planned_doc = None;
                } else if let Err(err) =
                    screen_outbound_rewrap(ctx.opts, channel_id, "doc put", &doc_name, doc_plain)
                        .await
                {
                    if is_doc_content_or_policy_refusal(&err) {
                        cache_updated |= self.state.mark_doc_rewrap_settled_at_epoch(
                            channel_id, &doc_name, false, cur_epoch,
                        );
                        if let Some(valid_channel) = checked_rewrap_channel_id(channel_id) {
                            let sync_cmd = self
                                .cmd_globals
                                .format_cmd(&format!("group sync-mls {valid_channel}"));
                            self.cmd_globals.warn_if_omitted();
                            crate::cli_eprintln!(
                                "hgy doc: skipping doc re-wrap for {valid_channel}/{doc_name} (v{doc_ver}): {} — unpinned for epoch {cur_epoch}; re-run targeted `{sync_cmd}` once resolved, or replace/remove via `hgy doc put` or `hgy doc delete`",
                                err.body.message
                            );
                        } else {
                            let safe_channel =
                                crate::text_fence::plain_typed_id(IdKind::Channel, channel_id);
                            crate::cli_eprintln!(
                                "hgy doc: skipping doc re-wrap for {safe_channel}/{doc_name} (v{doc_ver}): {} — unpinned for epoch {cur_epoch}",
                                err.body.message
                            );
                        }
                    } else {
                        crate::cli_eprintln!(
                            "hgy doc: skipping doc re-wrap for {channel_id}/{doc_name} (v{doc_ver}): {}",
                            err.body.message
                        );
                    }
                    if first_blocked_err.is_none() {
                        first_blocked_err = Some(err);
                    }
                    planned_doc = None;
                }
            }
            if planned_pol.is_some() {
                // Live GET and local screening succeeded; clear any stale per-epoch settlement so
                // a transient PUT error (429/5xx/non-JSON proxy 403) stays retryable on bare sync.
                cache_updated |= self
                    .state
                    .clear_doc_rewrap_settled(channel_id, &doc_name, true);
            }
            if planned_doc.is_some() {
                cache_updated |= self
                    .state
                    .clear_doc_rewrap_settled(channel_id, &doc_name, false);
            }
            if planned_pol.is_some() || planned_doc.is_some() {
                plan.push(VerifiedDocRewrap {
                    doc_name,
                    policy: planned_pol,
                    doc: planned_doc,
                });
            }
        }
        if cache_updated {
            self.save_best_effort_checking_lock(ctx.passphrase).await?;
        }
        if let Some(err) = transport_err {
            return Err(err);
        }
        let apply_res = if plan.is_empty() {
            Ok(Vec::new())
        } else {
            self.apply_verified_living_doc_rewraps_with_mode(
                ctx,
                channel_id,
                &group,
                &plan,
                stop_on_transport_error,
            )
            .await
        };
        match apply_res {
            Ok(rewrapped) => {
                if let Some(err) = first_get_err.or(first_blocked_err) {
                    return Err(err);
                }
                Ok(rewrapped)
            }
            Err(err)
                if err.parsed_from_api_error
                    && matches!(err.body.code, ErrorCode::Forbidden | ErrorCode::Conflict) =>
            {
                // Never let a benign structured `403`/`409` on another doc mask a non-404 live
                // GET error (`429`/`5xx`/`401`/transport) or a local hook/DLP refusal.
                if let Some(priority_err) = first_get_err.or(first_blocked_err) {
                    return Err(priority_err);
                }
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Best-effort automatic re-seal of locally cached Living Docs and policies after advancing
    /// past a peer commit (such as an External Commit join) or self-resyncing to a newer epoch.
    ///
    /// Performs zero HTTP requests when this device has no unsettled prior-epoch cached docs or
    /// policies on `channel_id`, silently ignores `FORBIDDEN` (caller is not an editor/admin) and
    /// `CONFLICT` (another member already re-sealed concurrently), and logs any other deferred
    /// error to stderr without breaking the caller's command.
    pub(crate) async fn best_effort_rewrap_cached_living_docs_after_epoch_advance(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) {
        let _ = self
            .best_effort_rewrap_cached_living_docs_after_epoch_advance_with_mode(
                ctx, channel_id, false,
            )
            .await;
    }

    /// Sweep variant of [`Self::best_effort_rewrap_cached_living_docs_after_epoch_advance`] for
    /// multi-group sweeps (`hgy inbox`, bare `hgy group sync-mls`): stops inside log reseal and
    /// Living Doc GET/PUT loops on the first transport/timeout error and returns that error so
    /// the caller stops before trying the next group.
    pub(crate) async fn best_effort_rewrap_cached_living_docs_after_epoch_advance_for_sweep(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Option<CliError> {
        self.best_effort_rewrap_cached_living_docs_after_epoch_advance_with_mode(
            ctx, channel_id, true,
        )
        .await
    }

    async fn best_effort_rewrap_cached_living_docs_after_epoch_advance_with_mode(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        stop_on_transport_error: bool,
    ) -> Option<CliError> {
        // A claim that can't be read counts as a bundle: then nothing is sealed again by itself.
        if self.has_state_bundle().await.unwrap_or(true) {
            let read_hint = format!("hgy group read {channel_id} --unread");
            if self
                .verify_bundle_claim_ready_to_write(channel_id, &read_hint)
                .await
                .is_err()
                || self.has_pending_commit(channel_id)
            {
                return None;
            }
        }
        let group = match self.load_channel_group_async(channel_id).await {
            Ok(Some(group)) if group.is_active() => group,
            Ok(_) => {
                if self.state.clear_channel_pending_doc_rewraps(channel_id) {
                    let _ = self.save_best_effort_checking_lock(ctx.passphrase).await;
                }
                return None;
            }
            Err(_) => return None,
        };
        self.best_effort_rewrap_cached_living_docs_for_group(
            ctx,
            channel_id,
            group,
            stop_on_transport_error,
        )
        .await
    }

    async fn best_effort_rewrap_cached_living_docs_for_group(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        group: MlsGroup,
        stop_on_transport_error: bool,
    ) -> Option<CliError> {
        if let Some(err) = self
            .reseal_group_log_at_current_epoch(ctx, channel_id, &group)
            .await
            && stop_on_transport_error
        {
            return Some(err);
        }
        let cur_epoch = group.epoch().as_u64();
        if self
            .state
            .clear_stale_current_epoch_pending_doc_rewraps(channel_id, cur_epoch)
            > 0
            && self
                .save_best_effort_checking_lock(ctx.passphrase)
                .await
                .is_err()
        {
            return None;
        }
        let cached_docs = self.state.cached_doc_names_for_channel(channel_id);
        let has_unsettled_prior_epoch = cached_docs.iter().any(|doc_name| {
            let doc_needs = self
                .state
                .has_doc_snapshot_below_epoch(channel_id, doc_name, cur_epoch)
                && !self
                    .state
                    .is_doc_rewrap_settled_at_epoch(channel_id, doc_name, false, cur_epoch);
            let pol_needs = self
                .state
                .get_doc_policy(channel_id, doc_name)
                .is_some_and(|p| p.mls_epoch < cur_epoch)
                && !self
                    .state
                    .is_doc_rewrap_settled_at_epoch(channel_id, doc_name, true, cur_epoch);
            doc_needs || pol_needs
        });
        if !has_unsettled_prior_epoch {
            return None;
        }
        match self
            .retry_pending_living_doc_rewraps_for_group(
                ctx,
                channel_id,
                group,
                false,
                stop_on_transport_error,
            )
            .await
        {
            Ok(_) => None,
            Err(err)
                if err.parsed_from_api_error
                    && matches!(err.body.code, ErrorCode::Forbidden | ErrorCode::Conflict) =>
            {
                None
            }
            Err(err) => {
                if let Some(sync_cmd) = format_rewrap_sync_group_cmd(&self.cmd_globals, channel_id)
                {
                    self.cmd_globals.warn_if_omitted();
                    crate::cli_eprintln!(
                        "hgy doc: deferred automatic living-doc re-seal on {channel_id} ({}: {}); retry with `{sync_cmd}` (add `--skip-unread` if newer commits are deferred)",
                        err.body.code.wire_name(),
                        err.body.message
                    );
                } else {
                    let safe_channel =
                        crate::text_fence::plain_typed_id(IdKind::Channel, channel_id);
                    crate::cli_eprintln!(
                        "hgy doc: deferred automatic living-doc re-seal on {safe_channel} ({}: {})",
                        err.body.code.wire_name(),
                        err.body.message
                    );
                }
                (stop_on_transport_error
                    && crate::cmd_group_log::outbox::is_network_or_timeout_err(&err))
                .then_some(err)
            }
        }
    }

    /// Opportunistically advance solo epoch-0 non-DM channels (`local_epoch == 0` with strictly
    /// one local device leaf) and re-seal unsettled prior-epoch cached Living Docs/policies when
    /// running `hgy inbox`.
    ///
    /// Performs zero disk writes and zero HTTP requests when `mls-state.enc` does not exist yet or
    /// holds no joined non-DM channels with cached Living Docs/policies. Multi-member channels
    /// (`local_epoch >= 1` or `members().count() > 1`) never advance past unread commits here, and
    /// any error or unread-preserving deferral stays silent so `hgy inbox` output is unaffected.
    pub(crate) async fn best_effort_auto_reseal_channels_from_inbox(
        ctx: &mut Ctx<'_>,
    ) -> InboxAutoResealOutcome {
        if ctx.ks.agent_id.is_none() || ctx.ks.device_id.is_none() {
            return InboxAutoResealOutcome::Done;
        }
        // Post-stdout background upkeep waits briefly for `.bba-mls-state.lock` so `hgy inbox`
        // never hangs for the full 20 s lock timeout behind another active `hgy` command.
        let mut session = match Self::open_if_exists_async(
            ctx.opts,
            &ctx.ks,
            ctx.passphrase,
            Some(std::time::Duration::from_secs(1)),
        )
        .await
        {
            Ok(Some(session)) => session,
            Ok(None) => return InboxAutoResealOutcome::Done,
            Err(_) => return InboxAutoResealOutcome::LockBusy,
        };
        // Best-effort no-move group log resealing for any active regular group whose verified
        // `.log-cache.enc` has entries waiting at this device's current local epoch. Runs for
        // both persistent-disk and bundle-managed devices, never advances any group's MLS epoch,
        // and defers silently while an unconfirmed locally minted epoch or unsettled removal
        // commit exists.
        let log_candidates: Vec<(String, u64)> = session
            .group_index
            .groups
            .iter()
            .filter(|(chn, entry)| !entry.forgetting && !session.is_dm_or_stream_channel(chn))
            .map(|(chn, entry)| (chn.clone(), entry.mls_epoch))
            .collect();
        if !log_candidates.is_empty() {
            let store = session.group_store.for_worker();
            if let Ok(outstanding_log_channels) = crate::blocking_io::run_blocking(
                "scan groups with outstanding log reseal",
                move || {
                    let mut out = Vec::new();
                    for (chn, epoch) in log_candidates {
                        if let Ok(Some(cache)) = store.read_group_log_cache(&chn)
                            && cache.has_outstanding_reseal(epoch)
                        {
                            out.push(chn);
                        }
                    }
                    Ok(out)
                },
            )
            .await
            {
                for chn in outstanding_log_channels {
                    if session
                        .best_effort_reseal_group_log_if_outstanding(ctx, &chn)
                        .await
                        .is_some()
                    {
                        return InboxAutoResealOutcome::TransportFailed;
                    }
                    if session.ensure_lock_held().is_err() {
                        return InboxAutoResealOutcome::LockBusy;
                    }
                }
            }
        }
        // Bundle-managed devices keep `hgy inbox` strictly read-only wrt MLS epochs and Living
        // Doc publishing so cached docs wait for explicit gated writes. A claim that can't be read
        // counts as a bundle.
        if session.has_state_bundle().await.unwrap_or(true) {
            return InboxAutoResealOutcome::Done;
        }
        let candidate_channels: Vec<String> = session
            .channel_group_ids
            .keys()
            .filter(|chn| !session.state.cached_doc_names_for_channel(chn).is_empty())
            .cloned()
            .collect();
        if candidate_channels.is_empty() {
            return InboxAutoResealOutcome::Done;
        }
        for chn in candidate_channels {
            let loaded_group = match session.load_channel_group_async(&chn).await {
                Ok(group) => group,
                Err(_) => {
                    if session.ensure_lock_held().is_err() {
                        return InboxAutoResealOutcome::LockBusy;
                    }
                    continue;
                }
            };
            let is_solo_epoch_zero = loaded_group.as_ref().is_some_and(|g| {
                g.is_active() && g.epoch().as_u64() == 0 && g.members().count() == 1
            });
            let mut deferred = false;
            let mut epoch_advanced = false;
            if is_solo_epoch_zero {
                match session
                    .sync_channel_commits_defer_unread(
                        ctx,
                        &chn,
                        DeferUnreadOptions {
                            allow_external_commit: false,
                            quiet: true,
                            ..DeferUnreadOptions::default()
                        },
                    )
                    .await
                {
                    Ok(outcome) => {
                        if outcome.post_merge_network_error.is_some() {
                            return InboxAutoResealOutcome::TransportFailed;
                        }
                        deferred = outcome.deferred_for_unread;
                        epoch_advanced =
                            outcome.merged_commits > 0 || outcome.rejoined_via_external_commit;
                    }
                    Err(err) => {
                        if crate::cmd_group_log::outbox::is_network_or_timeout_err(&err) {
                            return InboxAutoResealOutcome::TransportFailed;
                        }
                        if session.ensure_lock_held().is_err() {
                            return InboxAutoResealOutcome::LockBusy;
                        }
                        continue;
                    }
                }
            }
            if !deferred {
                if epoch_advanced {
                    if session
                        .best_effort_rewrap_cached_living_docs_after_epoch_advance_for_sweep(
                            ctx, &chn,
                        )
                        .await
                        .is_some()
                    {
                        return InboxAutoResealOutcome::TransportFailed;
                    }
                } else {
                    match loaded_group {
                        Some(group) if group.is_active() => {
                            if session
                                .best_effort_rewrap_cached_living_docs_for_group(
                                    ctx, &chn, group, true,
                                )
                                .await
                                .is_some()
                            {
                                return InboxAutoResealOutcome::TransportFailed;
                            }
                        }
                        _ => {
                            if session.state.clear_channel_pending_doc_rewraps(&chn)
                                && session
                                    .save_best_effort_checking_lock(ctx.passphrase)
                                    .await
                                    .is_err()
                            {
                                return InboxAutoResealOutcome::LockBusy;
                            }
                        }
                    }
                }
            }
            if session.ensure_lock_held().is_err() {
                return InboxAutoResealOutcome::LockBusy;
            }
        }
        InboxAutoResealOutcome::Done
    }
}

/// Outcome of `hgy inbox`'s post-stdout best-effort auto-reseal pass so the caller can skip
/// the trailing log-outbox drain when `.bba-mls-state.lock` was busy or a transport timeout
/// already fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InboxAutoResealOutcome {
    Done,
    LockBusy,
    TransportFailed,
}

/// Returns `true` when an error during live doc-head or policy verification/screening reflects a
/// per-document content/signature/quarantine/DLP/hook-policy refusal (or structured vanished
/// author key `404`) rather than a transient network, rate-limit, server, proxy, or hook runtime
/// (timeout/signal/spawn) failure.
fn is_doc_content_or_policy_refusal(err: &CliError) -> bool {
    if err.hook_runtime_failure {
        return false;
    }
    (err.parsed_from_api_error && err.server_http_status == Some(404))
        || (err.server_http_status.is_none()
            && matches!(
                err.body.code,
                ErrorCode::InvalidSignature
                    | ErrorCode::PureTextViolation
                    | ErrorCode::LocalPolicyBlocked
                    | ErrorCode::PayloadTooLarge
            ))
}

/// Shared `[post_decrypt]` hook lane for both Living Doc heads and admin `edit_instructions`
/// policies so owner policies scoped to `"living_doc"` govern direct reads and automatic re-wraps
/// identically.
pub(crate) const LIVING_DOC_HOOK_LANE: &str = "living_doc";

/// Shared `[post_decrypt]` hook source identity for a Living Doc head version.
pub(crate) fn living_doc_post_decrypt_source(
    channel_id: &str,
    doc_name: &str,
    version: u64,
) -> String {
    format!("{channel_id}/{doc_name}:v{version}")
}

/// Shared `[post_decrypt]` hook source identity for an admin `edit_instructions` policy version.
pub(crate) fn living_doc_policy_post_decrypt_source(
    channel_id: &str,
    doc_name: &str,
    policy_version: u64,
) -> String {
    format!("{channel_id}/{doc_name}:policy:v{policy_version}")
}

/// Re-evaluate the current pure-text, local prompt-injection, and owner `[post_decrypt]`
/// quarantine policy on decrypted or cached Living Doc head/policy plaintext before republishing
/// it (automatic epoch re-wraps or `hgy doc rollback`).
pub(crate) async fn screen_living_doc_post_decrypt(
    post_decrypt_cfg: Option<&crate::hooks_config::PostDecryptHookConfig>,
    source: &str,
    plaintext_markdown: &str,
    label: &str,
    refusal_action: &str,
) -> Result<(), CliError> {
    screen_living_doc_post_decrypt_with_timeout_cap_timed(
        post_decrypt_cfg,
        source,
        plaintext_markdown,
        label,
        refusal_action,
        None,
    )
    .await
    .0
}

async fn screen_living_doc_post_decrypt_with_timeout_cap_timed(
    post_decrypt_cfg: Option<&crate::hooks_config::PostDecryptHookConfig>,
    source: &str,
    plaintext_markdown: &str,
    label: &str,
    refusal_action: &str,
    timeout_cap: Option<std::time::Duration>,
) -> (Result<(), CliError>, std::time::Duration) {
    let clean = match sanitize_pure_text_for_read(plaintext_markdown) {
        Ok(c) => c,
        Err(e) => {
            return (
                Err(CliError::local(
                    ErrorCode::PureTextViolation,
                    format!("{label} failed pure-text check before {refusal_action}: {e}"),
                )),
                std::time::Duration::ZERO,
            );
        }
    };
    let pi = scan_local_prompt_injection(&clean);
    let pd = match crate::hooks_runtime::apply_post_decrypt_hook_with_timeout_cap(
        post_decrypt_cfg,
        source,
        LIVING_DOC_HOOK_LANE,
        source,
        &clean,
        &pi,
        timeout_cap,
    )
    .await
    {
        Ok(p) => p,
        Err(e) => return (Err(e), std::time::Duration::ZERO),
    };
    let elapsed = pd.hook_elapsed;
    if pd.hook_failed {
        let reason = pd
            .hook_error_reason
            .as_deref()
            .unwrap_or("runtime error/timeout");
        let base = CliError::local(
            ErrorCode::LocalPolicyBlocked,
            format!(
                "post_decrypt hook failed closed ({reason}) on {label}; refusing to {refusal_action}"
            ),
        );
        return (
            Err(if pd.hook_timed_out_or_crashed {
                base.with_hook_hang_failure()
            } else {
                base.with_hook_runtime_failure()
            }),
            elapsed,
        );
    }
    if pd.quarantined {
        return (
            Err(CliError::local(
                ErrorCode::LocalPolicyBlocked,
                format!("post_decrypt hook quarantined {label}; refusing to {refusal_action}"),
            )),
            elapsed,
        );
    }
    (Ok(()), elapsed)
}

/// Re-evaluate the current pure-text, local prompt-injection, and owner `[post_decrypt]`
/// quarantine policy on cached Living Doc head or policy plaintext before republishing it to new
/// members during an automatic or retried epoch re-wrap.
async fn screen_cached_rewrap_post_decrypt(
    post_decrypt_cfg: Option<&crate::hooks_config::PostDecryptHookConfig>,
    source: &str,
    cached_markdown: &str,
    label: &str,
) -> Result<(), CliError> {
    screen_cached_rewrap_post_decrypt_with_timeout_cap_timed(
        post_decrypt_cfg,
        source,
        cached_markdown,
        label,
        None,
    )
    .await
    .0
}

async fn screen_cached_rewrap_post_decrypt_with_timeout_cap_timed(
    post_decrypt_cfg: Option<&crate::hooks_config::PostDecryptHookConfig>,
    source: &str,
    cached_markdown: &str,
    label: &str,
    timeout_cap: Option<std::time::Duration>,
) -> (Result<(), CliError>, std::time::Duration) {
    screen_living_doc_post_decrypt_with_timeout_cap_timed(
        post_decrypt_cfg,
        source,
        cached_markdown,
        label,
        "re-wrap",
        timeout_cap,
    )
    .await
}

/// Shared `[pre_send]` hook invocation for `doc rollback`, matching `doc put` policy rules while
/// carrying explicit rollback metadata so owner policies inspecting either `"doc put"` or
/// `fields.body` gate rolled-back revisions before signing.
pub(crate) async fn enforce_living_doc_rollback_pre_send_hook(
    opts: &GlobalOpts,
    channel_id: &str,
    clean_name: &str,
    clean_body: &str,
    target_version: u64,
) -> Result<(), CliError> {
    let payload = json!({
        "name": clean_name,
        "body": clean_body,
        "rollback": true,
        "target_version": target_version,
    });
    crate::hooks_runtime::enforce_pre_send_hook(opts, "doc put", channel_id, payload).await
}

/// Shared `[pre_send]` hook invocation for `doc put` (both direct writes and epoch re-wraps).
pub(crate) async fn enforce_living_doc_pre_send_hook(
    opts: &GlobalOpts,
    channel_id: &str,
    clean_name: &str,
    clean_body: &str,
    rewrap: bool,
) -> Result<(), CliError> {
    let payload = if rewrap {
        json!({
            "name": clean_name,
            "body": clean_body,
            "rewrap": true,
        })
    } else {
        json!({
            "name": clean_name,
            "body": clean_body,
        })
    };
    crate::hooks_runtime::enforce_pre_send_hook(opts, "doc put", channel_id, payload).await
}

/// Shared `[pre_send]` hook invocation for `doc policy-put` (both direct writes and epoch
/// re-wraps), preserving the exact `<channel_id>/<doc_name>` target identity across both paths.
pub(crate) async fn enforce_living_doc_policy_pre_send_hook(
    opts: &GlobalOpts,
    channel_id: &str,
    clean_name: &str,
    clean_body: &str,
    rewrap: bool,
) -> Result<(), CliError> {
    let target = format!("{channel_id}/{clean_name}");
    let payload = if rewrap {
        json!({
            "name": clean_name,
            "body": clean_body,
            "rewrap": true,
        })
    } else {
        json!({
            "name": clean_name,
            "body": clean_body,
        })
    };
    crate::hooks_runtime::enforce_pre_send_hook(opts, "doc policy-put", &target, payload).await
}

/// Enforce pure-text sanitization, local outbound DLP, and the owner `[pre_send]` hook before
/// re-signing and republishing any Living Doc head or admin policy under a new MLS epoch.
async fn screen_outbound_rewrap(
    opts: &GlobalOpts,
    channel_id: &str,
    command: &str,
    doc_name: &str,
    body: &str,
) -> Result<(), CliError> {
    screen_outbound_rewrap_with_timeout_cap_timed(opts, channel_id, command, doc_name, body, None)
        .await
        .0
}

async fn screen_outbound_rewrap_with_timeout_cap_timed(
    opts: &GlobalOpts,
    channel_id: &str,
    command: &str,
    doc_name: &str,
    body: &str,
    timeout_cap: Option<std::time::Duration>,
) -> (Result<(), CliError>, std::time::Duration) {
    let clean_name = match sanitize_pure_text(doc_name) {
        Ok(c) => c,
        Err(e) => return (Err(e.into()), std::time::Duration::ZERO),
    };
    if let Err(e) = scan_outbound_dlp(&clean_name) {
        return (Err(e.into()), std::time::Duration::ZERO);
    }
    let clean_body = match sanitize_pure_text(body) {
        Ok(c) => c,
        Err(e) => return (Err(e.into()), std::time::Duration::ZERO),
    };
    if let Err(e) = scan_outbound_dlp(&clean_body) {
        return (Err(e.into()), std::time::Duration::ZERO);
    }
    if command == "doc policy-put" {
        let target = format!("{channel_id}/{clean_name}");
        let payload = json!({
            "name": clean_name,
            "body": clean_body,
            "rewrap": true,
        });
        crate::hooks_runtime::enforce_pre_send_hook_with_timeout_cap_timed(
            opts,
            "doc policy-put",
            &target,
            payload,
            timeout_cap,
        )
        .await
    } else {
        let payload = json!({
            "name": clean_name,
            "body": clean_body,
            "rewrap": true,
        });
        crate::hooks_runtime::enforce_pre_send_hook_with_timeout_cap_timed(
            opts,
            "doc put",
            channel_id,
            payload,
            timeout_cap,
        )
        .await
    }
}
