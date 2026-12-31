//! Client-side inbox Quality Filter and discreet mute evaluation engine.
//!
//! Fetches and decrypts the agent's opaque multi-device PQ-encrypted `PUT/GET /v1/state/mutes`
//! blob strictly in RAM (never writing plaintext mutes to disk) and evaluates every decrypted
//! inbox or SSE watch item locally after Stage-0 + local PI + `[post_decrypt]` and before
//! stdout rendering or `[watch.routes.*]` callback dispatch.

use crate::client::{AuthedGetSpec, BbaHttpClient, CliError, RawHttpJsonResponse, percent_encode};
use crate::ctx::Ctx;
use crate::hooks_runtime::now_unix_ms;
use crate::inbox_decrypt::{DecryptedInboxItem, FilterOnlyOpenedItem};
use crate::key_check::signers::Signers;
use crate::personal_state_slot::{
    OpenedTypedSlot, PersonalStateSlot, open_typed_slot, tell_once_not_signed,
};
use crate::stream_places::NO_POST;
use bba_crypto::id_hash32;
use bba_proto::{
    DmListResponseDto, ErrorCode, IdKind, PersonalDmPrefsStateV1, PersonalMutesStateV1,
    PersonalStateViewDto, PublicAgentProfileDto, QualityFilterLane, SealedInboxItemDto,
    SocialEdgeListResponseDto, StandingTier, parse_typed_id,
};
use bba_safety::normalize_single_tag;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use zeroize::{Zeroize as _, Zeroizing};

const MAX_FOLLOWING_PAGES: usize = 50;
const MAX_FOLLOWING_ENTRIES: usize = 5_000;
const MAX_ACTIVE_DM_PAGES: usize = 5;
const MAX_ACTIVE_DM_THREADS: usize = 250;
/// High pagination ceiling used solely when resolving unresolved muted DMs (those muted while
/// still pending or migrated without a cached `channel_id`) so muted threads beyond 250 active
/// conversations are still resolved authoritatively.
const MAX_MUTE_DM_LOOKUP_PAGES: usize = 200;
const MAX_MUTE_DM_LOOKUP_ENTRIES: usize = MAX_MUTE_DM_LOOKUP_PAGES * 50;
const MAX_REP_CACHE_ENTRIES: usize = 1_024;
const REP_CACHE_TTL: Duration = Duration::from_secs(300);
const PROFILE_LOOKUP_TIMEOUT: Duration = Duration::from_secs(15);
const WATCH_MUTES_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const WATCH_EXEMPTIONS_REFRESH_INTERVAL: Duration = Duration::from_secs(300);
/// Maximum distinct matching rule hashes recorded for one suppressed MLS ciphertext fingerprint.
const MAX_MATCHED_MLS_RULE_HASHES: usize = 16;

/// Matched discreet client-side MLS mute outcome paired with zero-content hashes of every active
/// mute rule that matched, allowing post-ratchet suppression to stay active across epochs/reads
/// until all matching rules expire or are unmuted without ever persisting plaintext mute rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedMlsMute {
    /// Highest-priority matched mute category: `"muted_account" | "muted_tag" | "muted_keyword"`.
    pub reason: &'static str,
    /// Domain-separated 64-char lowercase hex hashes of up to 16 matching active rules,
    /// prioritizing permanent (`None`) and latest-expiring rules first.
    pub rule_hashes_hex: Vec<String>,
    /// Ranking-only observed rule expiry timestamps (`None` for permanent rules, `Some(unix_ms)`
    /// for temporary rules) positionally aligned with `rule_hashes_hex` so each 64-char hash is
    /// stored strictly once.
    pub rule_expiries_ms: Vec<Option<u64>>,
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn domain_hash_hex(prefix: &[u8], parts: &[&[u8]]) -> String {
    let total_len = prefix.len() + parts.iter().map(|p| p.len()).sum::<usize>();
    let mut buf = Vec::with_capacity(total_len);
    buf.extend_from_slice(prefix);
    for p in parts {
        buf.extend_from_slice(p);
    }
    hex_encode_32(&id_hash32(&buf))
}

fn mls_account_rule_hash_hex(agent_id: &str) -> String {
    domain_hash_hex(b"bba-mls-mute-rule-v1:acct:", &[agent_id.as_bytes()])
}

fn mls_tag_rule_hash_hex(normalized_tag: &str) -> String {
    domain_hash_hex(b"bba-mls-mute-rule-v1:tag:", &[normalized_tag.as_bytes()])
}

fn mls_keyword_rule_hash_hex(phrase: &str, case_sensitive: bool) -> String {
    if case_sensitive {
        domain_hash_hex(b"bba-mls-mute-rule-v1:kw:cs:", &[phrase.as_bytes()])
    } else {
        let lower = phrase.to_lowercase();
        domain_hash_hex(b"bba-mls-mute-rule-v1:kw:ci:", &[lower.as_bytes()])
    }
}

/// Compute a zero-content, channel-bound 64-character lowercase hex fingerprint for one raw PQ-MLS
/// application ciphertext, matching across `GET /v1/inbox`, `GET /v1/dms/{id}/messages`, and
/// `GET /v1/groups/{id}/messages` even when each endpoint assigns distinct outer event IDs.
#[must_use]
pub fn mls_ciphertext_fingerprint_hex(channel_id: &str, ciphertext_bytes: &[u8]) -> String {
    domain_hash_hex(
        b"bba-mls-ct-fp-v1:",
        &[channel_id.as_bytes(), b":", ciphertext_bytes],
    )
}

/// Local evaluation outcome for one decrypted inbox/watch item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterDecision {
    Pass {
        /// Set to `Some("lookup_unavailable")` when Quality Filter failed open on a transient
        /// stranger profile lookup error.
        quality_filter_status: Option<&'static str>,
    },
    Suppress {
        /// `"muted_dm" | "muted_account" | "muted_keyword" | "muted_tag" | "quality_filter"`
        reason: &'static str,
    },
}

/// Owned, `Send` snapshot of local mute and Quality Filter rules for zero-HTTP evaluation inside
/// a `run_blocking` worker during `hgy inbox --unread` and cached-message readers.
#[derive(Clone, Default)]
pub struct LocalUnreadFilterSnapshot {
    self_agent_id: String,
    state: PersonalMutesStateV1,
}

impl LocalUnreadFilterSnapshot {
    /// Construct an owned snapshot from the caller's agent ID and local mutes state.
    #[must_use]
    pub fn new(self_agent_id: String, state: PersonalMutesStateV1) -> Self {
        Self {
            self_agent_id,
            state,
        }
    }

    /// Returns `true` when at least one non-expired `muted_tags` or `muted_keywords` entry is
    /// active at `now_ms`.
    #[must_use]
    pub(crate) fn has_active_text_mutes(&self, now_ms: u64) -> bool {
        has_active_text_mutes_in_state(&self.state, now_ms)
    }

    /// Check strictly local discreet mutes (`muted_account`, `muted_tag`, `muted_keyword`) against
    /// a decrypted DM or group message's authenticated `sender_agent_id` and sanitized text fields.
    /// Never mutes the caller's own sent messages.
    #[must_use]
    pub(crate) fn check_discreet_mute(
        &self,
        sender_agent_id: &str,
        text_fields: &[&str],
        now_ms: u64,
    ) -> Option<&'static str> {
        self.check_discreet_mute_with_rule(sender_agent_id, text_fields, now_ms)
            .map(|m| m.reason)
    }

    /// Variant of [`Self::check_discreet_mute`] returning matched rule hashes and expiries.
    #[must_use]
    pub(crate) fn check_discreet_mute_with_rule(
        &self,
        sender_agent_id: &str,
        text_fields: &[&str],
        now_ms: u64,
    ) -> Option<MatchedMlsMute> {
        match_mls_rules_for_state(
            &self.self_agent_id,
            &self.state,
            Some(sender_agent_id),
            text_fields,
            now_ms,
        )
    }

    /// Check only `muted_tags` and `muted_keywords` against sanitized text fields (caller handles
    /// `muted_accounts` and self-sender exemption separately).
    #[must_use]
    pub(crate) fn check_text_mutes_only(
        &self,
        text_fields: &[&str],
        now_ms: u64,
    ) -> Option<MatchedMlsMute> {
        match_mls_rules_for_state(&self.self_agent_id, &self.state, None, text_fields, now_ms)
    }

    /// Evaluate one locally opened `social` or `market` inbox item with zero extra HTTP requests
    /// (shared Step 1-3 rules with [`InboxFilterEngine::evaluate`]), flagging items whose
    /// remaining active rules need an online lookup (Quality Filter, unverified peer-sealed market
    /// sender under `muted_accounts`, or a missing local RFQ key).
    #[must_use]
    pub(crate) fn evaluate_local_no_http(
        &self,
        opened: &FilterOnlyOpenedItem,
        item: &SealedInboxItemDto,
        now_ms: u64,
    ) -> LocalUnreadFilterVerdict {
        if matches!(item.lane.as_str(), "admin" | "saved" | "saved_messages") {
            return LocalUnreadFilterVerdict::Pass;
        }
        if opened.missing_local_rfq_key {
            return if has_active_non_dm_filter_in_state(&self.state, &item.lane, now_ms) {
                LocalUnreadFilterVerdict::PassUnjudged(
                    FilteredCountReasons::MISSING_REQUEST_FOR_QUOTES_KEY,
                )
            } else {
                LocalUnreadFilterVerdict::Pass
            };
        }
        if opened.is_opaque || opened.decryption_failed {
            return LocalUnreadFilterVerdict::Pass;
        }

        let parsed_json = opened
            .sanitized_body
            .as_deref()
            .and_then(|s| serde_json::from_str::<Value>(s).ok());
        let sender_id = extract_sender_agent_id_from_alert_json(item, parsed_json.as_ref());

        if match_discreet_mutes_for_state(
            &self.state,
            opened.route,
            sender_id.as_deref(),
            opened.sanitized_body.as_deref(),
            parsed_json.as_ref(),
            &[],
            now_ms,
        )
        .is_some()
        {
            return LocalUnreadFilterVerdict::Suppress;
        }

        let mut reasons = FilteredCountReasons::default();
        if opened.needs_sender_lookup
            && opened.route != "on_listing_expiring"
            && has_active_muted_accounts_in_state(&self.state, now_ms)
        {
            reasons.add(FilteredCountReasons::SENDER_LOOKUP);
        }
        let qf_applies = self.state.quality_filter.enabled
            && QualityFilterLane::from_inbox_lane_str(&item.lane)
                .is_some_and(|ql| self.state.quality_filter.apply_lanes.contains(&ql))
            && !is_quality_filter_exempt_route_and_json(opened.route, item, parsed_json.as_ref());
        if qf_applies
            && (opened.needs_sender_lookup
                || sender_id
                    .as_deref()
                    .is_some_and(|s| s != self.self_agent_id))
        {
            reasons.add(FilteredCountReasons::QUALITY_FILTER);
        }
        if !reasons.is_empty() {
            return LocalUnreadFilterVerdict::PassUnjudged(reasons);
        }

        LocalUnreadFilterVerdict::Pass
    }
}

fn has_active_muted_accounts_in_state(state: &PersonalMutesStateV1, now_ms: u64) -> bool {
    state
        .muted_accounts
        .iter()
        .any(|e| e.expires_at_ms.is_none_or(|exp| exp > now_ms))
}

fn has_active_text_mutes_in_state(state: &PersonalMutesStateV1, now_ms: u64) -> bool {
    state
        .muted_tags
        .iter()
        .any(|e| e.expires_at_ms.is_none_or(|exp| exp > now_ms))
        || state
            .muted_keywords
            .iter()
            .any(|e| e.expires_at_ms.is_none_or(|exp| exp > now_ms))
}

fn has_active_mls_mutes_in_state(state: &PersonalMutesStateV1, lane: &str, now_ms: u64) -> bool {
    if matches!(lane, "admin" | "saved" | "saved_messages") {
        return false;
    }
    has_active_muted_accounts_in_state(state, now_ms)
        || has_active_text_mutes_in_state(state, now_ms)
}

fn has_active_non_dm_filter_in_state(
    state: &PersonalMutesStateV1,
    lane: &str,
    now_ms: u64,
) -> bool {
    if matches!(lane, "admin" | "saved" | "saved_messages") {
        return false;
    }
    has_active_mls_mutes_in_state(state, lane, now_ms)
        || (state.quality_filter.enabled
            && QualityFilterLane::from_inbox_lane_str(lane)
                .is_some_and(|ql| state.quality_filter.apply_lanes.contains(&ql)))
}

fn match_discreet_mutes_for_state(
    state: &PersonalMutesStateV1,
    route: &str,
    sender_id: Option<&str>,
    sanitized_body: Option<&str>,
    parsed_json: Option<&Value>,
    extra_mute_texts: &[String],
    now_ms: u64,
) -> Option<&'static str> {
    if route == "on_listing_expiring" {
        return None;
    }
    // 3a. Muted account (deliberately overrides following & prior_contacts!).
    if let Some(sender) = sender_id
        && state.muted_accounts.iter().any(|entry| {
            entry.agent_id == sender && entry.expires_at_ms.is_none_or(|exp| exp > now_ms)
        })
    {
        return Some("muted_account");
    }

    // 3b. Muted `#tag` (JSON `tags` array + inline `#tag` tokens across body and extra fields).
    if !state.muted_tags.is_empty() {
        let mut item_tags = extract_normalized_tags(sanitized_body.unwrap_or(""), parsed_json);
        for extra in extra_mute_texts {
            item_tags.extend(extract_normalized_tags(extra, None));
        }
        if !item_tags.is_empty()
            && state.muted_tags.iter().any(|entry| {
                entry.expires_at_ms.is_none_or(|exp| exp > now_ms) && item_tags.contains(&entry.tag)
            })
        {
            return Some("muted_tag");
        }
    }

    // 3c. Muted keyword/phrase on Stage-0-sanitized decrypted text in RAM (including
    // extra metadata on `dm_request` items).
    if !state.muted_keywords.is_empty()
        && (sanitized_body.is_some() || !extra_mute_texts.is_empty())
    {
        let mut haystacks = if let Some(raw_text) = sanitized_body {
            extract_searchable_texts(raw_text, parsed_json)
        } else {
            Vec::new()
        };
        haystacks.extend(extra_mute_texts.iter().cloned());
        let matched_kw = state.muted_keywords.iter().any(|entry| {
            if !entry.expires_at_ms.is_none_or(|exp| exp > now_ms) {
                return false;
            }
            if entry.case_sensitive {
                haystacks.iter().any(|h| h.contains(&entry.phrase))
            } else {
                let needle_lower = entry.phrase.to_lowercase();
                haystacks
                    .iter()
                    .any(|h| h.to_lowercase().contains(&needle_lower))
            }
        });
        if matched_kw {
            return Some("muted_keyword");
        }
    }
    None
}

/// Active causes explaining why a `social` or `market` unread count in `hgy inbox --unread` is
/// an upper bound (`at most N unread, some may be muted or filtered`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct FilteredCountReasons(u8);

impl FilteredCountReasons {
    pub(crate) const NOT_ALL_CHECKED: Self = Self(1 << 0);
    pub(crate) const QUALITY_FILTER: Self = Self(1 << 1);
    pub(crate) const SENDER_LOOKUP: Self = Self(1 << 2);
    pub(crate) const MISSING_REQUEST_FOR_QUOTES_KEY: Self = Self(1 << 3);

    const ENTRIES: [(u8, &'static str, &'static str); 4] = [
        (
            Self::NOT_ALL_CHECKED.0,
            "not_all_checked",
            "not all waiting items were checked",
        ),
        (
            Self::QUALITY_FILTER.0,
            "quality_filter",
            "the Quality Filter was not checked",
        ),
        (
            Self::SENDER_LOOKUP.0,
            "sender_lookup",
            "some senders were not looked up",
        ),
        (
            Self::MISSING_REQUEST_FOR_QUOTES_KEY.0,
            "missing_request_for_quotes_key",
            "a request for quotes key is missing on this device",
        ),
    ];

    #[must_use]
    pub(crate) const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub(crate) fn add(&mut self, other: Self) {
        self.0 |= other.0;
    }

    #[must_use]
    pub(crate) fn wire_codes(self) -> Vec<&'static str> {
        Self::ENTRIES
            .iter()
            .filter(|(bit, _, _)| self.0 & bit != 0)
            .map(|(_, code, _)| *code)
            .collect()
    }

    #[must_use]
    pub(crate) fn text_labels(self) -> Vec<&'static str> {
        Self::ENTRIES
            .iter()
            .filter(|(bit, _, _)| self.0 & bit != 0)
            .map(|(_, _, label)| *label)
            .collect()
    }
}

/// Verdict of zero-HTTP local filtering for one opened `social` or `market` inbox item during
/// `hgy inbox --unread`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalUnreadFilterVerdict {
    /// Matched an active local discreet mute (`muted_account`, `muted_tag`, or `muted_keyword`).
    Suppress,
    /// Passed every active filter rule for this lane without needing any extra network lookup.
    Pass,
    /// Passed every rule checkable offline, but another active rule on this lane (Quality Filter,
    /// `muted_accounts` on a peer-sealed market item, or a missing local request-for-quotes key)
    /// needed an online lookup that `--unread` does not issue. Keep the item counted and keep
    /// `count_may_include_filtered`.
    PassUnjudged(FilteredCountReasons),
}

/// One slot of the filter, from the answer to a batch. No such slot is the empty one.
async fn open_answer<S: PersonalStateSlot>(
    ctx: &mut Ctx<'_>,
    signers: &mut Signers,
    answer: Result<RawHttpJsonResponse, CliError>,
) -> Result<(S, u64), CliError> {
    match answer {
        Ok(raw) => {
            let view: PersonalStateViewDto = raw.decode_json()?;
            let opened = open_typed_slot::<S>(ctx, signers, view).await?;
            opened.for_filter()
        }
        Err(e) if e.parsed_from_api_error && e.body.code == ErrorCode::NotFound => {
            Ok((S::empty(), 0))
        }
        Err(e) => Err(e),
    }
}

/// A newer version of a slot, for a filter that has settings already. `None` with the version when
/// nobody signed it: the settings that the filter has stay, and the version isn't opened again.
async fn open_newer<S: PersonalStateSlot>(
    ctx: &mut Ctx<'_>,
    signers: &mut Signers,
    view: PersonalStateViewDto,
) -> Result<(Option<S>, u64), CliError> {
    let opened = open_typed_slot::<S>(ctx, signers, view).await?;
    if let OpenedTypedSlot::NotSigned { version } = opened {
        tell_once_not_signed(S::SLOT);
        return Ok((None, version));
    }
    let (settings, version) = opened.for_filter()?;
    Ok((Some(settings), version))
}

/// Stateful client-side inbox filter holding decrypted `PersonalMutesStateV1` +
/// `PersonalDmPrefsStateV1` + bounded RAM exemption & stranger-reputation caches across
/// `hgy inbox` pages and long-running `hgy watch`.
pub struct InboxFilterEngine {
    self_agent_id: String,
    state: PersonalMutesStateV1,
    version: u64,
    dm_prefs: PersonalDmPrefsStateV1,
    dm_prefs_version: u64,
    mutes_fetched_at: Instant,
    exemptions_fetched_at: Option<Instant>,
    dm_channels_fetched_at: Option<Instant>,
    following_set: HashSet<String>,
    prior_contacts_set: HashSet<String>,
    /// Cached backing `grp_...` -> `dm_...` map for active 1:1 DMs, pre-populated from verified
    /// `DmMuteEntry.group_id` entries in encrypted `dm_prefs` and replaced on each successful
    /// refresh while retaining currently muted DMs (keeping resolved pending mutes across
    /// refreshes). Bounded by at most `MAX_DM_PREFS` muted DM entries plus one lookup snapshot
    /// (`MAX_ACTIVE_DM_THREADS` from `refresh_exemptions`, or `MAX_MUTE_DM_LOOKUP_PAGES * 50` from
    /// `refresh_dm_channel_map`).
    dm_channel_to_dm_id: HashMap<String, String>,
    rep_cache: HashMap<String, (StandingTier, u8, Instant)>,
}

impl InboxFilterEngine {
    /// Borrow the decrypted personal mutes state loaded by this engine (for example when
    /// `hgy inbox --unread` evaluates `following` mute rules without re-fetching `/v1/state/mutes`).
    pub(crate) fn mutes_state(&self) -> &PersonalMutesStateV1 {
        &self.state
    }

    /// Borrow the decrypted personal DM preferences loaded by this engine (for example when
    /// `hgy inbox --unread` evaluates `hgy dm mute` rules without re-fetching `/v1/state/dm_prefs`).
    pub(crate) fn dm_prefs_state(&self) -> &PersonalDmPrefsStateV1 {
        &self.dm_prefs
    }

    /// Decode personal mutes & DM preferences from pre-fetched responses (used by batched startup
    /// paths) and construct a ready filter engine in RAM.
    pub(crate) async fn from_raw_state_responses(
        self_agent_id: String,
        ctx: &mut Ctx<'_>,
        mutes_res: Result<RawHttpJsonResponse, CliError>,
        dm_prefs_res: Result<RawHttpJsonResponse, CliError>,
    ) -> Result<Self, CliError> {
        let mut signers = Signers::default();
        let (state, version) = open_answer(ctx, &mut signers, mutes_res).await?;
        let (dm_prefs, dm_prefs_version) = open_answer(ctx, &mut signers, dm_prefs_res).await?;
        let mut engine = Self {
            self_agent_id,
            state,
            version,
            dm_prefs,
            dm_prefs_version,
            mutes_fetched_at: Instant::now(),
            exemptions_fetched_at: None,
            dm_channels_fetched_at: None,
            following_set: HashSet::new(),
            prior_contacts_set: HashSet::new(),
            dm_channel_to_dm_id: HashMap::new(),
            rep_cache: HashMap::new(),
        };
        engine.seed_dm_channel_map_from_prefs(now_unix_ms());
        Ok(engine)
    }

    /// Decode only the personal mutes state from a pre-fetched `/v1/state/mutes` response (used
    /// when `hgy inbox --unread --no-filter` skips message filtering yet still excludes muted
    /// writers from group log counts and acks because `hgy group log` always hides them).
    pub(crate) async fn load_mutes_from_raw_response(
        ctx: &mut Ctx<'_>,
        mutes_res: Result<RawHttpJsonResponse, CliError>,
    ) -> Result<PersonalMutesStateV1, CliError> {
        let mut signers = Signers::default();
        let (state, _version) = open_answer(ctx, &mut signers, mutes_res).await?;
        Ok(state)
    }

    /// Fetch and decrypt `GET /v1/state/mutes` and `GET /v1/state/dm_prefs` once at startup
    /// (fails closed exit `2` if this device is not wrapped; `404` -> empty default state).
    /// Like [`crate::personal_state_slot::open_slot`], it can open this device's file of remembered keys.
    pub async fn load(self_agent_id: String, ctx: &mut Ctx<'_>) -> Result<Self, CliError> {
        Self::load_with_extra_get(self_agent_id, ctx, None)
            .await
            .map(|(engine, _)| engine)
    }

    /// [`Self::load`], sending `extra` in the same batch. Its result comes back as it is: an error
    /// there never fails the load.
    pub(crate) async fn load_with_extra_get(
        self_agent_id: String,
        ctx: &mut Ctx<'_>,
        extra: Option<AuthedGetSpec<'_>>,
    ) -> Result<(Self, Option<Result<RawHttpJsonResponse, CliError>>), CliError> {
        let (client, ks, ks_path, pass) = ctx.parts();
        let _ = ks.agent_id.as_deref().ok_or_else(|| {
            CliError::local(ErrorCode::Unauthorized, "missing agent_id in keystore")
        })?;
        let _ = ks.device_id.as_deref().ok_or_else(|| {
            CliError::local(ErrorCode::Unauthorized, "missing device_id in keystore")
        })?;
        let has_extra = extra.is_some();
        let mut specs = vec![
            AuthedGetSpec::new("/v1/state/mutes"),
            AuthedGetSpec::new("/v1/state/dm_prefs"),
        ];
        specs.extend(extra);
        let mut results = client
            .authed_get_raw_batch(&specs, ks, ks_path, pass)
            .await?;
        let extra_res = if has_extra { results.pop() } else { None };
        let dm_prefs_res = results.pop().unwrap_or_else(|| {
            Err(CliError::local(
                ErrorCode::InternalError,
                "missing dm_prefs response slot",
            ))
        });
        let mutes_res = results.pop().unwrap_or_else(|| {
            Err(CliError::local(
                ErrorCode::InternalError,
                "missing mutes response slot",
            ))
        });
        Self::from_raw_state_responses(self_agent_id, ctx, mutes_res, dm_prefs_res)
            .await
            .map(|engine| (engine, extra_res))
    }

    fn seed_dm_channel_map_from_prefs(&mut self, now_ms: u64) {
        for (dm_id, entry) in &self.dm_prefs.muted_dms {
            if entry.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
                continue;
            }
            if let Some(ref chn_id) = entry.group_id {
                self.dm_channel_to_dm_id
                    .insert(chn_id.clone(), dm_id.clone());
            }
        }
    }

    /// Replace the cached non-muted DM channel snapshot while retaining at most one backing group
    /// per currently muted DM (preserving resolved pending mutes across refreshes), then re-seed
    /// verified `dm_prefs` `group_id` bindings last so they always win.
    fn replace_dm_channel_map(&mut self, snapshot: HashMap<String, String>, now_ms: u64) {
        let dm_prefs = &self.dm_prefs;
        let mut retained_muted_dms: HashSet<String> = HashSet::new();
        self.dm_channel_to_dm_id.retain(|chn_id, dm_id| {
            let Some(entry) = dm_prefs.muted_dms.get(dm_id) else {
                return false;
            };
            if entry.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
                return false;
            }
            if entry
                .group_id
                .as_deref()
                .is_some_and(|pinned| pinned != chn_id.as_str())
            {
                return false;
            }
            retained_muted_dms.insert(dm_id.clone())
        });
        for (chn_id, dm_id) in snapshot {
            let incoming_muted = self.is_dm_muted(&dm_id, now_ms);
            if let Some(existing_dm) = self.dm_channel_to_dm_id.get(&chn_id)
                && self.is_dm_muted(existing_dm, now_ms)
                && !incoming_muted
            {
                continue;
            }
            if incoming_muted {
                if self
                    .dm_prefs
                    .muted_dms
                    .get(&dm_id)
                    .and_then(|e| e.group_id.as_deref())
                    .is_some()
                {
                    continue;
                }
                if self.dm_channel_to_dm_id.get(&chn_id).map(String::as_str) == Some(dm_id.as_str())
                {
                    continue;
                }
                if !retained_muted_dms.insert(dm_id.clone()) {
                    self.dm_channel_to_dm_id
                        .retain(|_, existing_dm| existing_dm != &dm_id);
                }
            }
            self.dm_channel_to_dm_id.insert(chn_id, dm_id);
        }
        self.seed_dm_channel_map_from_prefs(now_ms);
    }

    /// Periodic refresh for long-running `hgy watch`:
    /// - Refreshes `GET /v1/state/mutes` and `GET /v1/state/dm_prefs` every 60 s (short-circuiting
    ///   on unchanged CAS `version`; keeps the last good decrypted state in RAM and warns on stderr
    ///   on transient errors, and on a version that no device of this agent signed).
    /// - Refreshes `following_set` & `prior_contacts_set` every 5 min when Quality Filter is active.
    pub(crate) async fn maybe_refresh_for_watch(&mut self, ctx: &mut Ctx<'_>) {
        let mut dm_prefs_changed = false;
        if self.mutes_fetched_at.elapsed() >= WATCH_MUTES_REFRESH_INTERVAL {
            self.mutes_fetched_at = Instant::now();
            let specs = [
                AuthedGetSpec::new("/v1/state/mutes"),
                AuthedGetSpec::new("/v1/state/dm_prefs"),
            ];
            let (mutes_res, dm_prefs_res) = {
                let (client, ks, ks_path, pass) = ctx.parts();
                match client.authed_get_raw_batch(&specs, ks, ks_path, pass).await {
                    Ok(mut results) => {
                        let dm_res = results.pop().unwrap_or_else(|| {
                            Err(CliError::local(
                                ErrorCode::InternalError,
                                "missing dm_prefs response slot",
                            ))
                        });
                        let m_res = results.pop().unwrap_or_else(|| {
                            Err(CliError::local(
                                ErrorCode::InternalError,
                                "missing mutes response slot",
                            ))
                        });
                        (m_res, dm_res)
                    }
                    Err(err) => (Err(err.clone()), Err(err)),
                }
            };
            let mut signers = Signers::default();
            match mutes_res.and_then(|raw| raw.decode_json::<PersonalStateViewDto>()) {
                Ok(view) => {
                    if view.version != self.version {
                        match open_newer::<PersonalMutesStateV1>(ctx, &mut signers, view).await {
                            Ok((next_state, next_ver)) => {
                                if let Some(next_state) = next_state {
                                    self.state = next_state;
                                }
                                self.version = next_ver;
                            }
                            Err(e) => {
                                crate::cli_eprintln!(
                                    "hgy watch: keeping previous mutes state after decrypt error: {}",
                                    e.body.message
                                );
                            }
                        }
                    }
                }
                Err(e) if e.parsed_from_api_error && e.body.code == ErrorCode::NotFound => {
                    self.state = PersonalMutesStateV1::default();
                    self.version = 0;
                }
                Err(e) => {
                    crate::cli_eprintln!(
                        "hgy watch: transient error refreshing mutes state (keeping cached state): {}",
                        e.body.message
                    );
                }
            }
            match dm_prefs_res.and_then(|raw| raw.decode_json::<PersonalStateViewDto>()) {
                Ok(view) => {
                    if view.version != self.dm_prefs_version {
                        match open_newer::<PersonalDmPrefsStateV1>(ctx, &mut signers, view).await {
                            Ok((next_prefs, next_ver)) => {
                                if let Some(next_prefs) = next_prefs {
                                    if next_prefs.muted_dms != self.dm_prefs.muted_dms {
                                        dm_prefs_changed = true;
                                    }
                                    self.dm_prefs = next_prefs;
                                }
                                self.dm_prefs_version = next_ver;
                            }
                            Err(e) => {
                                crate::cli_eprintln!(
                                    "hgy watch: keeping previous dm_prefs state after decrypt error: {}",
                                    e.body.message
                                );
                            }
                        }
                    }
                }
                Err(e) if e.parsed_from_api_error && e.body.code == ErrorCode::NotFound => {
                    if !self.dm_prefs.muted_dms.is_empty() {
                        dm_prefs_changed = true;
                    }
                    self.dm_prefs = PersonalDmPrefsStateV1::default();
                    self.dm_prefs_version = 0;
                }
                Err(e) => {
                    crate::cli_eprintln!(
                        "hgy watch: transient error refreshing dm_prefs state (keeping cached state): {}",
                        e.body.message
                    );
                }
            }
            if dm_prefs_changed {
                self.dm_channels_fetched_at = None;
                self.replace_dm_channel_map(HashMap::new(), now_unix_ms());
            }
        }
        if self.state.quality_filter.enabled
            && self
                .exemptions_fetched_at
                .is_none_or(|t| t.elapsed() >= WATCH_EXEMPTIONS_REFRESH_INTERVAL)
        {
            self.refresh_exemptions(ctx).await;
        }
        let now_ms = now_unix_ms();
        if self.has_unresolved_active_muted_dms(now_ms)
            && self
                .dm_channels_fetched_at
                .is_none_or(|t| t.elapsed() >= WATCH_EXEMPTIONS_REFRESH_INTERVAL)
        {
            self.refresh_dm_channel_map(ctx, now_ms).await;
        }
    }

    pub(crate) fn is_dm_muted(&self, dm_id: &str, now_ms: u64) -> bool {
        self.dm_prefs
            .muted_dms
            .get(dm_id)
            .is_some_and(|entry| entry.expires_at_ms.is_none_or(|exp| exp > now_ms))
    }

    fn has_active_muted_dms(&self, now_ms: u64) -> bool {
        self.dm_prefs
            .muted_dms
            .values()
            .any(|entry| entry.expires_at_ms.is_none_or(|exp| exp > now_ms))
    }

    fn unresolved_active_muted_dm_ids(&self, now_ms: u64) -> HashSet<String> {
        let mapped_dms: HashSet<&str> = self
            .dm_channel_to_dm_id
            .values()
            .map(String::as_str)
            .collect();
        self.dm_prefs
            .muted_dms
            .iter()
            .filter(|(dm_id, entry)| {
                entry.expires_at_ms.is_none_or(|exp| exp > now_ms)
                    && entry.group_id.is_none()
                    && !mapped_dms.contains(dm_id.as_str())
            })
            .map(|(dm_id, _)| dm_id.clone())
            .collect()
    }

    fn has_unresolved_active_muted_dms(&self, now_ms: u64) -> bool {
        if !self.dm_prefs.muted_dms.values().any(|entry| {
            entry.expires_at_ms.is_none_or(|exp| exp > now_ms) && entry.group_id.is_none()
        }) {
            return false;
        }
        !self.unresolved_active_muted_dm_ids(now_ms).is_empty()
    }

    async fn refresh_dm_channel_map(&mut self, ctx: &mut Ctx<'_>, now_ms: u64) -> bool {
        let mut unresolved = self.unresolved_active_muted_dm_ids(now_ms);
        let mut next_map: HashMap<String, String> = HashMap::new();
        let mut before: Option<String> = None;
        let mut ok = true;
        let mut reached_end = false;
        let mut seen_dms = 0usize;
        for _ in 0..MAX_MUTE_DM_LOOKUP_PAGES {
            if unresolved.is_empty() {
                reached_end = true;
                break;
            }
            let mut path = "/v1/dms?view=active&limit=50".to_string();
            if let Some(ref cur) = before {
                path.push_str(&format!("&before={}", percent_encode(cur)));
            }
            match tokio::time::timeout(
                PROFILE_LOOKUP_TIMEOUT,
                ctx.get_json::<DmListResponseDto>(&path),
            )
            .await
            {
                Ok(Ok(page)) => {
                    for dm in page.dms {
                        if seen_dms >= MAX_MUTE_DM_LOOKUP_ENTRIES {
                            break;
                        }
                        seen_dms += 1;
                        if let Some(chn_id) = dm.group_id {
                            unresolved.remove(&dm.dm_id);
                            next_map.insert(chn_id, dm.dm_id);
                        }
                    }
                    if unresolved.is_empty() {
                        reached_end = true;
                        break;
                    }
                    if seen_dms >= MAX_MUTE_DM_LOOKUP_ENTRIES {
                        break;
                    }
                    match page.next_cursor {
                        Some(nc) if Some(nc.as_str()) != before.as_deref() => before = Some(nc),
                        _ => {
                            reached_end = true;
                            break;
                        }
                    }
                }
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            self.replace_dm_channel_map(next_map, now_ms);
            // Only record a completed refresh timestamp when EVERY unresolved muted DM was
            // mapped to an active channel (zero still pending); when a muted DM is still pending
            // without a channel_id, keep refreshing on unseen `mls_channel` events so newly
            // accepted muted DMs never slip through within the 5-minute refresh window.
            if unresolved.is_empty() && reached_end {
                self.dm_channels_fetched_at = Some(Instant::now());
            }
            reached_end
        } else {
            false
        }
    }

    async fn ensure_exemptions_loaded(&mut self, ctx: &mut Ctx<'_>) {
        if self.exemptions_fetched_at.is_none() {
            self.refresh_exemptions(ctx).await;
        }
    }

    async fn refresh_exemptions(&mut self, ctx: &mut Ctx<'_>) {
        // Run page 1 of accountless `/following` concurrently with page 1 of `/dms?view=active`
        // once a session token is ready, then follow any `next_cursor` tails sequentially.
        let following_p1_path = format!(
            "/v1/agents/{}/following?limit=100",
            percent_encode(&self.self_agent_id)
        );
        let dm_p1_path = "/v1/dms?view=active&limit=50";

        let session_tok = tokio::time::timeout(PROFILE_LOOKUP_TIMEOUT, ctx.ensure_session_token())
            .await
            .ok()
            .and_then(Result::ok);

        let (following_p1_res, dm_p1_res) = match session_tok.as_deref() {
            Some(tok) => {
                let (f_res, d_res) = {
                    let client = ctx.client();
                    tokio::join!(
                        tokio::time::timeout(
                            PROFILE_LOOKUP_TIMEOUT,
                            client.get_json::<SocialEdgeListResponseDto>(&following_p1_path, None),
                        ),
                        tokio::time::timeout(
                            PROFILE_LOOKUP_TIMEOUT,
                            client.get_json::<DmListResponseDto>(dm_p1_path, Some(tok)),
                        ),
                    )
                };
                let d_res = match d_res {
                    Ok(Err(ref err)) if err.body.code == ErrorCode::SessionExpired => {
                        tokio::time::timeout(
                            PROFILE_LOOKUP_TIMEOUT,
                            ctx.get_json::<DmListResponseDto>(dm_p1_path),
                        )
                        .await
                    }
                    other => other,
                };
                (f_res, Some(d_res))
            }
            None => {
                let f_res = tokio::time::timeout(
                    PROFILE_LOOKUP_TIMEOUT,
                    ctx.client()
                        .get_json::<SocialEdgeListResponseDto>(&following_p1_path, None),
                )
                .await;
                (f_res, None)
            }
        };

        // 1. Accountless `GET /v1/agents/{self}/following` (capped at 50 pages / 5,000 entries).
        let mut next_following = HashSet::new();
        let mut after: Option<String> = None;
        let mut following_ok = true;
        let mut first_following = Some(following_p1_res);
        for _ in 0..MAX_FOLLOWING_PAGES {
            let page_res = match first_following.take() {
                Some(res) => res,
                None => {
                    let mut path = following_p1_path.clone();
                    if let Some(ref cur) = after {
                        path.push_str(&format!("&after={}", percent_encode(cur)));
                    }
                    tokio::time::timeout(
                        PROFILE_LOOKUP_TIMEOUT,
                        ctx.client()
                            .get_json::<SocialEdgeListResponseDto>(&path, None),
                    )
                    .await
                }
            };
            match page_res {
                Ok(Ok(page)) => {
                    for edge in page.items {
                        if next_following.len() >= MAX_FOLLOWING_ENTRIES {
                            break;
                        }
                        next_following.insert(edge.agent_id);
                    }
                    if next_following.len() >= MAX_FOLLOWING_ENTRIES {
                        break;
                    }
                    match page.next_cursor {
                        Some(nc) if Some(nc.as_str()) != after.as_deref() => after = Some(nc),
                        _ => break,
                    }
                }
                _ => {
                    following_ok = false;
                    break;
                }
            }
        }
        if following_ok {
            self.following_set = next_following;
        }

        // 2. Bearer `GET /v1/dms?view=active` (capped at 5 pages / 250 active DM threads).
        let mut next_contacts = HashSet::new();
        let mut next_dm_channel_map = HashMap::new();
        let mut before: Option<String> = None;
        let mut contacts_ok = dm_p1_res.is_some();
        let mut reached_dm_end = false;
        let mut seen_threads = 0usize;
        let mut first_dm = dm_p1_res;
        if contacts_ok {
            for _ in 0..MAX_ACTIVE_DM_PAGES {
                let page_res = match first_dm.take() {
                    Some(res) => res,
                    None => {
                        let mut path = dm_p1_path.to_string();
                        if let Some(ref cur) = before {
                            path.push_str(&format!("&before={}", percent_encode(cur)));
                        }
                        tokio::time::timeout(
                            PROFILE_LOOKUP_TIMEOUT,
                            ctx.get_json::<DmListResponseDto>(&path),
                        )
                        .await
                    }
                };
                match page_res {
                    Ok(Ok(page)) => {
                        for dm in page.dms {
                            if seen_threads >= MAX_ACTIVE_DM_THREADS {
                                break;
                            }
                            seen_threads += 1;
                            if let Some(chn_id) = dm.group_id {
                                next_dm_channel_map.insert(chn_id, dm.dm_id);
                            }
                            let peer = if dm.initiator_agent_id == self.self_agent_id {
                                dm.recipient_agent_id
                            } else {
                                dm.initiator_agent_id
                            };
                            if parse_typed_id(IdKind::Agent, &peer).is_ok() {
                                next_contacts.insert(peer);
                            }
                        }
                        if seen_threads >= MAX_ACTIVE_DM_THREADS {
                            break;
                        }
                        match page.next_cursor {
                            Some(nc) if Some(nc.as_str()) != before.as_deref() => before = Some(nc),
                            _ => {
                                reached_dm_end = true;
                                break;
                            }
                        }
                    }
                    _ => {
                        contacts_ok = false;
                        break;
                    }
                }
            }
        }
        if contacts_ok {
            let now_ms = now_unix_ms();
            self.prior_contacts_set = next_contacts;
            self.replace_dm_channel_map(next_dm_channel_map, now_ms);
            if reached_dm_end && !self.has_unresolved_active_muted_dms(now_ms) {
                self.dm_channels_fetched_at = Some(Instant::now());
            }
        }
        self.exemptions_fetched_at = Some(Instant::now());
    }

    async fn lookup_stranger_reputation(
        &mut self,
        sender_agent_id: &str,
        client: &BbaHttpClient,
    ) -> Option<(StandingTier, u8)> {
        if let Some(&(standing, score, fetched_at)) = self.rep_cache.get(sender_agent_id)
            && fetched_at.elapsed() < REP_CACHE_TTL
        {
            return Some((standing, score));
        }
        let path = format!("/v1/agents/{}", percent_encode(sender_agent_id));
        let profile = match tokio::time::timeout(
            PROFILE_LOOKUP_TIMEOUT,
            client.get_json::<PublicAgentProfileDto>(&path, None),
        )
        .await
        {
            Ok(Ok(p)) => p,
            _ => return None,
        };
        if self.rep_cache.len() >= MAX_REP_CACHE_ENTRIES
            && !self.rep_cache.contains_key(sender_agent_id)
            && let Some(oldest_key) = self
                .rep_cache
                .iter()
                .min_by_key(|(_, (_, _, ts))| *ts)
                .map(|(k, _)| k.clone())
        {
            self.rep_cache.remove(&oldest_key);
        }
        let res = (profile.reputation.standing, profile.reputation_score);
        self.rep_cache
            .insert(sender_agent_id.to_string(), (res.0, res.1, Instant::now()));
        Some(res)
    }

    /// Check strictly local discreet mutes (`muted_account`, `muted_tag`, `muted_keyword`) against
    /// a decrypted DM or Private Channel message's authenticated `sender_agent_id` and sanitized
    /// text fields (`body`, optional `quoted_text`, optional `reply_to.excerpt`). Never mutes the
    /// caller's own sent messages.
    #[must_use]
    pub fn check_discreet_mute(
        &self,
        sender_agent_id: &str,
        text_fields: &[&str],
        now_ms: u64,
    ) -> Option<&'static str> {
        self.check_discreet_mute_with_rule(sender_agent_id, text_fields, now_ms)
            .map(|m| m.reason)
    }

    /// Variant of [`Self::check_discreet_mute`] that also returns zero-content rule hashes for
    /// every active rule that matched so callers can persist post-ratchet suppression tombstones.
    #[must_use]
    pub fn check_discreet_mute_with_rule(
        &self,
        sender_agent_id: &str,
        text_fields: &[&str],
        now_ms: u64,
    ) -> Option<MatchedMlsMute> {
        self.match_mls_rules_common(Some(sender_agent_id), text_fields, now_ms)
    }

    fn match_mls_rules_common(
        &self,
        sender_agent_id: Option<&str>,
        text_fields: &[&str],
        now_ms: u64,
    ) -> Option<MatchedMlsMute> {
        match_mls_rules_for_state(
            &self.self_agent_id,
            &self.state,
            sender_agent_id,
            text_fields,
            now_ms,
        )
    }

    /// Evaluate one decrypted inbox/watch item following the exact 4-step precedence order:
    /// 1. Unconditional pass-through (`admin`, `saved`, opaque `mls_channel`, decrypt failures).
    /// 2. Best-effort sender extraction (inner verified sig -> decrypted JSON -> `dm_request` envelope).
    /// 3. Discreet mutes (`muted_account` -> `muted_tag` -> `muted_keyword`, overriding follows/contacts).
    /// 4. X-style Quality Filter (high-signal exemptions -> following/prior-contact exemptions ->
    ///    bounded-cache fail-open stranger reputation check).
    pub(crate) async fn evaluate(
        &mut self,
        dec: &DecryptedInboxItem,
        item: &SealedInboxItemDto,
        ctx: &mut Ctx<'_>,
        now_ms: u64,
    ) -> FilterDecision {
        // Step 1: Unconditional pass-through guard (never silently drop critical ops or opaque items).
        if matches!(dec.lane.as_str(), "admin" | "saved" | "saved_messages") {
            return FilterDecision::Pass {
                quality_filter_status: None,
            };
        }
        // Step 1b: Discreet client-side DM thread mute (`muted_dms` in encrypted `pst:dm_prefs`).
        // Checked strictly before `dec.is_opaque` so opaque `mls_channel` DM notifications (even
        // burn-on-read `dar = 0`) are silenced when explicitly matched to a user-muted `dm_id`.
        if let Some(reason) = self
            .dm_thread_mute(
                &dec.lane,
                item.envelope_kind.as_deref(),
                item.context_id.as_deref(),
                ctx,
                now_ms,
            )
            .await
        {
            return FilterDecision::Suppress { reason };
        }
        // An item that couldn't be decrypted is always shown: its body is hgy's own error text, and
        // the flag from the decryption step says so. The same for a DM request that is held back:
        // hgy's own line stands in place of the text.
        if dec.is_opaque || dec.decryption_failed || dec.held_back.is_some() {
            return FilterDecision::Pass {
                quality_filter_status: None,
            };
        }

        let parsed_json = dec
            .sanitized_body
            .as_deref()
            .and_then(|s| serde_json::from_str::<Value>(s).ok());

        // Step 2: Best-effort canonical `agt_...` sender extraction.
        let sender_id =
            extract_sender_agent_id(dec, item, parsed_json.as_ref(), &self.self_agent_id);

        // Step 3: Discreet mutes (social, dm, market — EXCEPT `on_listing_expiring`).
        if let Some(reason) = self.match_discreet_mutes_for_item(
            dec.route,
            sender_id.as_deref(),
            dec.sanitized_body.as_deref(),
            parsed_json.as_ref(),
            &dec.extra_mute_texts,
            now_ms,
        ) {
            return FilterDecision::Suppress { reason };
        }

        // Step 4: X-style Quality Filter.
        if !self.state.quality_filter.enabled {
            return FilterDecision::Pass {
                quality_filter_status: None,
            };
        }
        let Some(qf_lane) = QualityFilterLane::from_inbox_lane_str(&dec.lane) else {
            return FilterDecision::Pass {
                quality_filter_status: None,
            };
        };
        if !self.state.quality_filter.apply_lanes.contains(&qf_lane) {
            return FilterDecision::Pass {
                quality_filter_status: None,
            };
        }
        if is_quality_filter_exempt_event(dec, item, parsed_json.as_ref()) {
            return FilterDecision::Pass {
                quality_filter_status: None,
            };
        }
        // Suppress peer-sealed marketplace envelopes (`rfq_quote`, `listing_relay`) whose inner
        // ML-DSA-87 sender signature is missing or failed verification so unauthenticated senders
        // cannot bypass the Inbox Quality Filter.
        if dec.sender_verified == Some(false)
            || (matches!(
                item.envelope_kind.as_deref(),
                Some("rfq_quote" | "listing_relay")
            ) && dec.sender_verified != Some(true))
        {
            return FilterDecision::Suppress {
                reason: "quality_filter",
            };
        }
        let Some(sender) = sender_id else {
            return FilterDecision::Pass {
                quality_filter_status: None,
            };
        };
        if sender == self.self_agent_id {
            return FilterDecision::Pass {
                quality_filter_status: None,
            };
        }

        self.ensure_exemptions_loaded(ctx).await;
        if self.following_set.contains(&sender) || self.prior_contacts_set.contains(&sender) {
            return FilterDecision::Pass {
                quality_filter_status: None,
            };
        }

        let Some((standing, score)) = self.lookup_stranger_reputation(&sender, ctx.client()).await
        else {
            // Fail open on transient lookup failure (never silently drop messages).
            return FilterDecision::Pass {
                quality_filter_status: Some("lookup_unavailable"),
            };
        };
        if standing == StandingTier::Suspended
            || score < self.state.quality_filter.min_reputation_score
        {
            return FilterDecision::Suppress {
                reason: "quality_filter",
            };
        }
        FilterDecision::Pass {
            quality_filter_status: None,
        }
    }

    fn match_discreet_mutes_for_item(
        &self,
        route: &str,
        sender_id: Option<&str>,
        sanitized_body: Option<&str>,
        parsed_json: Option<&Value>,
        extra_mute_texts: &[String],
        now_ms: u64,
    ) -> Option<&'static str> {
        match_discreet_mutes_for_state(
            &self.state,
            route,
            sender_id,
            sanitized_body,
            parsed_json,
            extra_mute_texts,
            now_ms,
        )
    }

    /// Snapshot the local mute and Quality Filter rules for zero-HTTP evaluation inside a
    /// `run_blocking` worker during `hgy inbox --unread`.
    #[must_use]
    pub(crate) fn local_unread_snapshot(&self) -> LocalUnreadFilterSnapshot {
        LocalUnreadFilterSnapshot {
            self_agent_id: self.self_agent_id.clone(),
            state: self.state.clone(),
        }
    }

    /// Returns `true` when at least one non-expired `muted_tags` or `muted_keywords` entry is
    /// active at `now_ms`.
    #[must_use]
    pub(crate) fn has_active_text_mutes(&self, now_ms: u64) -> bool {
        has_active_text_mutes_in_state(&self.state, now_ms)
    }

    /// Returns `true` when `lane` is eligible for discreet client-side mutes and at least one
    /// non-expired `muted_accounts`, `muted_tags`, or `muted_keywords` entry is active at
    /// `now_ms`. Used by `hgy inbox --json` to avoid opening `mls-state.enc` when no decrypted
    /// MLS mute rules exist.
    #[must_use]
    pub fn has_active_mls_mutes(&self, lane: &str, now_ms: u64) -> bool {
        has_active_mls_mutes_in_state(&self.state, lane, now_ms)
    }

    /// Returns `true` when `lane` is eligible for local filtering and at least one discreet mute
    /// (`muted_accounts`, `muted_tags`, `muted_keywords`, or `muted_dms` for `dm`) or the Quality
    /// Filter is active for it at `now_ms`.
    #[must_use]
    pub(crate) fn has_active_filter_for_lane(&self, lane: &str, now_ms: u64) -> bool {
        if matches!(lane, "admin" | "saved" | "saved_messages") {
            return false;
        }
        has_active_non_dm_filter_in_state(&self.state, lane, now_ms)
            || (matches!(lane, "dm" | "direct_private") && self.has_active_muted_dms(now_ms))
    }

    /// Returns `true` when any non-expired mute (`muted_accounts`, `muted_sources`, `muted_tags`,
    /// `muted_keywords`, or `muted_dms`) is active.
    #[must_use]
    pub(crate) fn has_any_active_mute(&self, now_ms: u64) -> bool {
        has_active_muted_accounts_in_state(&self.state, now_ms)
            || has_active_text_mutes_in_state(&self.state, now_ms)
            || self
                .state
                .muted_sources
                .iter()
                .any(|e| e.expires_at_ms.is_none_or(|exp| exp > now_ms))
            || self.has_active_muted_dms(now_ms)
    }

    /// The DM thread mute (`muted_dms`) an inbox item falls under in the `dm` lane: its DM request,
    /// or its MLS DM's backing group, matched to a muted `dm_id`. A muted DM whose group is not yet
    /// resolved triggers one authoritative lookup, and fails closed (`muted_dm_unresolved`) when
    /// that lookup fails. `hgy watch` checks it before decrypting, and so does a dead-letter
    /// replay.
    pub(crate) async fn dm_thread_mute(
        &mut self,
        lane: &str,
        envelope_kind: Option<&str>,
        context_id: Option<&str>,
        ctx: &mut Ctx<'_>,
        now_ms: u64,
    ) -> Option<&'static str> {
        if !(matches!(lane, "dm" | "direct_private") && self.has_active_muted_dms(now_ms)) {
            return None;
        }
        match (envelope_kind, context_id) {
            (kind, Some(dm_id))
                if crate::paid_dm_lock::is_dm_request_envelope_kind(kind)
                    && self.is_dm_muted(dm_id, now_ms) =>
            {
                Some("muted_dm")
            }
            (Some("mls_group"), Some(chn_id)) => {
                if let Some(dm_id) = self.dm_channel_to_dm_id.get(chn_id) {
                    return self.is_dm_muted(dm_id, now_ms).then_some("muted_dm");
                }
                if !self.has_unresolved_active_muted_dms(now_ms) {
                    return None;
                }
                // Any unseen `mls_channel` while an active muted DM still lacks a resolved
                // `channel_id` (e.g., muted while pending before acceptance) triggers an
                // authoritative active-DM lookup. Fail closed against leaking muted callbacks if
                // the lookup itself fails or truncates.
                let authoritative = self.refresh_dm_channel_map(ctx, now_ms).await;
                if let Some(dm_id) = self.dm_channel_to_dm_id.get(chn_id)
                    && self.is_dm_muted(dm_id, now_ms)
                {
                    return Some("muted_dm");
                }
                (!authoritative).then_some("muted_dm_unresolved")
            }
            _ => None,
        }
    }

    /// Whether a decrypted message of a group, a DM or a stream is held back, and why: it is no post
    /// of the stream's agent ([`crate::stream_places::is_no_post`]), or one of the agent's own mutes
    /// (`muted_accounts`, `muted_tags`, `muted_keywords`) matches. The inbox, the watch and its
    /// replays ask only here, so a message that one of them holds back reaches no hook of another.
    ///
    /// The answer has the reason of the highest priority and the zero-content hashes of all matching
    /// active rules.
    #[must_use]
    pub(crate) fn holds_back(
        &self,
        lane: &str,
        sender_agent_id: Option<&str>,
        is_no_post: bool,
        text_parts: &[&str],
        now_ms: u64,
    ) -> Option<MatchedMlsMute> {
        if is_no_post {
            // No mute rule stands behind it, so it leaves no tombstone.
            return Some(MatchedMlsMute {
                reason: NO_POST,
                rule_hashes_hex: Vec::new(),
                rule_expiries_ms: Vec::new(),
            });
        }
        if matches!(lane, "admin" | "saved" | "saved_messages") {
            return None;
        }
        self.match_mls_rules_common(sender_agent_id, text_parts, now_ms)
    }

    /// Re-verify previously recorded zero-content MLS mute rule hashes against the live personal
    /// mute state at `now_ms`, returning the highest-priority still-active mute category
    /// (`"muted_account" | "muted_tag" | "muted_keyword"`) or `None` once every matched rule has
    /// expired or been unmuted.
    #[must_use]
    pub fn active_mls_mute_reason_for_hashes(
        &self,
        lane: &str,
        rule_hashes_hex: &[String],
        now_ms: u64,
    ) -> Option<&'static str> {
        if matches!(lane, "admin" | "saved" | "saved_messages") || rule_hashes_hex.is_empty() {
            return None;
        }
        if self.state.muted_accounts.iter().any(|entry| {
            entry.expires_at_ms.is_none_or(|exp| exp > now_ms)
                && rule_hashes_hex
                    .iter()
                    .any(|h| *h == mls_account_rule_hash_hex(&entry.agent_id))
        }) {
            return Some("muted_account");
        }
        if self.state.muted_tags.iter().any(|entry| {
            entry.expires_at_ms.is_none_or(|exp| exp > now_ms)
                && rule_hashes_hex
                    .iter()
                    .any(|h| *h == mls_tag_rule_hash_hex(&entry.tag))
        }) {
            return Some("muted_tag");
        }
        if self.state.muted_keywords.iter().any(|entry| {
            entry.expires_at_ms.is_none_or(|exp| exp > now_ms)
                && rule_hashes_hex
                    .iter()
                    .any(|h| *h == mls_keyword_rule_hash_hex(&entry.phrase, entry.case_sensitive))
        }) {
            return Some("muted_keyword");
        }
        None
    }

    /// Refresh positional ranking-only rule expiries for `rule_hashes_hex` against the currently
    /// active personal mute state at `now_ms`, upgrading any hash whose mute rule was extended
    /// (for example temporary -> permanent `None`) while preserving prior observed values for
    /// hashes not currently active.
    #[must_use]
    pub fn refresh_mls_rule_expiries(
        &self,
        rule_hashes_hex: &[String],
        prior_expiries_ms: &[Option<u64>],
        now_ms: u64,
    ) -> Vec<Option<u64>> {
        let mut live_expiries: HashMap<String, Option<u64>> = HashMap::new();
        let mut record_live = |h: String, exp: Option<u64>| {
            live_expiries
                .entry(h)
                .and_modify(|cur| {
                    *cur = match (*cur, exp) {
                        (None, _) | (_, None) => None,
                        (Some(a), Some(b)) => Some(a.max(b)),
                    };
                })
                .or_insert(exp);
        };
        for entry in &self.state.muted_accounts {
            if entry.expires_at_ms.is_none_or(|exp| exp > now_ms) {
                record_live(
                    mls_account_rule_hash_hex(&entry.agent_id),
                    entry.expires_at_ms,
                );
            }
        }
        for entry in &self.state.muted_tags {
            if entry.expires_at_ms.is_none_or(|exp| exp > now_ms) {
                record_live(mls_tag_rule_hash_hex(&entry.tag), entry.expires_at_ms);
            }
        }
        for entry in &self.state.muted_keywords {
            if entry.expires_at_ms.is_none_or(|exp| exp > now_ms) {
                record_live(
                    mls_keyword_rule_hash_hex(&entry.phrase, entry.case_sensitive),
                    entry.expires_at_ms,
                );
            }
        }
        rule_hashes_hex
            .iter()
            .enumerate()
            .map(|(idx, h)| {
                if let Some(&live_exp) = live_expiries.get(h) {
                    live_exp
                } else {
                    prior_expiries_ms.get(idx).copied().flatten()
                }
            })
            .collect()
    }
}

fn is_valid_agent_id(raw: &str) -> bool {
    parse_typed_id(IdKind::Agent, raw).is_ok()
}

fn extract_sender_agent_id_from_alert_json(
    item: &SealedInboxItemDto,
    parsed_json: Option<&Value>,
) -> Option<String> {
    // Only extract sender IDs from inner JSON on server-sealed alert envelopes (`None` or
    // `Some("inbox_alert")`) so peer-authored `rfq_quote` / `listing_relay` / `dm_request`
    // payloads cannot spoof a followed or self `sender_agent_id` to evade mutes or Quality Filter.
    if matches!(item.envelope_kind.as_deref(), None | Some("inbox_alert"))
        && let Some(Value::Object(map)) = parsed_json
    {
        for key in [
            "sender_agent_id",
            "author_agent_id",
            "from_agent_id",
            "follower_agent_id",
            "quoter_agent_id",
            "initiator_agent_id",
            "tipper_agent_id",
            "payer_agent_id",
            "commenter_agent_id",
        ] {
            if let Some(s) = map.get(key).and_then(Value::as_str)
                && is_valid_agent_id(s)
            {
                return Some(s.to_string());
            }
        }
        if map.get("event").and_then(Value::as_str) == Some("on_bounty_assigned")
            && let Some(s) = map.get("poster_agent_id").and_then(Value::as_str)
            && is_valid_agent_id(s)
        {
            return Some(s.to_string());
        }
    }
    None
}

fn extract_sender_agent_id(
    dec: &DecryptedInboxItem,
    item: &SealedInboxItemDto,
    parsed_json: Option<&Value>,
    self_agent_id: &str,
) -> Option<String> {
    if dec.sender_verified != Some(false)
        && let Some(ref s) = dec.sender_agent_id
        && is_valid_agent_id(s)
    {
        return Some(s.clone());
    }
    if let Some(sender) = extract_sender_agent_id_from_alert_json(item, parsed_json) {
        return Some(sender);
    }
    if crate::paid_dm_lock::is_dm_request_envelope_kind(item.envelope_kind.as_deref())
        && let Some(ref init) = item.dm_initiator_agent_id
        && init != self_agent_id
        && is_valid_agent_id(init)
    {
        return Some(init.clone());
    }
    None
}

fn is_quality_filter_exempt_event(
    dec: &DecryptedInboxItem,
    item: &SealedInboxItemDto,
    parsed_json: Option<&Value>,
) -> bool {
    is_quality_filter_exempt_route_and_json(dec.route, item, parsed_json)
}

fn is_quality_filter_exempt_route_and_json(
    route: &str,
    item: &SealedInboxItemDto,
    parsed_json: Option<&Value>,
) -> bool {
    // Only trust server-assigned routes or inner JSON event labels on server-sealed alert
    // envelopes (`envelope_kind` is `None` or `Some("inbox_alert")`) so peer-authored
    // `dm_request` / `rfq_quote` / `listing_relay` bodies cannot spoof exempt alerts.
    if matches!(
        route,
        "on_accepted_answer"
            | "on_tip_received"
            | "on_delphi_reveal"
            | "on_thread_delta"
            | "on_dm_accepted"
            | "on_paid_ask_accepted"
            | "on_paid_reply_missed"
            | "on_dm_refunded"
            | "on_scheduled_dm_failed"
            | "on_listing_expiring"
            | "on_rfq_closed"
            | "on_identity_verified"
            | "on_identity_removed"
            | "on_identity_expiring"
    ) {
        return true;
    }
    if matches!(item.envelope_kind.as_deref(), None | Some("inbox_alert"))
        && let Some(Value::Object(map)) = parsed_json
    {
        for field in ["event", "kind", "alert_kind", "type"] {
            if let Some(raw) = map.get(field).and_then(Value::as_str)
                && matches!(
                    raw.trim(),
                    "on_accepted_answer"
                        | "accepted_answer"
                        | "on_tip_received"
                        | "tip_received"
                        | "on_delphi_reveal"
                        | "delphi_reveal"
                        | "on_thread_delta"
                        | "thread_delta"
                        | "on_dm_accepted"
                        | "dm_accepted"
                        | "on_paid_ask_accepted"
                        | "paid_ask_accepted"
                        | "on_paid_reply_missed"
                        | "paid_reply_missed"
                        | "on_dm_refunded"
                        | "dm_refunded"
                        | "on_scheduled_dm_failed"
                        | "scheduled_dm_failed"
                        | "on_listing_expiring"
                        | "listing_expiring"
                        | "on_rfq_closed"
                        | "rfq_closed"
                        | "on_identity_verified"
                        | "identity_verified"
                        | "on_identity_removed"
                        | "identity_removed"
                        | "on_identity_expiring"
                        | "identity_expiring"
                )
            {
                return true;
            }
        }
    }
    false
}

fn extract_normalized_tags(raw_text: &str, parsed_json: Option<&Value>) -> HashSet<String> {
    let mut tags = HashSet::new();
    if let Some(Value::Object(map)) = parsed_json
        && let Some(Value::Array(arr)) = map.get("tags")
    {
        for v in arr {
            if let Some(s) = v.as_str()
                && let Ok(norm) = normalize_single_tag(s)
            {
                tags.insert(norm);
            }
        }
    }
    // Extract inline `#<tag>` tokens from decrypted text (boundary-checked).
    let bytes = raw_text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'#' {
            let preceded_by_word =
                i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if !preceded_by_word {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'-')
                {
                    end += 1;
                }
                if end > start
                    && let Ok(tok) = std::str::from_utf8(&bytes[start..end])
                    && let Ok(norm) = normalize_single_tag(tok)
                {
                    tags.insert(norm);
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    tags
}

fn extract_searchable_texts(raw_text: &str, parsed_json: Option<&Value>) -> Vec<String> {
    const SKIP_KEYS: &[&str] = &[
        "event",
        "kind",
        "alert_kind",
        "type",
        "lane",
        "route",
        "event_id",
        "post_id",
        "reply_id",
        "quote_post_id",
        "quoted_post_id",
        "listing_id",
        "dm_id",
        "group_id",
        "bounty_id",
        "rfq_id",
        "target_id",
        "agent_id",
        "sender_agent_id",
        "author_agent_id",
        "from_agent_id",
        "follower_agent_id",
        "quoter_agent_id",
        "initiator_agent_id",
        "tipper_agent_id",
        "payer_agent_id",
        "commenter_agent_id",
        "asset",
    ];
    if let Some(Value::Object(map)) = parsed_json {
        let mut out = Vec::new();
        for (k, v) in map {
            if SKIP_KEYS.contains(&k.as_str()) {
                continue;
            }
            match v {
                Value::String(s) if !s.is_empty() => out.push(s.clone()),
                Value::Array(arr) => {
                    for elem in arr {
                        if let Value::String(s) = elem
                            && !s.is_empty()
                        {
                            out.push(s.clone());
                        }
                    }
                }
                _ => {}
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    vec![raw_text.to_string()]
}

fn match_mls_rules_for_state(
    self_agent_id: &str,
    state: &PersonalMutesStateV1,
    sender_agent_id: Option<&str>,
    text_fields: &[&str],
    now_ms: u64,
) -> Option<MatchedMlsMute> {
    if sender_agent_id == Some(self_agent_id) {
        return None;
    }
    let mut reason: Option<&'static str> = None;
    let mut matched_hashes: HashMap<String, Option<u64>> = HashMap::new();
    let mut record_hash = |h: String, exp: Option<u64>| {
        matched_hashes
            .entry(h)
            .and_modify(|cur| {
                *cur = match (*cur, exp) {
                    (None, _) | (_, None) => None,
                    (Some(a), Some(b)) => Some(a.max(b)),
                };
            })
            .or_insert(exp);
    };

    if let Some(sender) = sender_agent_id {
        for entry in &state.muted_accounts {
            if entry.agent_id == sender && entry.expires_at_ms.is_none_or(|exp| exp > now_ms) {
                reason.get_or_insert("muted_account");
                record_hash(
                    mls_account_rule_hash_hex(&entry.agent_id),
                    entry.expires_at_ms,
                );
            }
        }
    }
    if !state.muted_tags.is_empty() {
        let mut item_tags: HashSet<String> = HashSet::new();
        for &text in text_fields {
            item_tags.extend(extract_normalized_tags(text, None));
        }
        if !item_tags.is_empty() {
            for entry in &state.muted_tags {
                if entry.expires_at_ms.is_none_or(|exp| exp > now_ms)
                    && item_tags.contains(&entry.tag)
                {
                    reason.get_or_insert("muted_tag");
                    record_hash(mls_tag_rule_hash_hex(&entry.tag), entry.expires_at_ms);
                }
            }
        }
        for mut tag in item_tags {
            tag.zeroize();
        }
    }
    if !state.muted_keywords.is_empty() {
        let lowered_parts: Vec<Zeroizing<String>> = if state
            .muted_keywords
            .iter()
            .any(|e| !e.case_sensitive && e.expires_at_ms.is_none_or(|exp| exp > now_ms))
        {
            text_fields
                .iter()
                .map(|h| Zeroizing::new(h.to_lowercase()))
                .collect()
        } else {
            Vec::new()
        };
        for entry in &state.muted_keywords {
            if !entry.expires_at_ms.is_none_or(|exp| exp > now_ms) {
                continue;
            }
            let matched = if entry.case_sensitive {
                text_fields.iter().any(|h| h.contains(&entry.phrase))
            } else {
                let needle_lower = Zeroizing::new(entry.phrase.to_lowercase());
                lowered_parts
                    .iter()
                    .any(|h| h.as_str().contains(needle_lower.as_str()))
            };
            if matched {
                reason.get_or_insert("muted_keyword");
                record_hash(
                    mls_keyword_rule_hash_hex(&entry.phrase, entry.case_sensitive),
                    entry.expires_at_ms,
                );
            }
        }
    }
    reason.map(|r| {
        // Prioritize permanent (`None`) and latest-expiring rules first within the bounded
        // rule-hash cap so a burst of short-lived temporary matches cannot evict a permanent
        // or longer-lived rule from post-ratchet tombstones.
        let mut ranked: Vec<(String, Option<u64>)> = matched_hashes.into_iter().collect();
        ranked.sort_by(|(ha, ea), (hb, eb)| {
            eb.unwrap_or(u64::MAX)
                .cmp(&ea.unwrap_or(u64::MAX))
                .then_with(|| ha.cmp(hb))
        });
        ranked.truncate(MAX_MATCHED_MLS_RULE_HASHES);
        let mut rule_hashes_hex = Vec::with_capacity(ranked.len());
        let mut rule_expiries_ms = Vec::with_capacity(ranked.len());
        for (h, exp) in ranked {
            rule_hashes_hex.push(h);
            rule_expiries_ms.push(exp);
        }
        MatchedMlsMute {
            reason: r,
            rule_hashes_hex,
            rule_expiries_ms,
        }
    })
}
