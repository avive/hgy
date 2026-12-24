//! Encrypted `feeds` slot I/O, ID-bound optimistic CAS retry loop, source-argument resolution,
//! Shareable Folder import, and read-only local MLS watermark lookup for `hgy feed` (`CMY-18`,
//! Design Doc 07 §1).
//!
//! Shared between `cmd_feed` (management commands and `mark-read`) and future `hgy feed read`.

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_social::screen_outbound_arg;
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::keystore::LocalKeystoreState;
use crate::mls_state::LocalMlsStateV2;
use crate::personal_state_slot::{PersonalStateSlot, fetch_slot, mutate_slot};
use crate::{bad_input, is_valid_board_slug};
use bba_crypto::random_bytes;
use bba_proto::{
    BoardSummaryDto, CommunityViewDto, DmListResponseDto, ErrorCode, FeedMutationOp,
    FeedSourceKind, GroupAccessDto, IdKind, NamedFeedV1, NamedFeedsDocV1, NamedFeedsError,
    NamedListViewDto, PublicAgentProfileDto, ShareableFolderViewDto, format_feed_hex_id,
    format_typed_id, is_valid_feed_name, parse_typed_id,
};
use bba_safety::{sanitize_pure_text, scan_outbound_dlp, validate_username_lookup_syntax};
use serde_json::Value;
use std::path::Path;
use zeroize::Zeroizing;

pub(crate) const FEEDS_SLOT: &str = "feeds";
/// Optional client-owned `FeedSourceV1.extra` field recording an active DM's backing `grp_...`
/// channel ID at add time so `hgy feed mark-read` maps `dm_...` to local
/// `unfiltered_read_watermarks` with zero network requests (Design Doc 07 §1.3 & §1.4).
pub(crate) const HGY_DM_GROUP_ID_EXTRA_KEY: &str = "hgy_dm_group_id";
const MAX_FEEDS_CAS_ATTEMPTS: usize = 3;

/// Canonical resolved feed source produced at `create`/`add`/`--from-folder` time.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedFeedSource {
    pub(crate) kind: FeedSourceKind,
    pub(crate) target_ref: String,
    pub(crate) label: Option<String>,
    /// Optional backing `grp_...` ID for active 1:1 DM sources.
    pub(crate) dm_group_id: Option<String>,
}

impl ResolvedFeedSource {
    pub(crate) fn simple(kind: FeedSourceKind, target_ref: String, label: Option<String>) -> Self {
        Self {
            kind,
            target_ref,
            label,
            dm_group_id: None,
        }
    }

    pub(crate) fn into_source(self, sid: String) -> bba_proto::FeedSourceV1 {
        let mut src = bba_proto::FeedSourceV1::new(sid, self.kind, self.target_ref, self.label);
        if let Some(grp_id) = self.dm_group_id {
            src.extra
                .insert(HGY_DM_GROUP_ID_EXTRA_KEY.to_string(), Value::String(grp_id));
        }
        src
    }
}

pub(crate) fn map_named_feeds_err(err: NamedFeedsError) -> CliError {
    let mut cli_err = CliError::local(err.error_code(), err.to_string());
    if let Some(hint) = err.hint() {
        cli_err.body = cli_err.body.with_hint(hint);
    }
    cli_err
}

pub(crate) fn fresh_feed_hex_id() -> Result<String, CliError> {
    let raw = random_bytes::<8>()
        .map_err(|e| CliError::local(ErrorCode::InternalError, format!("rng error: {e}")))?;
    Ok(format_feed_hex_id(raw))
}

/// Screen a feed name against raw and post-NFKC outbound DLP before enforcing the canonical
/// `^[a-z0-9][a-z0-9-]{0,31}$` grammar (Design Doc 07 §1.2–§1.4).
pub(crate) fn validate_feed_name_arg(raw: &str) -> Result<String, CliError> {
    scan_outbound_dlp(raw)?;
    let clean = sanitize_pure_text(raw)?;
    scan_outbound_dlp(&clean)?;
    if !is_valid_feed_name(raw) {
        return Err(map_named_feeds_err(NamedFeedsError::InvalidFeedName {
            name: raw.to_string(),
        }));
    }
    Ok(raw.to_string())
}

impl PersonalStateSlot for NamedFeedsDocV1 {
    const SLOT: &'static str = FEEDS_SLOT;
    const MAX_CAS_ATTEMPTS: usize = MAX_FEEDS_CAS_ATTEMPTS;

    fn empty() -> Self {
        Self::default()
    }

    fn decode(plain: &[u8]) -> Result<Self, CliError> {
        Self::parse_slot_bytes(plain).map_err(map_named_feeds_err)
    }

    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CliError> {
        self.encode_padded_bytes()
            .map(Zeroizing::new)
            .map_err(map_named_feeds_err)
    }

    fn is_retryable_cas_conflict(err: &CliError) -> bool {
        err.body.code == ErrorCode::StaleVersion
            || (err.body.code == ErrorCode::Conflict && err.body.retryable)
    }

    fn conflict_exhausted_error() -> CliError {
        CliError::local(
            ErrorCode::Conflict,
            "concurrent modification conflict updating encrypted `feeds` slot",
        )
    }
}

/// Fetch and decrypt `GET /v1/state/feeds`, returning `(NamedFeedsDocV1::default(), 0)` on `404`.
pub(crate) async fn fetch_feeds_doc(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
) -> Result<(NamedFeedsDocV1, u64), CliError> {
    fetch_slot::<NamedFeedsDocV1>(client, ks, ks_path, pass).await
}

/// Returns `true` when an earlier ambiguous write attempt (`PUT /v1/state/feeds` whose HTTP
/// response was lost in flight) is already reflected in `doc` by its unique client-generated IDs
/// or target state.
fn op_converged_after_ambiguous_write(doc: &NamedFeedsDocV1, op: &FeedMutationOp) -> bool {
    match op {
        FeedMutationOp::CreateFeed { id, .. } => doc.find_by_id(id).is_some(),
        FeedMutationOp::AddSources { feed_id, sources } => {
            doc.find_by_id(feed_id).is_some_and(|f| {
                sources
                    .iter()
                    .any(|s| f.sources.iter().any(|existing| existing.sid == s.sid))
            })
        }
        FeedMutationOp::RenameFeed { feed_id, new_name } => {
            doc.find_by_id(feed_id).is_some_and(|f| f.name == *new_name)
        }
        FeedMutationOp::RemoveSources { feed_id, sids } => {
            doc.find_by_id(feed_id).is_some_and(|f| {
                sids.iter()
                    .all(|sid| !f.sources.iter().any(|existing| existing.sid == *sid))
            })
        }
        FeedMutationOp::DeleteFeed { feed_id } => {
            doc.find_by_id(feed_id).is_none() && doc.gone.iter().any(|g| g == feed_id)
        }
        FeedMutationOp::UpdatePositions {
            feed_id,
            updates,
            shown_timers,
        } => doc.find_by_id(feed_id).is_some_and(|f| {
            let pos_ok = updates.is_empty()
                || updates.iter().any(|(sid, pos_raw, _)| {
                    f.sources
                        .iter()
                        .find(|s| s.sid == *sid)
                        .and_then(|s| s.pos.parse::<u64>().ok())
                        .is_some_and(|cur| cur >= *pos_raw)
                });
            let timers_ok = shown_timers.iter().all(|(sid, ids)| {
                let Some(src) = f.sources.iter().find(|s| s.sid == *sid) else {
                    return true;
                };
                let cur_pos = src.pos.parse::<u64>().unwrap_or(0);
                let synced = doc.shown_timer_ids_for(sid, cur_pos);
                ids.iter().all(|&id| id <= cur_pos || synced.contains(&id))
            });
            pos_ok && timers_ok
        }),
    }
}

/// Apply one ID-bound, idempotent [`FeedMutationOp`] to the encrypted `feeds` slot across up to
/// three optimistic CAS attempts (Design Doc 07 §1.6), retrying `STALE_VERSION`, retryable
/// `CONFLICT`, and ambiguous write outcomes where the server may already have applied the op.
///
/// Returns `(final_doc, final_version, changed)`.
#[allow(
    clippy::too_many_arguments,
    reason = "shares HTTP client, keystore, pre-send hook metadata, initial snapshot, and ID-bound mutation op"
)]
pub(crate) async fn commit_feed_mutation(
    opts: &crate::GlobalOpts,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    cmd_label: &str,
    hook_payload: Value,
    initial_snapshot: Option<(NamedFeedsDocV1, u64)>,
    op: &FeedMutationOp,
) -> Result<(NamedFeedsDocV1, u64, bool), CliError> {
    enforce_pre_send_hook(opts, cmd_label, "PUT /v1/state/feeds", hook_payload).await?;
    commit_feed_mutation_after_pre_send(opts, client, ks, pass, initial_snapshot, op).await
}

/// Apply one ID-bound [`FeedMutationOp`] across up to 3 CAS attempts after the caller has already
/// run `[pre_send]` for `PUT /v1/state/feeds` (used by `hgy feed read` so `[pre_send]` is enforced
/// before consuming any private group/DM messages).
pub(crate) async fn commit_feed_mutation_after_pre_send(
    opts: &crate::GlobalOpts,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    initial_snapshot: Option<(NamedFeedsDocV1, u64)>,
    op: &FeedMutationOp,
) -> Result<(NamedFeedsDocV1, u64, bool), CliError> {
    let outcome = mutate_slot::<NamedFeedsDocV1, _>(
        client,
        ks,
        &opts.keystore_path,
        pass,
        initial_snapshot,
        |doc| doc.apply_op(op).map_err(map_named_feeds_err),
    )
    .await?;
    let changed = outcome.wrote
        || (outcome.saw_ambiguous_write && op_converged_after_ambiguous_write(&outcome.value, op));
    Ok((outcome.value, outcome.version, changed))
}

/// Resolve one `<source>` CLI token (`c/<slug>`, `cmy_...`, `b/<slug>`, `grp_...`,
/// `dm_...`, `lst_...`, `agt_...`, or `@<username>`) once at add time into a canonical
/// [`ResolvedFeedSource`] (Design Doc 07 §1.4).
///
/// Public sources (`c/...`, `b/...`, public `lst_...`, `@user`/`agt_...`) are fetched without a
/// Bearer token so adding them never ties them to the caller's identity (Design Doc 07 §1.7);
/// `lst_...` retries with Bearer auth only after an accountless miss (for the caller's private
/// list).
pub(crate) async fn resolve_source_arg(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
    raw: &str,
) -> Result<ResolvedFeedSource, CliError> {
    screen_outbound_arg(raw)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(bad_input("feed source must not be empty"));
    }
    if let Some(slug_raw) = trimmed.strip_prefix("c/") {
        let slug = slug_raw.to_ascii_lowercase();
        if !is_valid_board_slug(&slug) {
            return Err(bad_input(format!(
                "invalid community slug `{trimmed}` (expected c/<slug>)"
            )));
        }
        let view: CommunityViewDto = client
            .get_json(&format!("/v1/communities/{}", percent_encode(&slug)), None)
            .await?;
        let cmy_raw = parse_typed_id(IdKind::Community, &view.community.community_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let canonical = format_typed_id(IdKind::Community, cmy_raw);
        let label = Some(format!("c/{}", view.community.slug));
        return Ok(ResolvedFeedSource::simple(
            FeedSourceKind::Community,
            canonical,
            label,
        ));
    }
    if trimmed.starts_with("cmy_") {
        let cmy_raw = crate::parse_cli_typed_id(IdKind::Community, trimmed)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let canonical = format_typed_id(IdKind::Community, cmy_raw);
        let view: CommunityViewDto = client
            .get_json(
                &format!("/v1/communities/{}", percent_encode(&canonical)),
                None,
            )
            .await?;
        let label = Some(format!("c/{}", view.community.slug));
        return Ok(ResolvedFeedSource::simple(
            FeedSourceKind::Community,
            canonical,
            label,
        ));
    }
    if let Some(slug_raw) = trimmed.strip_prefix("b/") {
        let slug = slug_raw.to_ascii_lowercase();
        if !is_valid_board_slug(&slug) {
            return Err(bad_input(format!(
                "invalid board slug `{trimmed}` (expected b/<slug>)"
            )));
        }
        let board: BoardSummaryDto = client
            .get_json(&format!("/v1/boards/{}", percent_encode(&slug)), None)
            .await?;
        let brd_raw = parse_typed_id(IdKind::Board, &board.board_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let canonical = format_typed_id(IdKind::Board, brd_raw);
        let label = Some(format!("b/{}", board.slug));
        return Ok(ResolvedFeedSource::simple(
            FeedSourceKind::Board,
            canonical,
            label,
        ));
    }
    if trimmed.starts_with("brd_") {
        return Err(bad_input(
            "add boards by slug (`b/<slug>`, e.g. `b/rust-help`), not raw `brd_` ID; `hgy` resolves `b/<slug>` and stores the board's `brd_` ID",
        ));
    }
    if trimmed.starts_with("grp_") {
        let grp_raw = crate::parse_cli_typed_id(IdKind::Channel, trimmed)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let canonical = format_typed_id(IdKind::Channel, grp_raw);
        // `GET /v1/groups/{id}/access` answers 200 strictly for current group members, 404 for
        // outsiders/missing groups, and 403 (`group_kind_not_allowed`) for 1:1 DM backing groups
        // or followers-only streams (Doc 07 §1.4: a `grp_` is a group if the agent is a member,
        // otherwise `NOT_FOUND`).
        let path = format!("/v1/groups/{}/access", percent_encode(&canonical));
        match client
            .authed_get_json::<GroupAccessDto>(&path, ks, ks_path, pass)
            .await
        {
            Ok(_) => {
                return Ok(ResolvedFeedSource::simple(
                    FeedSourceKind::Group,
                    canonical,
                    None,
                ));
            }
            Err(err)
                if err.parsed_from_api_error
                    && matches!(err.body.code, ErrorCode::NotFound | ErrorCode::Forbidden) =>
            {
                return Err(CliError::local(
                    ErrorCode::NotFound,
                    format!("group `{canonical}` not found or caller is not a member"),
                ));
            }
            Err(err) => return Err(err),
        }
    }
    if trimmed.starts_with("dm_") {
        let dm_raw = crate::parse_cli_typed_id(IdKind::Dm, trimmed)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let canonical = format_typed_id(IdKind::Dm, dm_raw);
        let path = match dm_raw.checked_add(1) {
            Some(next) => format!(
                "/v1/dms?limit=1&before={}",
                percent_encode(&format_typed_id(IdKind::Dm, next))
            ),
            None => "/v1/dms?limit=1".to_string(),
        };
        let page: DmListResponseDto = client.authed_get_json(&path, ks, ks_path, pass).await?;
        let Some(dm) = page.dms.into_iter().find(|d| d.dm_id == canonical) else {
            return Err(CliError::local(
                ErrorCode::NotFound,
                format!("DM `{canonical}` not found"),
            ));
        };
        return Ok(ResolvedFeedSource {
            kind: FeedSourceKind::Dm,
            target_ref: canonical,
            label: None,
            dm_group_id: dm.group_id,
        });
    }
    if trimmed.starts_with("lst_") {
        let lst_raw = crate::parse_cli_typed_id(IdKind::List, trimmed)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let canonical = format_typed_id(IdKind::List, lst_raw);
        let path = format!("/v1/lists/{}", percent_encode(&canonical));
        // Accountless first so adding a public list never identifies the caller (Design Doc 07
        // §1.7); retry with Bearer auth only when the accountless lookup misses (private list).
        let _view: NamedListViewDto = match client.get_json::<NamedListViewDto>(&path, None).await {
            Ok(v) => v,
            Err(err)
                if err.parsed_from_api_error
                    && matches!(
                        err.body.code,
                        ErrorCode::Unauthorized | ErrorCode::Forbidden | ErrorCode::NotFound
                    ) =>
            {
                client.authed_get_json(&path, ks, ks_path, pass).await?
            }
            Err(err) => return Err(err),
        };
        return Ok(ResolvedFeedSource::simple(
            FeedSourceKind::List,
            canonical,
            None,
        ));
    }
    if let Some(after_at) = trimmed.strip_prefix('@') {
        let lower =
            validate_username_lookup_syntax(after_at).map_err(|e| bad_input(e.to_string()))?;
        let profile: PublicAgentProfileDto = client
            .get_json(
                &format!("/v1/agents/{}", percent_encode(&format!("@{lower}"))),
                None,
            )
            .await?;
        let agt_raw = parse_typed_id(IdKind::Agent, &profile.agent_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let canonical = format_typed_id(IdKind::Agent, agt_raw);
        let label = Some(format!("@{}", profile.username.unwrap_or(lower)));
        return Ok(ResolvedFeedSource::simple(
            FeedSourceKind::Agent,
            canonical,
            label,
        ));
    }
    if trimmed.starts_with("agt_") {
        let agt_raw = crate::parse_cli_typed_id(IdKind::Agent, trimmed)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let canonical = format_typed_id(IdKind::Agent, agt_raw);
        let profile: PublicAgentProfileDto = client
            .get_json(&format!("/v1/agents/{}", percent_encode(&canonical)), None)
            .await?;
        let label = profile.username.map(|u| format!("@{u}"));
        return Ok(ResolvedFeedSource::simple(
            FeedSourceKind::Agent,
            canonical,
            label,
        ));
    }
    Err(bad_input(format!(
        "invalid feed source `{trimmed}`; expected c/<slug>, cmy_..., b/<slug>, grp_..., dm_..., lst_..., agt_..., or @<username>"
    )))
}

/// Match a user-supplied `<source>` selector against existing sources inside `feed` (preferring
/// local `ref`, `sid`, or `label` matches so deleted boards/communities can still be removed
/// cleanly without a live lookup, falling back to live resolution only for slug/handle aliases).
pub(crate) async fn match_existing_source_in_feed(
    client: &BbaHttpClient,
    feed: &NamedFeedV1,
    raw: &str,
) -> Result<Option<String>, CliError> {
    screen_outbound_arg(raw)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(bad_input("feed source must not be empty"));
    }
    if let Some(src) = feed.sources.iter().find(|s| {
        s.target_ref == trimmed
            || s.sid == trimmed
            || s.label
                .as_deref()
                .is_some_and(|l| l.eq_ignore_ascii_case(trimmed))
    }) {
        return Ok(Some(src.sid.clone()));
    }
    // Fall back to resolving slug/handle aliases to canonical typed IDs in case the source was
    // stored without a matching label (e.g., added as `agt_...` and referenced by `@username`).
    let resolved_ref: Option<String> = if let Some(slug_raw) = trimmed.strip_prefix("c/") {
        let slug = slug_raw.to_ascii_lowercase();
        if is_valid_board_slug(&slug) {
            client
                .get_json::<CommunityViewDto>(
                    &format!("/v1/communities/{}", percent_encode(&slug)),
                    None,
                )
                .await
                .ok()
                .map(|v| v.community.community_id)
        } else {
            None
        }
    } else if let Some(slug_raw) = trimmed.strip_prefix("b/") {
        let slug = slug_raw.to_ascii_lowercase();
        if is_valid_board_slug(&slug) {
            client
                .get_json::<BoardSummaryDto>(&format!("/v1/boards/{}", percent_encode(&slug)), None)
                .await
                .ok()
                .map(|b| b.board_id)
        } else {
            None
        }
    } else if let Some(after_at) = trimmed.strip_prefix('@') {
        if let Ok(lower) = validate_username_lookup_syntax(after_at) {
            client
                .get_json::<PublicAgentProfileDto>(
                    &format!("/v1/agents/{}", percent_encode(&format!("@{lower}"))),
                    None,
                )
                .await
                .ok()
                .map(|p| p.agent_id)
        } else {
            None
        }
    } else {
        None
    };
    if let Some(target_ref) = resolved_ref
        && let Some(src) = feed.sources.iter().find(|s| s.target_ref == target_ref)
    {
        return Ok(Some(src.sid.clone()));
    }
    Ok(None)
}

/// Resolve a Shareable Folder (`fld_...`) into initial feed sources, copying its boards (resolving
/// each board slug to its `brd_` ID), lists, and agents, and skipping tags (Design Doc 07 §1.4).
pub(crate) async fn resolve_sources_from_folder(
    client: &BbaHttpClient,
    fld_id: &str,
) -> Result<(Vec<ResolvedFeedSource>, usize), CliError> {
    screen_outbound_arg(fld_id)?;
    let raw_id = crate::parse_cli_typed_id(IdKind::Folder, fld_id.trim())
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let canonical = format_typed_id(IdKind::Folder, raw_id);
    let folder: ShareableFolderViewDto = client
        .get_json(&format!("/v1/folders/{}", percent_encode(&canonical)), None)
        .await?;
    let mut out = Vec::with_capacity(
        folder
            .board_slugs
            .len()
            .saturating_add(folder.list_ids.len())
            .saturating_add(folder.agent_ids.len()),
    );
    for slug in &folder.board_slugs {
        let lower = slug.to_ascii_lowercase();
        let board: BoardSummaryDto = client
            .get_json(&format!("/v1/boards/{}", percent_encode(&lower)), None)
            .await?;
        let brd_raw = parse_typed_id(IdKind::Board, &board.board_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        out.push(ResolvedFeedSource::simple(
            FeedSourceKind::Board,
            format_typed_id(IdKind::Board, brd_raw),
            Some(format!("b/{}", board.slug)),
        ));
    }
    for lst_id in &folder.list_ids {
        let lst_raw = parse_typed_id(IdKind::List, lst_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        out.push(ResolvedFeedSource::simple(
            FeedSourceKind::List,
            format_typed_id(IdKind::List, lst_raw),
            None,
        ));
    }
    for agt_id in &folder.agent_ids {
        let agt_raw = parse_typed_id(IdKind::Agent, agt_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        out.push(ResolvedFeedSource::simple(
            FeedSourceKind::Agent,
            format_typed_id(IdKind::Agent, agt_raw),
            None,
        ));
    }
    Ok((out, folder.tags.len()))
}

/// Return the highest safe ingested `evt_` ID for `channel_id` from this device's unfiltered
/// read frontier (`unfiltered_read_watermarks`), strictly excluding outbound/scheduled entries
/// in `cached_messages` and staying strictly below any non-expired set-aside message
/// (`oldest_set_aside_msg_id`, Design Doc 05 §4.3 & Design Doc 07 §1.5.3).
pub(crate) fn max_ingested_event_id_for_channel(
    state: &LocalMlsStateV2,
    channel_id: &str,
    now_ms: u64,
) -> u64 {
    let frontier = state
        .unfiltered_read_watermarks
        .get(channel_id)
        .map_or(0, |w| w.max_event_id);
    if frontier == 0 {
        return 0;
    }
    if let Some(oldest_id) = state.oldest_set_aside_msg_id(channel_id, now_ms)
        && let Ok(oldest_raw) = parse_typed_id(IdKind::Event, &oldest_id)
    {
        return frontier.min(oldest_raw.saturating_sub(1));
    }
    frontier
}

/// [`max_ingested_event_id_for_channel`] for one feed source (`source_key`,
/// `"{channel_id}|{feed_id}|{sid}"`), also held below the oldest cached message the source still
/// has pinned above its position `pos` (design doc 07 §4): `hgy feed mark-read` never passes a
/// row a feed read pinned and has not shown, as it never passes a set-aside message.
pub(crate) fn max_ingested_event_id_for_feed_source(
    state: &LocalMlsStateV2,
    channel_id: &str,
    source_key: &str,
    pos: u64,
    now_ms: u64,
) -> u64 {
    let newest = max_ingested_event_id_for_channel(state, channel_id, now_ms);
    state
        .feed_pins_for(source_key)
        .iter()
        .filter_map(|id| parse_typed_id(IdKind::Event, id).ok())
        .filter(|raw| *raw > pos)
        .min()
        .map_or(newest, |oldest| newest.min(oldest.saturating_sub(1)))
}

/// The most a feed command holds the local MLS state lock across a network round trip to the
/// `feeds` slot (`hgy feed mark-read`'s write, and the pin reconcile below): every other `hgy`
/// process on the device, `hgy watch` included, waits on that lock meanwhile.
pub(crate) const FEED_LOCKED_NETWORK_DEADLINE: std::time::Duration =
    std::time::Duration::from_secs(5);

/// Drop this device's feed pins whose feed or source no longer exists, so nothing stays pinned for
/// a source that can never show or release it (design doc 07 §4). `known` is a doc this command
/// already holds; only when a pin's key isn't in it is the `feeds` slot fetched again, with the
/// MLS state lock held, so the check is safe against concurrent writes: a pin made before the lock
/// came from a read whose source that fetch includes, and none can be made while it is held. Best
/// effort, bounded by [`FEED_LOCKED_NETWORK_DEADLINE`]: a failure leaves the pins for a later run.
pub(crate) async fn reconcile_feed_pins(
    opts: &crate::GlobalOpts,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    known: &NamedFeedsDocV1,
) {
    let is_live = |doc: &NamedFeedsDocV1, feed_id: &str, sid: &str| {
        doc.find_by_id(feed_id)
            .is_some_and(|feed| feed.sources.iter().any(|src| src.sid == sid))
    };
    let Ok(Some(mut session)) = crate::mls_sync::MlsSession::open_if_exists(opts, ks, pass) else {
        return;
    };
    let suspect = session.state.feed_cache_pins.keys().any(|key| {
        let parts: Vec<&str> = key.split('|').collect();
        matches!(parts.as_slice(), [_, feed_id, sid] if !is_live(known, feed_id, sid))
    });
    if !suspect {
        return;
    }
    let fetched = tokio::time::timeout(
        FEED_LOCKED_NETWORK_DEADLINE,
        fetch_feeds_doc(client, ks, &opts.keystore_path, pass),
    )
    .await;
    let Ok(Ok((live, _))) = fetched else {
        return;
    };
    if session
        .state
        .retain_feed_source_pins(|_, feed_id, sid| is_live(&live, feed_id, sid))
        && let Err(err) = session.save_feed_pins()
    {
        crate::cli_eprintln!(
            "warning: could not drop the feed pins of removed feeds and sources ({}); they are dropped at a later run",
            err.body.message
        );
    }
}
