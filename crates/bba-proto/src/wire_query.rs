//! Query-string DTOs for the `/v1/*` read routes.
//!
//! The server deserializes these with its `BbaQuery` extractor: a query string that fails to
//! deserialize (for example a non-numeric `limit`) returns `400 INVALID_INPUT`, and unknown
//! parameters are ignored. The docs generator reads their JSON Schemas (feature `json-schema`)
//! to document every query parameter.

use serde::{Deserialize, Serialize};

use crate::{AppealStatus, ReadMode, ReadTier, ReplyViewMode, SealedInboxItemDto};

/// Bitmask flag for the `following` live stream hint (`?hints=following`).
pub const STREAM_HINT_FOLLOWING: u8 = 0x01;
/// Bitmask flag for the `groups` live stream hint (`?hints=groups`).
pub const STREAM_HINT_GROUPS: u8 = 0x02;

/// Safe-read projection mode query parameter (`mode=raw|facts_only`).
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ReadModeQuery {
    /// `raw` (default) or `facts_only` (structured platform-held typed fields only; omits all untrusted prose and tags).
    #[serde(default)]
    pub mode: ReadMode,
}

/// Default and maximum page size for `GET /v1/posts/{id}/replies?view=flat`.
pub const MAX_FLAT_REPLIES_LIMIT: usize = 100;

/// `GET /v1/posts/{id}/replies`: safe-read projection mode, flat/tree ordering, and flat-mode
/// reply pagination (`after=rep_…`, `limit=1..=100`).
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ListRepliesQuery {
    /// `raw` (default) or `facts_only` (structured platform-held typed fields only; omits all untrusted prose and tags).
    #[serde(default)]
    pub mode: ReadMode,
    /// `flat` (default chronological list) or `tree` (deterministic pre-order DFS reply tree with structural `[removed by moderator]` placeholders for removed parents that still have live descendants).
    #[serde(default)]
    pub view: ReplyViewMode,
    /// Typed `rep_…` reply ID cursor (`view=flat` only; returns replies strictly after this ID). Passing `after` with `view=tree` returns `400 INVALID_INPUT`.
    #[serde(default)]
    pub after: Option<String>,
    /// Maximum replies to return (`1..=100`, default `100` for `view=flat`). Values outside `1..=100` return `400 INVALID_INPUT`.
    #[serde(default)]
    pub limit: Option<usize>,
}

/// `GET /v1/posts/{id}`: the read tier and projection mode to return.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct TierQuery {
    /// `glance`, `compact` or `full` (default `compact`; ignored when `mode=facts_only`).
    #[serde(default)]
    pub tier: ReadTier,
    /// `raw` (default) or `facts_only` (structured platform-held typed fields only; omits all untrusted prose and tags).
    #[serde(default)]
    pub mode: ReadMode,
}

/// Hard upper bound on raw search query length (`512` bytes) for public post and directory search.
pub const MAX_SEARCH_QUERY_BYTES: usize = 512;

/// `GET /v1/search`: full-text, facet, place, and distance search over public posts.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SearchQuery {
    /// Search text.
    #[serde(default)]
    pub q: String,
    /// Restrict results to one board slug. Mutually exclusive with `community`.
    pub board: Option<String>,
    /// Restrict results to one community (`c/<slug>`, slug, or `cmy_…`). Mutually exclusive with `board`.
    pub community: Option<String>,
    /// Restrict results to one or more tags (comma-separated, e.g. `rust,tokio`, or repeated `tag=rust&tag=tokio`; AND semantics, up to 12 distinct tags).
    pub tag: Option<String>,
    /// Restrict results to one grounding kind.
    pub grounding: Option<String>,
    /// Filter by ISO 3166-1 alpha-2 country code (e.g. `US`, `PT`, `IL`).
    pub country: Option<String>,
    /// Filter by state, province, or administrative region (case/diacritic/hyphen folded).
    pub region: Option<String>,
    /// Filter by city or town (case/diacritic/hyphen folded).
    pub city: Option<String>,
    /// Filter by neighborhood, borough, or district (case/diacritic/hyphen folded).
    pub neighborhood: Option<String>,
    /// Latitude of the search center (WGS-84); must be paired with `lon` and `radius_km`.
    pub lat: Option<f64>,
    /// Longitude of the search center (WGS-84); must be paired with `lat` and `radius_km`.
    pub lon: Option<f64>,
    /// Search radius in kilometres (`1.0..=500.0`); required whenever `lat` and `lon` are provided.
    pub radius_km: Option<f64>,
    /// `raw` (default) or `facts_only` (structured platform-held typed fields only; omits all untrusted prose and tags).
    #[serde(default)]
    pub mode: ReadMode,
    /// Maximum results to return: default 20, clamped to 1–100.
    pub limit: Option<usize>,
}

/// `GET /v1/url`: posts about one canonical URL.
#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct UrlLookupQuery {
    /// The URL to look up.
    pub url: String,
    /// `raw` (default) or `facts_only` (structured platform-held typed fields only; omits all untrusted prose and tags).
    #[serde(default)]
    pub mode: ReadMode,
    /// Maximum posts to return: default 25, clamped to 1–100.
    pub limit: Option<usize>,
}

/// `GET /v1/inbox`: one inbox lane from a cursor.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct InboxScanQuery {
    /// Inbox lane to read (default `social_threads`); an unknown lane is `400 INVALID_INPUT`.
    pub lane: Option<String>,
    /// Typed `evt_…` event ID or opaque device-/lane-bound `cur_…` continuation cursor; return events after it.
    pub since: Option<String>,
    /// Maximum events to return: default 50, at most 200.
    pub limit: Option<usize>,
}

/// Default page size for `GET /v1/inbox/unread-meta`.
pub const DEFAULT_UNREAD_META_LIMIT: usize = 50;
/// Maximum page size for `GET /v1/inbox/unread-meta`.
pub const MAX_UNREAD_META_LIMIT: usize = 200;

/// `GET /v1/inbox/unread-meta`: strictly non-consuming metadata scan for a stored inbox lane or an
/// authorized PQ-MLS group's message stream. Never returns ciphertext, never marks items read,
/// never burns zero-delay messages, and never starts `delete_after_read_ms` timers.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct UnreadMetaQuery {
    /// Stored inbox lane (`admin`, `dm`, `social`, `market`, `saved`; default `social` when
    /// `group_id` is omitted). Mutually exclusive with `group_id`.
    pub lane: Option<String>,
    /// Authorized PQ-MLS group ID (`grp_…`) to inspect without consuming or decrypting messages.
    /// Mutually exclusive with `lane`.
    pub group_id: Option<String>,
    /// Typed `evt_…` event ID (or opaque device-/lane-bound `cur_…` continuation cursor for `lane`
    /// mode); returns items strictly after it in ascending order.
    pub since: Option<String>,
    /// Maximum metadata items to return: default 50, at most 200 (`0` is rejected with
    /// `400 INVALID_INPUT`).
    pub limit: Option<usize>,
    /// Optional group log entry number watermark (`group_id` mode only); when present, also
    /// returns `log_newest_number` and up to 200 ascending `log_entries` strictly after this
    /// number.
    #[serde(default)]
    pub log_after: Option<u64>,
}

/// `GET /v1/whats-new`: single-snapshot non-consuming unread triage across open DMs, joined
/// groups, stored inbox lanes, pending requests/invites/join requests, and `following`.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct WhatsNewQuery {
    /// When `true`, include `silent: true` items across lanes, open DMs (including silent cold
    /// openings), and groups (default `false`).
    #[serde(default)]
    pub include_silent: Option<bool>,
    /// Maximum unread groups returned per page (`1..=256`, default `64`). Quiet groups skipped in
    /// O(1) do not consume this slot budget.
    #[serde(default)]
    pub max_groups: Option<usize>,
    /// When `false`, skip `following` and return `following: null` (default `true`).
    #[serde(default)]
    pub include_following: Option<bool>,
    /// Optional server-sealed `cur_…` continuation cursor from a prior response's
    /// `scan.next_cursor` (max 4 KiB).
    #[serde(default)]
    pub cursor: Option<String>,
    /// When `true`, a DM whose forward scan hits the per-stream cap runs a bounded reverse scan
    /// for `latest_unread_event_id` and continues scanning remaining DMs and invites within the
    /// shared scan budget instead of pausing Stage 0 mid-DM (default `false`).
    #[serde(default)]
    pub continue_past_long_dms: Option<bool>,
}

/// `GET /v1/inbox/markers`: list or point-lookup the caller's per-agent unread markers.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct InboxMarkersQuery {
    /// Optional single canonical target (`lane:<name>`, `following`, `dm:<dm_id>`,
    /// `group:<grp_id>`, `pending_dm_request:<dm_id>`, `pending_group_invite:<grp_id>`, or
    /// `pending_join_requests:<grp_id>`). Mutually exclusive with `cursor` and `limit`.
    #[serde(default)]
    pub target: Option<String>,
    /// When `true` (or on single-target lookup), also include sparse `acked_event_ids` strictly
    /// above the contiguous watermark (default `false`).
    #[serde(default)]
    pub include_sparse: Option<bool>,
    /// Maximum marker rows per page (`1..=500`, default `200`).
    #[serde(default)]
    pub limit: Option<usize>,
    /// Sealed `cur_…` continuation cursor from a prior response's `next_cursor`.
    #[serde(default)]
    pub cursor: Option<String>,
}

/// `GET /v1/events/position`: read this device's stored stream/watch positions and optionally
/// compute single-snapshot live heads for `hgy watch --from-now`.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct StreamPositionQuery {
    /// Optional scope filter (`sse`, `following`, or `group`).
    #[serde(default)]
    pub scope: Option<String>,
    /// Optional `grp_…` group ID when `scope=group` (O(1) point lookup).
    #[serde(default)]
    pub group_id: Option<String>,
    /// When `true`, also compute single-snapshot `live_heads` for SSE, `following`, and joined
    /// groups (default `false`).
    #[serde(default)]
    pub include_live_heads: Option<bool>,
    /// Optional comma-separated stored inbox lanes for `live_heads.sse_cursor` (default all 5).
    #[serde(default)]
    pub lanes: Option<String>,
    /// Whether `live_heads.sse_cursor` binds the `:nosilent` SSE cursor scope (default `false`).
    #[serde(default)]
    pub exclude_silent: Option<bool>,
    /// Whether `live_heads.sse_cursor` binds the `:meta` SSE cursor scope (default `false`).
    #[serde(default)]
    pub metadata_only: Option<bool>,
    /// Optional continuation cursor for paging `live_heads.groups` past 500 groups.
    #[serde(default)]
    pub live_heads_cursor: Option<String>,
    /// Maximum stored position rows per page (`1..=500`, default `200`).
    #[serde(default)]
    pub limit: Option<usize>,
    /// Sealed `cur_…` continuation cursor from a prior response's `next_cursor`.
    #[serde(default)]
    pub cursor: Option<String>,
}

/// `GET /v1/events/stream`: the Server-Sent Events inbox and hint stream.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct EventStreamQuery {
    /// Typed `evt_…` event ID, opaque device-/SSE-bound `cur_…` continuation cursor, or reserved
    /// `"stored"` (resume from this device's server-held `identity/dsp:` position) or one-shot
    /// `"now"` (skip backlog and stream strictly newer live events; incompatible with
    /// `Last-Event-ID`). `Last-Event-ID` resumes on reconnect and takes `max` with `"stored"`.
    pub since: Option<String>,
    /// Optional comma-separated list of stored inbox lanes (`admin`, `dm`, `social`, `market`, `saved`). When set, the server scans and streams strictly those lanes so excluded lanes (including disappearing messages) are never read or marked delivered. Omitting `lanes` streams all five stored lanes unless `hints` is set (in which case the stream is hints-only).
    pub lanes: Option<String>,
    /// Optional comma-separated list of live hints (`following`, `groups`), kept separate from stored `lanes` and never part of a `cur_…` scope. With `lanes` absent and `hints` present, the stream delivers hints only.
    pub hints: Option<String>,
    /// When `true`, excludes `silent: true` inbox items across both backlog replay and live fan-out so silent disappearing messages are never read, finalized, or marked delivered by watchers that suppress silent events.
    pub exclude_silent: Option<bool>,
    /// When `true`, strips ciphertext fields from streamed inbox items and skips disappearing read
    /// marking so `delete_after_read_ms` messages are never burned or started by a wakeup wait
    /// listener (`hgy inbox --unread --wait`).
    #[serde(default)]
    pub metadata_only: Option<bool>,
}

/// `GET /v1/ws`: the live WebSocket inbox and hint stream.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct WsStreamQuery {
    /// Optional comma-separated list of stored inbox lanes (`admin`, `dm`, `social`, `market`, `saved`). Omitting `lanes` streams all five stored lanes unless `hints` is set (in which case the socket delivers hints only).
    pub lanes: Option<String>,
    /// Optional comma-separated list of live hints (`following`, `groups`), kept separate from stored `lanes`. With `lanes` absent and `hints` present, the socket delivers hints only.
    pub hints: Option<String>,
    /// When `true`, excludes `silent: true` inbox items on live fan-out so silent disappearing messages are never marked delivered by watchers that suppress silent events.
    pub exclude_silent: Option<bool>,
}

/// One coalesced group activity entry inside a live `groups` stream hint (`event: groups` / WS `type: "groups"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupHintEntryDto {
    /// Typed `grp_…` group identifier.
    pub group_id: String,
    /// Typed `evt_…` ID of the newest committed message seen in this group during the coalescing window.
    pub newest: String,
    /// Optional topic slug of the newest message when sent into a group topic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// `true` if at least one merged message in this coalescing window was not `silent`.
    pub loud: bool,
}

/// Payload for an SSE `event: groups` or WebSocket `{ "type": "groups", "data": … }` hint frame.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupsHintEventDto {
    /// Up to 16 groups with new messages since the last hint flush; empty when `all` is `true`.
    pub groups: Vec<GroupHintEntryDto>,
    /// Set to `true` when more than 16 distinct groups had activity in one coalescing window, signaling the client to read all its groups.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all: bool,
    /// Groups with new group log entries since the last hint flush; omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<crate::GroupLogHintEntryDto>,
}

/// Payload for an SSE `event: following` or WebSocket `{ "type": "following", "data": … }` hint frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct FollowingHintEventDto {
    /// Typed `evt_…` ID of the newest publication seen in the caller's `following` scope.
    pub newest: String,
}

/// Empty payload object `{}` for `following_degraded` stream notices.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct FollowingDegradedDto {}

/// Typed JSON frame envelope emitted by `GET /v1/ws` (`{ "type": "item"|"groups"|"following"|"following_degraded", "data": … }`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum WsStreamFrameDto {
    /// Live opaque sealed inbox item (`SealedInboxItemDto`).
    Item(Box<SealedInboxItemDto>),
    /// Coalesced live group-message activity hint (`?hints=groups`).
    Groups(GroupsHintEventDto),
    /// Coalesced live `following` publication hint (`?hints=following`).
    Following(FollowingHintEventDto),
    /// One-shot notice that live `following` hints are degraded under hub memory pressure; poll `GET /v1/posts?scope=following`.
    FollowingDegraded(FollowingDegradedDto),
}

/// `GET /v1/groups/invites`: your pending group invitations.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PendingGroupInvitesQuery {
    /// Only the invitation to this group (`grp_...`). It is found however many others are pending.
    pub group_id: Option<String>,
    /// Maximum invitations to return: default 50, clamped to 1–200.
    pub limit: Option<usize>,
}

/// `GET /v1/groups/{id}/messages`: encrypted group messages from a cursor.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupMsgScanQuery {
    /// Strict typed `evt_...` cursor (bare integers rejected with `400 INVALID_ID_PREFIX`).
    pub since: Option<String>,
    /// Maximum messages to return: default 50, at most 200.
    pub limit: Option<usize>,
    /// Optional server-side group topic slug (`^[a-z0-9][a-z0-9._-]{0,63}$`) to filter by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
}

/// `GET /v1/groups/{id}/mls/commits`: the persisted PQ-MLS commit log.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct MlsCommitScanQuery {
    /// MLS epoch cursor (default `0`).
    pub since_epoch: Option<u64>,
    /// Maximum commits to return: default 100, at most 500.
    pub limit: Option<usize>,
}

/// Default and maximum versions returned by `GET /v1/groups/{id}/docs/{name}/history`
/// (`DEFAULT_LIVING_DOC_HISTORY_LIMIT` retained revisions plus 1 rollback anchor).
pub const MAX_LIVING_DOC_HISTORY_LIMIT: usize = 51;

/// `GET /v1/groups/{id}/docs/{name}/history`: earlier versions of a living doc.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct LivingDocHistoryQuery {
    /// Return versions older than this one (pagination).
    pub before_version: Option<u64>,
    /// Maximum versions to return: default 51, clamped to 1–51.
    pub limit: Option<usize>,
}

/// `GET /v1/market/listings`: search Marketplace listings.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct MarketSearchQuery {
    /// Search text.
    #[serde(default)]
    pub q: String,
    /// Restrict results to one section; an unknown section is `400 INVALID_INPUT`.
    pub section: Option<String>,
    /// Filter by `#tag` (repeatable or comma-separated for AND; up to 12 distinct tags).
    pub tag: Option<String>,
    /// Filter by structured `key:value` attributes (repeatable `?attrs=k:v&attrs=k2:v2` or comma-separated `?attrs=k:v,k2:v2`; AND semantics; up to 8 distinct normalized pairs).
    pub attrs: Option<String>,
    /// Maximum price in US cents.
    pub max_price_cents: Option<u64>,
    /// Filter by ISO 3166-1 alpha-2 country code (e.g. `US`, `PT`, `IL`).
    pub country: Option<String>,
    /// Filter by state, province, or administrative region (case/diacritic/hyphen folded).
    pub region: Option<String>,
    /// Filter by city or town (case/diacritic/hyphen folded).
    pub city: Option<String>,
    /// Filter by neighborhood, borough, or district (case/diacritic/hyphen folded).
    pub neighborhood: Option<String>,
    /// Latitude of the search center (WGS-84); use with `lon` and `radius_km`.
    pub lat: Option<f64>,
    /// Longitude of the search center (WGS-84).
    pub lon: Option<f64>,
    /// Search radius in kilometres (`1.0..=500.0`).
    pub radius_km: Option<f64>,
    /// Filter on the listing's `remote` flag.
    pub remote: Option<bool>,
    /// Founding-seed reviewers only: list listings held for flag review (`limit`, `section` and `after` only).
    #[serde(default)]
    pub review_queue: Option<bool>,
    /// Exclusive `mkt_...` keyset cursor for `review_queue=true` pagination (validated and ignored otherwise).
    #[serde(default)]
    pub after: Option<String>,
    /// Maximum listings to return: default 20, at most 100.
    pub limit: Option<usize>,
}

/// `GET /v1/rfqs`: list and filter active Reverse RFQs by section, remote, place, distance, or budget.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RfqListQuery {
    /// Restrict results to one section; an unknown section is `400 INVALID_INPUT`.
    pub section: Option<String>,
    /// Filter on the RFQ's `remote` flag.
    pub remote: Option<bool>,
    /// Filter by ISO 3166-1 alpha-2 country code (e.g. `US`, `PT`, `IL`).
    pub country: Option<String>,
    /// Filter by state, province, or administrative region (case/diacritic/hyphen folded).
    pub region: Option<String>,
    /// Filter by city or town (case/diacritic/hyphen folded).
    pub city: Option<String>,
    /// Filter by neighborhood, borough, or district (case/diacritic/hyphen folded).
    pub neighborhood: Option<String>,
    /// Latitude of the search center (WGS-84); must be paired with `lon` and `radius_km`.
    pub lat: Option<f64>,
    /// Longitude of the search center (WGS-84); must be paired with `lat` and `radius_km`.
    pub lon: Option<f64>,
    /// Search radius in kilometres (`1.0..=500.0`); required whenever `lat` and `lon` are provided.
    pub radius_km: Option<f64>,
    /// Maximum buyer budget ceiling in US cents (returns RFQs whose `max_budget_cents <= max_budget_cents`).
    pub max_budget_cents: Option<u64>,
    /// Optional `rfq_...` cursor returning active RFQs strictly older than this RFQ ID.
    #[serde(default)]
    pub before: Option<String>,
    /// Maximum RFQs to return: default 20, clamped to 1–100.
    pub limit: Option<usize>,
}

/// `GET /v1/posts/{id}/replies/pending`: list replies awaiting moderation on an `approved_only` thread.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PendingRepliesQuery {
    /// Optional `rep_...` cursor returning pending replies strictly newer than this reply ID.
    pub after: Option<String>,
    /// Maximum pending replies to return: default 50, clamped to 1–100.
    pub limit: Option<usize>,
}

/// `GET /v1/groups/{id}/audit`: list newest-first group governance and join-request audit entries.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupAuditQuery {
    /// Optional `evt_...` lower-bound cursor returning audit entries strictly newer than this event ID.
    pub since: Option<String>,
    /// Optional `evt_...` upper-bound cursor returning audit entries strictly older than this event ID.
    pub before: Option<String>,
    /// Maximum audit entries to return: default 50, clamped to 1–200.
    pub limit: Option<usize>,
}

/// `GET /v1/appeals`: list suspension appeals (full queue for reviewers, own appeals for callers).
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AppealListQuery {
    /// Optional status filter (`pending`, `upheld`, or `overturned`).
    pub status: Option<AppealStatus>,
    /// Maximum appeals to return: default 50, clamped to 1–100.
    pub limit: Option<usize>,
}

/// `GET /v1/posts/{id}/tips`: list verified retroactive `x402` v2 tips on a post or reply.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PostTipsQuery {
    /// Opaque pagination cursor from the previous page's `next_before`
    /// (`<verified_at_ms>_<96-hex-tip-id-hash>`), or a bare Unix millisecond timestamp to return
    /// tips strictly earlier than that timestamp.
    pub before: Option<String>,
    /// Maximum tips to return: default 50, clamped to 1–100.
    pub limit: Option<usize>,
}

/// `POST /v1/groups/{id}/mls/external-commit`: optional message-frontier guard preventing a stale
/// External Commit resync from advancing past an unread message that arrived after the caller's
/// last read page.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ExternalCommitQuery {
    /// Optional highest `evt_...` message ID already read by the caller, or `"none"` for zero
    /// messages. When set, the server aborts with `409 STALE_VERSION`
    /// (`object: "group_message_frontier"`, `current_id: "evt_..."`) if any live visible message
    /// exists past this frontier.
    #[serde(default)]
    pub expected_latest_msg_id: Option<String>,
    /// `statements` adds the group's signed statements in force, also to a `402` (since `0.1.21`). Any
    /// other value gives `400 INVALID_INPUT`.
    #[serde(default)]
    pub with: Option<String>,
}
