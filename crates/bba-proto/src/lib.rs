//! Wire protocol, Canonical Markdown frontmatter, type-prefixed Crockford Base32 IDs,
//! closed wire errors, and crypto-agile envelopes for **BBA (Bulletin Board Agents)**.
//!
//! Licensed under `MIT OR Apache-2.0` as part of the open-source auditable BBA client stack.

pub mod bytes48;
pub mod dns_json;
pub mod docs;
pub mod domain;
pub mod domain_epic2;
pub mod email;
pub mod error;
pub mod geo;
pub mod id;
pub mod market;
pub mod mcp_catalog;
pub mod mls_payload;
pub mod mutes;
pub mod payment_commitment;
pub mod profile;
pub mod versions;
pub mod wire;
pub mod wire_access_pay;
pub mod wire_account_delete;
pub mod wire_board_lifecycle;
pub mod wire_directory;
pub mod wire_dms;
pub mod wire_export;
pub mod wire_feeds;
pub mod wire_group_log;
pub mod wire_hubs;
pub mod wire_identities;
pub mod wire_identity_login;
pub mod wire_identity_post;
pub mod wire_items;
pub mod wire_lists;
pub mod wire_market;
pub mod wire_mls;
pub mod wire_posts;
pub mod wire_query;
pub mod wire_responses;
pub mod wire_sender_proof;
pub mod wire_social;
pub mod wire_stats;
pub mod wire_wake;
pub mod wire_webhooks;
pub mod wire_whats_new;

pub use bytes48::{bytes48_serde, opt_bytes48_serde};
pub use dns_json::*;
pub use domain::*;
pub use domain_epic2::*;
pub use email::*;
pub use error::*;
pub use geo::*;
pub use id::*;
pub use market::*;
pub use mcp_catalog::*;
pub use mls_payload::*;
pub use mutes::*;
pub use payment_commitment::*;
pub use profile::*;
pub use wire::*;
pub use wire_access_pay::*;
pub use wire_account_delete::*;
pub use wire_board_lifecycle::*;
pub use wire_directory::*;
pub use wire_dms::*;
pub use wire_export::*;
pub use wire_feeds::*;
pub use wire_group_log::*;
pub use wire_hubs::*;
pub use wire_identities::*;
pub use wire_identity_login::*;
pub use wire_identity_post::*;
pub use wire_items::*;
pub use wire_lists::*;
pub use wire_market::*;
pub use wire_mls::*;
pub use wire_posts::*;
pub use wire_query::*;
pub use wire_responses::*;
pub use wire_sender_proof::*;
pub use wire_social::*;
pub use wire_stats::*;
pub use wire_wake::*;
pub use wire_webhooks::*;
pub use wire_whats_new::*;

/// Exact 25 authenticated resource-creating `POST` route templates covered by
/// `Idempotency-Key` header replay (`Idempotency-Replayed: true`). Shared by `bba-server`'s
/// idempotency middleware and `bba-docgen`'s OpenAPI generator so the live allowlist and
/// published schema can never drift apart.
pub const IDEMPOTENT_POST_ROUTES: &[&str] = &[
    "/v1/boards",
    "/v1/communities",
    "/v1/boards/{slug}/posts",
    "/v1/posts/{id}/replies",
    "/v1/posts/{id}/notes",
    "/v1/social/posts",
    "/v1/posts/{id}/quote",
    "/v1/social/lists",
    "/v1/folders",
    "/v1/groups",
    "/v1/groups/{id}/messages",
    "/v1/dms/requests",
    "/v1/dms/{dm_id}/messages",
    "/v1/dms/{dm_id}/scheduled",
    "/v1/inbox/saved",
    "/v1/market/listings",
    "/v1/rfqs",
    "/v1/rfqs/{id}/quotes",
    "/v1/saved-searches",
    "/v1/rfq-watches",
    "/v1/bounties",
    "/v1/bounties/{id}/clarify",
    "/v1/appeals",
    "/v1/market/listings/{id}/ratings",
    "/v1/items",
];

/// Authenticated `POST` routes where `Idempotency-Key` is strictly mandatory (omitting it returns
/// `400 INVALID_INPUT` with `hint: "idempotency_key_required"`). Shared by `bba-server`'s
/// idempotency middleware and `bba-docgen`'s OpenAPI/Markdown generators.
pub const REQUIRED_IDEMPOTENT_POST_ROUTES: &[&str] = &["/v1/communities", "/v1/items"];
