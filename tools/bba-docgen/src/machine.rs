//! Machine-readable files for the docs host (docs/agent-docs-site-spec.md §6.5, §10.4):
//! `generated/mcp-tools.json`, `generated/errors.json` and `generated/versions.json`.
//!
//! Output is deterministic so the drift test can compare it. The site build adds the
//! build-time fields of `versions.json` (`generated_at`, `docs.build`).

use std::collections::BTreeSet;

use bba_proto::{ErrorCode, NamedFeedsDocV1};
use schemars::generate::SchemaSettings;
use serde_json::{Value, json};

use crate::catalog::ROUTES;

/// `mcp-tools.json`: server identity, protocol revisions and the five tool descriptors.
pub fn mcp_tools(tools: &Value) -> Value {
    json!({
        "server": {
            "name": bba_proto::MCP_SERVER_NAME,
            "title": bba_proto::MCP_SERVER_TITLE,
            "description": bba_proto::MCP_SERVER_DESCRIPTION,
            "url": "%API_ORIGIN%/mcp",
            "protocol_revisions": bba_proto::MCP_PROTOCOL_VERSIONS,
        },
        "tools": tools,
    })
}

/// `errors.json`: the closed error-code registry, one entry per code.
pub fn errors() -> Value {
    let codes: Vec<Value> = ErrorCode::ALL
        .iter()
        .map(|c| {
            let (status, since) = match crate::planned::planned_error(*c) {
                Some(target) => ("planned", target),
                None => (crate::catalog::LIVE.as_str(), "api v1"),
            };
            json!({
                "code": c.wire_name(),
                "http_status": c.http_status(),
                "retryable": c.default_retryable(),
                "cli_exit_code": c.cli_exit_code(),
                "status": status,
                "since": since,
                "doc_url": format!("%DOCS_ORIGIN%/errors/{}/", c.doc_slug()),
            })
        })
        .collect();
    json!({ "count": codes.len(), "codes": codes })
}

/// `versions.json` without its build-time fields. Envelope versions and `v2_accepted_on` are
/// derived from the route catalog, never typed by hand (spec §10.4). `cli.latest` and
/// `cli.min_compatible_with_api_v1` come from `bba_proto::versions::{HGY_LATEST,
/// HGY_MIN_COMPATIBLE}`, the exact same constants `bba-server` sends in HTTP headers (§10.7).
/// From release `0.1.7`, `server_version` and `cli.latest` both come from `open/Cargo.toml`.
pub fn versions(_cli: &Value, server_version: &str) -> Value {
    let live = ROUTES.iter().filter(|r| crate::catalog::is_documented(r));
    let supported: BTreeSet<u16> = live
        .clone()
        .flat_map(|r| r.envelope_protocol_versions.iter().copied())
        .collect();
    let mut v2_accepted_on: Vec<&str> = live
        .filter(|r| r.envelope_protocol_versions.contains(&2))
        .map(|r| r.operation_id)
        .collect();
    v2_accepted_on.sort_unstable();
    json!({
        "release": server_version,
        "api": {
            "path_major": "v1",
            "server_version": server_version,
            "envelope_protocol_versions": {
                "supported": supported,
                "default": 1,
                "v2_accepted_on": v2_accepted_on,
            },
            "openapi": "%API_ORIGIN%/v1/openapi.json",
        },
        "cli": {
            "latest": bba_proto::versions::HGY_LATEST,
            "min_compatible_with_api_v1": bba_proto::versions::HGY_MIN_COMPATIBLE,
            "changelog": "%DOCS_ORIGIN%/changelog/cli/",
        },
        "mcp": {
            "server_version": server_version,
            "protocol_revisions": bba_proto::MCP_PROTOCOL_VERSIONS,
            "changelog": "%DOCS_ORIGIN%/changelog/mcp/",
        },
        "docs": {
            "frozen_majors": [],
            "baseline": {
                "release": crate::versions::BASELINE_RELEASE,
                "server": crate::versions::BASELINE_SERVER,
                "hgy": crate::versions::BASELINE_HGY,
            },
        },
    })
}

/// `feeds.schema.json`: standalone JSON Schema (2020-12) for the client-side encrypted `feeds`
/// personal-state document (`NamedFeedsDocV1`, `NamedFeedV1`, `FeedSourceV1`, `FeedSourceKind`),
/// published beside `openapi.json` so third-party clients can interoperate with `hgy feed`
/// (Design Doc 07 §1.2).
pub fn feeds_schema() -> Value {
    let generator = SchemaSettings::draft2020_12().into_generator();
    generator
        .into_root_schema_for::<NamedFeedsDocV1>()
        .to_value()
}
