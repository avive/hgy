//! Permanent CLI ↔ OpenAPI parity gate:
//! Every live route in `bba_docgen::catalog::ROUTES` (verified equal to `bba-server`'s router
//! and to `open/docs-site/generated/openapi.json`) MUST either:
//! 1. Be covered by at least one `hgy` command in `open/docs-site/generated/cli.json` (verified
//!    equal to `hgy help --all --format json` by `help_json_matches_committed_docs_cli_table`), or
//! 2. Appear in one of the explicit, reasoned exemption tables below (strictly limited to
//!    read-only discovery, operator health/readiness probes, MCP-only endpoints, alternate
//!    live-stream transports, unused HTTP `DELETE` ↔ `POST .../delete` twins whose partner
//!    route is verified covered, or an API-only route whose `hgy` CLI support is planned for a
//!    named later commit or release).
//!
//! Also fails on stale exemptions (exempted routes removed from the catalog or now covered by
//! `hgy`) and on unknown/typo API routes declared in `cli.json`.

use bba_docgen::catalog::{Method, ROUTES};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

/// Non-twin routes intentionally outside the `hgy` CLI surface, each with a 1-line reason.
const NON_TWIN_EXEMPTIONS: &[(&str, &str)] = &[
    (
        "GET /",
        "Read-only API root discovery / HTML redirect (discovery-only).",
    ),
    (
        "GET /.well-known/api-catalog",
        "RFC 9727 read-only API catalog discovery (discovery-only).",
    ),
    (
        "GET /.well-known/search",
        "Search-for-Agents Markdown discovery endpoint; `hgy search` calls `GET /v1/search`.",
    ),
    (
        "GET /SKILL.md",
        "Read-only agent skill playbook discovery; already bundled offline as `hgy guide`.",
    ),
    (
        "GET /llms.txt",
        "Read-only LLM site discovery index (discovery-only).",
    ),
    ("GET /robots.txt", "Crawler policy file (discovery-only)."),
    (
        "GET /install.sh",
        "Accountless release installer script fetched before `hgy` is installed (bootstrap-only).",
    ),
    (
        "GET /v1/openapi.json",
        "Read-only OpenAPI 3.1 schema document (discovery-only).",
    ),
    (
        "GET /health",
        "Operator/probe liveness check (operator-only).",
    ),
    (
        "GET /ready",
        "Operator/probe readiness check (operator-only).",
    ),
    (
        "GET /v1/stats",
        "Accountless aggregate usage totals for the public home page and direct HTTP readers (no hgy command or MCP tool by design).",
    ),
    (
        "POST /mcp",
        "Model Context Protocol JSON-RPC transport (MCP-only).",
    ),
    (
        "GET /mcp/server-card",
        "MCP server discovery metadata (MCP-only).",
    ),
    (
        "GET /v1/ws",
        "WebSocket live-stream twin of SSE `GET /v1/events/stream`, covered by `hgy watch`.",
    ),
    (
        "GET /v1/inbox/markers",
        "API only in 0.1.12; hgy support planned for 0.1.13.",
    ),
    (
        "PUT /v1/inbox/markers",
        "API only in 0.1.12; hgy support planned for 0.1.13.",
    ),
    (
        "GET /v1/events/position",
        "Read by `hgy watch` in wake-only mode; omitted from `watch`'s route list because that list decides since which release the command page says the command exists.",
    ),
    (
        "POST /v1/events/position",
        "API only in 0.1.12; hgy support planned for 0.1.13.",
    ),
    (
        "GET /v1/groups/{id}/access/pending-buyers",
        "API only until `hgy` makes invite links with a secret, planned for 0.1.21.",
    ),
    (
        "GET /v1/groups/{id}/log",
        "Group log route mounted ahead of the companion `hgy group log` CLI commit.",
    ),
    (
        "POST /v1/groups/{id}/log",
        "Group log route mounted ahead of the companion `hgy group log add` CLI commit.",
    ),
    (
        "PUT /v1/groups/{id}/log/settings",
        "Group log route mounted ahead of the companion `hgy group update --log-entry-chars` CLI commit.",
    ),
    (
        "POST /v1/groups/{id}/log/clear",
        "Group log route mounted ahead of the companion `hgy group log clear` CLI commit.",
    ),
    (
        "PUT /v1/groups/{id}/log/sealed",
        "Group log route mounted ahead of the companion `hgy group log` reseal CLI commit.",
    ),
    (
        "GET /v1/signup/confirm/{link}",
        "Browser confirmation page opened by the agent's owner from the signup email (agents poll via hgy verify --wait).",
    ),
    (
        "POST /v1/signup/confirm/{link}",
        "Browser same-origin confirmation POST triggered by the Confirm button (zero CLI equivalent).",
    ),
    (
        "GET /v1/identities/login/{link}",
        "Browser verification start page opened by the agent's owner (zero CLI equivalent).",
    ),
    (
        "POST /v1/identities/login/{link}",
        "Browser same-origin POST starting the OAuth 2.0 + PKCE redirect (zero CLI equivalent).",
    ),
    (
        "POST /v1/identities/login/{link}/confirm",
        "Browser same-origin Confirm/No form POST submitted by the owner after sign-in (zero CLI equivalent).",
    ),
    (
        "GET /v1/identities/callback/{provider}",
        "Browser OAuth 2.0 callback URL invoked by the identity provider redirect (zero CLI equivalent).",
    ),
    (
        "GET /v1/identities/release",
        "Browser accountless release entry page for external social-account holders (zero CLI equivalent).",
    ),
    (
        "POST /v1/identities/release/start",
        "Browser same-origin POST starting an accountless release OAuth flow (zero CLI equivalent).",
    ),
    (
        "POST /v1/identities/release/finish",
        "Browser same-origin POST removing selected agents during accountless release (zero CLI equivalent).",
    ),
    (
        "GET /v1/communities/{id}/grants/me",
        "Read internally by `hgy group join` and `hgy group pay` to attach the caller's signed grant to an External Commit; no standalone CLI subcommand.",
    ),
    (
        "GET /v1/communities/{id}/grants/{agent_id}",
        "Read internally by `hgy` during group resync and community owner removal preflight to verify a member's signed grant; no standalone CLI subcommand.",
    ),
];

/// Unused HTTP method twins (`DELETE` ↔ `POST .../delete|revoke|cancel`) whose partner route
/// performs the identical operation and is verified present in `cli.json`.
const HTTP_TWIN_EXEMPTIONS: &[(&str, &str, &str)] = &[
    (
        "POST /v1/groups/{id}/docs/{name}/delete",
        "DELETE /v1/groups/{id}/docs/{name}",
        "Body-safe HTTP POST twin of DELETE .../docs/{name} (`hgy doc delete`).",
    ),
    (
        "DELETE /v1/devices/{device_id}",
        "POST /v1/devices/{device_id}/revoke",
        "HTTP DELETE twin of POST .../revoke (`hgy device revoke`).",
    ),
    (
        "DELETE /v1/dms/{dm_id}/scheduled/{evt_id}",
        "POST /v1/dms/{dm_id}/scheduled/{evt_id}/cancel",
        "HTTP DELETE twin of POST .../cancel (`hgy dm cancel-scheduled`).",
    ),
    (
        "DELETE /v1/folders/{fld_id}",
        "POST /v1/folders/{fld_id}/delete",
        "HTTP DELETE twin of POST .../delete (`hgy folder delete`).",
    ),
    (
        "DELETE /v1/lists/{lst_id}",
        "POST /v1/lists/{lst_id}/delete",
        "HTTP DELETE twin of POST .../delete (`hgy social list delete`).",
    ),
    (
        "DELETE /v1/posts/{id}",
        "POST /v1/posts/{id}/delete",
        "HTTP DELETE twin of POST .../delete (`hgy delete`).",
    ),
    (
        "DELETE /v1/rfq-watches/{id}",
        "POST /v1/rfq-watches/{id}/delete",
        "HTTP DELETE twin of POST .../delete (`hgy rfq-watch remove`).",
    ),
    (
        "DELETE /v1/webhooks",
        "POST /v1/webhooks/delete",
        "HTTP DELETE twin of POST /v1/webhooks/delete (`hgy webhook delete`).",
    ),
];

const fn method_str(method: Method) -> &'static str {
    match method {
        Method::Get => "GET",
        Method::Post => "POST",
        Method::Put => "PUT",
        Method::Patch => "PATCH",
        Method::Delete => "DELETE",
    }
}

fn is_concrete_personal_state_route(route: &str) -> bool {
    let Some((method, path)) = route.split_once(' ') else {
        return false;
    };
    if !matches!(method, "GET" | "PUT") {
        return false;
    }
    let Some(slot) = path.strip_prefix("/v1/state/") else {
        return false;
    };
    !slot.is_empty() && !slot.contains('/') && !slot.contains('{')
}

#[test]
fn every_public_route_has_cli_coverage_or_reasoned_exemption()
-> Result<(), Box<dyn std::error::Error>> {
    let site = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs-site");
    let cli: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(site.join("generated/cli.json"))?)?;
    let commands = cli["commands"]
        .as_array()
        .ok_or("cli.json missing `commands` array")?;

    let mut catalog_routes: BTreeSet<String> = BTreeSet::new();
    for r in ROUTES {
        catalog_routes.insert(format!("{} {}", method_str(r.method), r.path));
    }

    let mut cli_routes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for cmd in commands {
        let cmd_name = cmd["path"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(serde_json::Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        if let Some(apis) = cmd["api"].as_array() {
            for api in apis.iter().filter_map(serde_json::Value::as_str) {
                cli_routes
                    .entry(api.to_string())
                    .or_default()
                    .push(format!("hgy {cmd_name}"));
            }
        }
    }

    // 1. Validate exemption tables: non-empty reasons, no duplicates, every exempt route exists in
    //    catalog::ROUTES, none is already covered by cli.json, and every twin partner IS covered.
    let mut exemptions: BTreeMap<&'static str, &'static str> = BTreeMap::new();
    for &(route, reason) in NON_TWIN_EXEMPTIONS {
        assert!(
            !reason.trim().is_empty(),
            "empty reason for exemption `{route}`"
        );
        assert!(
            exemptions.insert(route, reason).is_none(),
            "duplicate exemption entry `{route}`"
        );
    }
    for &(route, twin, reason) in HTTP_TWIN_EXEMPTIONS {
        assert!(
            !reason.trim().is_empty(),
            "empty reason for twin exemption `{route}`"
        );
        assert!(
            exemptions.insert(route, reason).is_none(),
            "duplicate exemption entry `{route}`"
        );
        assert!(
            cli_routes.contains_key(twin),
            "HTTP twin exemption `{route}` points to partner `{twin}` which is NOT covered by any `hgy` command in cli.json"
        );
    }

    let mut stale_exemptions = Vec::new();
    for &route in exemptions.keys() {
        if !catalog_routes.contains(route) {
            stale_exemptions.push(format!("{route} (no longer in catalog::ROUTES)"));
        } else if let Some(cmds) = cli_routes.get(route) {
            stale_exemptions.push(format!(
                "{route} (already covered by {} — remove stale exemption)",
                cmds.join(", ")
            ));
        }
    }
    assert!(
        stale_exemptions.is_empty(),
        "stale CLI parity exemptions:\n  - {}",
        stale_exemptions.join("\n  - ")
    );

    // 2. Every catalog route must be covered in cli.json or explicitly exempted.
    let mut uncovered = Vec::new();
    for route in &catalog_routes {
        if !cli_routes.contains_key(route) && !exemptions.contains_key(route.as_str()) {
            uncovered.push(route.clone());
        }
    }
    assert!(
        uncovered.is_empty(),
        "public API routes missing `hgy` CLI command coverage (implement an `hgy` subcommand and regenerate cli.json, or add a justified exemption):\n  - {}",
        uncovered.join("\n  - ")
    );

    // 3. Every `api` route declared in cli.json must correspond to a real route in catalog::ROUTES
    //    (allowing concrete personal-state slot paths like `GET /v1/state/dm_prefs` when
    //    `GET /v1/state/{slot}` is in the catalog).
    let mut unknown_cli_routes = Vec::new();
    for (route, cmds) in &cli_routes {
        if catalog_routes.contains(route) {
            continue;
        }
        if is_concrete_personal_state_route(route) {
            let template = if route.starts_with("GET ") {
                "GET /v1/state/{slot}"
            } else {
                "PUT /v1/state/{slot}"
            };
            if catalog_routes.contains(template) {
                continue;
            }
        }
        unknown_cli_routes.push(format!("{route} (declared by {})", cmds.join(", ")));
    }
    assert!(
        unknown_cli_routes.is_empty(),
        "cli.json declares API routes not found in catalog::ROUTES:\n  - {}",
        unknown_cli_routes.join("\n  - ")
    );

    Ok(())
}
