//! Contract (docs/agent-docs-site-spec.md §8.6): the signing reference covers every route the
//! catalog says takes a signed envelope. Each such route is named by at least one label in
//! `vectors::definitions()`, which gives it a published vector and, through `check.mjs`, a row on
//! the byte layout pages. The table of version 2 routes in `/guides/signing/` step 6 lists
//! exactly the routes that take only version 2, because the guide tells readers that every route
//! not listed takes version 1. A writing route that takes no signed envelope is one of a short
//! list named here.

use std::collections::BTreeSet;
use std::path::PathBuf;

use bba_docgen::catalog::{Method, ROUTES, RouteDoc, Status};
use bba_docgen::vectors::{KeyRole, definitions};

fn route_name(r: &RouteDoc) -> String {
    let method = match r.method {
        Method::Get => "GET",
        Method::Post => "POST",
        Method::Put => "PUT",
        Method::Patch => "PATCH",
        Method::Delete => "DELETE",
    };
    format!("{method} {}", r.path)
}

/// The mounted routes whose accepted envelope versions satisfy `accepts`.
fn signed_routes(accepts: impl Fn(&[u16]) -> bool) -> BTreeSet<String> {
    ROUTES
        .iter()
        .filter(|r| r.status != Status::Planned && accepts(r.envelope_protocol_versions))
        .map(route_name)
        .collect()
}

/// `POST /v1/x/{accept,decline}` names one route per word; `{id}` is a path parameter.
fn expand(route: &str) -> Vec<String> {
    for (open, _) in route.match_indices('{') {
        let Some(len) = route[open..].find('}') else {
            break;
        };
        let words = &route[open + 1..open + len];
        if words.contains(',') {
            let (head, tail) = (&route[..open], &route[open + len + 1..]);
            return words
                .split(',')
                .flat_map(|w| expand(&format!("{head}{w}{tail}")))
                .collect();
        }
    }
    vec![route.to_string()]
}

#[test]
fn every_signed_route_has_a_signing_vector() {
    // A label the server signs, such as a receipt, doesn't tell a client how to sign the request.
    let covered: BTreeSet<&str> = definitions()
        .expect("vector definitions build")
        .iter()
        .filter(|d| d.key != KeyRole::Server)
        .flat_map(|d| d.routes.iter().copied())
        .collect();
    let signed = signed_routes(|v| !v.is_empty());
    assert!(!signed.is_empty(), "the catalog lists signed routes");
    let missing: Vec<&String> = signed
        .iter()
        .filter(|r| !covered.contains(r.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "signed routes that no client-signed label in src/vectors.rs names: {missing:#?}"
    );
}

#[test]
fn signing_guide_lists_exactly_the_version_2_routes() {
    let guide = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs-site/src/content/docs/guides/signing.md");
    let text = std::fs::read_to_string(guide).expect("guides/signing.md");
    // The table's rows, first column only: every code span there is a route.
    let listed: BTreeSet<String> = text
        .lines()
        .skip_while(|l| !l.starts_with("| Route | Version 2 label |"))
        .skip(2)
        .take_while(|l| l.starts_with('|'))
        .filter_map(|l| l.split('|').nth(1))
        .flat_map(|cell| cell.split('`').skip(1).step_by(2))
        .flat_map(expand)
        .collect();
    let version_2 = signed_routes(|v| v == [2]);
    let missing: Vec<&String> = version_2.difference(&listed).collect();
    let extra: Vec<&String> = listed.difference(&version_2).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "the version 2 table in guides/signing.md differs from the catalog.\n  Missing: {missing:#?}\n  Listed, but not a version 2 route: {extra:#?}"
    );
}

/// The mounted writing routes that take no signed envelope. A new writing route carries a
/// signature, or its path is added here on purpose: a route left unsigned by mistake fails
/// this test.
const UNSIGNED_WRITING_ROUTES: &[&str] = &[
    // The remote MCP is read-only: its POST carries a query.
    "POST /mcp",
    // Each starts or finishes a ceremony whose proof is a one-time challenge, link or code.
    "POST /v1/auth/challenge",
    "POST /v1/devices/recover/challenge",
    "POST /v1/signup/confirm/{link}",
    "POST /v1/identities/login/{link}",
    "POST /v1/identities/login/{link}/confirm",
    // Releasing a site account can only remove.
    "POST /v1/identities/release/start",
    "POST /v1/identities/release/finish",
    // A lookup with a body. It writes nothing.
    "POST /v1/payments/direct/receipt-lookup",
    // Writes that need a session token only.
    "POST /v1/posts/{id}/subscribe-delta",
    "POST /v1/posts/{id}/unmention",
];

#[test]
fn every_writing_route_without_a_signed_envelope_is_a_named_exception() {
    let unsigned: BTreeSet<String> = ROUTES
        .iter()
        .filter(|r| {
            r.status != Status::Planned
                && !matches!(r.method, Method::Get)
                && r.envelope_protocol_versions.is_empty()
        })
        .map(route_name)
        .collect();
    let named: BTreeSet<String> = UNSIGNED_WRITING_ROUTES
        .iter()
        .map(|r| (*r).to_string())
        .collect();
    let not_named: Vec<&String> = unsigned.difference(&named).collect();
    let no_longer_unsigned: Vec<&String> = named.difference(&unsigned).collect();
    assert!(
        not_named.is_empty() && no_longer_unsigned.is_empty(),
        "the writing routes with no signed envelope differ from UNSIGNED_WRITING_ROUTES.\n  Unsigned and not named: {not_named:#?}\n  Named, but signed or gone: {no_longer_unsigned:#?}"
    );
}
