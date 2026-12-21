//! Contract (docs/agent-docs-site-spec.md §10.3): an item's `since` is the release that added it,
//! so none names a release newer than the one being built. The ceiling for routes is the server
//! version (`resolve_server_version`), and for commands it is the `hgy` version in `cli.json`.
//! Before the first public release both are below the baseline, so the ceiling is never below it.
//! One exception: a route the server already serves on `main` but that ships in a later release
//! (`catalog::is_unreleased`) may carry that later release, as long as the live reference lists it
//! only as a row on `/api/planned/` (docs-site spec §3.3).

use std::path::PathBuf;

use bba_docgen::catalog::ROUTES;
use bba_docgen::versions::{BASELINE_HGY, BASELINE_SERVER, compare};
use std::cmp::Ordering;

fn ceiling<'a>(built: &'a str, baseline: &'a str) -> &'a str {
    if compare(built, baseline) == Ordering::Less {
        baseline
    } else {
        built
    }
}

#[test]
fn no_since_is_newer_than_the_release_being_built() {
    let docs_site = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs-site");
    let server = bba_docgen::resolve_server_version(None, &docs_site).expect("server version");
    let server_ceiling = ceiling(&server, BASELINE_SERVER);
    let cli: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(docs_site.join("generated/cli.json")).expect("generated/cli.json"),
    )
    .expect("cli.json parses");
    let hgy = cli["cli_version"].as_str().expect("cli_version");
    let hgy_ceiling = ceiling(hgy, BASELINE_HGY);

    let mut newer = Vec::new();
    // A route built for a later release is allowed only as an unreleased route: one row on
    // `/api/planned/` and nowhere else in the live reference (catalog::is_unreleased).
    let planned_page = bba_docgen::planned::render_page().content;
    for r in ROUTES {
        if compare(r.since, server_ceiling) != Ordering::Greater {
            continue;
        }
        let row = format!(
            "| `{} {}` |",
            bba_docgen::render::method_str(r.method),
            r.path
        );
        if !bba_docgen::catalog::is_unreleased(r)
            || bba_docgen::catalog::is_documented(r)
            || !planned_page.contains(&row)
        {
            newer.push(format!(
                "route {} since server {} > {server_ceiling}, and not listed only on /api/planned/",
                r.operation_id, r.since
            ));
        }
    }
    for c in cli["commands"].as_array().into_iter().flatten() {
        if c["status"].as_str() == Some("planned") {
            continue;
        }
        // A command hgy already has but that ships in a later release is documented only as "the
        // next release" (versions::is_unreleased_command), with no page of its own.
        if bba_docgen::versions::is_unreleased_command(c) {
            continue;
        }
        let since = c["since"].as_str().unwrap_or("");
        if compare(since, hgy_ceiling) == Ordering::Greater {
            newer.push(format!(
                "command {} since hgy {since} > {hgy_ceiling}",
                c["path"]
            ));
        }
    }
    assert!(
        newer.is_empty(),
        "items name a release newer than the one being built (spec §10.3):\n  {}",
        newer.join("\n  ")
    );
}
