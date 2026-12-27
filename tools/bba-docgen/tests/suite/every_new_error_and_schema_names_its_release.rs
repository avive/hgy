//! Contract (docs/agent-docs-site-spec.md §10.3): the page of an error code or a schema added after
//! the first public release names the release that added it. Those releases are rows in
//! `item_since`, matched by exact name, so a mistyped name would leave its page at the baseline
//! with no error. A forgotten row does the same: a type that only newer routes send or accept
//! can't be older than the oldest of them. A row may name a release after the one being built
//! only while its page says "planned", or while the schema has no page because its routes are
//! unreleased.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use bba_docgen::catalog::{ROUTES, built_release, is_documented};
use bba_docgen::item_since::{NEW_ERRORS, NEW_SCHEMAS, schema_since};
use bba_docgen::planned::{planned_error, planned_schema};
use bba_docgen::schema_docs::SchemaDocs;
use bba_docgen::versions::{BASELINE_RELEASE, at_least, compare};

#[test]
fn every_new_error_and_schema_names_its_release() {
    let schemas = SchemaDocs::build().names();
    let mut wrong = Vec::new();

    let mut codes = BTreeSet::new();
    for (code, since) in NEW_ERRORS {
        let name = code.wire_name();
        if !codes.insert(name) {
            wrong.push(format!("error {name} has two rows"));
        }
        if compare(since, BASELINE_RELEASE) != Ordering::Greater {
            wrong.push(format!("error {name} names the baseline or older: {since}"));
        }
        if compare(since, built_release()) == Ordering::Greater && planned_error(*code).is_none() {
            wrong.push(format!(
                "error {name} is live and names a later release: {since}"
            ));
        }
    }

    let mut names = BTreeSet::new();
    for (since, added) in NEW_SCHEMAS {
        if compare(since, BASELINE_RELEASE) != Ordering::Greater {
            wrong.push(format!("schemas name the baseline or older: {since}"));
        }
        let is_later = compare(since, built_release()) == Ordering::Greater;
        for name in *added {
            if !names.insert(*name) {
                wrong.push(format!("schema {name} has two rows"));
            }
            let has_page = schemas.contains(*name);
            if !is_later && !has_page {
                wrong.push(format!("schema {name} does not exist"));
            }
            if is_later && has_page && planned_schema(name).is_none() {
                wrong.push(format!(
                    "schema {name} is live and names a later release: {since}"
                ));
            }
        }
    }

    let mut oldest_route: BTreeMap<&str, &str> = BTreeMap::new();
    for route in ROUTES.iter().filter(|r| is_documented(r)) {
        let since = at_least(route.since, BASELINE_RELEASE);
        for name in [route.request, route.response].into_iter().flatten() {
            let name = name
                .strip_prefix("Vec<")
                .and_then(|n| n.strip_suffix('>'))
                .unwrap_or(name);
            let oldest = oldest_route.entry(name).or_insert(since);
            if compare(since, oldest) == Ordering::Less {
                *oldest = since;
            }
        }
    }
    for (name, route_since) in oldest_route {
        if schemas.contains(name) && compare(schema_since(name), route_since) == Ordering::Less {
            wrong.push(format!(
                "schema {name} says release {}, and the first route with it is from {route_since}",
                schema_since(name)
            ));
        }
    }

    assert!(
        wrong.is_empty(),
        "fix the rows in open/tools/bba-docgen/src/item_since.rs:\n  {}",
        wrong.join("\n  ")
    );
}
