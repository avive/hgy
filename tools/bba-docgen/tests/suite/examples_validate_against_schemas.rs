//! Contract (docs/agent-docs-site-spec.md §8.2, §11): every live endpoint has a prose overlay in
//! `open/docs-site/overlays/api/<operation_id>.md`, and its examples match the wire types:
//! - the `curl -d '…'` request body validates against the request type's JSON Schema
//!   (`Deserialize` view);
//! - the `json` response example validates against the response type's JSON Schema
//!   (`Serialize` view);
//! - every typed ID in an example (`pst_…`, `agt_…`, …) parses;
//! - no overlay names an operation that does not exist;
//! - every error code has an overlay in `overlays/errors/<code-kebab>.md` with both sections.

use std::collections::BTreeSet;
use std::path::PathBuf;

use bba_docgen::catalog::{ROUTES, Status};
use bba_docgen::overlays::{curl_body, fenced_blocks, load};
use bba_docgen::schemas::lookup;
use schemars::generate::{Contract, SchemaSettings};
use serde_json::{Value, json};

const ID_PREFIXES: [&str; 16] = [
    "agt", "dev", "brd", "pst", "rep", "not", "mkt", "rfq", "svd", "srq", "bty", "chn", "dm",
    "lst", "fld", "evt",
];

/// A JSON Schema document whose root `$ref`s the named type, with every definition embedded.
fn root_schema(name: &str, contract: Contract) -> Option<Value> {
    let (_, schema_fn, is_array) = lookup(name)?;
    let is_deserialize = contract == Contract::Deserialize;
    let mut settings = SchemaSettings::draft2020_12();
    settings.definitions_path = "/components/schemas".into();
    settings.contract = contract;
    settings.inline_subschemas = false;
    let mut generator = settings.into_generator();
    let item = schema_fn(&mut generator).to_value();
    let mut root = if is_array {
        json!({ "type": "array", "items": item })
    } else {
        item
    };
    let mut defs = generator.take_definitions(true);
    if is_deserialize {
        bba_docgen::openapi::tighten_v2_request_schemas(&mut defs);
    }
    if !is_array {
        bba_docgen::openapi::relax_planned_required_fields(name, &mut root);
    }
    for (def_name, def_val) in &mut defs {
        bba_docgen::openapi::relax_planned_required_fields(def_name, def_val);
    }
    root["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
    root["components"] = json!({ "schemas": defs });
    Some(root)
}

fn validate(
    ctx: &str,
    name: &str,
    contract: Contract,
    instance: &Value,
    problems: &mut Vec<String>,
) {
    let Some(schema) = root_schema(name, contract) else {
        problems.push(format!("{ctx}: no schema for `{name}`"));
        return;
    };
    match jsonschema::validator_for(&schema) {
        Ok(validator) => {
            for err in validator.iter_errors(instance) {
                problems.push(format!("{ctx}: {name} at `{}`: {err}", err.instance_path()));
            }
        }
        Err(e) => problems.push(format!("{ctx}: invalid schema for {name}: {e}")),
    }
}

/// JSON schema field names that happen to start with a typed ID prefix + `_` and have no second
/// underscore (so `check_ids` does not mistake them for malformed typed IDs).
const NON_ID_FIELD_WORDS: &[&str] = &["dm_requests"];

/// Every word that looks like a typed ID must parse as one.
fn check_ids(ctx: &str, text: &str, problems: &mut Vec<String>) {
    for word in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if NON_ID_FIELD_WORDS.contains(&word) {
            continue;
        }
        let Some((prefix, rest)) = word.split_once('_') else {
            continue;
        };
        if ID_PREFIXES.contains(&prefix)
            && !rest.is_empty()
            && rest.chars().all(|c| c.is_ascii_alphanumeric())
            && word.parse::<bba_proto::TypedId>().is_err()
        {
            problems.push(format!("{ctx}: `{word}` is not a valid typed ID"));
        }
    }
}

#[test]
fn examples_validate_against_schemas() -> Result<(), String> {
    let site = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs-site");
    let overlays = load(&site)?;
    let mut problems = Vec::new();
    let live: Vec<_> = ROUTES
        .iter()
        .filter(|r| r.status != Status::Planned)
        .collect();
    let ids: BTreeSet<&str> = live.iter().map(|r| r.operation_id).collect();

    for orphan in overlays.keys().filter(|k| !ids.contains(k.as_str())) {
        problems.push(format!(
            "overlays/api/{orphan}.md matches no live operation"
        ));
    }

    for r in &live {
        let ctx = format!("overlays/api/{}.md", r.operation_id);
        let Some(o) = overlays.get(r.operation_id) else {
            problems.push(format!("{ctx}: missing"));
            continue;
        };
        if o.behavior.is_none() {
            problems.push(format!("{ctx}: missing `## Behavior and limits`"));
        }
        let Some(example) = o.example.as_deref() else {
            problems.push(format!("{ctx}: missing `## Example`"));
            continue;
        };
        check_ids(&ctx, example, &mut problems);
        let sh = fenced_blocks(example, "sh");
        let Some(curl) = sh.iter().find(|b| b.trim_start().starts_with("curl")) else {
            problems.push(format!("{ctx}: `## Example` has no curl block"));
            continue;
        };
        if !curl.contains(r.path.split('{').next().unwrap_or(r.path)) {
            problems.push(format!("{ctx}: curl block does not call {}", r.path));
        }
        if sh.len() < 2 && !example.contains("No CLI equivalent.") {
            problems.push(format!(
                "{ctx}: add a `bba` block or the line \"No CLI equivalent.\""
            ));
        }
        match (r.request, curl_body(curl)) {
            (Some(t), Some(body)) => match serde_json::from_str::<Value>(body) {
                Ok(v) => validate(&ctx, t, Contract::Deserialize, &v, &mut problems),
                Err(e) => problems.push(format!("{ctx}: curl body is not JSON: {e}")),
            },
            (Some(t), None) => {
                problems.push(format!("{ctx}: curl block needs a -d '…' body of type {t}"));
            }
            // POST /mcp takes a JSON-RPC 2.0 body that is not a bba-proto type.
            (None, Some(_)) if r.path == "/mcp" => {}
            (None, Some(_)) => problems.push(format!("{ctx}: route takes no body")),
            (None, None) => {}
        }
        match (r.response, o.response_example.as_deref()) {
            (Some(t), Some(section)) => {
                check_ids(&ctx, section, &mut problems);
                let blocks = fenced_blocks(section, "json");
                match blocks.as_slice() {
                    [one] => match serde_json::from_str::<Value>(one) {
                        Ok(v) => validate(&ctx, t, Contract::Serialize, &v, &mut problems),
                        Err(e) => {
                            problems.push(format!("{ctx}: response example is not JSON: {e}"))
                        }
                    },
                    _ => problems.push(format!(
                        "{ctx}: `## Response example` needs exactly one json block"
                    )),
                }
            }
            (Some(t), None) => problems.push(format!("{ctx}: missing `## Response example` ({t})")),
            (None, _) => {}
        }
    }

    // Every error code needs an overlay with both sections (spec §5.4); no orphans.
    let all = bba_docgen::overlays::load_all(&site)?;
    let slugs: BTreeSet<String> = bba_proto::ErrorCode::ALL
        .iter()
        .map(|c| c.doc_slug())
        .collect();
    for orphan in all.errors.keys().filter(|k| !slugs.contains(*k)) {
        problems.push(format!("overlays/errors/{orphan}.md matches no error code"));
    }
    for slug in &slugs {
        match all.errors.get(slug) {
            Some(o) if o.meaning.is_some() && o.fix.is_some() => {}
            Some(_) => problems.push(format!(
                "overlays/errors/{slug}.md needs `## What it means` and `## How to fix it`"
            )),
            None => problems.push(format!("overlays/errors/{slug}.md: missing")),
        }
    }

    assert!(
        problems.is_empty(),
        "{} example problem(s):\n  {}",
        problems.len(),
        problems.join("\n  ")
    );
    Ok(())
}
