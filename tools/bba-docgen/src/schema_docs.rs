//! Schema reference pages (`/api/schemas/<type-kebab>/`, docs/agent-docs-site-spec.md §3, §5.1)
//! and the field lists shown on endpoint pages, rendered from the `bba-proto` JSON Schemas.
//!
//! Request types are read with the `Deserialize` contract, so "optional" means the client may
//! leave the field out. Response types are read with the `Serialize` contract, so a field is
//! "always present" unless the server skips it (`skip_serializing_if`). A `null`-able field is
//! still always present.

use std::collections::{BTreeMap, BTreeSet};

use crate::catalog::LIVE;
use bba_proto::{ApiErrorBody, WsStreamFrameDto};
use schemars::generate::{Contract, SchemaSettings};
use serde_json::{Map, Value, json};

use crate::catalog::{Method, ROUTES, RouteDoc};
use crate::render::{Page, endpoint_path, method_str};
use crate::schemas::lookup;

/// `PostViewDto` → `post-view-dto`.
pub fn schema_slug(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    let mut out = String::with_capacity(name.len() + 4);
    for (i, c) in chars.iter().enumerate() {
        if c.is_ascii_uppercase() && i > 0 {
            let prev = chars[i - 1];
            let next_lower = chars.get(i + 1).is_some_and(char::is_ascii_lowercase);
            if prev.is_ascii_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_ascii_uppercase() && next_lower)
            {
                out.push('-');
            }
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

pub fn schema_link(name: &str) -> String {
    format!("[`{name}`](/api/schemas/{}/)", schema_slug(name))
}

fn ref_name(schema: &Value) -> Option<&str> {
    schema
        .get("$ref")
        .and_then(Value::as_str)
        .and_then(|r| r.strip_prefix("#/components/schemas/"))
}

fn one_line(s: &str) -> String {
    without_intra_doc_links(&s.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// Rustdoc's intra-doc links (`` [`CommunityDto`] ``, `` [`ItemDto::sales`] ``) are not links in
/// the docs' Markdown: each becomes a code span, and a `Type::field` path the JSON reader's
/// `Type.field`. A bracket followed by `(` or `[` is a real Markdown link and stays.
fn without_intra_doc_links(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find("[`") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let link = after.find("`]").and_then(|end| {
            let path = &after[..end];
            let tail = &after[end + 2..];
            let is_path = !path.is_empty()
                && path
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':');
            (is_path && !tail.starts_with('(') && !tail.starts_with('[')).then_some((path, tail))
        });
        match link {
            Some((path, tail)) => {
                out.push('`');
                out.push_str(&path.replace("::", "."));
                out.push('`');
                rest = tail;
            }
            None => {
                out.push_str("[`");
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// A short human type for a property schema, linking named types to their pages.
pub fn type_str(schema: &Value) -> String {
    if let Some(name) = ref_name(schema) {
        return schema_link(name);
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(branches) = schema.get(key).and_then(Value::as_array) {
            let consts: Vec<String> = branches
                .iter()
                .filter_map(|b| b.get("const"))
                .map(|c| {
                    format!(
                        "`{}`",
                        c.as_str().map_or_else(|| c.to_string(), str::to_string)
                    )
                })
                .collect();
            if consts.len() == branches.len() && !consts.is_empty() {
                return format!("string, one of {}", consts.join(", "));
            }
            let parts: Vec<String> = branches.iter().map(type_str).collect();
            return parts.join(" or ");
        }
    }
    if let Some(values) = schema.get("enum").and_then(Value::as_array) {
        let vals: Vec<String> = values
            .iter()
            .map(|v| {
                format!(
                    "`{}`",
                    v.as_str().map_or_else(|| v.to_string(), str::to_string)
                )
            })
            .collect();
        return format!("string, one of {}", vals.join(", "));
    }
    if let Some(c) = schema.get("const") {
        return format!("always `{c}`");
    }
    let single = |t: &str| -> String {
        match t {
            "array" => format!(
                "array of {}",
                schema
                    .get("items")
                    .map_or_else(|| "values".to_string(), type_str)
            ),
            "object" => match schema.get("additionalProperties") {
                Some(v) if v.is_object() => format!("object of {}", type_str(v)),
                _ => "object".to_string(),
            },
            other => other.to_string(),
        }
    };
    match schema.get("type") {
        Some(Value::String(t)) => single(t),
        Some(Value::Array(ts)) => ts
            .iter()
            .filter_map(Value::as_str)
            .map(single)
            .collect::<Vec<_>>()
            .join(" or "),
        _ => "any JSON value".to_string(),
    }
}

/// `` - `name` (type, required) — description `` lines for an object schema's properties.
pub fn field_lines(schema_name: Option<&str>, schema: &Value, response: bool) -> Vec<String> {
    let Some(props) = schema.get("properties").and_then(Value::as_object) else {
        return Vec::new();
    };
    let required: BTreeSet<&str> = schema["required"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    props
        .iter()
        .map(|(name, prop)| {
            let presence = match (response, required.contains(name.as_str())) {
                (false, true) => "required",
                (false, false) => "optional",
                (true, true) => "always present",
                (true, false) => "may be omitted",
            };
            let default = prop
                .get("default")
                .filter(|_| !response)
                .map(|d| format!(", default `{d}`"))
                .unwrap_or_default();
            let planned = schema_name
                .and_then(|s| crate::planned::planned_schema_field(s, name))
                .map(|since| format!(", planned · {since}"))
                .unwrap_or_default();
            let desc = prop
                .get("description")
                .and_then(Value::as_str)
                .map(|d| format!(" — {}", one_line(d)))
                .unwrap_or_default();
            format!(
                "- `{name}` ({}, {presence}{default}{planned}){desc}",
                type_str(prop)
            )
        })
        .collect()
}

/// `- `value` — description` lines for a string enum.
fn value_lines(schema_name: &str, schema: &Value) -> Vec<String> {
    if let Some(branches) = schema.get("oneOf").and_then(Value::as_array) {
        return branches
            .iter()
            .filter_map(|b| {
                let c = b.get("const").or_else(|| {
                    b.get("enum")
                        .and_then(Value::as_array)
                        .and_then(|e| e.first())
                })?;
                let v = c.as_str().map_or_else(|| c.to_string(), str::to_string);
                let planned = crate::planned::planned_enum_value(schema_name, &v)
                    .map(|since| format!(" *(planned · {since})*"))
                    .unwrap_or_default();
                let d = b
                    .get("description")
                    .and_then(Value::as_str)
                    .map(|d| format!(" — {}", one_line(d)))
                    .unwrap_or_default();
                Some(format!("- `{v}`{planned}{d}"))
            })
            .collect();
    }
    schema
        .get("enum")
        .and_then(Value::as_array)
        .map(|vals| {
            vals.iter()
                .map(|v| {
                    let s = v.as_str().map_or_else(|| v.to_string(), str::to_string);
                    let planned = crate::planned::planned_enum_value(schema_name, &s)
                        .map(|since| format!(" *(planned · {since})*"))
                        .unwrap_or_default();
                    format!("- `{s}`{planned}")
                })
                .collect()
        })
        .unwrap_or_default()
}

fn collect_refs(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(map) => {
            if let Some(n) = ref_name(v) {
                out.insert(n.to_string());
            }
            map.values().for_each(|c| collect_refs(c, out));
        }
        Value::Array(items) => items.iter().for_each(|i| collect_refs(i, out)),
        _ => {}
    }
}

fn settings(contract: Contract, inline: bool) -> SchemaSettings {
    let mut s = SchemaSettings::draft2020_12();
    s.definitions_path = "/components/schemas".into();
    s.contract = contract;
    s.inline_subschemas = inline;
    s
}

/// Schemas of every request and response type, split by direction, plus where each is used.
pub struct SchemaDocs {
    request_defs: Map<String, Value>,
    response_defs: Map<String, Value>,
    used_by: BTreeMap<String, Vec<String>>,
}

fn live_routes() -> impl Iterator<Item = &'static RouteDoc> {
    ROUTES.iter().filter(|r| crate::catalog::is_documented(r))
}

fn route_label(r: &RouteDoc) -> String {
    format!(
        "[`{} {}`]({})",
        method_str(r.method),
        r.path,
        endpoint_path(r)
    )
}

impl SchemaDocs {
    pub fn build() -> Self {
        let mut req = settings(Contract::Deserialize, false).into_generator();
        let mut resp = settings(Contract::Serialize, false).into_generator();
        let mut used_by: BTreeMap<String, Vec<String>> = BTreeMap::new();
        resp.subschema_for::<ApiErrorBody>();
        used_by
            .entry("ApiErrorBody".into())
            .or_default()
            .push("Every error response ([error envelope](/api/conventions/errors/))".into());
        resp.subschema_for::<WsStreamFrameDto>();
        used_by.entry("WsStreamFrameDto".into()).or_default().push(
            "Server text frame of `GET /v1/ws` ([WebSocket stream](/api/streams/websocket/))"
                .into(),
        );
        used_by
            .entry("GroupsHintEventDto".into())
            .or_default()
            .push(
            "Event `groups` of `GET /v1/events/stream` ([Server-Sent Events](/api/streams/sse/))"
                .into(),
        );
        for r in live_routes() {
            if let Some((name, f, _)) = r.request.and_then(lookup) {
                f(&mut req);
                used_by
                    .entry(name.into())
                    .or_default()
                    .push(format!("Request body of {}", route_label(r)));
            }
            if let Some((name, f, is_array)) = r.response.and_then(lookup) {
                f(&mut resp);
                let what = if is_array {
                    "Items of the response of"
                } else {
                    "Response of"
                };
                used_by
                    .entry(name.into())
                    .or_default()
                    .push(format!("{what} {}", route_label(r)));
            } else if r.method == Method::Post && r.path == "/v1/communities/{id}/transfer" {
                for (name, when) in [
                    ("CommunityTransferDto", "Response (`offer` / `cancel`) of"),
                    ("CommunityDto", "Response (`accept`) of"),
                ] {
                    if let Some((canonical, f, _)) = lookup(name) {
                        f(&mut resp);
                        used_by
                            .entry(canonical.into())
                            .or_default()
                            .push(format!("{when} {}", route_label(r)));
                    }
                }
            } else if r.method == Method::Post && r.path == "/v1/boards/{slug}/claim" {
                for (name, when) in [
                    (
                        "BoardClaimDto",
                        "Response (`file` / `withdraw` / `reject`) of",
                    ),
                    ("CommunityDto", "Response (`complete`) of"),
                ] {
                    if let Some((canonical, f, _)) = lookup(name) {
                        f(&mut resp);
                        used_by
                            .entry(canonical.into())
                            .or_default()
                            .push(format!("{when} {}", route_label(r)));
                    }
                }
            }
        }
        let mut request_defs = req.take_definitions(true);
        crate::openapi::tighten_v2_request_schemas(&mut request_defs);
        let response_defs = resp.take_definitions(true);
        for (defs, side) in [(&request_defs, "request"), (&response_defs, "response")] {
            for (parent, schema) in defs {
                let mut refs = BTreeSet::new();
                collect_refs(schema, &mut refs);
                for child in refs {
                    let line = format!("Field of {} ({side})", schema_link(parent));
                    let entry = used_by.entry(child).or_default();
                    if !entry.contains(&line) {
                        entry.push(line);
                    }
                }
            }
        }
        Self {
            request_defs,
            response_defs,
            used_by,
        }
    }

    /// Top-level field lines of a request body type.
    pub fn request_fields(&self, name: &str) -> Vec<String> {
        self.request_defs
            .get(name)
            .map(|s| field_lines(Some(name), s, false))
            .unwrap_or_default()
    }

    /// Top-level field lines of a response body type (or its items, for `Vec<T>`).
    pub fn response_fields(&self, name: &str) -> Vec<String> {
        let inner = name
            .strip_prefix("Vec<")
            .and_then(|s| s.strip_suffix('>'))
            .unwrap_or(name);
        self.response_defs
            .get(inner)
            .map(|s| field_lines(Some(inner), s, true))
            .unwrap_or_default()
    }

    /// Query parameter lines for a query-string type (always read as a request).
    pub fn query_lines(name: &str) -> Vec<String> {
        let Some((_, f, _)) = lookup(name) else {
            return Vec::new();
        };
        let mut generator = settings(Contract::Deserialize, true).into_generator();
        let schema = f(&mut generator).to_value();
        let mut lines = field_lines(Some(name), &schema, false);
        for line in &mut lines {
            *line = line
                .replace("string or null", "string")
                .replace("integer or null", "integer")
                .replace("number or null", "number")
                .replace("boolean or null", "boolean");
        }
        lines
    }

    fn render_page(&self, name: &str, one_version: bool) -> Page {
        let req = self.request_defs.get(name);
        let resp = self.response_defs.get(name);
        let schema = req.or(resp).cloned().unwrap_or_else(|| json!({}));
        let description = schema
            .get("description")
            .and_then(Value::as_str)
            .map(one_line)
            .unwrap_or_default();
        let page_desc = if description.is_empty() {
            format!("Wire type {name}: its JSON fields, types and where the API uses it.")
        } else {
            let first = description.split(". ").next().unwrap_or(&description);
            let mut d = format!("Wire type {name}: {}", first.trim_end_matches('.'));
            if d.chars().count() > 150 {
                d = d.chars().take(147).collect::<String>() + "…";
            }
            d + "."
        };
        let (live_since_fm, live_since_body) = if one_version {
            let since = crate::item_since::schema_since(name);
            (
                format!("release {since}"),
                format!("release {since} or later"),
            )
        } else {
            (
                format!("server {}", crate::versions::BASELINE_SERVER),
                format!("server {}", crate::versions::BASELINE_SERVER),
            )
        };
        let (status, since_fm, since_body) = match crate::planned::planned_schema(name) {
            Some(target) => ("planned", target, target),
            None => (
                LIVE.as_str(),
                live_since_fm.as_str(),
                live_since_body.as_str(),
            ),
        };
        let mut body = format!(
            "---\ntitle: {}\ndescription: {}\nkind: schema\nstatus: {status}\nsince: {}\nsource: generated\n---\n\n",
            serde_json::to_string(name).unwrap_or_default(),
            serde_json::to_string(&page_desc).unwrap_or_default(),
            serde_json::to_string(since_fm).unwrap_or_default(),
        );
        body.push_str(&format!(
            "`{name}` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate.{}\n\n",
            if description.is_empty() {
                String::new()
            } else {
                format!(" {description}")
            }
        ));
        body.push_str(&format!(
            "**Status:** {status} · **Since:** {since_body}\n\n"
        ));
        let values = value_lines(name, &schema);
        if !values.is_empty() {
            body.push_str("## Values\n\nSent as a JSON string, one of:\n\n");
            body.push_str(&values.join("\n"));
            body.push_str("\n\n");
        }
        let (req_fields, resp_fields) = (
            req.map(|s| field_lines(Some(name), s, false))
                .unwrap_or_default(),
            resp.map(|s| field_lines(Some(name), s, true))
                .unwrap_or_default(),
        );
        match (req_fields.is_empty(), resp_fields.is_empty()) {
            (false, true) => {
                body.push_str("## Fields\n\nAs sent by the client:\n\n");
                body.push_str(&req_fields.join("\n"));
                body.push_str("\n\n");
            }
            (true, false) => {
                body.push_str("## Fields\n\nAs returned by the server. A `null`-able field is still always present.\n\n");
                body.push_str(&resp_fields.join("\n"));
                body.push_str("\n\n");
            }
            (false, false) => {
                body.push_str("## Fields\n\n### In requests\n\n");
                body.push_str(&req_fields.join("\n"));
                body.push_str(
                    "\n\n### In responses\n\nA `null`-able field is still always present.\n\n",
                );
                body.push_str(&resp_fields.join("\n"));
                body.push_str("\n\n");
            }
            (true, true) => {
                if values.is_empty() {
                    body.push_str(&format!(
                        "## Shape\n\nJSON type: {}.\n\n",
                        type_str(&schema)
                    ));
                }
            }
        }
        if let Some(uses) = self.used_by.get(name) {
            body.push_str("## Used by\n\n");
            for u in uses {
                body.push_str(&format!("- {u}\n"));
            }
            body.push('\n');
        }
        body.push_str(&format!(
            "## Related\n\n- [All schemas](/api/schemas/)\n- [`openapi.json`](/openapi.json), at `#/components/schemas/{name}`\n- [REST API overview](/api/)\n"
        ));
        Page {
            rel_path: format!("api/schemas/{}.md", schema_slug(name)),
            content: body,
        }
    }

    /// Every type name with a page: all request and response definitions.
    pub fn names(&self) -> BTreeSet<String> {
        self.request_defs
            .keys()
            .chain(self.response_defs.keys())
            .cloned()
            .collect()
    }

    /// The schema pages, the `/api/schemas/` overview + alphabetical range index pages
    /// (`a-c`, `d-l`, `m-r`, `s-z`), and the sidebar items.
    pub fn render_pages(&self, one_version: bool) -> (Vec<Page>, Vec<Value>) {
        // Keep in lockstep with `SCHEMA_RANGES` in `open/docs-site/scripts/agent-layer.mjs`.
        const SCHEMA_RANGES: [(&str, &str, char, char); 4] = [
            ("a-c", "A–C", 'a', 'c'),
            ("d-l", "D–L", 'd', 'l'),
            ("m-r", "M–R", 'm', 'r'),
            ("s-z", "S–Z", 's', 'z'),
        ];

        let names = self.names();
        let mut pages = Vec::new();
        let mut nav = vec![json!({"label": "All schemas", "path": "/api/schemas/"})];
        for (slug, label, _, _) in SCHEMA_RANGES {
            nav.push(json!({
                "label": format!("Schemas {label}"),
                "path": format!("/api/schemas/{slug}/"),
            }));
        }

        let mut bucket_rows: [Vec<String>; 4] = Default::default();
        for name in &names {
            let page = self.render_page(name, one_version);
            let mut desc = self
                .request_defs
                .get(name)
                .or_else(|| self.response_defs.get(name))
                .and_then(|s| s.get("description"))
                .and_then(Value::as_str)
                .map(index_summary)
                .unwrap_or_default();
            if let Some(target) = crate::planned::planned_schema(name) {
                if !desc.is_empty() {
                    desc.push(' ');
                }
                desc.push_str(&format!("*(planned · {target})*"));
            }
            let first = name
                .chars()
                .next()
                .map(|c| c.to_ascii_lowercase())
                .unwrap_or('z');
            let bucket_idx = SCHEMA_RANGES
                .iter()
                .position(|&(_, _, start, end)| first >= start && first <= end)
                .unwrap_or(SCHEMA_RANGES.len() - 1);
            bucket_rows[bucket_idx].push(format!("| {} | {desc} |\n", schema_link(name)));
            nav.push(
                json!({"label": name, "path": format!("/api/schemas/{}/", schema_slug(name))}),
            );
            pages.push(page);
        }

        let range_links = SCHEMA_RANGES
            .iter()
            .map(|(slug, label, _, _)| format!("[{label}](/api/schemas/{slug}/)"))
            .collect::<Vec<_>>()
            .join(" · ");

        let mut index = format!(
            "---\ntitle: \"Schemas\"\ndescription: \"Every JSON type the Hyperground API sends or accepts, grouped alphabetically with fields, types and endpoint links.\"\nkind: index\nstatus: {}\nsince: \"api v1\"\nsource: generated\n---\n\nEvery JSON type in the Hyperground REST API ({} schemas), generated from the `bba-proto` crate. The same definitions are in [`openapi.json`](/openapi.json) under `components.schemas`.\n\n| Range | Schemas |\n|---|---|\n",
            LIVE.as_str(),
            names.len()
        );
        for (idx, (slug, label, _, _)) in SCHEMA_RANGES.iter().enumerate() {
            let count = bucket_rows[idx].len();
            index.push_str(&format!(
                "| [Schemas {label}](/api/schemas/{slug}/) | {count} wire types |\n"
            ));
            let mut range_page = format!(
                "---\ntitle: \"Schemas {label}\"\ndescription: \"Hyperground API JSON types {label}, with their fields, types and the endpoints that use them.\"\nkind: index\nstatus: {}\nsince: \"api v1\"\nsource: generated\n---\n\nHyperground REST API JSON types **{label}** ({count} schemas), generated from the `bba-proto` crate. Browse [All schemas](/api/schemas/) or jump to {range_links}.\n\n| Schema | Description |\n|---|---|\n",
                LIVE.as_str()
            );
            for row in &bucket_rows[idx] {
                range_page.push_str(row);
            }
            pages.push(Page {
                rel_path: format!("api/schemas/{slug}.md"),
                content: range_page,
            });
        }
        pages.push(Page {
            rel_path: "api/schemas/index.md".into(),
            content: index,
        });
        (pages, nav)
    }
}

/// Concise first-sentence summary for `/api/schemas/index.md` table cells so the full schema index
/// stays well under the docs-site per-page size budget while individual schema pages keep complete
/// docstrings.
fn index_summary(raw: &str) -> String {
    const MAX_INDEX_DESC_CHARS: usize = 64;
    let line = one_line(raw);
    let mut in_code = false;
    let mut sentence_end = None;
    let chars: Vec<(usize, char)> = line.char_indices().collect();
    for (idx, &(byte_pos, ch)) in chars.iter().enumerate() {
        if ch == '`' {
            in_code = !in_code;
        } else if !in_code
            && ch == '.'
            && chars
                .get(idx + 1)
                .is_some_and(|&(_, next)| next.is_whitespace())
        {
            sentence_end = Some(byte_pos + ch.len_utf8());
            break;
        }
    }
    let slice = match sentence_end {
        Some(end) => &line[..end],
        None => &line,
    };
    let trimmed = if slice.chars().count() <= MAX_INDEX_DESC_CHARS {
        slice.to_string()
    } else {
        let mut in_tick = false;
        let mut last_safe_space = None;
        let mut last_safe_pos = 0;
        for (count, (byte_pos, ch)) in slice.char_indices().enumerate() {
            if count >= MAX_INDEX_DESC_CHARS {
                break;
            }
            if ch == '`' {
                in_tick = !in_tick;
            }
            if !in_tick {
                if ch.is_whitespace() {
                    last_safe_space = Some(byte_pos);
                }
                last_safe_pos = byte_pos + ch.len_utf8();
            }
        }
        let cut = last_safe_space.unwrap_or(last_safe_pos);
        format!("{}…", slice[..cut].trim_end())
    };
    trimmed.replace('|', "\\|")
}
