//! Contract (docs/api-spec.md & docs/architecture-rules.md Rule 4): every live route that rejects
//! malformed typed-ID query or body inputs with `400 INVALID_ID_PREFIX` lists `INVALID_ID_PREFIX`
//! across OpenAPI `x-bba-errors`, its OpenAPI `400` response description, its rendered endpoint
//! error table, and `/errors/invalid-id-prefix/` (while routes whose bad cursors return
//! `INVALID_INPUT` instead do not).

use bba_docgen::catalog::ROUTES;
use serde_json::Value;

#[test]
fn typed_id_routes_list_invalid_id_prefix_in_error_tables() -> Result<(), String> {
    let cli = serde_json::json!({ "commands": [] });
    let doc = bba_docgen::openapi::build(&cli, env!("CARGO_PKG_VERSION"))?;
    let paths = doc["paths"].as_object().ok_or("paths missing")?;
    let mcp_tools: Value = serde_json::from_str(bba_proto::PUBLIC_MCP_TOOLS_JSON)
        .map_err(|e| format!("parse PUBLIC_MCP_TOOLS_JSON: {e}"))?;
    let (rendered_pages, _) = bba_docgen::render::render_all(
        &cli,
        &mcp_tools,
        &bba_docgen::overlays::Overlays::default(),
        false,
    );
    let find_page = |rel: &str| -> Result<&str, String> {
        rendered_pages
            .iter()
            .find(|p| p.rel_path == rel)
            .map(|p| p.content.as_str())
            .ok_or_else(|| format!("missing {rel} in render_all output"))
    };
    let err_page = find_page("errors/invalid-id-prefix.md")?;

    let expected_present = [
        // Non-`{id}` routes that validate typed-ID query or body parameters:
        "rfqs.list_rfqs",
        "market.list_owed_deliveries",
        "groups.list_pending_group_invites",
        "boards.create_board",
        "identity.update_my_profile",
        // `{id}` post/reply routes covered automatically by `render::route_errors`:
        "boards.get_post",
        "boards.edit_post",
        "boards.delete_post",
        "boards.delete_post_via_post",
        "boards.cast_vote",
    ];
    let expected_absent = ["market.search_market_listings", "inbox.whats_new"];

    let mut problems = Vec::new();
    for (expect_present, op_ids) in [(true, &expected_present[..]), (false, &expected_absent[..])] {
        for &op_id in op_ids {
            let route = ROUTES
                .iter()
                .find(|r| r.operation_id == op_id)
                .ok_or_else(|| format!("missing route {op_id} in catalog"))?;
            let method_upper = bba_docgen::render::method_str(route.method);
            let method_lower = method_upper.to_ascii_lowercase();
            let op = paths
                .get(route.path)
                .and_then(|p| p.get(&method_lower))
                .ok_or_else(|| format!("missing OpenAPI op for {method_upper} {}", route.path))?;
            let has_in_ext = op["x-bba-errors"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("INVALID_ID_PREFIX")));
            let has_in_400 = op
                .pointer("/responses/400/description")
                .and_then(Value::as_str)
                .is_some_and(|d| d.contains("INVALID_ID_PREFIX"));
            let ep_path = bba_docgen::render::endpoint_path(route);
            let ep_rel = format!("{}.md", ep_path.trim_matches('/'));
            let ep_md = find_page(&ep_rel)?;
            let has_in_table =
                ep_md.contains("| [`INVALID_ID_PREFIX`](/errors/invalid-id-prefix/) | 400 | no |");
            let bullet = format!("- [`{method_upper} {}`]({ep_path})", route.path);
            let has_in_err_page = err_page.contains(&bullet);

            if has_in_ext != expect_present
                || has_in_400 != expect_present
                || has_in_table != expect_present
                || has_in_err_page != expect_present
            {
                problems.push(format!(
                    "{op_id} ({method_upper} {}): INVALID_ID_PREFIX mismatch (expect={expect_present}, ext={has_in_ext}, r400={has_in_400}, table={has_in_table}, err_page={has_in_err_page})",
                    route.path
                ));
            }
        }
    }

    if !problems.is_empty() {
        return Err(problems.join("\n"));
    }
    Ok(())
}
