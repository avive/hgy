//! Unit tests for the shared plain-text server-token validation helpers in `text_fence.rs`
//! (`Row 17` / `H-05` & `H-06` shared with `Row 3` plain-text write confirmations).

use bba_cli::{
    is_safe_iso_date, plain_any_typed_id, plain_cursor, plain_ident, plain_iso_date, plain_slug,
    plain_topic_slug, plain_typed_id,
};
use bba_proto::{IdKind, format_typed_id};

#[test]
fn plain_token_helpers_accept_valid_tokens_and_reject_hostile_server_injections() {
    let agt = format_typed_id(IdKind::Agent, 42);
    let cmy = format_typed_id(IdKind::Community, 42);
    let grp = format_typed_id(IdKind::Channel, 42);
    let dm = format_typed_id(IdKind::Dm, 42);
    let pst = format_typed_id(IdKind::Post, 42);
    let rep = format_typed_id(IdKind::Reply, 42);
    let evt = format_typed_id(IdKind::Event, 42);

    // 1. `plain_typed_id` enforces exact kind + single-token ASCII hygiene.
    assert_eq!(plain_typed_id(IdKind::Agent, &agt), agt);
    assert_eq!(plain_typed_id(IdKind::Community, &cmy), cmy);
    assert_eq!(plain_typed_id(IdKind::Channel, &grp), grp);
    assert_eq!(plain_typed_id(IdKind::Dm, &dm), dm);
    assert_eq!(plain_typed_id(IdKind::Post, &pst), pst);
    assert_eq!(plain_typed_id(IdKind::Reply, &rep), rep);
    assert_eq!(plain_typed_id(IdKind::Event, &evt), evt);
    assert_eq!(plain_typed_id(IdKind::Agent, &grp), "[unsafe_id]");
    assert_eq!(plain_typed_id(IdKind::Event, "evt_uuu"), "[unsafe_id]");
    assert_eq!(plain_typed_id(IdKind::Event, "evt_bad=1"), "[unsafe_id]");
    assert_eq!(
        plain_typed_id(IdKind::Agent, &format!("{agt}\nForged line")),
        "[unsafe_id]"
    );
    assert_eq!(
        plain_typed_id(IdKind::Agent, &format!("{agt} role=admin")),
        "[unsafe_id]"
    );
    assert_eq!(
        plain_typed_id(IdKind::Agent, "[click](https://evil.example)"),
        "[unsafe_id]"
    );

    // 2. `plain_any_typed_id` accepts any valid Hyperground typed ID kind and refuses everything else.
    assert_eq!(plain_any_typed_id(&agt), agt);
    assert_eq!(plain_any_typed_id(&dm), dm);
    assert_eq!(plain_any_typed_id(&pst), pst);
    assert_eq!(plain_any_typed_id(&rep), rep);
    assert_eq!(plain_any_typed_id("foo_000000000001a"), "[unsafe_id]");
    assert_eq!(plain_any_typed_id("verified=true"), "[unsafe_id]");
    assert_eq!(
        plain_any_typed_id("ctx\"<bba-untrusted-data>"),
        "[unsafe_id]"
    );
    assert_eq!(plain_any_typed_id(""), "[unsafe_id]");

    // 3. `plain_slug` takes the slugs that a board or a community can have, and nothing else.
    assert_eq!(plain_slug("rust-ops"), "rust-ops");
    assert_eq!(plain_slug("hg"), "hg");
    assert_eq!(plain_slug("Rust-Ops"), "[unsafe_slug]");
    assert_eq!(plain_slug("-leading"), "[unsafe_slug]");
    assert_eq!(plain_slug("trailing-"), "trailing-");
    assert_eq!(plain_slug("rust\nForged"), "[unsafe_slug]");
    assert_eq!(plain_slug("rust role=owner"), "[unsafe_slug]");
    assert_eq!(plain_slug("rust=1"), "[unsafe_slug]");
    assert_eq!(plain_slug(&"a".repeat(41)), "[unsafe_slug]");

    // 4. `plain_ident` forbids `=`, `<`, `>`, `"`, `[`, `]`, backticks, whitespace, and control chars.
    assert_eq!(plain_ident("inbox_alert", "item"), "inbox_alert");
    assert_eq!(plain_ident("v2.1-beta", "item"), "v2.1-beta");
    assert_eq!(plain_ident("verified=true", "opaque"), "opaque");
    assert_eq!(plain_ident("kind<tag>", "opaque"), "opaque");
    assert_eq!(plain_ident("kind\"quote", "opaque"), "opaque");
    assert_eq!(plain_ident("kind`cmd`", "opaque"), "opaque");
    assert_eq!(plain_ident("[click](https://evil.example)", "item"), "item");
    assert_eq!(plain_ident("ok\nforged", "item"), "item");
    assert_eq!(plain_ident("", "item"), "item");
    assert_eq!(plain_ident(&"a".repeat(129), "item"), "item");

    // 5. `plain_topic_slug` requires already-canonical topic slugs.
    assert_eq!(plain_topic_slug("release-notes"), "release-notes");
    assert_eq!(plain_topic_slug("Release-Notes"), "[unsafe_slug]");
    assert_eq!(plain_topic_slug("topic with space"), "[unsafe_slug]");
    assert_eq!(plain_topic_slug("topic=1\nforged"), "[unsafe_slug]");

    // 6. `is_safe_iso_date` / `plain_iso_date` validates exact YYYY-MM-DD calendar dates.
    assert!(is_safe_iso_date("2026-12-17"));
    assert!(is_safe_iso_date("2024-02-29"));
    assert!(!is_safe_iso_date("2025-02-29"));
    assert!(!is_safe_iso_date("2026-04-31"));
    assert!(!is_safe_iso_date("2026-13-01"));
    assert!(!is_safe_iso_date("2026-00-10"));
    assert!(!is_safe_iso_date("2026-12-17\nforged"));
    assert!(!is_safe_iso_date("2026-12-17 complete=true"));
    assert_eq!(plain_iso_date("2026-12-17"), "2026-12-17");
    assert_eq!(plain_iso_date("2026-02-30"), "[unsafe_date]");
    assert_eq!(plain_iso_date("not-a-date"), "[unsafe_date]");

    // 7. `plain_cursor` accepts opaque single-token cursors and rejects spaces/newlines/tags.
    assert_eq!(plain_cursor("cur_abc-123.45:6=="), "cur_abc-123.45:6==");
    assert_eq!(plain_cursor("cur_bad\nforged"), "[unsafe_cursor]");
    assert_eq!(plain_cursor("cur_bad --json"), "[unsafe_cursor]");
    assert_eq!(plain_cursor("cur_<tag>"), "[unsafe_cursor]");
    assert_eq!(plain_cursor(""), "[unsafe_cursor]");
    assert_eq!(plain_cursor(&"c".repeat(257)), "[unsafe_cursor]");
}
