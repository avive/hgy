//! High-signal contracts for structured place sanitization and search-key normalization.

use bba_safety::{
    MAX_PLACE_BYTES, MAX_RAW_PLACE_BYTES, MediaEmbedTag, PlaceValidationError, SafetyError,
    normalize_place_key, sanitize_place_component,
};

#[test]
fn place_key_folds_diacritics_case_hyphens_and_whitespace() {
    assert_eq!(normalize_place_key("São Paulo"), "sao paulo");
    assert_eq!(normalize_place_key("SAO  PAULO"), "sao paulo");
    assert_eq!(normalize_place_key("New-York"), "new york");
    assert_eq!(normalize_place_key("  New  York  "), "new york");
    assert_eq!(normalize_place_key("Zürich"), "zurich");
    assert_eq!(normalize_place_key("Montréal-Nord"), "montreal nord");
    assert_eq!(normalize_place_key("Ａustin"), "austin");
    assert_eq!(normalize_place_key("   ---  "), "");
}

#[test]
fn sanitize_place_component_enforces_bounds_single_line_and_pure_text() {
    assert_eq!(
        sanitize_place_component("  New   York\t ", "city"),
        Ok(Some("New York".to_string()))
    );
    assert_eq!(sanitize_place_component("   \t  ", "city"), Ok(None));
    assert_eq!(sanitize_place_component("", "city"), Ok(None));

    // All 5 required line-break codepoints must be rejected BEFORE Stage-0 control stripping.
    for bad in [
        "Tel\nAviv",
        "Tel\rAviv",
        "Tel\u{0085}Aviv",
        "Tel\u{2028}Aviv",
        "Tel\u{2029}Aviv",
    ] {
        assert_eq!(
            sanitize_place_component(bad, "city"),
            Err(PlaceValidationError::NewlineDisallowed { field: "city" }),
            "expected line-break refusal for {bad:?}"
        );
    }

    // Pure-text rejections (NUL, markdown image embed, data URI).
    assert_eq!(
        sanitize_place_component("Lis\0bon", "city"),
        Err(PlaceValidationError::PureText(SafetyError::BinaryPayload))
    );
    assert_eq!(
        sanitize_place_component("![img](https://example.com/x.png)", "city"),
        Err(PlaceValidationError::PureText(
            SafetyError::InlineMediaEmbed {
                tag: MediaEmbedTag::MarkdownImage,
            }
        ))
    );
    assert_eq!(
        sanitize_place_component("data:text/html,hi", "city"),
        Err(PlaceValidationError::PureText(
            SafetyError::DataUriDisallowed
        ))
    );

    // Exact 64 B post-NFKC passes; 65 B fails; > 256 B pre-NFKC fails with TooLongRaw.
    let exact_64 = "a".repeat(MAX_PLACE_BYTES);
    assert_eq!(
        sanitize_place_component(&exact_64, "neighborhood"),
        Ok(Some(exact_64))
    );
    let over_64 = "a".repeat(MAX_PLACE_BYTES + 1);
    assert_eq!(
        sanitize_place_component(&over_64, "neighborhood"),
        Err(PlaceValidationError::TooLong {
            field: "neighborhood",
            len: MAX_PLACE_BYTES + 1,
            max: MAX_PLACE_BYTES,
        })
    );
    let over_raw = " ".repeat(MAX_RAW_PLACE_BYTES + 1);
    assert_eq!(
        sanitize_place_component(&over_raw, "region"),
        Err(PlaceValidationError::TooLongRaw {
            field: "region",
            len: MAX_RAW_PLACE_BYTES + 1,
            max: MAX_RAW_PLACE_BYTES,
        })
    );
}
