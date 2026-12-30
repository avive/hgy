//! High-signal unit contracts for Marketplace `?attrs=key:value` parsing/normalization and
//! `Idempotency-Key` header syntax validation.

use bba_safety::{
    AttrFilterError, JOBS_PAY_PERIOD_VALUES, JobsAttrError, format_attr_index_token,
    normalize_attr_pair, parse_attr_filter_segments, parse_attr_filters, validate_idempotency_key,
    validate_jobs_listing_attributes,
};
use std::collections::BTreeMap;

#[test]
fn attr_filters_parse_repeatable_and_comma_separated_with_diacritic_and_hyphen_folding() {
    let parsed = parse_attr_filters([
        "Beds:2,Work_Mode:Co-Working",
        "city_style:São Paulo",
        "beds:2",     // duplicate normalized pair deduplicated cleanly
        "ratio:16:9", // split on FIRST colon preserves value colons
    ])
    .expect("valid attribute filters");
    assert_eq!(
        parsed,
        vec![
            ("beds".to_string(), "2".to_string()),
            ("work_mode".to_string(), "co working".to_string()),
            ("city_style".to_string(), "sao paulo".to_string()),
            ("ratio".to_string(), "16:9".to_string()),
        ]
    );
    assert_eq!(format_attr_index_token("beds", "2"), "beds=2");

    // Pre-split segments preserve literal commas verbatim (used by REST post-%2C-decode, CLI --attr,
    // and MCP array form), while CSV strings support `\,` / `\\` escapes.
    let seg_parsed = parse_attr_filter_segments(["finish:red, blue", "condition:mint"])
        .expect("pre-split segments with literal comma");
    assert_eq!(
        seg_parsed,
        vec![
            ("finish".to_string(), "red, blue".to_string()),
            ("condition".to_string(), "mint".to_string()),
        ]
    );
    let csv_escaped =
        parse_attr_filters([r"finish:red\, blue,condition:mint"]).expect("CSV escaped comma");
    assert_eq!(csv_escaped, seg_parsed);
}

#[test]
fn attr_filters_reject_malformed_empty_overlong_and_cap_overflows() {
    assert_eq!(parse_attr_filters([""]), Err(AttrFilterError::EmptySegment));
    assert_eq!(
        parse_attr_filters(["beds:2,"]),
        Err(AttrFilterError::EmptySegment)
    );
    assert!(matches!(
        parse_attr_filters(["beds"]),
        Err(AttrFilterError::MissingColon(_))
    ));
    assert!(matches!(
        parse_attr_filters(["-bad:val"]),
        Err(AttrFilterError::InvalidKey(_))
    ));
    assert!(matches!(
        parse_attr_filters(["bad.key:val"]),
        Err(AttrFilterError::InvalidKey(_))
    ));
    let long_key = format!("{}:ok", "a".repeat(33));
    assert!(matches!(
        parse_attr_filters([long_key.as_str()]),
        Err(AttrFilterError::InvalidKey(_))
    ));
    assert_eq!(
        parse_attr_filters(["beds:   "]),
        Err(AttrFilterError::EmptyValue)
    );
    assert_eq!(
        parse_attr_filters(["beds:---"]),
        Err(AttrFilterError::EmptyValue)
    );
    let long_val = format!("k:{}", "x".repeat(65));
    assert!(matches!(
        parse_attr_filters([long_val.as_str()]),
        Err(AttrFilterError::TooLongValue { .. })
    ));
    let long_raw = format!("k:{}", "x".repeat(257));
    assert!(matches!(
        parse_attr_filters([long_raw.as_str()]),
        Err(AttrFilterError::TooLongRaw { .. })
    ));
    assert!(matches!(
        normalize_attr_pair("k", "line1\nline2"),
        Err(AttrFilterError::NewlineDisallowed { field: "value" })
    ));

    // > 8 distinct pairs rejected.
    let nine_distinct = (0..9).map(|i| format!("k{i}:v{i}")).collect::<Vec<_>>();
    assert_eq!(
        parse_attr_filters(nine_distinct.iter().map(String::as_str)),
        Err(AttrFilterError::TooManyDistinct { max: 8 })
    );

    // > 16 raw segments rejected even when duplicating the same pair.
    let seventeen_raw = vec!["beds:2"; 17];
    assert_eq!(
        parse_attr_filters(seventeen_raw),
        Err(AttrFilterError::TooManyRawSegments { max: 16 })
    );
}

#[test]
fn idempotency_key_validation_enforces_printable_ascii_1_to_64_bytes() {
    assert_eq!(
        validate_idempotency_key("req-01_ABC.~+/="),
        Ok("req-01_ABC.~+/=")
    );
    let max64 = "k".repeat(64);
    assert_eq!(validate_idempotency_key(&max64), Ok(max64.as_str()));

    assert!(validate_idempotency_key("").is_err());
    assert!(validate_idempotency_key(&"k".repeat(65)).is_err());
    assert!(validate_idempotency_key("has space").is_err());
    assert!(validate_idempotency_key("has\ttab").is_err());
    assert!(validate_idempotency_key("has\nnewline").is_err());
    assert!(validate_idempotency_key("non-ascii-é").is_err());
    assert!(validate_idempotency_key("ctrl\x7f").is_err());
}

#[test]
fn jobs_pay_period_validation_accepts_closed_values_and_omission_and_rejects_others() {
    assert_eq!(JOBS_PAY_PERIOD_VALUES, &["year", "month", "hour", "job"]);
    assert_eq!(validate_jobs_listing_attributes(&BTreeMap::new()), Ok(()));

    for period in JOBS_PAY_PERIOD_VALUES {
        let attrs = BTreeMap::from([("pay_period".to_string(), (*period).to_string())]);
        assert_eq!(validate_jobs_listing_attributes(&attrs), Ok(()));
    }

    for bad in ["", "week", "day", "annual", "YEAR", "year ", "per-year"] {
        let attrs = BTreeMap::from([("pay_period".to_string(), bad.to_string())]);
        assert_eq!(
            validate_jobs_listing_attributes(&attrs),
            Err(JobsAttrError::InvalidPayPeriod),
            "expected InvalidPayPeriod for {bad:?}"
        );
    }
}
