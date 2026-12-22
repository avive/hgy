//! A posted code (Design Doc 28): its form, the line that holds it, the post ID in the addresses
//! that X and LinkedIn copy, and the time inside that ID.

use bba_safety::{
    identity_post_time_ms, is_valid_identity_post_code, is_valid_identity_post_id,
    line_is_identity_post_code, parse_identity_post_url,
};

const CODE: &str = "hg-K7Q2M9XW";

#[test]
fn a_code_is_hg_and_eight_clear_characters() {
    assert!(is_valid_identity_post_code(CODE));
    for bad in [
        "",
        "K7Q2M9XW",
        "hg-K7Q2M9X",
        "hg-K7Q2M9XWW",
        "hg-k7q2m9xw",
        "hg-K7Q2M9X0",
        "hg-K7Q2M9XO",
        "hg-K7Q2M9XU",
    ] {
        assert!(!is_valid_identity_post_code(bad), "{bad:?}");
    }
}

#[test]
fn a_line_matches_only_when_the_code_is_alone() {
    for good in [
        CODE,
        "  hg-K7Q2M9XW \t",
        "HG-k7q2m9xw",
        "ｈｇ－Ｋ７Ｑ２Ｍ９ＸＷ",
    ] {
        assert!(line_is_identity_post_code(good, CODE), "{good:?}");
    }
    for bad in [
        "",
        "hg-K7Q2M9XV",
        "my code: hg-K7Q2M9XW",
        "hg-K7Q2M9XW is not mine",
        "\"hg-K7Q2M9XW\"",
        "hg-K7Q2 M9XW",
    ] {
        assert!(!line_is_identity_post_code(bad, CODE), "{bad:?}");
    }
    // Spaces around the code don't count toward the limit of a line; other text does.
    let padded = format!("{0}{CODE}{0}", " ".repeat(1_000));
    assert!(line_is_identity_post_code(&padded, CODE));
    let long = format!("{CODE}{}", "\u{FDFA}".repeat(20_000));
    assert!(!line_is_identity_post_code(&long, CODE));
}

#[test]
fn each_address_a_site_copies_gives_its_post_id() {
    for (kind, address, id) in [
        (
            "x",
            "https://x.com/acme/status/2135198701941313552",
            "2135198701941313552",
        ),
        (
            "x",
            " https://x.com/acme/status/2135198701941313552?s=46&t=abc ",
            "2135198701941313552",
        ),
        (
            "x",
            "x.com/i/status/2135198701941313552",
            "2135198701941313552",
        ),
        (
            "x",
            "https://x.com/i/web/status/2135198701941313552",
            "2135198701941313552",
        ),
        (
            "x",
            "https://mobile.twitter.com/acme/status/2135198701941313552/photo/1",
            "2135198701941313552",
        ),
        (
            "linkedin",
            "https://www.linkedin.com/feed/update/urn:li:activity:7540964495171645440/",
            "activity:7540964495171645440",
        ),
        (
            "linkedin",
            "https://www.linkedin.com/feed/update/urn%3Ali%3AugcPost%3A7540964495171645440",
            "ugcPost:7540964495171645440",
        ),
        (
            "linkedin",
            "https://www.linkedin.com/posts/jane-doe_aiagents-activity-7540964495171645440-AbCd?utm_source=share&utm_medium=member_ios",
            "activity:7540964495171645440",
        ),
        (
            "linkedin",
            "https://il.linkedin.com/posts/jane-doe_please-share-7-ideas-share-7540964495171645440-x_-Y",
            "share:7540964495171645440",
        ),
        (
            "linkedin",
            "https://www.linkedin.com/posts/janedoe_hg-k7q2m9xw-my-3-activity-12-tips-share-7541081942125867008-fceF/?utm_source=share&rcm=x",
            "share:7541081942125867008",
        ),
        (
            "linkedin",
            "https://www.linkedin.com/posts/janedoe_activity-7540964495171645440-AbCd",
            "activity:7540964495171645440",
        ),
        (
            "linkedin",
            "https://www.linkedin.com/posts/janedoe_hi-ugcpost-7540964495171645440-AbCd",
            "ugcPost:7540964495171645440",
        ),
    ] {
        assert_eq!(
            parse_identity_post_url(kind, address).as_deref(),
            Some(id),
            "{address}"
        );
        assert!(is_valid_identity_post_id(kind, id), "{id}");
    }
}

#[test]
fn an_address_that_names_no_post_of_the_site_gives_nothing() {
    for (kind, address) in [
        ("x", ""),
        ("x", "https://x.com/acme"),
        ("x", "https://x.com/acme/status/"),
        ("x", "https://x.com/acme/status/12a"),
        ("x", "https://t.co/GNqXv185LG"),
        ("x", "https://notx.com/acme/status/2135198701941313552"),
        (
            "x",
            "https://x.com.example.org/acme/status/2135198701941313552",
        ),
        ("x", "ftp://x.com/acme/status/2135198701941313552"),
        ("linkedin", "https://lnkd.in/dmEg5t39"),
        ("linkedin", "https://www.linkedin.com/in/jane-doe"),
        (
            "linkedin",
            "https://www.linkedin.com/feed/update/urn:li:comment:7540964495171645440",
        ),
        ("linkedin", "https://x.com/acme/status/2135198701941313552"),
        ("facebook", "https://www.facebook.com/acme/posts/123"),
    ] {
        assert_eq!(parse_identity_post_url(kind, address), None, "{address}");
    }
    for (kind, id) in [
        ("x", "02135198701941313552"),
        ("x", "activity:7540964495171645440"),
        ("x", "99999999999999999999"),
        ("linkedin", "7540964495171645440"),
        ("linkedin", "ugcpost:7540964495171645440"),
        ("linkedin", "activity:7540964495171645440/x"),
        ("domain", "1"),
    ] {
        assert!(!is_valid_identity_post_id(kind, id), "{kind} {id}");
    }
}

#[test]
fn a_post_id_holds_the_time_of_its_post() {
    // Both posts were made on 21 and 22 December 2026.
    let day_ms = 86_400_000;
    let x = identity_post_time_ms("x", "2135088341729378508").unwrap_or(0);
    assert_eq!(
        x / 60_000,
        1_797_879_660_000 / 60_000,
        "21 Dec 2026, 19:01 UTC"
    );
    let linkedin = identity_post_time_ms("linkedin", "activity:7540964495171645440").unwrap_or(0);
    assert_eq!(linkedin / day_ms, 1_797_897_600_000 / day_ms, "22 Dec 2026");
}
