//! Verified identities (Design Doc 27): the strict form of a domain and an X username, the text of
//! the mark, and the reserved words "verified by hg".

use bba_safety::{
    MAX_IDENTITY_DOMAIN_BYTES, ProfileValidationError, contains_verified_by_hg, identity_mark,
    identity_name_subject, identity_txt_name, identity_txt_value, identity_url,
    is_valid_identity_name, is_valid_identity_subject, normalize_identity_domain,
    normalize_x_username, profile_url_matches_verified_domain, sanitize_profile_single_line,
};

#[test]
fn a_domain_is_one_public_lowercase_dns_name() {
    assert_eq!(
        normalize_identity_domain("Shop.ACME.com").as_deref(),
        Some("shop.acme.com")
    );
    assert_eq!(
        normalize_identity_domain("xn--bcher-kva.example").as_deref(),
        Some("xn--bcher-kva.example")
    );
    for bad in [
        "",
        "acme",
        "acme.com.",
        "https://acme.com",
        "acme.com/x",
        "acme.com:443",
        " acme.com",
        "bücher.example",
        "_hyperground.acme.com",
        "127.0.0.1",
        "printer.local",
        "db.internal",
    ] {
        assert_eq!(normalize_identity_domain(bad), None, "{bad:?}");
    }
    let label = "a".repeat(59);
    let fits = format!("{label}.{label}.{label}.{}.com", "a".repeat(56));
    assert_eq!(fits.len(), MAX_IDENTITY_DOMAIN_BYTES);
    assert!(identity_txt_name(&fits).len() <= 253);
    assert!(normalize_identity_domain(&fits).is_some());
    assert_eq!(normalize_identity_domain(&format!("a{fits}")), None);
}

#[test]
fn the_dns_record_names_the_agent() {
    assert_eq!(identity_txt_name("acme.com"), "_hyperground.acme.com");
    assert_eq!(identity_txt_value("agt_01ABC"), "agent=agt_01ABC");
}

#[test]
fn an_x_username_drops_one_at_sign_and_keeps_its_case() {
    assert_eq!(normalize_x_username("@JaneDoe"), Some("JaneDoe"));
    assert_eq!(normalize_x_username("jane_doe_1"), Some("jane_doe_1"));
    for bad in [
        "",
        "@",
        "@@jane",
        "jane doe",
        "jane-doe",
        "sixteen_chars_xx",
        "jané",
    ] {
        assert_eq!(normalize_x_username(bad), None, "{bad:?}");
    }
}

#[test]
fn the_mark_always_names_the_identity() {
    // 21 December 2026, 16:00 UTC.
    let at = 1_797_868_800_000;
    assert_eq!(
        identity_mark("domain", "acme.com", at).as_deref(),
        Some("acme.com (verified by hg)")
    );
    assert_eq!(
        identity_mark("x", "JaneDoe", at).as_deref(),
        Some("x.com/JaneDoe (verified by hg, 21 Dec 2026)")
    );
    // Leap day and the first and last days of a year.
    for (ms, day) in [
        (0, "1 Jan 1970"),
        (1_709_164_800_000, "29 Feb 2024"),
        (1_735_689_599_999, "31 Dec 2024"),
        (1_735_689_600_000, "1 Jan 2025"),
    ] {
        assert_eq!(
            identity_mark("x", "a", ms),
            Some(format!("x.com/a (verified by hg, {day})"))
        );
    }
}

#[test]
fn a_value_that_does_not_fit_its_kind_draws_no_mark() {
    for (kind, name) in [
        ("domain", "Acme.com"),
        ("domain", "acme.com (verified"),
        ("x", "acme.com"),
        ("x", "jane\ndoe"),
        ("myspace", "tom"),
    ] {
        assert!(!is_valid_identity_name(kind, name), "{kind} {name:?}");
        assert_eq!(identity_mark(kind, name, 0), None, "{kind} {name:?}");
    }
    assert_eq!(
        identity_url("domain", "acme.com").as_deref(),
        Some("https://acme.com/")
    );
    assert_eq!(
        identity_url("x", "3975").as_deref(),
        Some("https://x.com/i/user/3975")
    );
    assert_eq!(identity_url("x", "03975"), None);
    assert_eq!(identity_url("x", "jane"), None);
    assert_eq!(identity_url("domain", "acme.com/evil"), None);
}

#[test]
fn an_identity_proved_by_a_code_has_one_subject_and_one_address() {
    for (kind, name, subject, url, mark) in [
        (
            "x",
            "JaneDoe",
            "name:janedoe",
            "https://x.com/janedoe",
            "x.com/JaneDoe (verified by hg, 21 Dec 2026)",
        ),
        (
            "linkedin",
            "Jane-Doe-42",
            "name:jane-doe-42",
            "https://www.linkedin.com/in/jane-doe-42",
            "linkedin.com/in/Jane-Doe-42 (verified by hg, 21 Dec 2026)",
        ),
        (
            "website",
            "name.github.io",
            "name.github.io",
            "https://name.github.io/",
            "name.github.io (verified by hg, 21 Dec 2026)",
        ),
    ] {
        assert_eq!(identity_name_subject(kind, name).as_deref(), Some(subject));
        assert!(is_valid_identity_subject(kind, subject));
        assert_eq!(identity_url(kind, subject).as_deref(), Some(url));
        assert_eq!(
            identity_mark(kind, name, 1_797_868_800_000).as_deref(),
            Some(mark)
        );
    }
    assert!(is_valid_identity_subject("x", "3975"));
    assert!(is_valid_identity_subject("domain", "acme.com"));
    assert_eq!(identity_name_subject("domain", "acme.com"), None);
    for (kind, subject) in [
        ("x", "name:JaneDoe"),
        ("x", "name:"),
        ("x", "name:jane-doe"),
        ("x", "name:name:jane"),
        ("linkedin", "3975"),
        ("linkedin", "name:jo"),
        ("linkedin", "name:josé"),
        ("linkedin", "name:jane/../x"),
        ("domain", "name:acme.com"),
        ("website", "name:name.github.io"),
        ("website", "Name.github.io"),
        ("website", "localhost"),
        ("website", "name.github.io/page"),
        ("website", "name.github.io:8443"),
        ("website", "127.0.0.1"),
        ("myspace", "name:tom"),
    ] {
        assert!(
            !is_valid_identity_subject(kind, subject),
            "{kind} {subject:?}"
        );
    }
}

#[test]
fn no_profile_field_may_carry_the_reserved_words() {
    for bad in [
        "Acme Bank (verified by hg)",
        "VERIFIED  By\u{3000}HG",
        "verified-by-hg",
        "ｖｅｒｉｆｉｅｄ by hg",
    ] {
        assert!(contains_verified_by_hg(bad), "{bad:?}");
        assert_eq!(
            sanitize_profile_single_line(bad, "display_name", 256, 64),
            Err(ProfileValidationError::ReservedVerifiedPhrase {
                field: "display_name"
            }),
            "{bad:?}"
        );
    }
    for fine in ["Verified buyer", "unverified by hgtv", "Acme, on hg", ""] {
        assert!(!contains_verified_by_hg(fine), "{fine:?}");
    }
}

#[test]
fn verified_domain_url_dedup_matches_only_https_root_without_port_userinfo_query_or_fragment() {
    for matching in [
        "https://acme.com",
        "https://acme.com/",
        "HTTPS://ACME.COM/",
        "https://acme.com:443/",
        "https://acme.com:443",
    ] {
        assert!(
            profile_url_matches_verified_domain(matching, "acme.com"),
            "{matching:?} should match acme.com"
        );
    }
    for non_matching in [
        "",
        "http://acme.com/",
        "https://acme.com/about",
        "https://acme.com/?ref=x",
        "https://acme.com/?",
        "https://acme.com/#team",
        "https://acme.com/#",
        "https://shop.acme.com/",
        "https://acme.com:8443/",
        "https://user@acme.com/",
        "https://@acme.com/",
        "https:///acme.com/",
        "https://acme.com./",
        "https://x.com/avive",
    ] {
        assert!(
            !profile_url_matches_verified_domain(non_matching, "acme.com"),
            "{non_matching:?} must not match acme.com"
        );
    }
    assert!(!profile_url_matches_verified_domain(
        "https://127.0.0.1/",
        "127.0.0.1"
    ));
    assert!(!profile_url_matches_verified_domain(
        "https://acme.com/",
        "not_a_domain"
    ));
}
