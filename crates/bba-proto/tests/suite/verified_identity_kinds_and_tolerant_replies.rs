//! Verified identities (Design Doc 27): kind words and bytes, the generation string, and replies an
//! older client must still read.

use bba_proto::{
    OwnVerifiedIdentityDto, VerifiedIdentityDto, VerifiedIdentityKind, parse_identity_generation,
};

#[test]
fn each_kind_has_one_byte_and_one_word() -> Result<(), Box<dyn std::error::Error>> {
    let words = [
        "domain",
        "x",
        "facebook",
        "instagram",
        "linkedin",
        "linktree",
        "facebook_page",
    ];
    for (i, word) in words.iter().enumerate() {
        let code = u8::try_from(i + 1)?;
        let kind = VerifiedIdentityKind::from_code(code).ok_or("missing kind")?;
        assert_eq!(kind.code(), code);
        assert_eq!(kind.as_str(), *word);
        assert_eq!(VerifiedIdentityKind::from_wire(word), Some(kind));
        assert_eq!(serde_json::to_value(kind)?, serde_json::json!(word));
        assert_eq!(kind.is_site_account(), code != 1);
    }
    assert_eq!(VerifiedIdentityKind::from_code(0), None);
    assert_eq!(VerifiedIdentityKind::from_code(8), None);
    assert_eq!(VerifiedIdentityKind::from_wire("github"), None);
    Ok(())
}

#[test]
fn a_generation_is_a_canonical_non_zero_decimal() {
    assert_eq!(
        parse_identity_generation("18446744073709551615"),
        Ok(u64::MAX)
    );
    for bad in ["", "0", "01", "-1", "1e3", " 1", "18446744073709551616"] {
        assert!(parse_identity_generation(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn a_reply_with_a_kind_added_later_still_parses() -> Result<(), Box<dyn std::error::Error>> {
    let public: VerifiedIdentityDto = serde_json::from_value(serde_json::json!({
        "kind": "later", "name": "n", "url": "https://example.com/",
        "verified_at_ms": 1, "checked_at_ms": 2, "added_later": true
    }))?;
    assert_eq!(VerifiedIdentityKind::from_wire(&public.kind), None);
    let own: OwnVerifiedIdentityDto = serde_json::from_value(serde_json::json!({
        "kind": "domain", "subject_id": "acme.com", "name": "acme.com",
        "url": "https://acme.com/", "verified_at_ms": 1, "checked_at_ms": 2, "generation": "7"
    }))?;
    assert!(!own.hidden && own.fail_state.is_none() && own.fail_since_ms.is_none());
    Ok(())
}
