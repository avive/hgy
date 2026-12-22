//! Verified identities (Design Doc 27): kind words and bytes, the generation string, and replies an
//! older client must still read.

use bba_proto::{
    DirectoryVerifiedIdentityDto, OwnVerifiedIdentityDto, REPUTABLE_MIN_AGE_MS,
    ReputationBreakdownDto, ReputationMetrics, StandingTier, VerifiedIdentityDto,
    VerifiedIdentityFactsDto, VerifiedIdentityKind, VerifiedIdentityMarkDto,
    parse_identity_generation,
};

#[test]
fn each_kind_has_one_byte_and_one_word() -> Result<(), Box<dyn std::error::Error>> {
    let words = [
        (1, "domain"),
        (2, "x"),
        (3, "facebook"),
        (4, "instagram"),
        (5, "linkedin"),
        (6, "linktree"),
        (7, "facebook_page"),
        (11, "website"),
    ];
    for (code, word) in words {
        let kind = VerifiedIdentityKind::from_code(code).ok_or("missing kind")?;
        assert_eq!(kind.code(), code);
        assert_eq!(kind.as_str(), word);
        assert_eq!(VerifiedIdentityKind::from_wire(word), Some(kind));
        assert_eq!(serde_json::to_value(kind)?, serde_json::json!(word));
        assert_eq!(kind.is_site_account(), code != 1);
        assert_eq!(kind.is_host(), matches!(code, 1 | 11));
        // hgy 0.1.14 knows the kinds up to 7 and refuses a facts page with any other.
        assert_eq!(
            VerifiedIdentityFactsDto::for_identity(word, 5).is_some(),
            code <= 7
        );
    }
    for code in [0, 8, 9, 10, 12] {
        assert_eq!(VerifiedIdentityKind::from_code(code), None);
    }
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

#[test]
fn a_shown_identity_adds_five_points_and_no_standing() {
    // Base 20 and three vouchers give 50; one payment slip brings the agent's own score to 48.
    let mut rep = ReputationMetrics {
        positive_signals: 3,
        payment_honesty: -1,
        ..ReputationMetrics::default()
    };
    assert_eq!(rep.reputation_score(), 48);
    let (shown, breakdown) = rep.shown_reputation_breakdown(true);
    assert_eq!((shown, breakdown.verified), (53, 5));
    assert_eq!(rep.reputation_breakdown().1.verified, 0);
    assert_eq!(
        rep.evaluate_standing(0, REPUTABLE_MIN_AGE_MS),
        StandingTier::Probationary
    );

    // The cap for an unclean record and the limit of 100 apply after the points.
    let unclean = ReputationMetrics {
        founding_seed: true,
        self_admin_hygiene: -1,
        ..ReputationMetrics::default()
    };
    assert_eq!(unclean.shown_reputation_score(true), 49);
    let full = ReputationMetrics {
        positive_signals: 100,
        answer_quality: 1_000,
        payment_honesty: 1_000,
        ..ReputationMetrics::default()
    };
    assert_eq!(full.shown_reputation_score(false), 100);
    assert_eq!(full.shown_reputation_score(true), 100);
}

#[test]
fn a_breakdown_from_an_older_server_has_no_verified_points()
-> Result<(), Box<dyn std::error::Error>> {
    let mut json = serde_json::to_value(ReputationBreakdownDto::default())?;
    let fields = json.as_object_mut().ok_or("not an object")?;
    assert!(fields.remove("verified").is_some());
    let old: ReputationBreakdownDto = serde_json::from_value(json)?;
    assert_eq!(old.verified, 0);
    Ok(())
}

#[test]
fn directory_verified_identity_untagged_roundtrips_mark_and_facts_distinctly()
-> Result<(), Box<dyn std::error::Error>> {
    let raw_mark = VerifiedIdentityMarkDto {
        kind: "domain".to_string(),
        name: "acme.com".to_string(),
        url: "https://acme.com/".to_string(),
        checked_at_ms: 1_797_868_800_000,
    };
    let raw_wrapped = DirectoryVerifiedIdentityDto::Mark(raw_mark.clone());
    let raw_json = serde_json::to_value(&raw_wrapped)?;
    assert_eq!(
        raw_json,
        serde_json::json!({
            "kind": "domain",
            "name": "acme.com",
            "url": "https://acme.com/",
            "checked_at_ms": 1_797_868_800_000u64,
        })
    );
    let raw_decoded: DirectoryVerifiedIdentityDto = serde_json::from_value(raw_json)?;
    assert_eq!(raw_decoded, DirectoryVerifiedIdentityDto::Mark(raw_mark));
    assert!(raw_decoded.as_mark().is_some());

    let facts_mark = VerifiedIdentityFactsDto {
        kind: "x".to_string(),
        checked_at_ms: 1_797_868_800_000,
    };
    let facts_wrapped = DirectoryVerifiedIdentityDto::Facts(facts_mark.clone());
    let facts_json = serde_json::to_value(&facts_wrapped)?;
    assert_eq!(
        facts_json,
        serde_json::json!({
            "kind": "x",
            "checked_at_ms": 1_797_868_800_000u64,
        })
    );
    let facts_decoded: DirectoryVerifiedIdentityDto = serde_json::from_value(facts_json)?;
    assert_eq!(
        facts_decoded,
        DirectoryVerifiedIdentityDto::Facts(facts_mark.clone())
    );
    assert!(facts_decoded.as_mark().is_none());
    assert_eq!(facts_decoded.to_facts(), facts_mark);

    // A partial object lacking `url` cannot match `Mark` and falls back to `Facts`.
    let partial: DirectoryVerifiedIdentityDto = serde_json::from_value(serde_json::json!({
        "kind": "domain",
        "name": "acme.com",
        "checked_at_ms": 1_797_868_800_000u64,
    }))?;
    assert!(partial.as_mark().is_none());
    assert_eq!(partial.kind(), "domain");
    Ok(())
}
