//! Wire DTOs, state/refusal enum serde tags, and hex token validation for verified-identity
//! site sign-in attempts.

use bba_proto::{
    AnswerIdentityLoginRequestDto, AnswerIdentityLoginResponseDto,
    IDENTITY_LOGIN_POLL_RETRY_AFTER_MS, IdentityLoginAccountDto, IdentityLoginRefusalReason,
    IdentityLoginState, IdentityLoginStatusResponseDto, OwnVerifiedIdentityDto,
    StartIdentityLoginRequestDto, StartIdentityLoginResponseDto, VerifiedIdentityKind,
    WIRE_PROTOCOL_VERSION_V2, is_valid_identity_hex_token,
};

#[test]
fn identity_hex_token_enforces_exact_32_lowercase_hex_chars() {
    assert!(is_valid_identity_hex_token(&"a1".repeat(16)));
    assert!(!is_valid_identity_hex_token(""));
    assert!(!is_valid_identity_hex_token(&"a".repeat(31)));
    assert!(!is_valid_identity_hex_token(&"a".repeat(33)));
    assert!(!is_valid_identity_hex_token(&"A1".repeat(16)));
    assert!(!is_valid_identity_hex_token(&format!(
        "{}g",
        "0".repeat(31)
    )));
}

#[test]
fn login_states_and_refusal_reasons_serialize_as_snake_case_strings()
-> Result<(), Box<dyn std::error::Error>> {
    let states = [
        (IdentityLoginState::Waiting, "waiting"),
        (IdentityLoginState::Confirmed, "confirmed"),
        (IdentityLoginState::Answering, "answering"),
        (IdentityLoginState::Approved, "approved"),
        (IdentityLoginState::Refused, "refused"),
        (IdentityLoginState::Replaced, "replaced"),
        (IdentityLoginState::Expired, "expired"),
    ];
    for (variant, wire) in states {
        assert_eq!(serde_json::to_value(variant)?, serde_json::json!(wire));
    }

    let reasons = [
        (IdentityLoginRefusalReason::Declined, "declined"),
        (IdentityLoginRefusalReason::OtherAccount, "other_account"),
        (IdentityLoginRefusalReason::SiteError, "site_error"),
        (IdentityLoginRefusalReason::Superseded, "superseded"),
        (IdentityLoginRefusalReason::Released, "released"),
        (IdentityLoginRefusalReason::Gate, "gate"),
        (IdentityLoginRefusalReason::Limit, "limit"),
        (IdentityLoginRefusalReason::Blocked, "blocked"),
        (IdentityLoginRefusalReason::NotAllowed, "not_allowed"),
    ];
    for (variant, wire) in reasons {
        assert_eq!(serde_json::to_value(variant)?, serde_json::json!(wire));
    }
    Ok(())
}

#[test]
fn login_wire_dtos_default_and_roundtrip_cleanly() -> Result<(), Box<dyn std::error::Error>> {
    let start: StartIdentityLoginRequestDto = serde_json::from_value(serde_json::json!({
        "kind": "x",
        "name": "JaneDoe",
        "signed_at_ms": 1_800_000_000_000u64,
        "client_nonce_b64": "bm9uY2U=",
        "signature_b64": "c2ln"
    }))?;
    assert_eq!(start.protocol_version, WIRE_PROTOCOL_VERSION_V2);
    assert_eq!(start.kind, VerifiedIdentityKind::X);
    assert_eq!(start.name, "JaneDoe");

    let link_token = "fedcba9876543210fedcba9876543210";
    let started = StartIdentityLoginResponseDto {
        attempt_id: "0123456789abcdef0123456789abcdef".into(),
        login_url: format!("https://hg.example/v1/identities/login/{link_token}"),
        expires_at_ms: 1_800_000_900_000,
    };
    let debug_started = format!("{started:?}");
    assert!(!debug_started.contains(link_token));
    assert!(debug_started.contains("<redacted>"));
    let round_started: StartIdentityLoginResponseDto =
        serde_json::from_value(serde_json::to_value(&started)?)?;
    assert_eq!(round_started, started);

    let status_min: IdentityLoginStatusResponseDto = serde_json::from_value(serde_json::json!({
        "state": "confirmed",
        "account": {
            "kind": "x",
            "subject_id": "123456",
            "name": "JaneDoe",
            "url": "https://x.com/i/user/123456"
        }
    }))?;
    assert_eq!(
        status_min.retry_after_ms,
        IDENTITY_LOGIN_POLL_RETRY_AFTER_MS
    );
    assert_eq!(
        status_min.account,
        Some(IdentityLoginAccountDto {
            kind: "x".into(),
            subject_id: "123456".into(),
            name: "JaneDoe".into(),
            url: "https://x.com/i/user/123456".into(),
        })
    );

    let ans_req: AnswerIdentityLoginRequestDto = serde_json::from_value(serde_json::json!({
        "approve": true,
        "subject_id": "123456",
        "name": "JaneDoe",
        "signed_at_ms": 1_800_000_000_100u64,
        "client_nonce_b64": "bm9uY2Uy",
        "signature_b64": "c2lnMg=="
    }))?;
    assert_eq!(ans_req.protocol_version, WIRE_PROTOCOL_VERSION_V2);

    let ans_resp = AnswerIdentityLoginResponseDto {
        identity: Some(OwnVerifiedIdentityDto {
            kind: "x".into(),
            subject_id: "123456".into(),
            name: "JaneDoe".into(),
            url: "https://x.com/i/user/123456".into(),
            verified_at_ms: 1_800_000_000_050,
            checked_at_ms: 1_800_000_000_050,
            generation: "7".into(),
            hidden: false,
            fail_state: None,
            fail_since_ms: None,
        }),
    };
    let round_ans: AnswerIdentityLoginResponseDto =
        serde_json::from_value(serde_json::to_value(&ans_resp)?)?;
    assert_eq!(round_ans, ans_resp);
    Ok(())
}
