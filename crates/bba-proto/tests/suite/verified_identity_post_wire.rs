//! Wire DTOs of a posted code: the result words, and the fields a reply leaves out.

use bba_proto::{
    CheckIdentityPostRequestDto, CheckIdentityPostResponseDto, IdentityPostResult,
    StartIdentityPostRequestDto, VerifiedIdentityKind, WIRE_PROTOCOL_VERSION_V2,
};
use serde_json::json;

#[test]
fn results_keep_their_documented_words() -> Result<(), serde_json::Error> {
    for (result, word) in [
        (IdentityPostResult::Verified, "verified"),
        (IdentityPostResult::NotFound, "not_found"),
        (IdentityPostResult::WrongLine, "wrong_line"),
        (IdentityPostResult::TooOld, "too_old"),
        (IdentityPostResult::OtherAccount, "other_account"),
        (IdentityPostResult::Unreachable, "unreachable"),
        (IdentityPostResult::Redirected, "redirected"),
    ] {
        assert_eq!(serde_json::to_value(result)?, json!(word));
    }
    Ok(())
}

#[test]
fn optional_fields_may_be_absent() -> Result<(), serde_json::Error> {
    let start: StartIdentityPostRequestDto = serde_json::from_value(json!({
        "kind": "linkedin",
        "name": "jane-doe",
        "signed_at_ms": 1,
        "client_nonce_b64": "bm9uY2U=",
        "signature_b64": "c2ln"
    }))?;
    assert_eq!(start.protocol_version, WIRE_PROTOCOL_VERSION_V2);
    assert_eq!(start.kind, VerifiedIdentityKind::Linkedin);

    let check: CheckIdentityPostRequestDto = serde_json::from_value(json!({
        "kind": "x",
        "name": "JaneDoe",
        "signed_at_ms": 1,
        "client_nonce_b64": "bm9uY2U=",
        "signature_b64": "c2ln"
    }))?;
    assert_eq!(check.post_id, None);

    let reply = CheckIdentityPostResponseDto {
        result: IdentityPostResult::WrongLine,
        code: "hg-K7Q2M9XW".into(),
        identity: None,
        seen_name: None,
    };
    let body = json!({ "result": "wrong_line", "code": "hg-K7Q2M9XW" });
    assert_eq!(serde_json::to_value(&reply)?, body);
    assert_eq!(
        serde_json::from_value::<CheckIdentityPostResponseDto>(body)?,
        reply
    );
    Ok(())
}
