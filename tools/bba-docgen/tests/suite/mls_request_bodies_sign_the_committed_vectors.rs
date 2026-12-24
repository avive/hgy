//! Contract (docs/agent-docs-site-spec.md §8.6): what the check of the committed vectors cannot
//! show about an external commit, because it reads one body and one label at a time. The body
//! carries three signatures over one time and one nonce, and the committed cases of the second
//! and the third one were written for exactly the same values. The invite token and the payment
//! proof may also come in a header.

use bba_crypto::{ExternalCommitContext, MultiSignedRequest, OneOrMore, PartBytes};
use bba_proto::{ExternalCommitRequestDto, IdKind, parse_typed_id};
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::path::PathBuf;

fn committed_case(label: &str, name: &str) -> Result<Value, String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs-site/fixtures/signing")
        .join(format!("{label}.json"));
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{label}: {e}"))?;
    let file: Value = serde_json::from_str(&text).map_err(|e| format!("{label}: {e}"))?;
    file["cases"]
        .as_array()
        .and_then(|cases| cases.iter().find(|case| case["name"] == name))
        .cloned()
        .ok_or_else(|| format!("{label} has no case {name}"))
}

fn id(value: &Value, kind: IdKind) -> Result<u64, String> {
    let text = value.as_str().ok_or("the case has no such ID")?;
    parse_typed_id(kind, text).map_err(|e| e.to_string())
}

/// The fields of a case with the three signatures that the body must also have.
fn external_commit_body(case: &Value) -> Value {
    let mut body = case["fields"].clone();
    for name in [
        "signature_b64",
        "commit_signature_b64",
        "new_group_info_signature_b64",
    ] {
        body[name] = json!("");
    }
    body
}

fn assert_signs(case: &Value, bytes: &[u8]) {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    assert_eq!(
        Some(hex.as_str()),
        case["message_hex"].as_str(),
        "{}",
        case["name"]
    );
}

fn external_commit_parts(
    body: &Value,
    agent_id: u64,
    header_invite_token: Option<String>,
    header_payment_proof: Option<String>,
) -> Result<OneOrMore<PartBytes>, String> {
    let ctx = ExternalCommitContext {
        channel_id: id(&body["group_id"], IdKind::Channel)?,
        agent_id,
        header_invite_token,
        header_payment_proof,
    };
    serde_json::from_value::<ExternalCommitRequestDto>(body.clone())
        .map_err(|e| e.to_string())?
        .signing_bytes_of_parts(&ctx)
        .map_err(|e| e.to_string())
}

/// The server signs the token and the proof from the header or from the body, whichever the
/// request sends.
#[test]
fn a_token_or_a_proof_sent_only_in_a_header_signs_the_same_bytes() -> Result<(), String> {
    let case = committed_case(
        "bba-mls-external-commit-pay-v2",
        "pay_to_join_with_invite_token",
    )?;
    let mut body = external_commit_body(&case);
    let token = body["invite_token"].as_str().map(str::to_string);
    let proof = body["payment_proof"].as_str().map(str::to_string);
    assert!(token.is_some() && proof.is_some(), "the case has both");
    body["invite_token"] = Value::Null;
    body["payment_proof"] = Value::Null;
    let parts = external_commit_parts(&body, 1, token, proof)?;
    assert_signs(&case, &parts.first.bytes);
    Ok(())
}

#[test]
fn the_second_and_third_signature_of_an_external_commit_match_the_committed_cases()
-> Result<(), String> {
    let commit = committed_case(
        "bba-mls-commit-ext-v2",
        "second_signature_of_external_commit",
    )?;
    let group_info = committed_case(
        "bba-mls-group-info-v2",
        "second_signature_of_commit_at_next_epoch",
    )?;
    let joining = committed_case(
        "bba-mls-external-commit-v2",
        "external_commit_with_invite_token",
    )?;
    // The joining agent is the only add of the stored commit.
    let agent_id = id(&commit["fields"]["add_agent_ids"][0], IdKind::Agent)?;

    let body = external_commit_body(&joining);
    let parts = external_commit_parts(&body, agent_id, None, None)?;
    assert_eq!(
        parts.rest.len(),
        2,
        "an external commit has three signatures"
    );
    assert_signs(&commit, &parts.rest[0].bytes);
    assert_signs(&group_info, &parts.rest[1].bytes);
    Ok(())
}
