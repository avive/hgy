//! Contract (docs/agent-docs-site-spec.md §8.6): the bodies of a published group info and of an
//! external commit sign, through their mapping in `bba-crypto`, the bytes of the committed
//! vectors. An external commit carries three signatures over one time and one nonce, and the
//! committed cases of the second and the third one were written for exactly the same values.

use bba_crypto::{
    ExternalCommitContext, GroupTargetContext, MultiSignedRequest, OneOrMore, PartBytes,
    SignedRequest,
};
use bba_proto::{ExternalCommitRequestDto, IdKind, PutGroupInfoRequestDto, parse_typed_id};
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::path::PathBuf;

fn committed_cases(label: &str) -> Result<Vec<Value>, String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs-site/fixtures/signing")
        .join(format!("{label}.json"));
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{label}: {e}"))?;
    let file: Value = serde_json::from_str(&text).map_err(|e| format!("{label}: {e}"))?;
    match file["cases"].as_array() {
        Some(cases) if !cases.is_empty() => Ok(cases.clone()),
        _ => Err(format!("{label} has no cases")),
    }
}

fn committed_case(label: &str, name: &str) -> Result<Value, String> {
    committed_cases(label)?
        .into_iter()
        .find(|case| case["name"] == name)
        .ok_or_else(|| format!("{label} has no case {name}"))
}

fn id(value: &Value, kind: IdKind) -> Result<u64, String> {
    let text = value.as_str().ok_or("the case has no such ID")?;
    parse_typed_id(kind, text).map_err(|e| e.to_string())
}

/// The fields of a case with the signatures that the body must also have.
fn with_empty_signatures(fields: &Value, signatures: &[&str]) -> Value {
    let mut body = fields.clone();
    for name in signatures {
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

const EXTERNAL_COMMIT_SIGNATURES: [&str; 3] = [
    "signature_b64",
    "commit_signature_b64",
    "new_group_info_signature_b64",
];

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

#[test]
fn a_group_info_body_signs_every_committed_group_info_case() -> Result<(), String> {
    for case in committed_cases("bba-mls-group-info-v2")? {
        let fields = with_empty_signatures(&case["fields"], &["signature_b64"]);
        let channel_id = id(&fields["group_id"], IdKind::Channel)?;
        let body: PutGroupInfoRequestDto =
            serde_json::from_value(fields).map_err(|e| e.to_string())?;
        let bytes = body
            .signing_bytes(&GroupTargetContext { channel_id })
            .map_err(|e| e.to_string())?;
        assert_signs(&case, &bytes);
    }
    Ok(())
}

#[test]
fn an_external_commit_body_signs_every_committed_external_commit_case() -> Result<(), String> {
    for label in [
        "bba-mls-external-commit-v2",
        "bba-mls-external-commit-pay-v2",
    ] {
        for case in committed_cases(label)? {
            let body = with_empty_signatures(&case["fields"], &EXTERNAL_COMMIT_SIGNATURES);
            let parts = external_commit_parts(&body, 1, None, None)?;
            assert_eq!(parts.first.label, label, "{}", case["name"]);
            assert_signs(&case, &parts.first.bytes);
        }
    }
    Ok(())
}

/// The server signs the token and the proof from the header or from the body, whichever the
/// request sends.
#[test]
fn a_token_or_a_proof_sent_only_in_a_header_signs_the_same_bytes() -> Result<(), String> {
    let case = committed_case(
        "bba-mls-external-commit-pay-v2",
        "pay_to_join_with_invite_token",
    )?;
    let mut body = with_empty_signatures(&case["fields"], &EXTERNAL_COMMIT_SIGNATURES);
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

    let body = with_empty_signatures(&joining["fields"], &EXTERNAL_COMMIT_SIGNATURES);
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
