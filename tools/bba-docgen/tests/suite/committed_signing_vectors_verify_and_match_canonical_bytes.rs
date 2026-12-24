//! Contract (docs/agent-docs-site-spec.md §8.6): every committed signing vector in
//! `open/docs-site/fixtures/signing/` rebuilds byte-exact from its fields with the `bba-crypto`
//! canonical builders, its public key derives from the published test seed, and its committed
//! ML-DSA-87 signature verifies (and stops verifying once the message is altered). Fails when a
//! canonical layout changes without `npm run generate` in `open/docs-site`.

use bba_crypto::{GroupTargetContext, MultiSignedRequest};
use bba_proto::{IdKind, MlsCommitRequestDto, parse_typed_id};
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::path::PathBuf;

/// A commit sends the epoch it builds on, and its second signature covers the group info of the
/// next one. The committed case of `bba-mls-group-info-v2` was written before the commit's body
/// had a mapping, so it fixes the bytes that the mapping must give for that second signature.
#[test]
fn the_second_signature_of_a_commit_matches_the_committed_group_info_case() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs-site/fixtures/signing/bba-mls-group-info-v2.json");
    let text = std::fs::read_to_string(&path).expect("the committed vector file is readable");
    let file: Value = serde_json::from_str(&text).expect("the committed vector file is JSON");
    let case = file["cases"]
        .as_array()
        .expect("the file has cases")
        .iter()
        .find(|c| c["name"] == "second_signature_of_commit_at_next_epoch")
        .expect("the committed case exists");
    let fields = &case["fields"];
    // A commit's body has no `cipher_suite` field: the mapping signs the one suite of hg's groups.
    assert_eq!(fields["cipher_suite"], "MlsPqCnsa2Level5");
    let signed_epoch = fields["expected_epoch"]
        .as_u64()
        .expect("the case has an epoch");

    let commit: MlsCommitRequestDto = serde_json::from_value(json!({
        "protocol_version": fields["protocol_version"],
        "signature_suite": fields["signature_suite"],
        "expected_epoch": signed_epoch - 1,
        "new_active_device_leaves": 0,
        "add_agent_ids": [],
        "remove_agent_ids": [],
        "commit_ciphertext_b64": "AA==",
        "author_signature_b64": "",
        "signed_at_ms": fields["signed_at_ms"],
        "client_nonce_b64": fields["client_nonce_b64"],
        "new_group_info_b64": fields["group_info_b64"],
        "new_ratchet_tree_b64": fields["ratchet_tree_b64"],
    }))
    .expect("the fields read as a commit");
    let group_id = fields["group_id"].as_str().expect("the case has a group");
    let parts = commit
        .signing_bytes_of_parts(&GroupTargetContext {
            channel_id: parse_typed_id(IdKind::Channel, group_id).expect("a group ID"),
        })
        .expect("the commit maps to its bytes");

    assert_eq!(
        parts.rest.len(),
        1,
        "a commit with a group info has two signatures"
    );
    let second = &parts.rest[0];
    assert_eq!(second.label, "bba-mls-group-info-v2");
    let mut hex = String::with_capacity(second.bytes.len() * 2);
    for byte in &second.bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    assert_eq!(Some(hex.as_str()), case["message_hex"].as_str());
}

#[test]
fn committed_signing_vectors_verify_and_match_canonical_bytes() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs-site/fixtures/signing");
    match bba_docgen::vectors::check(&dir) {
        Ok(verified) => assert!(
            verified
                >= bba_docgen::vectors::definitions()
                    .map(|d| d.iter().map(|l| l.cases.len()).sum::<usize>())
                    .unwrap_or(usize::MAX),
            "only {verified} signatures verified"
        ),
        Err(problems) => panic!(
            "{} signing-vector problem(s):\n  {}",
            problems.len(),
            problems.join("\n  ")
        ),
    }
}
