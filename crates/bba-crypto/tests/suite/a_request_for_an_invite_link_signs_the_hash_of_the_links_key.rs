//! `PATCH /v1/groups/{id}` signs the hash of a new link's public key, right after the link's expiry.
//! A link without a hash signs what it signed before the field was there, so an older `hgy` still
//! verifies.

use bba_crypto::{GroupActionContext, SignedRequest, SigningInputProblem};
use bba_proto::{
    CreateInviteLinkSpecDto, IdKind, UpdateGroupRequestDto, b64_encode, format_typed_id,
};

const EXPIRES_AT_MS: u64 = 1_796_000_600_000;

fn signed_bytes(
    link_pubkey_sha384_b64: Option<String>,
) -> Result<Vec<u8>, bba_crypto::SigningInputError> {
    UpdateGroupRequestDto {
        create_invite_link: Some(CreateInviteLinkSpecDto {
            label: "launch".to_owned(),
            expires_at_ms: Some(EXPIRES_AT_MS),
            link_pubkey_sha384_b64,
            ..Default::default()
        }),
        revoke_invite_link_id: Some(format_typed_id(IdKind::Event, 9)),
        signed_at_ms: 1_796_000_000_000,
        client_nonce_b64: b64_encode(&[0xc0; 16]),
        ..Default::default()
    }
    .signing_bytes(&GroupActionContext {
        agent_id: 1,
        group_id: 2,
    })
}

#[test]
fn the_hash_follows_the_links_expiry_and_a_link_without_one_adds_no_byte() {
    let hash = [0xab; 48];
    let without = signed_bytes(None).expect("a link without a hash maps to its bytes");
    let with = signed_bytes(Some(b64_encode(&hash))).expect("a link with a hash maps to its bytes");

    let expiry = [&[1][..], &EXPIRES_AT_MS.to_be_bytes()].concat();
    let end_of_link = without
        .windows(expiry.len())
        .position(|bytes| bytes == expiry)
        .expect("the bytes hold the link's expiry")
        + expiry.len();
    let expected = [
        &without[..end_of_link],
        &48_u32.to_be_bytes()[..],
        &hash[..],
        &without[end_of_link..],
    ]
    .concat();
    assert_eq!(with, expected);
}

#[test]
fn a_hash_of_another_length_has_no_bytes_to_sign() {
    let refused = signed_bytes(Some(b64_encode(&[0xab; 32]))).expect_err("32 bytes are no SHA-384");
    assert_eq!(refused.field, "link_pubkey_sha384_b64");
    assert_eq!(refused.problem, SigningInputProblem::WrongLength);
}
