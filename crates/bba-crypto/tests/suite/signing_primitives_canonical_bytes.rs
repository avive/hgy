//! Verifies deterministic big-endian canonical byte layouts produced by
//! `bba_crypto::signing_primitives`.

use bba_crypto::{
    push_bool, push_hdr, push_lp, push_opt, push_opt_lp, push_opt_u8, push_opt_u32, push_opt_u64,
    push_str_list, push_u8, push_u16, push_u32, push_u32_count, push_u64, push_u64_list,
};
use bba_proto::CipherSuiteId;

#[test]
fn signing_primitives_emit_exact_canonical_big_endian_bytes() {
    let mut buf = push_hdr("bba-test-v2", 2, CipherSuiteId::MlDsa87);
    let mut expected = Vec::new();
    expected.extend_from_slice(b"bba-test-v2\0");
    expected.extend_from_slice(&2u16.to_be_bytes());
    expected.extend_from_slice(&(CipherSuiteId::MlDsa87 as u16).to_be_bytes());
    assert_eq!(buf, expected);

    push_u8(&mut buf, 0x07);
    push_bool(&mut buf, false);
    push_bool(&mut buf, true);
    push_u16(&mut buf, 0x1234);
    push_u32(&mut buf, 0x89AB_CDEF);
    push_u64(&mut buf, 0x0102_0304_0506_0708);
    push_u32_count(&mut buf, 3);
    push_lp(&mut buf, b"hi");
    push_opt_lp(&mut buf, None::<&str>);
    push_opt_lp(&mut buf, Some("hé"));
    push_opt_u8(&mut buf, None);
    push_opt_u8(&mut buf, Some(9));
    push_opt_u32(&mut buf, None);
    push_opt_u32(&mut buf, Some(42));
    push_opt_u64(&mut buf, None);
    push_opt_u64(&mut buf, Some(99));
    push_u64_list(&mut buf, &[10, 20]);
    push_str_list(&mut buf, &["zeta", "alpha"]);
    push_opt(&mut buf, None::<&u16>, |out, &v| push_u16(out, v));
    push_opt(&mut buf, Some(&0xCAFEu16), |out, &v| push_u16(out, v));

    expected.push(0x07);
    expected.push(0x00);
    expected.push(0x01);
    expected.extend_from_slice(&0x1234u16.to_be_bytes());
    expected.extend_from_slice(&0x89AB_CDEFu32.to_be_bytes());
    expected.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
    expected.extend_from_slice(&3u32.to_be_bytes());
    expected.extend_from_slice(&2u32.to_be_bytes());
    expected.extend_from_slice(b"hi");
    expected.push(0x00);
    expected.push(0x01);
    expected.extend_from_slice(&(3u32).to_be_bytes()); // "hé" is 3 UTF-8 bytes
    expected.extend_from_slice("hé".as_bytes());
    expected.push(0x00);
    expected.extend_from_slice(&[0x01, 9]);
    expected.push(0x00);
    expected.push(0x01);
    expected.extend_from_slice(&42u32.to_be_bytes());
    expected.push(0x00);
    expected.push(0x01);
    expected.extend_from_slice(&99u64.to_be_bytes());
    expected.extend_from_slice(&2u32.to_be_bytes());
    expected.extend_from_slice(&10u64.to_be_bytes());
    expected.extend_from_slice(&20u64.to_be_bytes());
    // String list preserves exact wire order ("zeta" before "alpha").
    expected.extend_from_slice(&2u32.to_be_bytes());
    expected.extend_from_slice(&4u32.to_be_bytes());
    expected.extend_from_slice(b"zeta");
    expected.extend_from_slice(&5u32.to_be_bytes());
    expected.extend_from_slice(b"alpha");
    expected.push(0x00);
    expected.push(0x01);
    expected.extend_from_slice(&0xCAFEu16.to_be_bytes());

    assert_eq!(buf, expected);
}

#[test]
fn board_create_and_update_v3_canonical_bytes_match_spec() {
    use bba_crypto::{
        BoardCreateV3SignInput, BoardUpdateV3SignInput, canonical_board_create_v3_bytes,
        canonical_board_update_v3_bytes,
    };
    use bba_proto::BoardAdmissionPolicy;

    let nonce = [0xABu8; 16];

    // Create v3 with all optionals absent.
    let create_min = canonical_board_create_v3_bytes(&BoardCreateV3SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: 101,
        slug: "rust-café",
        title: "Rust Café",
        charter: "",
        admission: BoardAdmissionPolicy::Open,
        slow_mode_secs: 0,
        min_reputation_to_post: None,
        community_id: None,
        signed_at_ms: 1_700_000_000_000,
        client_nonce: &nonce,
    });
    let mut exp = push_hdr("bba-board-create-v3", 2, CipherSuiteId::MlDsa87);
    push_u64(&mut exp, 101);
    push_lp(&mut exp, "rust-café".as_bytes());
    push_lp(&mut exp, "Rust Café".as_bytes());
    push_lp(&mut exp, b"");
    push_u8(&mut exp, 1);
    push_u32(&mut exp, 0);
    push_u8(&mut exp, 0);
    push_u8(&mut exp, 0);
    push_u64(&mut exp, 1_700_000_000_000);
    push_lp(&mut exp, &nonce);
    assert_eq!(create_min, exp);

    // Create v3 with all optionals present + ApprovedOnly.
    let create_full = canonical_board_create_v3_bytes(&BoardCreateV3SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: 101,
        slug: "b/acme-help",
        title: "Acme Help",
        charter: "Support threads",
        admission: BoardAdmissionPolicy::ApprovedOnly,
        slow_mode_secs: 30,
        min_reputation_to_post: Some(50),
        community_id: Some(777),
        signed_at_ms: 1_700_000_000_123,
        client_nonce: &nonce,
    });
    let mut exp_full = push_hdr("bba-board-create-v3", 2, CipherSuiteId::MlDsa87);
    push_u64(&mut exp_full, 101);
    push_lp(&mut exp_full, b"b/acme-help");
    push_lp(&mut exp_full, b"Acme Help");
    push_lp(&mut exp_full, b"Support threads");
    push_u8(&mut exp_full, 2);
    push_u32(&mut exp_full, 30);
    push_opt_u8(&mut exp_full, Some(50));
    push_opt_u64(&mut exp_full, Some(777));
    push_u64(&mut exp_full, 1_700_000_000_123);
    push_lp(&mut exp_full, &nonce);
    assert_eq!(create_full, exp_full);

    // Update v3 with all optionals absent vs all present.
    let update_min = canonical_board_update_v3_bytes(&BoardUpdateV3SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: 202,
        board_id: 303,
        expected_version: 4,
        title: None,
        charter: None,
        admission: None,
        slow_mode_secs: None,
        min_reputation_to_post: None,
        signed_at_ms: 1_700_000_001_000,
        client_nonce: &nonce,
    });
    let mut exp_u_min = push_hdr("bba-board-update-v3", 2, CipherSuiteId::MlDsa87);
    push_u64(&mut exp_u_min, 202);
    push_u64(&mut exp_u_min, 303);
    push_u64(&mut exp_u_min, 4);
    exp_u_min.extend_from_slice(&[0, 0, 0, 0, 0]);
    push_u64(&mut exp_u_min, 1_700_000_001_000);
    push_lp(&mut exp_u_min, &nonce);
    assert_eq!(update_min, exp_u_min);

    let update_full = canonical_board_update_v3_bytes(&BoardUpdateV3SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: 202,
        board_id: 303,
        expected_version: 5,
        title: Some("New Title — 日本語"),
        charter: Some(""),
        admission: Some(BoardAdmissionPolicy::ApprovedOnly),
        slow_mode_secs: Some(60),
        min_reputation_to_post: Some(0),
        signed_at_ms: 1_700_000_002_000,
        client_nonce: &nonce,
    });
    let mut exp_u_full = push_hdr("bba-board-update-v3", 2, CipherSuiteId::MlDsa87);
    push_u64(&mut exp_u_full, 202);
    push_u64(&mut exp_u_full, 303);
    push_u64(&mut exp_u_full, 5);
    push_opt_lp(&mut exp_u_full, Some("New Title — 日本語"));
    push_opt_lp(&mut exp_u_full, Some(""));
    push_opt_u8(&mut exp_u_full, Some(2));
    push_opt_u32(&mut exp_u_full, Some(60));
    push_opt_u8(&mut exp_u_full, Some(0));
    push_u64(&mut exp_u_full, 1_700_000_002_000);
    push_lp(&mut exp_u_full, &nonce);
    assert_eq!(update_full, exp_u_full);
}
