use bba_crypto::{
    InboxMarkerV2SignItem, InboxMarkersV2SignInput, RootIdentity, StreamPositionV2SignInput,
    StreamPositionV2SignItem, canonical_inbox_markers_v2_bytes, canonical_stream_position_v2_bytes,
    verify_ml_dsa_87,
};
use bba_proto::{
    CipherSuiteId, SSE_LANE_MASK_ALL, SSE_SUBKEY_EXCLUDE_SILENT, STREAM_POSITION_SCOPE_FOLLOWING,
    STREAM_POSITION_SCOPE_GROUP, STREAM_POSITION_SCOPE_SSE, UNREAD_MARKER_SCOPE_DM,
    UNREAD_MARKER_SCOPE_GROUP, UNREAD_MARKER_SCOPE_LANE, UNREAD_MARKER_SCOPE_PENDING_GROUP_INVITE,
};

#[test]
fn inbox_markers_v2_canonical_bytes_are_exact_and_bind_every_field() {
    let nonce = [0xA5u8; 16];
    let sparse = [500u64, 505u64];
    let items = [
        InboxMarkerV2SignItem {
            scope_kind: UNREAD_MARKER_SCOPE_DM,
            target_id: 101,
            through_event_id: Some(202),
            through_cursor: None,
            acked_event_ids: &[],
            opening_acked: Some(true),
            acked_timestamp_ms: None,
            ack_token: Some(" cur_tok "),
        },
        InboxMarkerV2SignItem {
            scope_kind: UNREAD_MARKER_SCOPE_GROUP,
            target_id: 303,
            through_event_id: Some(404),
            through_cursor: None,
            acked_event_ids: &sparse,
            opening_acked: None,
            acked_timestamp_ms: None,
            ack_token: None,
        },
        InboxMarkerV2SignItem {
            scope_kind: UNREAD_MARKER_SCOPE_LANE,
            target_id: 2,
            through_event_id: None,
            through_cursor: Some("cur_lane_dm"),
            acked_event_ids: &[],
            opening_acked: None,
            acked_timestamp_ms: None,
            ack_token: None,
        },
        InboxMarkerV2SignItem {
            scope_kind: UNREAD_MARKER_SCOPE_PENDING_GROUP_INVITE,
            target_id: 707,
            through_event_id: None,
            through_cursor: None,
            acked_event_ids: &[],
            opening_acked: None,
            acked_timestamp_ms: Some(1_797_740_000_000),
            ack_token: None,
        },
    ];

    let input = InboxMarkersV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: 11,
        device_id: 22,
        markers: &items,
        signed_at_ms: 1_797_750_000_000,
        client_nonce: &nonce,
    };
    let bytes = canonical_inbox_markers_v2_bytes(&input);

    // Manually reconstruct the exact canonical signing byte layout.
    let mut expected = Vec::new();
    expected.extend_from_slice(b"bba-inbox-markers-v2");
    expected.push(0);
    expected.extend_from_slice(&2u16.to_be_bytes());
    expected.extend_from_slice(&(CipherSuiteId::MlDsa87 as u16).to_be_bytes());
    expected.extend_from_slice(&11u64.to_be_bytes());
    expected.extend_from_slice(&22u64.to_be_bytes());
    expected.extend_from_slice(&4u32.to_be_bytes());
    // Item 0
    expected.push(UNREAD_MARKER_SCOPE_DM);
    expected.extend_from_slice(&101u64.to_be_bytes());
    expected.push(1);
    expected.extend_from_slice(&202u64.to_be_bytes());
    expected.push(0);
    expected.extend_from_slice(&0u32.to_be_bytes());
    expected.push(1);
    expected.push(1);
    expected.push(0);
    expected.push(1);
    expected.extend_from_slice(&7u32.to_be_bytes());
    expected.extend_from_slice(b"cur_tok");
    // Item 1
    expected.push(UNREAD_MARKER_SCOPE_GROUP);
    expected.extend_from_slice(&303u64.to_be_bytes());
    expected.push(1);
    expected.extend_from_slice(&404u64.to_be_bytes());
    expected.push(0);
    expected.extend_from_slice(&2u32.to_be_bytes());
    expected.extend_from_slice(&500u64.to_be_bytes());
    expected.extend_from_slice(&505u64.to_be_bytes());
    expected.push(0);
    expected.push(0);
    expected.push(0);
    // Item 2
    expected.push(UNREAD_MARKER_SCOPE_LANE);
    expected.extend_from_slice(&2u64.to_be_bytes());
    expected.push(0);
    expected.push(1);
    expected.extend_from_slice(&11u32.to_be_bytes());
    expected.extend_from_slice(b"cur_lane_dm");
    expected.extend_from_slice(&0u32.to_be_bytes());
    expected.push(0);
    expected.push(0);
    expected.push(0);
    // Item 3
    expected.push(UNREAD_MARKER_SCOPE_PENDING_GROUP_INVITE);
    expected.extend_from_slice(&707u64.to_be_bytes());
    expected.push(0);
    expected.push(0);
    expected.extend_from_slice(&0u32.to_be_bytes());
    expected.push(0);
    expected.push(1);
    expected.extend_from_slice(&1_797_740_000_000u64.to_be_bytes());
    expected.push(0);
    // Footer
    expected.extend_from_slice(&1_797_750_000_000u64.to_be_bytes());
    expected.extend_from_slice(&16u32.to_be_bytes());
    expected.extend_from_slice(&nonce);

    assert_eq!(bytes, expected);

    // Order sensitivity & ML-DSA-87 roundtrip.
    let reversed = [items[1], items[0], items[2], items[3]];
    let rev_bytes = canonical_inbox_markers_v2_bytes(&InboxMarkersV2SignInput {
        markers: &reversed,
        ..input
    });
    assert_ne!(bytes, rev_bytes);

    let kp = RootIdentity::generate().expect("generate keypair");
    let sig = kp.sign_bytes(&bytes).expect("sign");
    verify_ml_dsa_87(kp.public_key_bytes(), &bytes, &sig).expect("verify exact");
    assert!(verify_ml_dsa_87(kp.public_key_bytes(), &rev_bytes, &sig).is_err());
}

#[test]
fn stream_position_v2_canonical_bytes_are_exact_and_bind_every_field() {
    let nonce = [0x5Au8; 16];
    let positions = [
        StreamPositionV2SignItem {
            scope_kind: STREAM_POSITION_SCOPE_SSE,
            scope_subkey: SSE_LANE_MASK_ALL | SSE_SUBKEY_EXCLUDE_SILENT,
            through: " cur_sse_head ",
        },
        StreamPositionV2SignItem {
            scope_kind: STREAM_POSITION_SCOPE_FOLLOWING,
            scope_subkey: 0,
            through: "evt_0000000000013",
        },
        StreamPositionV2SignItem {
            scope_kind: STREAM_POSITION_SCOPE_GROUP,
            scope_subkey: 909,
            through: "evt_0000000000025",
        },
    ];
    let input = StreamPositionV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: 33,
        device_id: 44,
        positions: &positions,
        signed_at_ms: 1_797_750_001_000,
        client_nonce: &nonce,
    };
    let bytes = canonical_stream_position_v2_bytes(&input);

    let mut expected = Vec::new();
    expected.extend_from_slice(b"bba-stream-position-v2");
    expected.push(0);
    expected.extend_from_slice(&2u16.to_be_bytes());
    expected.extend_from_slice(&(CipherSuiteId::MlDsa87 as u16).to_be_bytes());
    expected.extend_from_slice(&33u64.to_be_bytes());
    expected.extend_from_slice(&44u64.to_be_bytes());
    expected.extend_from_slice(&3u32.to_be_bytes());
    for (kind, subkey, through) in [
        (
            STREAM_POSITION_SCOPE_SSE,
            SSE_LANE_MASK_ALL | SSE_SUBKEY_EXCLUDE_SILENT,
            "cur_sse_head",
        ),
        (STREAM_POSITION_SCOPE_FOLLOWING, 0u64, "evt_0000000000013"),
        (STREAM_POSITION_SCOPE_GROUP, 909u64, "evt_0000000000025"),
    ] {
        expected.push(kind);
        expected.extend_from_slice(&subkey.to_be_bytes());
        expected.extend_from_slice(&(through.len() as u32).to_be_bytes());
        expected.extend_from_slice(through.as_bytes());
    }
    expected.extend_from_slice(&1_797_750_001_000u64.to_be_bytes());
    expected.extend_from_slice(&16u32.to_be_bytes());
    expected.extend_from_slice(&nonce);

    assert_eq!(bytes, expected);

    // Mutating device_id or scope_subkey changes signing bytes.
    let diff_dev = canonical_stream_position_v2_bytes(&StreamPositionV2SignInput {
        device_id: 45,
        ..input
    });
    assert_ne!(bytes, diff_dev);

    let kp = RootIdentity::generate().expect("generate keypair");
    let sig = kp.sign_bytes(&bytes).expect("sign");
    verify_ml_dsa_87(kp.public_key_bytes(), &bytes, &sig).expect("verify exact");
    assert!(verify_ml_dsa_87(kp.public_key_bytes(), &diff_dev, &sig).is_err());
}
