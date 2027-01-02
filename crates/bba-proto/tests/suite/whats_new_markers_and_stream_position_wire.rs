use bba_proto::{
    ApiErrorBody, CipherSuiteId, DmStatus, ErrorCode, ErrorDetailsDto, IdKind, InboxLane,
    InboxMarkersResponseDto, PutInboxMarkersRequestDto, SSE_LANE_MASK_ALL,
    SSE_SUBKEY_EXCLUDE_SILENT, SSE_SUBKEY_METADATA_ONLY, StreamPositionListResponseDto,
    UNREAD_MARKER_SCOPE_DM, UNREAD_MARKER_SCOPE_FOLLOWING, UNREAD_MARKER_SCOPE_GROUP,
    UNREAD_MARKER_SCOPE_LANE, UNREAD_MARKER_SCOPE_PENDING_DM_REQUEST,
    UNREAD_MARKER_SCOPE_PENDING_GROUP_INVITE, UNREAD_MARKER_SCOPE_PENDING_JOIN_REQUESTS,
    UnreadMarkerTargetError, UpdateStreamPositionRequestDto, WhatsNewResponseDto,
    decode_sse_stream_subkey, encode_sse_stream_subkey, format_typed_id,
    format_unread_marker_target, parse_unread_marker_target, sse_cursor_scope_for_subkey,
};

#[test]
fn doc19_put_inbox_markers_and_stream_position_json_fixtures_deserialize_strictly() {
    let put_markers_json = r#"{
      "protocol_version": 2,
      "markers": [
        {
          "target": "dm:dm_0000000000001",
          "through_event_id": "evt_0000000000002",
          "opening_acked": true,
          "ack_token": "cur_abc"
        },
        {
          "target": "group:grp_0000000000003",
          "through_event_id": "evt_0000000000004",
          "acked_event_ids": ["evt_0000000000005"],
          "ack_token": "cur_def"
        },
        {
          "target": "lane:dm",
          "through_cursor": "cur_ghi"
        },
        {
          "target": "following",
          "through_event_id": "evt_0000000000013"
        },
        {
          "target": "pending_dm_request:dm_0000000000009"
        },
        {
          "target": "pending_group_invite:grp_0000000000008",
          "acked_timestamp_ms": 1797740000000
        },
        {
          "target": "pending_join_requests:grp_0000000000007",
          "acked_timestamp_ms": 1797745000000
        }
      ],
      "signature_suite": "MlDsa87",
      "signed_at_ms": 1797750000000,
      "client_nonce_b64": "AAAAAAAAAAAAAAAAAAAAAA==",
      "signature_b64": "c2ln"
    }"#;
    let put_req: PutInboxMarkersRequestDto =
        serde_json::from_str(put_markers_json).expect("valid PutInboxMarkersRequestDto JSON");
    assert_eq!(put_req.protocol_version, 2);
    assert_eq!(put_req.signature_suite, CipherSuiteId::MlDsa87);
    assert_eq!(put_req.markers.len(), 7);
    assert_eq!(put_req.markers[0].opening_acked, Some(true));
    assert_eq!(
        put_req.markers[1].acked_event_ids,
        vec!["evt_0000000000005"]
    );
    assert_eq!(
        put_req.markers[2].through_cursor.as_deref(),
        Some("cur_ghi")
    );
    assert_eq!(
        put_req.markers[5].acked_timestamp_ms,
        Some(1_797_740_000_000)
    );

    let pos_req_json = r#"{
      "protocol_version": 2,
      "positions": [
        { "scope": "sse", "lanes": ["admin","dm","market","saved","social"], "exclude_silent": false, "metadata_only": false, "through": "cur_abc" },
        { "scope": "following", "through": "evt_0000000000013" },
        { "scope": "group", "group_id": "grp_0000000000002", "through": "evt_0000000000005" }
      ],
      "signature_suite": "MlDsa87",
      "signed_at_ms": 1797750000000,
      "client_nonce_b64": "AAAAAAAAAAAAAAAAAAAAAA==",
      "signature_b64": "c2ln"
    }"#;
    let pos_req: UpdateStreamPositionRequestDto =
        serde_json::from_str(pos_req_json).expect("valid UpdateStreamPositionRequestDto JSON");
    assert_eq!(pos_req.signature_suite, CipherSuiteId::MlDsa87);
    assert_eq!(pos_req.positions.len(), 3);
    assert_eq!(pos_req.positions[0].scope, "sse");
    assert_eq!(
        pos_req.positions[2].group_id.as_deref(),
        Some("grp_0000000000002")
    );

    // Lowercase snake_case suite must be rejected (PascalCase `MlDsa87` is canonical).
    let bad_suite = pos_req_json.replace("\"MlDsa87\"", "\"ml_dsa_87\"");
    assert!(serde_json::from_str::<UpdateStreamPositionRequestDto>(&bad_suite).is_err());
}

#[test]
fn doc19_response_dtos_and_unknown_target_error_details_roundtrip() {
    let whats_new_json = r#"{
      "nothing_new": false,
      "has_new": true,
      "first_run": false,
      "total_unread": 5,
      "needs_reply_count": 1,
      "needs_reply_items": [
        {
          "kind": "dm",
          "id": "dm_0000000000001",
          "unread_count": 2,
          "first_unread_event_id": "evt_0000000000001",
          "newest_event_id": "evt_0000000000002",
          "needs_reply": true,
          "needs_reply_reason": "dm"
        }
      ],
      "dms": [
        {
          "dm_id": "dm_0000000000001",
          "group_id": "grp_0000000000001",
          "peer_agent_id": "agt_0000000000001",
          "status": "waived_pre_settlement",
          "unread_count": 2,
          "opening_unread": false,
          "opening_silent": false,
          "first_unread_event_id": "evt_0000000000001",
          "newest_event_id": "evt_0000000000002",
          "prior_marker_event_id": null,
          "contiguous_ack_event_id": "evt_0000000000002",
          "sparse_ack_event_ids": [],
          "ack_token": "cur_tok",
          "has_more": false,
          "has_burned_on_read": false,
          "needs_reply": true,
          "needs_reply_reason": "dm"
        }
      ],
      "groups": [],
      "pending": { "dm_requests": [], "group_invites": [], "group_join_requests": [] },
      "lanes": [],
      "following": null,
      "inbox_watermark_cursor": "cur_wm",
      "dm_lane_compact_cursor": null,
      "dm_lane_ack_all_cursor": null,
      "server_time_ms": 1797750000000,
      "scan": {
        "complete": true,
        "continuation": false,
        "next_cursor": null,
        "groups_total": 0,
        "groups_checked": 0,
        "groups_deferred": 0,
        "truncated_sources": []
      }
    }"#;
    let wn: WhatsNewResponseDto =
        serde_json::from_str(whats_new_json).expect("WhatsNewResponseDto roundtrip");
    assert_eq!(wn.dms[0].status, DmStatus::WaivedPreSettlement);
    assert!(!wn.nothing_new);
    assert!(wn.scan.complete);

    let markers_resp: InboxMarkersResponseDto = serde_json::from_str(
        r#"{"markers":[{"target":"following","read_event_id":"evt_0000000000009","read_cursor":null,"acked_event_ids":["evt_000000000000a"],"opening_acked":null,"acked_timestamp_ms":null,"updated_at_ms":1797750000000}],"next_cursor":null,"has_more":false}"#,
    )
    .expect("InboxMarkersResponseDto");
    assert_eq!(markers_resp.markers[0].acked_event_ids.len(), 1);

    let pos_list: StreamPositionListResponseDto = serde_json::from_str(
        r#"{"device_id":"dev_0000000000001","positions":[],"live_heads":{"sse_cursor":"cur_x","following_event_id":null,"groups":[],"live_heads_cursor":null,"has_more_groups":false},"next_cursor":null,"has_more":false}"#,
    )
    .expect("StreamPositionListResponseDto");
    assert_eq!(
        pos_list
            .live_heads
            .as_ref()
            .and_then(|h| h.sse_cursor.as_deref()),
        Some("cur_x")
    );

    let err_body = ApiErrorBody::new(
        ErrorCode::InvalidInput,
        "event does not belong to target stream",
    )
    .with_hint("unknown_target_event_id")
    .with_details(ErrorDetailsDto::unknown_target_event(
        "group:grp_0000000000002",
        "evt_0000000000009",
    ));
    let raw = serde_json::to_string(&err_body).expect("serialize error body");
    let decoded: ApiErrorBody = serde_json::from_str(&raw).expect("deserialize error body");
    assert_eq!(decoded.hint.as_deref(), Some("unknown_target_event_id"));
    let details = decoded.details.expect("details present");
    assert_eq!(details.target.as_deref(), Some("group:grp_0000000000002"));
    assert_eq!(details.event_id.as_deref(), Some("evt_0000000000009"));

    // Explicit JSON `null` on optional pending-target fields (including `acked_event_ids: null`)
    // must deserialize cleanly as empty/absent.
    let pending_with_nulls = r#"{
        "protocol_version": 2,
        "markers": [
            {
                "target": "pending_dm_request:dm_0000000000009",
                "through_event_id": null,
                "through_cursor": null,
                "acked_event_ids": null,
                "opening_acked": null,
                "acked_timestamp_ms": null,
                "ack_token": null
            },
            {
                "target": "pending_group_invite:grp_0000000000008",
                "acked_event_ids": null,
                "acked_timestamp_ms": 1797740000000
            }
        ],
        "signature_suite": "MlDsa87",
        "signed_at_ms": 1797750000000,
        "client_nonce_b64": "AAAAAAAAAAAAAAAAAAAAAA==",
        "signature_b64": "AAAA"
    }"#;
    let parsed_pending: PutInboxMarkersRequestDto =
        serde_json::from_str(pending_with_nulls).expect("pending target with explicit nulls");
    assert_eq!(parsed_pending.markers.len(), 2);
    assert!(parsed_pending.markers[0].acked_event_ids.is_empty());
    assert!(parsed_pending.markers[1].acked_event_ids.is_empty());
    assert_eq!(
        parsed_pending.markers[1].acked_timestamp_ms,
        Some(1_797_740_000_000)
    );
}

#[test]
fn sse_subkey_and_unread_marker_target_codecs_enforce_closed_domains() {
    assert_eq!(encode_sse_stream_subkey(&[], false, false), None);

    let all_mask = encode_sse_stream_subkey(
        &[
            InboxLane::SocialThreads,
            InboxLane::Admin,
            InboxLane::SavedMessages,
            InboxLane::DirectPrivate,
            InboxLane::Marketplace,
        ],
        true,
        true,
    )
    .expect("all 5 lanes");
    assert_eq!(
        all_mask,
        SSE_LANE_MASK_ALL | SSE_SUBKEY_EXCLUDE_SILENT | SSE_SUBKEY_METADATA_ONLY
    );
    assert_eq!(
        sse_cursor_scope_for_subkey(all_mask).as_deref(),
        Some("sse:nosilent:meta")
    );

    let subset = encode_sse_stream_subkey(
        &[
            InboxLane::DirectPrivate,
            InboxLane::Admin,
            InboxLane::DirectPrivate,
        ],
        true,
        false,
    )
    .expect("subset");
    let (lanes, ex_silent, meta_only) = decode_sse_stream_subkey(subset).expect("decode subset");
    assert_eq!(lanes, vec![InboxLane::Admin, InboxLane::DirectPrivate]);
    assert!(ex_silent);
    assert!(!meta_only);
    assert_eq!(
        sse_cursor_scope_for_subkey(subset).as_deref(),
        Some("sse:lanes:admin,dm:nosilent")
    );

    // Invalid subkeys: zero lane bits or unknown high bit.
    assert_eq!(decode_sse_stream_subkey(0), None);
    assert_eq!(decode_sse_stream_subkey(SSE_SUBKEY_EXCLUDE_SILENT), None);
    assert_eq!(decode_sse_stream_subkey(SSE_LANE_MASK_ALL | 0x80), None);

    let dm_id = format_typed_id(IdKind::Dm, 42);
    let grp_id = format_typed_id(IdKind::Channel, 99);
    for (raw, expected_kind, expected_id) in [
        ("lane:social".to_string(), UNREAD_MARKER_SCOPE_LANE, 3u64),
        ("following".to_string(), UNREAD_MARKER_SCOPE_FOLLOWING, 0u64),
        (format!("dm:{dm_id}"), UNREAD_MARKER_SCOPE_DM, 42u64),
        (format!("group:{grp_id}"), UNREAD_MARKER_SCOPE_GROUP, 99u64),
        (
            format!("pending_dm_request:{dm_id}"),
            UNREAD_MARKER_SCOPE_PENDING_DM_REQUEST,
            42u64,
        ),
        (
            format!("pending_group_invite:{grp_id}"),
            UNREAD_MARKER_SCOPE_PENDING_GROUP_INVITE,
            99u64,
        ),
        (
            format!("pending_join_requests:{grp_id}"),
            UNREAD_MARKER_SCOPE_PENDING_JOIN_REQUESTS,
            99u64,
        ),
    ] {
        let (kind, id, canon) = parse_unread_marker_target(&raw).expect("valid target");
        assert_eq!(kind, expected_kind);
        assert_eq!(id, expected_id);
        assert_eq!(canon, raw);
        assert_eq!(
            format_unread_marker_target(kind, id).as_deref(),
            Some(raw.as_str())
        );
    }

    assert!(matches!(
        parse_unread_marker_target("dm:grp_0000000000001"),
        Err(UnreadMarkerTargetError::InvalidIdPrefix(_))
    ));
    assert!(matches!(
        parse_unread_marker_target("lane:bogus"),
        Err(UnreadMarkerTargetError::InvalidTarget(_))
    ));
    assert!(matches!(
        parse_unread_marker_target(&format!("dm:{}", format_typed_id(IdKind::Dm, 0))),
        Err(UnreadMarkerTargetError::InvalidTarget(_))
    ));
    assert_eq!(
        format_unread_marker_target(UNREAD_MARKER_SCOPE_FOLLOWING, 1),
        None
    );
    assert_eq!(format_unread_marker_target(8, 1), None);
}

#[test]
fn inbox_lane_unknown_name_message_lists_every_all_lane() {
    let expected_list = InboxLane::expected_names_list();
    assert_eq!(expected_list, "admin, dm, social, market, or saved");
    for lane in InboxLane::ALL {
        assert!(
            expected_list.contains(lane.as_name()),
            "expected_names_list missing lane `{}`: {expected_list}",
            lane.as_name()
        );
    }
    assert_eq!(
        InboxLane::unknown_name_message("save"),
        "unknown inbox lane `save` (expected admin, dm, social, market, or saved)"
    );
}
