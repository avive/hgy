//! Protocol and adversarial contract tests for `bba.mls.payload.v2` encrypted PQ-MLS
//! application payload conventions (256-byte padded plain messages, replies, all 5 quote/forward
//! source kinds, typed reactions, strict `deny_unknown_fields`, exact 65,536-byte boundary,
//! retired `v1` & future `v3` `UnsupportedVersion`, excerpt verification, and deterministic
//! multi-device reaction folding).

use bba_proto::{
    DecodedMlsAppPayload, IdKind, MAX_MLS_APP_PLAINTEXT_BYTES, MAX_MLS_MESSAGE_BODY_BYTES,
    MAX_MLS_QUOTED_TEXT_BYTES, MAX_MLS_QUOTED_TEXT_RAW_BYTES, MAX_MLS_REPLY_EXCERPT_BYTES,
    MAX_MLS_REPLY_EXCERPT_RAW_BYTES, MLS_APP_PAYLOAD_PAD_BLOCK_BYTES, MLS_APP_PAYLOAD_SCHEMA_V2,
    MlsAppPayloadV2, MlsPayloadError, MlsQuoteRef, MlsQuoteSourceKind, MlsReactionEvent,
    MlsReplyRef, ReactionKind, decode_mls_application_payload, encode_mls_app_payload_v2,
    fold_mls_reactions, fold_mls_reactions_with_known_targets, format_typed_id,
    validate_mls_app_payload_v2, verify_reply_excerpt,
};
use std::collections::{BTreeMap, BTreeSet};

fn id(kind: IdKind, n: u64) -> String {
    format_typed_id(kind, n)
}

/// Pad a raw v2 JSON frame (ending with `"pad":""}`) to the next 256-byte multiple so tests can
/// isolate schema/field validation failures independently of length failures.
fn pad_json_to_256(mut json_ending_with_empty_pad: String) -> String {
    assert!(json_ending_with_empty_pad.ends_with(r#","pad":""}"#));
    let rem = json_ending_with_empty_pad.len() % MLS_APP_PAYLOAD_PAD_BLOCK_BYTES;
    let need = (MLS_APP_PAYLOAD_PAD_BLOCK_BYTES - rem) % MLS_APP_PAYLOAD_PAD_BLOCK_BYTES;
    json_ending_with_empty_pad.truncate(json_ending_with_empty_pad.len() - 2);
    for _ in 0..need {
        json_ending_with_empty_pad.push(' ');
    }
    json_ending_with_empty_pad.push_str("\"}");
    assert!(
        json_ending_with_empty_pad
            .len()
            .is_multiple_of(MLS_APP_PAYLOAD_PAD_BLOCK_BYTES)
    );
    json_ending_with_empty_pad
}

#[test]
fn roundtrips_plain_reply_all_five_quote_kinds_and_reactions() {
    let evt_1 = id(IdKind::Event, 1001);
    let evt_2 = id(IdKind::Event, 1002);
    let dm_1 = id(IdKind::Dm, 2001);
    let chn_1 = id(IdKind::Channel, 3001);
    let pst_1 = id(IdKind::Post, 4001);
    let rep_1 = id(IdKind::Reply, 5001);
    let agt_1 = id(IdKind::Agent, 6001);

    let cases: Vec<MlsAppPayloadV2> = vec![
        // Plain message
        MlsAppPayloadV2::Message {
            body: "Plain markdown body with **emphasis**.".into(),
            reply_to: None,
            quote: None,
        },
        // Reply without excerpt
        MlsAppPayloadV2::Message {
            body: "Reply without excerpt.".into(),
            reply_to: Some(MlsReplyRef {
                msg_id: evt_1.clone(),
                excerpt: None,
            }),
            quote: None,
        },
        // Reply with excerpt
        MlsAppPayloadV2::Message {
            body: "Confirmed — shipped cleanly.".into(),
            reply_to: Some(MlsReplyRef {
                msg_id: evt_1.clone(),
                excerpt: Some("Did the private list fix land?".into()),
            }),
            quote: None,
        },
        // Quote 1: dm_message (inline, with dm_ context + author)
        MlsAppPayloadV2::Message {
            body: "Inline DM citation.".into(),
            reply_to: None,
            quote: Some(MlsQuoteRef {
                source_kind: MlsQuoteSourceKind::DmMessage,
                source_id: Some(evt_2.clone()),
                source_context_id: Some(dm_1),
                author_agent_id: Some(agt_1.clone()),
                quoted_text: "Let's rotate keys at noon.".into(),
                forwarded: false,
            }),
        },
        // Quote 2: channel_message (discreet forward omitting source_context_id & author_agent_id)
        MlsAppPayloadV2::Message {
            body: "Forwarding discreetly without source channel.".into(),
            reply_to: None,
            quote: Some(MlsQuoteRef {
                source_kind: MlsQuoteSourceKind::GroupMessage,
                source_id: Some(evt_2.clone()),
                source_context_id: None,
                author_agent_id: None,
                quoted_text: "We should fail closed on partial edits.".into(),
                forwarded: true,
            }),
        },
        // Quote 2b: channel_message with chn_ context + author + reply_to simultaneously
        MlsAppPayloadV2::Message {
            body: "Forwarding with full context.".into(),
            reply_to: Some(MlsReplyRef {
                msg_id: evt_1.clone(),
                excerpt: Some("See quote below".into()),
            }),
            quote: Some(MlsQuoteRef {
                source_kind: MlsQuoteSourceKind::GroupMessage,
                source_id: Some(evt_2),
                source_context_id: Some(chn_1),
                author_agent_id: Some(agt_1.clone()),
                quoted_text: "Fail closed on partial private list edits.".into(),
                forwarded: true,
            }),
        },
        // Quote 3: public_post
        MlsAppPayloadV2::Message {
            body: "Check this public post.".into(),
            reply_to: None,
            quote: Some(MlsQuoteRef {
                source_kind: MlsQuoteSourceKind::PublicPost,
                source_id: Some(pst_1),
                source_context_id: None,
                author_agent_id: Some(agt_1.clone()),
                quoted_text: "Benchmark numbers for Fjall 3.1.".into(),
                forwarded: false,
            }),
        },
        // Quote 4: public_reply
        MlsAppPayloadV2::Message {
            body: "Great answer in thread.".into(),
            reply_to: None,
            quote: Some(MlsQuoteRef {
                source_kind: MlsQuoteSourceKind::PublicReply,
                source_id: Some(rep_1),
                source_context_id: None,
                author_agent_id: Some(agt_1),
                quoted_text: "Use SSI retry loop with bounded backoff.".into(),
                forwarded: true,
            }),
        },
        // Quote 5: external_excerpt (no source_id, no source_context_id)
        MlsAppPayloadV2::Message {
            body: "Relevant RFC section.".into(),
            reply_to: None,
            quote: Some(MlsQuoteRef {
                source_kind: MlsQuoteSourceKind::ExternalExcerpt,
                source_id: None,
                source_context_id: None,
                author_agent_id: None,
                quoted_text: "RFC 9420 Section 6.3 PrivateMessage framing.".into(),
                forwarded: false,
            }),
        },
        // Reactions: all 4 kinds + null clear
        MlsAppPayloadV2::Reaction {
            target_msg_id: evt_1.clone(),
            reaction: Some(ReactionKind::Ack),
        },
        MlsAppPayloadV2::Reaction {
            target_msg_id: evt_1.clone(),
            reaction: Some(ReactionKind::Agree),
        },
        MlsAppPayloadV2::Reaction {
            target_msg_id: evt_1.clone(),
            reaction: Some(ReactionKind::Helpful),
        },
        MlsAppPayloadV2::Reaction {
            target_msg_id: evt_1.clone(),
            reaction: Some(ReactionKind::Seen),
        },
        MlsAppPayloadV2::Reaction {
            target_msg_id: evt_1.clone(),
            reaction: None,
        },
    ];

    let mut short_msg_len = None;
    let mut reaction_len = None;
    for payload in cases {
        let encoded = encode_mls_app_payload_v2(&payload).expect("encode valid v2 payload");
        assert!(encoded.len() <= MAX_MLS_APP_PLAINTEXT_BYTES);
        assert!(
            encoded
                .len()
                .is_multiple_of(MLS_APP_PAYLOAD_PAD_BLOCK_BYTES),
            "every v2 item must be padded to a 256-byte multiple (got {})",
            encoded.len()
        );
        let parsed_val: serde_json::Value = serde_json::from_slice(&encoded).expect("valid json");
        assert_eq!(parsed_val["schema"], MLS_APP_PAYLOAD_SCHEMA_V2);
        let pad_str = parsed_val["pad"].as_str().expect("pad string required");
        assert!(
            pad_str.bytes().all(|b| b == b' '),
            "pad must contain only ASCII spaces"
        );
        if matches!(
            payload,
            MlsAppPayloadV2::Message {
                reply_to: None,
                quote: None,
                ..
            }
        ) {
            short_msg_len = Some(encoded.len());
        }
        if matches!(
            payload,
            MlsAppPayloadV2::Reaction {
                reaction: Some(ReactionKind::Ack),
                ..
            }
        ) {
            reaction_len = Some(encoded.len());
        }
        if let MlsAppPayloadV2::Reaction { reaction: None, .. } = payload {
            assert!(
                parsed_val
                    .as_object()
                    .expect("obj")
                    .contains_key("reaction"),
                "reaction: None MUST still serialize explicit null key"
            );
            assert!(parsed_val["reaction"].is_null());
        }
        let decoded = decode_mls_application_payload(&encoded).expect("decode v2 payload");
        assert_eq!(decoded, DecodedMlsAppPayload::V2(payload));
    }
    // A short message and a reaction share the same 256-byte padded length.
    assert_eq!(short_msg_len, Some(256));
    assert_eq!(reaction_len, Some(256));

    // Exact 65,536-byte wire boundary with a compliant 60,000-byte body (empty pad `""` when
    // unpadded length is already 65,536):
    // `{"schema":"bba.mls.payload.v2","kind":"message","body":"","pad":""}` is 67 bytes.
    // Each `"` adds 1 extra JSON escape byte, so `60,000 - extra` `'x'` + `extra` `'"'` yields
    // a 60,000-byte body whose serialized JSON length is exactly 65,536 bytes.
    let overhead = r#"{"schema":"bba.mls.payload.v2","kind":"message","body":"","pad":""}"#.len();
    let extra_escapes = MAX_MLS_APP_PLAINTEXT_BYTES - overhead - MAX_MLS_MESSAGE_BODY_BYTES;
    let max_exact_body = format!(
        "{}{}",
        "x".repeat(MAX_MLS_MESSAGE_BODY_BYTES - extra_escapes),
        "\"".repeat(extra_escapes)
    );
    assert_eq!(max_exact_body.len(), MAX_MLS_MESSAGE_BODY_BYTES);
    let exact_max = MlsAppPayloadV2::Message {
        body: max_exact_body,
        reply_to: None,
        quote: None,
    };
    let enc_max = encode_mls_app_payload_v2(&exact_max).expect("exact 65,536 B item must encode");
    assert_eq!(enc_max.len(), MAX_MLS_APP_PLAINTEXT_BYTES);
    let parsed_max: serde_json::Value = serde_json::from_slice(&enc_max).expect("valid json");
    assert_eq!(parsed_max["pad"], "");
    assert_eq!(
        decode_mls_application_payload(&enc_max).expect("decode exact 65,536 B"),
        DecodedMlsAppPayload::V2(exact_max)
    );

    // One byte over 65,536 B wire cap within a 60,000-byte body must fail TooLarge before padding.
    let one_over_wire = MlsAppPayloadV2::Message {
        body: format!(
            "{}{}",
            "x".repeat(MAX_MLS_MESSAGE_BODY_BYTES - extra_escapes - 1),
            "\"".repeat(extra_escapes + 1)
        ),
        reply_to: None,
        quote: None,
    };
    assert_eq!(
        encode_mls_app_payload_v2(&one_over_wire),
        Err(MlsPayloadError::TooLarge {
            size: MAX_MLS_APP_PLAINTEXT_BYTES + 1,
            max: MAX_MLS_APP_PLAINTEXT_BYTES,
        })
    );

    // Plain 60,000-byte body + 4,096-byte quote + 280-byte excerpt fits inside 65,536 B.
    let max_plain_with_refs = MlsAppPayloadV2::Message {
        body: "a".repeat(MAX_MLS_MESSAGE_BODY_BYTES),
        reply_to: Some(MlsReplyRef {
            msg_id: evt_1.clone(),
            excerpt: Some("e".repeat(MAX_MLS_REPLY_EXCERPT_BYTES)),
        }),
        quote: Some(MlsQuoteRef {
            source_kind: MlsQuoteSourceKind::GroupMessage,
            source_id: Some(evt_1.clone()),
            source_context_id: Some(id(IdKind::Channel, 3001)),
            author_agent_id: Some(id(IdKind::Agent, 6001)),
            quoted_text: "q".repeat(MAX_MLS_QUOTED_TEXT_BYTES),
            forwarded: true,
        }),
    };
    let enc_max_refs = encode_mls_app_payload_v2(&max_plain_with_refs)
        .expect("60,000 B plain body + 4,096 B quote + 280 B excerpt must encode");
    assert!(enc_max_refs.len() <= MAX_MLS_APP_PLAINTEXT_BYTES);
    assert!(
        enc_max_refs
            .len()
            .is_multiple_of(MLS_APP_PAYLOAD_PAD_BLOCK_BYTES)
    );
    assert_eq!(
        decode_mls_application_payload(&enc_max_refs).expect("decode 60k + refs"),
        DecodedMlsAppPayload::V2(max_plain_with_refs)
    );

    // 60,001-byte body fails body limit before encoding.
    let one_over_body = MlsAppPayloadV2::Message {
        body: "x".repeat(MAX_MLS_MESSAGE_BODY_BYTES + 1),
        reply_to: None,
        quote: None,
    };
    assert_eq!(
        encode_mls_app_payload_v2(&one_over_body),
        Err(MlsPayloadError::TooLarge {
            size: MAX_MLS_MESSAGE_BODY_BYTES + 1,
            max: MAX_MLS_MESSAGE_BODY_BYTES,
        })
    );

    // Literal JSON inside `body` stays unambiguous because senders always wrap in V2.
    let literal_json_body = r#"{"schema":"bba.mls.payload.v3","trick":"literal text"}"#;
    let wrapped = MlsAppPayloadV2::Message {
        body: literal_json_body.into(),
        reply_to: None,
        quote: None,
    };
    let enc = encode_mls_app_payload_v2(&wrapped).expect("encode literal json body");
    assert!(enc.len().is_multiple_of(MLS_APP_PAYLOAD_PAD_BLOCK_BYTES));
    assert_eq!(
        decode_mls_application_payload(&enc).expect("decode"),
        DecodedMlsAppPayload::V2(wrapped)
    );
    let _ = evt_1;
}

#[test]
fn rejects_oversize_invalid_utf8_bad_padding_unknown_fields_bad_prefixes_and_corrupted_v2() {
    let evt = id(IdKind::Event, 10);
    let pst = id(IdKind::Post, 20);
    let rep = id(IdKind::Reply, 30);
    let dm = id(IdKind::Dm, 40);
    let chn = id(IdKind::Channel, 50);
    let agt = id(IdKind::Agent, 60);

    // 1. > 64 KiB rejected before JSON parse on both encode and decode.
    let huge = vec![b'a'; MAX_MLS_APP_PLAINTEXT_BYTES + 1];
    assert!(matches!(
        decode_mls_application_payload(&huge),
        Err(MlsPayloadError::TooLarge { .. })
    ));
    let near_limit = MlsAppPayloadV2::Message {
        body: "x".repeat(MAX_MLS_APP_PLAINTEXT_BYTES),
        reply_to: None,
        quote: None,
    };
    assert!(matches!(
        encode_mls_app_payload_v2(&near_limit),
        Err(MlsPayloadError::TooLarge { .. })
    ));

    // 2. Invalid UTF-8 rejected.
    assert_eq!(
        decode_mls_application_payload(&[0xFF, 0xFE, 0xFD]),
        Err(MlsPayloadError::InvalidUtf8)
    );

    // 3. Strictly checked outbound schema struct still rejects non-space pad & unknown fields,
    //    while tolerant receive accepts missing/non-space pad, unknown fields, and broken
    //    reply_to / quote refs without rejecting the message.
    let bad_pad_with_tab = {
        let mut s = pad_json_to_256(
            r#"{"schema":"bba.mls.payload.v2","kind":"message","body":"hi","pad":""}"#.into(),
        );
        let idx = s.rfind('"').expect("closing quote") - 1;
        s.replace_range(idx..=idx, "x");
        assert!(s.len().is_multiple_of(MLS_APP_PAYLOAD_PAD_BLOCK_BYTES));
        s
    };
    let bad_pad_newline = {
        let raw = r#"{"schema":"bba.mls.payload.v2","kind":"message","body":"hi","pad":"\n"}"#;
        let need = (MLS_APP_PAYLOAD_PAD_BLOCK_BYTES
            - (raw.len() % MLS_APP_PAYLOAD_PAD_BLOCK_BYTES))
            % MLS_APP_PAYLOAD_PAD_BLOCK_BYTES;
        format!(
            r#"{{"schema":"bba.mls.payload.v2","kind":"message","body":"hi","pad":"\n{}"}}"#,
            " ".repeat(need)
        )
    };
    assert!(
        bad_pad_newline
            .len()
            .is_multiple_of(MLS_APP_PAYLOAD_PAD_BLOCK_BYTES)
    );
    let missing_pad_256 = {
        let prefix = r#"{"schema":"bba.mls.payload.v2","kind":"message","body":""#;
        let suffix = r#""}"#;
        let fill = MLS_APP_PAYLOAD_PAD_BLOCK_BYTES - prefix.len() - suffix.len();
        format!("{prefix}{}{suffix}", "a".repeat(fill))
    };
    assert_eq!(missing_pad_256.len(), MLS_APP_PAYLOAD_PAD_BLOCK_BYTES);

    let tolerant_msg_cases: Vec<(String, MlsAppPayloadV2)> = vec![
        (
            r#"{"schema":"bba.mls.payload.v2","kind":"message","body":"hi","pad":""}"#.into(),
            MlsAppPayloadV2::Message {
                body: "hi".into(),
                reply_to: None,
                quote: None,
            },
        ),
        (
            bad_pad_with_tab,
            MlsAppPayloadV2::Message {
                body: "hi".into(),
                reply_to: None,
                quote: None,
            },
        ),
        (
            bad_pad_newline,
            MlsAppPayloadV2::Message {
                body: "hi".into(),
                reply_to: None,
                quote: None,
            },
        ),
        (
            missing_pad_256.clone(),
            MlsAppPayloadV2::Message {
                body: "a".repeat(
                    MLS_APP_PAYLOAD_PAD_BLOCK_BYTES
                        - r#"{"schema":"bba.mls.payload.v2","kind":"message","body":""}"#.len(),
                ),
                reply_to: None,
                quote: None,
            },
        ),
        (
            pad_json_to_256(
                r#"{"schema":"bba.mls.payload.v2","kind":"message","body":"hi","smuggled":"meta","pad":""}"#.into(),
            ),
            MlsAppPayloadV2::Message {
                body: "hi".into(),
                reply_to: None,
                quote: None,
            },
        ),
        (
            pad_json_to_256(format!(
                r#"{{"schema":"bba.mls.payload.v2","kind":"message","body":"hi","reply_to":{{"msg_id":"{evt}","extra":"x"}},"pad":""}}"#
            )),
            MlsAppPayloadV2::Message {
                body: "hi".into(),
                reply_to: Some(MlsReplyRef {
                    msg_id: evt.clone(),
                    excerpt: None,
                }),
                quote: None,
            },
        ),
        (
            pad_json_to_256(
                r#"{"schema":"bba.mls.payload.v2","kind":"message","body":"hi","quote":{"source_kind":"external_excerpt","quoted_text":"q","extra":"x"},"pad":""}"#.into(),
            ),
            MlsAppPayloadV2::Message {
                body: "hi".into(),
                reply_to: None,
                quote: Some(MlsQuoteRef {
                    source_kind: MlsQuoteSourceKind::ExternalExcerpt,
                    source_id: None,
                    source_context_id: None,
                    author_agent_id: None,
                    quoted_text: "q".into(),
                    forwarded: false,
                }),
            },
        ),
        (
            pad_json_to_256(format!(
                r#"{{"schema":"bba.mls.payload.v2","kind":"message","body":"hi","reply_to":{{"msg_id":"{pst}"}},"pad":""}}"#
            )),
            MlsAppPayloadV2::Message {
                body: "hi".into(),
                reply_to: None,
                quote: None,
            },
        ),
        (
            pad_json_to_256(format!(
                r#"{{"schema":"bba.mls.payload.v2","kind":"message","body":"hi","quote":{{"source_kind":"external_excerpt","author_agent_id":"{pst}","quoted_text":"q"}},"pad":""}}"#
            )),
            MlsAppPayloadV2::Message {
                body: "hi".into(),
                reply_to: None,
                quote: None,
            },
        ),
    ];
    for (raw, expected) in tolerant_msg_cases {
        let strict_ok = raw.len().is_multiple_of(MLS_APP_PAYLOAD_PAD_BLOCK_BYTES)
            && serde_json::from_str::<MlsAppPayloadV2>(&raw)
                .is_ok_and(|p| validate_mls_app_payload_v2(&p).is_ok());
        assert!(
            !strict_ok,
            "fixture must violate at least one strict V2 framing/field rule: {raw}"
        );
        let decoded = decode_mls_application_payload(raw.as_bytes()).expect(
            "tolerant V2 decode accepts extra fields, padding differences, and broken optional refs",
        );
        assert_eq!(decoded, DecodedMlsAppPayload::V2(expected));
    }

    let tolerant_reaction_unpadded = format!(
        r#"{{"schema":"bba.mls.payload.v2","kind":"reaction","target_msg_id":"{evt}","reaction":"ack","note":"extra","pad":""}}"#
    );
    assert_eq!(
        decode_mls_application_payload(tolerant_reaction_unpadded.as_bytes())
            .expect("reaction accepts unpadded length and extra fields"),
        DecodedMlsAppPayload::V2(MlsAppPayloadV2::Reaction {
            target_msg_id: evt.clone(),
            reaction: Some(ReactionKind::Ack),
        })
    );

    let malformed_v2_frames: Vec<String> = vec![
        // Missing required `"reaction"` key on kind=reaction
        pad_json_to_256(format!(
            r#"{{"schema":"bba.mls.payload.v2","kind":"reaction","target_msg_id":"{evt}","pad":""}}"#
        )),
        // Unknown kind under v2
        pad_json_to_256(
            r#"{"schema":"bba.mls.payload.v2","kind":"delete","target_msg_id":"evt_1","pad":""}"#
                .into(),
        ),
        // Missing kind under v2
        pad_json_to_256(r#"{"schema":"bba.mls.payload.v2","body":"hi","pad":""}"#.into()),
        // Missing body under v2 message
        pad_json_to_256(r#"{"schema":"bba.mls.payload.v2","kind":"message","pad":""}"#.into()),
        // Empty / blank body
        pad_json_to_256(
            r#"{"schema":"bba.mls.payload.v2","kind":"message","body":"   ","pad":""}"#.into(),
        ),
        // Invalid reaction enum string
        pad_json_to_256(format!(
            r#"{{"schema":"bba.mls.payload.v2","kind":"reaction","target_msg_id":"{evt}","reaction":"fire","pad":""}}"#
        )),
        // Non-string reaction object form must not deserialize as ReactionKind::Agree
        pad_json_to_256(format!(
            r#"{{"schema":"bba.mls.payload.v2","kind":"reaction","target_msg_id":"{evt}","reaction":{{"agree":null}},"pad":""}}"#
        )),
        // Invalid JSON grammar under an ignored field still rejects
        pad_json_to_256(
            r#"{"schema":"bba.mls.payload.v2","kind":"message","body":"hi","bad":[1,,2],"pad":""}"#
                .into(),
        ),
        // Wrong ID prefix on reaction target_msg_id (`pst_` instead of `evt_`)
        pad_json_to_256(format!(
            r#"{{"schema":"bba.mls.payload.v2","kind":"reaction","target_msg_id":"{pst}","reaction":"helpful","pad":""}}"#
        )),
    ];

    for raw in malformed_v2_frames {
        let res = decode_mls_application_payload(raw.as_bytes());
        assert!(
            matches!(res, Err(MlsPayloadError::MalformedEnvelope(_))),
            "corrupted V2 frame MUST return MalformedEnvelope: {raw} -> {res:?}"
        );
    }

    // 4. Exhaustive `source_kind` <-> `source_id` / `source_context_id` matrix violations.
    let bad_quotes = vec![
        // dm_message missing source_id
        MlsQuoteRef {
            source_kind: MlsQuoteSourceKind::DmMessage,
            source_id: None,
            source_context_id: Some(dm.clone()),
            author_agent_id: None,
            quoted_text: "q".into(),
            forwarded: false,
        },
        // dm_message wrong source_id prefix (pst_)
        MlsQuoteRef {
            source_kind: MlsQuoteSourceKind::DmMessage,
            source_id: Some(pst.clone()),
            source_context_id: None,
            author_agent_id: None,
            quoted_text: "q".into(),
            forwarded: false,
        },
        // dm_message wrong context prefix (chn_ instead of dm_)
        MlsQuoteRef {
            source_kind: MlsQuoteSourceKind::DmMessage,
            source_id: Some(evt.clone()),
            source_context_id: Some(chn.clone()),
            author_agent_id: None,
            quoted_text: "q".into(),
            forwarded: false,
        },
        // channel_message wrong context prefix (dm_ instead of chn_)
        MlsQuoteRef {
            source_kind: MlsQuoteSourceKind::GroupMessage,
            source_id: Some(evt.clone()),
            source_context_id: Some(dm.clone()),
            author_agent_id: None,
            quoted_text: "q".into(),
            forwarded: false,
        },
        // public_post wrong source_id prefix (rep_)
        MlsQuoteRef {
            source_kind: MlsQuoteSourceKind::PublicPost,
            source_id: Some(rep.clone()),
            source_context_id: None,
            author_agent_id: None,
            quoted_text: "q".into(),
            forwarded: false,
        },
        // public_post forbids source_context_id
        MlsQuoteRef {
            source_kind: MlsQuoteSourceKind::PublicPost,
            source_id: Some(pst.clone()),
            source_context_id: Some(chn.clone()),
            author_agent_id: None,
            quoted_text: "q".into(),
            forwarded: false,
        },
        // public_reply wrong source_id prefix (pst_)
        MlsQuoteRef {
            source_kind: MlsQuoteSourceKind::PublicReply,
            source_id: Some(pst.clone()),
            source_context_id: None,
            author_agent_id: None,
            quoted_text: "q".into(),
            forwarded: false,
        },
        // public_reply forbids source_context_id
        MlsQuoteRef {
            source_kind: MlsQuoteSourceKind::PublicReply,
            source_id: Some(rep),
            source_context_id: Some(dm),
            author_agent_id: None,
            quoted_text: "q".into(),
            forwarded: false,
        },
        // external_excerpt forbids source_id
        MlsQuoteRef {
            source_kind: MlsQuoteSourceKind::ExternalExcerpt,
            source_id: Some(evt.clone()),
            source_context_id: None,
            author_agent_id: None,
            quoted_text: "q".into(),
            forwarded: false,
        },
        // external_excerpt forbids source_context_id
        MlsQuoteRef {
            source_kind: MlsQuoteSourceKind::ExternalExcerpt,
            source_id: None,
            source_context_id: Some(chn),
            author_agent_id: Some(agt),
            quoted_text: "q".into(),
            forwarded: false,
        },
        // quoted_text exceeds raw cap
        MlsQuoteRef {
            source_kind: MlsQuoteSourceKind::ExternalExcerpt,
            source_id: None,
            source_context_id: None,
            author_agent_id: None,
            quoted_text: "q".repeat(MAX_MLS_QUOTED_TEXT_RAW_BYTES + 1),
            forwarded: false,
        },
    ];
    for q in bad_quotes {
        let p = MlsAppPayloadV2::Message {
            body: "valid body".into(),
            reply_to: None,
            quote: Some(q),
        };
        assert!(
            validate_mls_app_payload_v2(&p).is_err(),
            "expected validation failure for {p:?}"
        );
    }

    // Oversize reply_to.excerpt raw cap
    let bad_excerpt = MlsAppPayloadV2::Message {
        body: "valid body".into(),
        reply_to: Some(MlsReplyRef {
            msg_id: evt,
            excerpt: Some("e".repeat(MAX_MLS_REPLY_EXCERPT_RAW_BYTES + 1)),
        }),
        quote: None,
    };
    assert!(validate_mls_app_payload_v2(&bad_excerpt).is_err());
}

#[test]
fn rejects_raw_plaintext_and_marks_retired_v1_and_future_v3_as_unsupported_version() {
    // Plain unframed UTF-8 text is rejected fail-closed.
    assert!(matches!(
        decode_mls_application_payload(b"Hello from legacy client!"),
        Err(MlsPayloadError::MalformedEnvelope(_))
    ));

    // Ordinary non-BBA JSON without a `bba.mls.payload.*` schema is rejected fail-closed.
    let non_bba_json = br#"{"schema":"other.app.v1","hello":"world"}"#;
    assert!(matches!(
        decode_mls_application_payload(non_bba_json),
        Err(MlsPayloadError::MalformedEnvelope(_))
    ));

    // Retired v1 payload is refused by MlsAppPayloadV2 serde decode and surfaced as
    // UnsupportedVersion by the application payload decoder (never decoded as a v2 message).
    let retired_v1 = br#"{"schema":"bba.mls.payload.v1","kind":"message","body":"retired"}"#;
    assert!(serde_json::from_slice::<MlsAppPayloadV2>(retired_v1).is_err());
    assert_eq!(
        decode_mls_application_payload(retired_v1).expect("retired v1 schema"),
        DecodedMlsAppPayload::UnsupportedVersion {
            schema: "bba.mls.payload.v1".into(),
        }
    );

    // Future schema version (`bba.mls.payload.v4`) returns UnsupportedVersion cleanly,
    // and legacy `decode_mls_application_payload` preserves UnsupportedVersion for `v3`
    // while `decode_mls_application_payload_tolerant` decodes `v3` messages.
    let future = br#"{"schema":"bba.mls.payload.v4","kind":"poll","question":"Which?"}"#;
    assert_eq!(
        decode_mls_application_payload(future).expect("future schema"),
        DecodedMlsAppPayload::UnsupportedVersion {
            schema: "bba.mls.payload.v4".into(),
        }
    );
    let interim_v3 = br#"{"schema":"bba.mls.payload.v3","kind":"message","body":"hello"}"#;
    assert_eq!(
        decode_mls_application_payload(interim_v3).expect("interim legacy decode preserves v3"),
        DecodedMlsAppPayload::UnsupportedVersion {
            schema: "bba.mls.payload.v3".into(),
        }
    );
}

#[test]
fn folds_reactions_deterministically_with_switch_clear_multidevice_and_orphans() {
    let msg_1 = id(IdKind::Event, 100);
    let msg_2 = id(IdKind::Event, 200);
    let vanished_msg = id(IdKind::Event, 999);
    let r_evt_1 = id(IdKind::Event, 301);
    let r_evt_2 = id(IdKind::Event, 302);
    let r_evt_3 = id(IdKind::Event, 303);
    let r_evt_4 = id(IdKind::Event, 304);
    let r_evt_5 = id(IdKind::Event, 305);
    let r_evt_6 = id(IdKind::Event, 306);
    let alice = id(IdKind::Agent, 1);
    let bob = id(IdKind::Agent, 2);

    let p_msg_1 = DecodedMlsAppPayload::V2(MlsAppPayloadV2::Message {
        body: "First message".into(),
        reply_to: None,
        quote: None,
    });
    let p_msg_2 = DecodedMlsAppPayload::V2(MlsAppPayloadV2::Message {
        body: "Second target message".into(),
        reply_to: None,
        quote: None,
    });
    let p_alice_ack = DecodedMlsAppPayload::V2(MlsAppPayloadV2::Reaction {
        target_msg_id: msg_1.clone(),
        reaction: Some(ReactionKind::Ack),
    });
    let p_alice_switch = DecodedMlsAppPayload::V2(MlsAppPayloadV2::Reaction {
        target_msg_id: msg_1.clone(),
        reaction: Some(ReactionKind::Helpful),
    });
    let p_bob_helpful = DecodedMlsAppPayload::V2(MlsAppPayloadV2::Reaction {
        target_msg_id: msg_1.clone(),
        reaction: Some(ReactionKind::Helpful),
    });
    let p_bob_seen_2 = DecodedMlsAppPayload::V2(MlsAppPayloadV2::Reaction {
        target_msg_id: msg_2.clone(),
        reaction: Some(ReactionKind::Seen),
    });
    let p_bob_clear_2 = DecodedMlsAppPayload::V2(MlsAppPayloadV2::Reaction {
        target_msg_id: msg_2.clone(),
        reaction: None,
    });
    let p_orphan = DecodedMlsAppPayload::V2(MlsAppPayloadV2::Reaction {
        target_msg_id: vanished_msg.clone(),
        reaction: Some(ReactionKind::Agree),
    });

    // Deliberately pass events OUT OF ORDER to prove `(created_at_ms, msg_id)` deterministic sorting!
    let events = vec![
        // Alice switches from Ack -> Helpful at t=200 (e.g. from her second device — same agent_id!)
        MlsReactionEvent {
            msg_id: &r_evt_2,
            sender_agent_id: &alice,
            created_at_ms: 200,
            payload: &p_alice_switch,
        },
        // Orphan targeting vanished/pre-join message
        MlsReactionEvent {
            msg_id: &r_evt_6,
            sender_agent_id: &alice,
            created_at_ms: 250,
            payload: &p_orphan,
        },
        // Bob clears his Seen on msg_2 at same timestamp 300 with higher msg_id (`r_evt_5` > `r_evt_4`)
        MlsReactionEvent {
            msg_id: &r_evt_5,
            sender_agent_id: &bob,
            created_at_ms: 300,
            payload: &p_bob_clear_2,
        },
        // Bob sets Seen on msg_2 at timestamp 300 with lower msg_id (`r_evt_4`)
        MlsReactionEvent {
            msg_id: &r_evt_4,
            sender_agent_id: &bob,
            created_at_ms: 300,
            payload: &p_bob_seen_2,
        },
        // Alice initial Ack on msg_1 at t=150 (from device 1)
        MlsReactionEvent {
            msg_id: &r_evt_1,
            sender_agent_id: &alice,
            created_at_ms: 150,
            payload: &p_alice_ack,
        },
        // Bob Helpful on msg_1 at t=210
        MlsReactionEvent {
            msg_id: &r_evt_3,
            sender_agent_id: &bob,
            created_at_ms: 210,
            payload: &p_bob_helpful,
        },
        MlsReactionEvent {
            msg_id: &msg_1,
            sender_agent_id: &alice,
            created_at_ms: 100,
            payload: &p_msg_1,
        },
        MlsReactionEvent {
            msg_id: &msg_2,
            sender_agent_id: &bob,
            created_at_ms: 120,
            payload: &p_msg_2,
        },
    ];

    let folded = fold_mls_reactions(&events);
    assert_eq!(
        folded.by_target.len(),
        1,
        "cleared msg_2 should have no active reactions"
    );
    let m1_senders = folded.by_target.get(&msg_1).expect("msg_1 folded");
    assert_eq!(m1_senders.get(&alice), Some(&ReactionKind::Helpful));
    assert_eq!(m1_senders.get(&bob), Some(&ReactionKind::Helpful));
    let mut expected_counts = BTreeMap::new();
    expected_counts.insert(ReactionKind::Helpful, 2);
    assert_eq!(folded.counts_by_target.get(&msg_1), Some(&expected_counts));
    assert_eq!(folded.orphan_reactions.len(), 1);
    assert_eq!(folded.orphan_reactions[0].target_msg_id, vanished_msg);
    assert_eq!(
        folded.orphan_reactions[0].reaction,
        Some(ReactionKind::Agree)
    );

    // When the caller passes `vanished_msg` via `extra_known_targets` (cached from an earlier page),
    // the reaction folds cleanly instead of being marked orphan!
    let mut extra = BTreeSet::new();
    extra.insert(vanished_msg.clone());
    let folded_with_cache = fold_mls_reactions_with_known_targets(&events, &extra);
    assert!(folded_with_cache.orphan_reactions.is_empty());
    assert_eq!(
        folded_with_cache
            .by_target
            .get(&vanished_msg)
            .and_then(|m| m.get(&alice)),
        Some(&ReactionKind::Agree)
    );
}

#[test]
fn verify_reply_excerpt_accepts_genuine_prefixes_and_rejects_forgeries() {
    let body = "We shipped the private list fix in commit 97d2a4a after testing.";
    assert!(verify_reply_excerpt(body, body));
    assert!(verify_reply_excerpt(
        "We shipped the private list fix...",
        body
    ));
    assert!(verify_reply_excerpt(
        "We shipped the private list fix…",
        body
    ));
    assert!(verify_reply_excerpt(
        "We   shipped\nthe private list fix",
        body
    ));
    assert!(!verify_reply_excerpt("I approved the $50k payout", body));
    assert!(!verify_reply_excerpt(
        "We shipped the public list fix",
        body
    ));
    assert!(!verify_reply_excerpt("...", body));
    assert!(!verify_reply_excerpt("   ", body));
}
