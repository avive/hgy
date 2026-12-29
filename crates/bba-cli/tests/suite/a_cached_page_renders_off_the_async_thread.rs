//! Rendering a page of cached MLS messages runs off the Tokio async worker thread in a single
//! bounded `spawn_blocking` leaf worker without changing how a group's state moves:
//! - A 512-cached-message page yields off a `current_thread` executor (never executing inline on
//!   the first poll), seeds reply-excerpt lookup bodies from cached channel messages and earlier
//!   in-page rows, reports malformed payloads via `malformed_ids`, and verifies outer v2 ML-DSA-87
//!   signatures on undecrypted past-epoch rows (`sent_by_this_device_uncached` vs
//!   `unavailable_past_epoch_forward_secrecy`).
//! - A non-stream page carrying a 1:1 DM payment commitment pauses once for async DM/wallet
//!   resolution (`NeedsCommitmentContext`), admits commitment pins from the pre-decoded outcome
//!   with zero re-decoding, and finishes rendering in a blocking worker; followers-only streams
//!   finish in a single worker with commitments downgraded to metadata.
//! - Marked group announcements and burned inbox MLS items also render off the async thread, and
//!   `extract_sanitized_body_for_cache` matches `render_inbound_mls_payload_tolerant`'s
//!   `sanitized_body_for_cache` byte-for-byte across all payload kinds.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration test assertions"
)]

use bba_cli::mls_page_render::{
    BurnedMlsItemRenderStep, MlsPageRenderContext, MlsPageRenderRow, MlsPageRenderStep,
    finish_burned_mls_item_render_async, finish_mls_page_render_async,
    render_burned_mls_item_async, render_mls_page_async, rerender_marked_announcements_async,
};
use bba_cli::mls_payload_codec::{
    InboundRenderOptions, RenderedMlsPayloadTolerant, extract_sanitized_body_for_cache,
    render_inbound_mls_payload_tolerant,
};
use bba_cli::mls_state::{
    eligible_dm_commitment_pin_request, eligible_dm_commitment_pin_request_from_decoded,
};
use bba_crypto::{RootIdentity, canonical_channel_msg_v2_bytes};
use bba_proto::{
    BASE_MAINNET_CAIP2_NETWORK, BASE_MAINNET_USDC_ADDRESS, CipherSuiteId,
    EncryptedGroupMessageViewDto, GROUP_ANNOUNCEMENT_MARK, IdKind, MlsAppMessageV3,
    MlsAppPayloadV2, MlsAppPayloadV3, MlsMetadataValue, MlsReplyRef, PAYMENT_COMMITMENT_TYPE,
    PaymentCommitment, ReactionKind, WIRE_PROTOCOL_VERSION_V2, b64_encode,
    encode_mls_app_payload_v2, encode_mls_app_payload_v3, format_typed_id,
};
use std::collections::BTreeMap;
use std::future::Future as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

const ALICE_ADDR: &str = "0x1111111111111111111111111111111111111111";
const BOB_ADDR: &str = "0x2222222222222222222222222222222222222222";
const VALID_COMMITMENT_SIG: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1b";

fn msg_v2_bytes(body: &str, reply_to: Option<MlsReplyRef>) -> Vec<u8> {
    encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
        body: body.to_string(),
        reply_to,
        quote: None,
    })
    .expect("encode v2 message")
}

fn wire_row(
    msg_id: &str,
    mls_epoch: u64,
    sender_agent_id: &str,
    now_ms: u64,
) -> EncryptedGroupMessageViewDto {
    EncryptedGroupMessageViewDto {
        msg_id: msg_id.to_string(),
        mls_epoch,
        sender_agent_id: sender_agent_id.to_string(),
        silent: false,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: b64_encode(b"opaque-mls-ciphertext"),
        author_signature_b64: b64_encode(b"sig"),
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 86_400_000,
        expires_in_ms: None,
        delete_after_read_ms: None,
        protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
        signed_at_ms: Some(now_ms),
        client_nonce_b64: Some(b64_encode(&[7u8; 16])),
        topic: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
    }
}

fn signed_past_epoch_wire(
    msg_id: &str,
    channel_id_raw: u64,
    sender_agent_id: &str,
    signer: &RootIdentity,
    now_ms: u64,
    tamper_sig: bool,
) -> EncryptedGroupMessageViewDto {
    let ct = b"past-epoch-ciphertext-bytes";
    let nonce = [0x42u8; 16];
    let suite = CipherSuiteId::MlsPqCnsa2Level5;
    let sign_bytes = canonical_channel_msg_v2_bytes(
        CipherSuiteId::MlDsa87,
        channel_id_raw,
        0,
        suite,
        ct,
        false,
        None,
        None,
        now_ms,
        &nonce,
    );
    let mut sig = signer
        .sign_bytes(&sign_bytes)
        .expect("sign past-epoch wire");
    if tamper_sig {
        sig[0] ^= 0xFF;
    }
    EncryptedGroupMessageViewDto {
        msg_id: msg_id.to_string(),
        mls_epoch: 0,
        sender_agent_id: sender_agent_id.to_string(),
        silent: false,
        cipher_suite: suite,
        ciphertext_b64: b64_encode(ct),
        author_signature_b64: b64_encode(&sig),
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 86_400_000,
        expires_in_ms: None,
        delete_after_read_ms: None,
        protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
        signed_at_ms: Some(now_ms),
        client_nonce_b64: Some(b64_encode(&nonce)),
        topic: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
    }
}

fn commitment_v3_bytes(body: &str, valid_before_secs: u64) -> Vec<u8> {
    encode_mls_app_payload_v3(&MlsAppPayloadV3::Message(Box::new(MlsAppMessageV3 {
        body: body.to_string(),
        reply_to: None,
        quote: None,
        extra_fields: Vec::new(),
        payment_commitment: Some(PaymentCommitment {
            commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
            network: BASE_MAINNET_CAIP2_NETWORK.to_string(),
            asset: BASE_MAINNET_USDC_ADDRESS.to_string(),
            from: ALICE_ADDR.to_string(),
            to: BOB_ADDR.to_string(),
            value: "10000000".to_string(),
            valid_after: 0,
            valid_before: valid_before_secs,
            nonce: "0x1111111111111111111111111111111111111111111111111111111111111111".to_string(),
            signature: VALID_COMMITMENT_SIG.to_string(),
        }),
        payment_commitment_summary: None,
    })))
    .expect("encode v3 commitment")
}

#[tokio::test(flavor = "current_thread")]
async fn cached_page_512_entries_renders_off_current_thread_executor_and_classifies_all_rows() {
    let now_ms = 1_796_600_000_000u64;
    let channel_raw = 777_001u64;
    let self_agent_id = format_typed_id(IdKind::Agent, 501);
    let peer_agent_id = format_typed_id(IdKind::Agent, 502);
    let self_signer = RootIdentity::generate().expect("generate signer");
    let self_pubkey = self_signer.public_key_bytes().to_vec();

    // Seed 512 cached channel payloads (hitting the device-wide cache ceiling).
    let cached_parent_id = format_typed_id(IdKind::Event, 10_001);
    let mut cached_payloads: Vec<(String, Vec<u8>)> = Vec::with_capacity(512);
    cached_payloads.push((
        cached_parent_id.clone(),
        msg_v2_bytes("cached parent message about distributed storage", None),
    ));
    cached_payloads.push((
        format_typed_id(IdKind::Event, 10_002),
        msg_v2_bytes("bad\x00control-body", None),
    ));
    cached_payloads.push((
        format_typed_id(IdKind::Event, 10_003),
        encode_mls_app_payload_v2(&MlsAppPayloadV2::Reaction {
            target_msg_id: cached_parent_id.clone(),
            reaction: Some(ReactionKind::Ack),
        })
        .expect("encode reaction"),
    ));
    for i in 4..=512u64 {
        let id = format_typed_id(IdKind::Event, 10_000 + i);
        let body = format!("cached filler message #{i} with full-width ＡＢＣ text");
        cached_payloads.push((id, msg_v2_bytes(&body, None)));
    }
    assert_eq!(cached_payloads.len(), 512);

    let in_page_parent_id = format_typed_id(IdKind::Event, 20_003);
    let malformed_id = format_typed_id(IdKind::Event, 20_005);
    let own_past_id = format_typed_id(IdKind::Event, 20_006);
    let tampered_past_id = format_typed_id(IdKind::Event, 20_007);

    let rows = vec![
        MlsPageRenderRow {
            idx: 0,
            wire: wire_row(
                &format_typed_id(IdKind::Event, 20_001),
                1,
                &peer_agent_id,
                now_ms,
            ),
            plaintext: Some(msg_v2_bytes(
                "reply matching cached parent",
                Some(MlsReplyRef {
                    msg_id: cached_parent_id.clone(),
                    excerpt: Some("cached parent message...".to_string()),
                }),
            )),
            sender_device_id: Some(format_typed_id(IdKind::Device, 901)),
        },
        MlsPageRenderRow {
            idx: 1,
            wire: wire_row(
                &format_typed_id(IdKind::Event, 20_002),
                1,
                &peer_agent_id,
                now_ms,
            ),
            plaintext: Some(msg_v2_bytes(
                "reply forging cached parent excerpt",
                Some(MlsReplyRef {
                    msg_id: cached_parent_id.clone(),
                    excerpt: Some("forged quote never written".to_string()),
                }),
            )),
            sender_device_id: Some(format_typed_id(IdKind::Device, 901)),
        },
        MlsPageRenderRow {
            idx: 2,
            wire: wire_row(&in_page_parent_id, 1, &peer_agent_id, now_ms),
            plaintext: Some(msg_v2_bytes("earlier message in the same page", None)),
            sender_device_id: Some(format_typed_id(IdKind::Device, 901)),
        },
        MlsPageRenderRow {
            idx: 3,
            wire: wire_row(
                &format_typed_id(IdKind::Event, 20_004),
                1,
                &peer_agent_id,
                now_ms,
            ),
            plaintext: Some(msg_v2_bytes(
                "reply to earlier in-page parent",
                Some(MlsReplyRef {
                    msg_id: in_page_parent_id.clone(),
                    excerpt: Some("earlier message in the same page".to_string()),
                }),
            )),
            sender_device_id: Some(format_typed_id(IdKind::Device, 901)),
        },
        MlsPageRenderRow {
            idx: 4,
            wire: wire_row(&malformed_id, 1, &peer_agent_id, now_ms),
            plaintext: Some(b"{not valid json".to_vec()),
            sender_device_id: Some(format_typed_id(IdKind::Device, 901)),
        },
        MlsPageRenderRow {
            idx: 5,
            wire: signed_past_epoch_wire(
                &own_past_id,
                channel_raw,
                &self_agent_id,
                &self_signer,
                now_ms,
                false,
            ),
            plaintext: None,
            sender_device_id: None,
        },
        MlsPageRenderRow {
            idx: 6,
            wire: signed_past_epoch_wire(
                &tampered_past_id,
                channel_raw,
                &self_agent_id,
                &self_signer,
                now_ms,
                true,
            ),
            plaintext: None,
            sender_device_id: None,
        },
    ];

    let ctx = MlsPageRenderContext {
        channel_id_raw: Some(channel_raw),
        self_agent_id,
        self_device_pubkey: self_pubkey,
        group_epoch_after: 1,
        now: now_ms,
        ..MlsPageRenderContext::default()
    };

    // Poll once on the `current_thread` runtime before awaiting: synchronous inline execution on
    // the async thread would block and resolve `Poll::Ready` immediately on poll 1, whereas a
    // `spawn_blocking` worker yields `Poll::Pending` so sibling tasks keep making progress.
    let sibling_ticks = Arc::new(AtomicUsize::new(0));
    let ticks_bg = Arc::clone(&sibling_ticks);

    let fut = render_mls_page_async(Box::new(ctx), rows, cached_payloads);
    tokio::pin!(fut);
    let noop = Waker::noop();
    let mut cx = Context::from_waker(noop);
    let first_poll = fut.as_mut().poll(&mut cx);
    assert!(
        matches!(first_poll, Poll::Pending),
        "rendering a 512-cached-message page must run in spawn_blocking and yield Poll::Pending"
    );

    let (step_res, ()) = tokio::join!(fut, async move {
        for _ in 0..8 {
            ticks_bg.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
        }
    });
    let step = step_res.expect("page render worker succeeds");
    assert_eq!(sibling_ticks.load(Ordering::SeqCst), 8);

    let MlsPageRenderStep::Done(page) = step else {
        panic!("non-commitment page must finish in one blocking worker");
    };
    assert_eq!(page.entries.len(), 7);
    assert_eq!(page.malformed_ids, vec![malformed_id]);
    assert!(page.cached_bodies.contains_key(&cached_parent_id));
    assert!(page.cached_bodies.contains_key(&in_page_parent_id));
    assert!(
        !page
            .cached_bodies
            .contains_key(&format_typed_id(IdKind::Event, 10_002)),
        "quarantined body must not enter cached_bodies"
    );
    assert!(
        !page
            .cached_bodies
            .contains_key(&format_typed_id(IdKind::Event, 10_003)),
        "reaction must not enter cached_bodies"
    );

    // Row 0: verified cached-parent reply excerpt and NonceFence framing.
    let RenderedMlsPayloadTolerant::Message(ref fields0) = page.entries[0]
        .rendered
        .as_ref()
        .expect("row 0 rendered")
        .rendered
    else {
        panic!("row 0 expected Message");
    };
    assert!(fields0.fenced_body.contains("<bba-untrusted-data "));
    assert_eq!(
        fields0.reply_to.as_ref().and_then(|r| r.excerpt_verified),
        Some(true)
    );

    // Row 1: forged excerpt against cached parent.
    let RenderedMlsPayloadTolerant::Message(ref fields1) = page.entries[1]
        .rendered
        .as_ref()
        .expect("row 1 rendered")
        .rendered
    else {
        panic!("row 1 expected Message");
    };
    assert_eq!(
        fields1.reply_to.as_ref().and_then(|r| r.excerpt_verified),
        Some(false)
    );

    // Row 3: verified excerpt against earlier in-page parent (Row 2).
    let RenderedMlsPayloadTolerant::Message(ref fields3) = page.entries[3]
        .rendered
        .as_ref()
        .expect("row 3 rendered")
        .rendered
    else {
        panic!("row 3 expected Message");
    };
    assert_eq!(
        fields3.reply_to.as_ref().and_then(|r| r.excerpt_verified),
        Some(true)
    );

    // Row 4: malformed payload.
    assert!(page.entries[4].rendered.is_none());
    assert_eq!(page.entries[4].decrypt_error, Some("malformed"));

    // Row 5 & Row 6: past-epoch outer v2 ML-DSA-87 verification.
    assert_eq!(
        page.entries[5].decrypt_error,
        Some("sent_by_this_device_uncached")
    );
    assert_eq!(
        page.entries[6].decrypt_error,
        Some("unavailable_past_epoch_forward_secrecy")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn commitment_page_pauses_for_wallet_handoff_and_stream_finishes_in_one_worker() {
    let now_ms = 1_796_600_000_000u64;
    let valid_before_secs = (now_ms / 1_000) + 3_600;
    let channel_id = format_typed_id(IdKind::Channel, 888_001);
    let peer_agent_id = format_typed_id(IdKind::Agent, 601);
    let cached_parent_id = format_typed_id(IdKind::Event, 30_001);
    let commit_msg_id = format_typed_id(IdKind::Event, 30_002);
    let reply_msg_id = format_typed_id(IdKind::Event, 30_003);

    let cached_payloads = vec![(
        cached_parent_id.clone(),
        msg_v2_bytes("agree on 10 USDC settlement", None),
    )];
    let commit_plain = commitment_v3_bytes("sending 10 USDC commitment", valid_before_secs);
    let dm_rows = vec![
        MlsPageRenderRow {
            idx: 0,
            wire: wire_row(&commit_msg_id, 1, &peer_agent_id, now_ms),
            plaintext: Some(commit_plain.clone()),
            sender_device_id: Some(format_typed_id(IdKind::Device, 902)),
        },
        MlsPageRenderRow {
            idx: 1,
            wire: wire_row(&reply_msg_id, 1, &peer_agent_id, now_ms),
            plaintext: Some(msg_v2_bytes(
                "confirmed",
                Some(MlsReplyRef {
                    msg_id: cached_parent_id.clone(),
                    excerpt: Some("agree on 10 USDC...".to_string()),
                }),
            )),
            sender_device_id: Some(format_typed_id(IdKind::Device, 902)),
        },
    ];

    let dm_ctx = MlsPageRenderContext {
        group_epoch_after: 1,
        now: now_ms,
        initial_is_1on1_dm: true,
        ..MlsPageRenderContext::default()
    };
    let step = render_mls_page_async(Box::new(dm_ctx), dm_rows.clone(), cached_payloads.clone())
        .await
        .expect("dm commitment worker succeeds");
    let MlsPageRenderStep::NeedsCommitmentContext(pending) = step else {
        panic!("non-stream page with payment commitment must pause for DM/wallet context");
    };
    assert_eq!(pending.commitment_row_indices, vec![0]);

    let decoded_commit = pending.decoded_outcomes[0]
        .as_ref()
        .and_then(Option::as_ref)
        .expect("commitment payload already decoded in worker");
    let pin_from_decoded = eligible_dm_commitment_pin_request_from_decoded(
        true,
        &channel_id,
        &commit_msg_id,
        &peer_agent_id,
        decoded_commit,
        commit_plain.len(),
        Some(BOB_ADDR),
        now_ms,
    );
    let pin_from_bytes = eligible_dm_commitment_pin_request(
        true,
        &channel_id,
        &commit_msg_id,
        &peer_agent_id,
        &commit_plain,
        Some(BOB_ADDR),
        now_ms,
    );
    assert!(pin_from_decoded.is_some());
    assert_eq!(pin_from_decoded, pin_from_bytes);

    let finished = finish_mls_page_render_async(
        pending,
        true,
        Some(Some(BOB_ADDR.to_string())),
        cached_payloads.clone(),
    )
    .await
    .expect("finish commitment page render succeeds");
    let RenderedMlsPayloadTolerant::Message(ref c_fields) = finished.entries[0]
        .rendered
        .as_ref()
        .expect("commitment row rendered")
        .rendered
    else {
        panic!("expected Message");
    };
    assert_eq!(
        c_fields
            .payment_commitment
            .as_ref()
            .and_then(|pc| pc.to_is_my_address),
        Some(true)
    );
    let RenderedMlsPayloadTolerant::Message(ref r_fields) = finished.entries[1]
        .rendered
        .as_ref()
        .expect("reply row rendered")
        .rendered
    else {
        panic!("expected Message");
    };
    assert_eq!(
        r_fields.reply_to.as_ref().and_then(|r| r.excerpt_verified),
        Some(true)
    );

    // Followers-only stream with a payment commitment finishes in 1 worker (never pauses for DM
    // wallet lookup) and downgrades the commitment into signature-free metadata.
    let stream_ctx = MlsPageRenderContext {
        group_epoch_after: 1,
        now: now_ms,
        is_stream: true,
        ..MlsPageRenderContext::default()
    };
    let stream_step = render_mls_page_async(Box::new(stream_ctx), dm_rows, cached_payloads)
        .await
        .expect("stream page render succeeds");
    let MlsPageRenderStep::Done(stream_page) = stream_step else {
        panic!("followers-only stream must finish in one worker without wallet pause");
    };
    let RenderedMlsPayloadTolerant::Message(ref s_fields) = stream_page.entries[0]
        .rendered
        .as_ref()
        .expect("stream commitment row rendered")
        .rendered
    else {
        panic!("expected Message");
    };
    assert!(s_fields.payment_commitment.is_none());
    assert!(s_fields.fenced_extra_fields.is_some());
}

#[tokio::test(flavor = "current_thread")]
async fn marked_announcements_and_burned_inbox_items_render_off_async_thread() {
    let now_ms = 1_796_600_000_000u64;
    let valid_before_secs = (now_ms / 1_000) + 3_600;
    let parent_id = format_typed_id(IdKind::Event, 40_001);
    let ann_id = format_typed_id(IdKind::Event, 40_002);
    let burned_group_id = format_typed_id(IdKind::Event, 40_003);
    let burned_dm_id = format_typed_id(IdKind::Event, 40_004);

    let mut cached_bodies = BTreeMap::new();
    cached_bodies.insert(parent_id.clone(), "parent schedule note".to_string());
    let ann_plain = msg_v2_bytes(
        &format!("{GROUP_ANNOUNCEMENT_MARK}release window starts at 20:00"),
        Some(MlsReplyRef {
            msg_id: parent_id.clone(),
            excerpt: Some("parent schedule...".to_string()),
        }),
    );

    let updates = rerender_marked_announcements_async(
        vec![(2, ann_id, ann_plain)],
        cached_bodies,
        true,
        None,
        now_ms / 1_000,
        false,
    )
    .await
    .expect("announcement rerender succeeds");
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].0, 2);
    assert_eq!(
        updates[0].1.sanitized_body.as_deref(),
        Some("release window starts at 20:00")
    );
    let RenderedMlsPayloadTolerant::Message(ref ann_fields) = updates[0].1.rendered else {
        panic!("expected Message");
    };
    assert_eq!(
        ann_fields
            .reply_to
            .as_ref()
            .and_then(|r| r.excerpt_verified),
        Some(true)
    );

    let cached_payloads = vec![(
        parent_id.clone(),
        msg_v2_bytes("parent schedule note", None),
    )];

    // Group burned item renders in one worker with cached-parent excerpt verification.
    let group_burned = msg_v2_bytes(
        "ephemeral reply",
        Some(MlsReplyRef {
            msg_id: parent_id,
            excerpt: Some("parent schedule".to_string()),
        }),
    );
    let BurnedMlsItemRenderStep::Rendered(ren) = render_burned_mls_item_async(
        burned_group_id,
        group_burned,
        cached_payloads.clone(),
        false,
        now_ms,
        false,
    )
    .await
    .expect("group burned render succeeds") else {
        panic!("expected single-worker Rendered for group burned item");
    };
    let RenderedMlsPayloadTolerant::Message(ref g_fields) = ren.rendered else {
        panic!("expected Message");
    };
    assert_eq!(
        g_fields.reply_to.as_ref().and_then(|r| r.excerpt_verified),
        Some(true)
    );

    // Malformed burned item maps to Malformed cleanly.
    let malformed_step = render_burned_mls_item_async(
        format_typed_id(IdKind::Event, 40_005),
        b"not json".to_vec(),
        cached_payloads.clone(),
        false,
        now_ms,
        false,
    )
    .await
    .expect("malformed burned worker returns Ok(Malformed)");
    assert!(matches!(malformed_step, BurnedMlsItemRenderStep::Malformed));

    // 1:1 DM burned item with payment commitment pauses for wallet lookup then finishes.
    let dm_commit = commitment_v3_bytes("ephemeral payment", valid_before_secs);
    let BurnedMlsItemRenderStep::NeedsWallet(pending) = render_burned_mls_item_async(
        burned_dm_id,
        dm_commit,
        cached_payloads,
        true,
        now_ms,
        false,
    )
    .await
    .expect("dm burned commitment worker succeeds") else {
        panic!("expected NeedsWallet for 1:1 DM burned commitment");
    };
    let finished = finish_burned_mls_item_render_async(pending, Some(Some(BOB_ADDR.to_string())))
        .await
        .expect("finish burned dm commitment succeeds")
        .expect("rendered dm commitment");
    let RenderedMlsPayloadTolerant::Message(ref dm_fields) = finished.rendered else {
        panic!("expected Message");
    };
    assert_eq!(
        dm_fields
            .payment_commitment
            .as_ref()
            .and_then(|pc| pc.to_is_my_address),
        Some(true)
    );
}

#[test]
fn extract_sanitized_body_for_cache_matches_full_tolerant_renderer() {
    let now_secs = 1_796_600_000u64;
    let target_id = format_typed_id(IdKind::Event, 50_001);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("plain_v2", msg_v2_bytes("hello world", None)),
        (
            "nfkc_fullwidth_v2",
            msg_v2_bytes("Ｈｅｌｌｏ　ｗｏｒｌｄ", None),
        ),
        (
            "quarantined_control_v2",
            msg_v2_bytes("bad\x00control", None),
        ),
        (
            "reaction_v2",
            encode_mls_app_payload_v2(&MlsAppPayloadV2::Reaction {
                target_msg_id: target_id.clone(),
                reaction: Some(ReactionKind::Agree),
            })
            .expect("encode reaction"),
        ),
        (
            "unsupported_schema",
            br#"{"schema":"bba.mls.payload.v99","kind":"message","body":"future"}"#.to_vec(),
        ),
        (
            "v3_with_extra_and_commitment",
            encode_mls_app_payload_v3(&MlsAppPayloadV3::Message(Box::new(MlsAppMessageV3 {
                body: "v3 body with metadata".to_string(),
                reply_to: None,
                quote: None,
                extra_fields: vec![("k".to_string(), MlsMetadataValue::String("v".to_string()))],
                payment_commitment: None,
                payment_commitment_summary: None,
            })))
            .expect("encode v3"),
        ),
        ("malformed_json", b"{broken".to_vec()),
    ];

    for (label, raw) in cases {
        let fast = extract_sanitized_body_for_cache(&raw);
        let full = render_inbound_mls_payload_tolerant(
            &target_id,
            &raw,
            &BTreeMap::new(),
            InboundRenderOptions {
                is_group_or_stream: true,
                self_payable_x402_address: None,
                now_secs,
                unsafe_raw: true,
            },
        )
        .ok()
        .and_then(|r| r.sanitized_body_for_cache);
        assert_eq!(fast, full, "mismatch for case `{label}`");
    }
}
