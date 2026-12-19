//! `hgy watch --replay-dlq` decrypts a dead-letter row's sealed MLS message again only when the
//! row is one watch wrote for an MLS message: its route came from the item's own envelope kind
//! (`on_dm_message` / `on_group_message`) and its sealed item carries the row's own event ID. An
//! HPKE row's fenced body is a peer's text: one crafted to look like a sealed MLS item carrying
//! someone else's ciphertext is replayed as it is.

#![allow(clippy::expect_used, clippy::panic, reason = "test assertions")]

use bba_cli::{
    is_mls_already_decrypted_error, mls_replay_pointer_text, mls_watch_pointer_text,
    sealed_mls_item_for_replay,
};
use bba_crypto::CryptoError;
use bba_proto::{CipherSuiteId, SealedInboxItemDto};
use serde_json::json;

fn fenced(body: &str) -> String {
    format!(
        "<bba-untrusted-data nonce=\"0123456789abcdef0123456789abcdef\" source=\"dm:evt_0000000000001\">\n{body}\n</bba-untrusted-data nonce=\"0123456789abcdef0123456789abcdef\">"
    )
}

fn sealed_mls(event_id: &str) -> String {
    json!({
        "event_id": event_id,
        "lane": "dm",
        "silent": false,
        "created_at_ms": 1,
        "expires_at_ms": 2,
        "cipher_suite": "MlsPqCnsa2Level5",
        "encapsulated_key_b64": "",
        "ciphertext_b64": "AAEC",
        "envelope_kind": "mls_group",
        "context_id": "grp_0000000000711",
    })
    .to_string()
}

#[test]
fn replay_decrypts_only_rows_watch_wrote_for_mls_messages() {
    let own = fenced(&sealed_mls("evt_0000000000001"));
    // A genuine MLS row: its route and the sealed item's event ID match.
    for route in ["on_dm_message", "on_group_message"] {
        let item = sealed_mls_item_for_replay(route, "evt_0000000000001", &own)
            .unwrap_or_else(|| panic!("{route}: a genuine MLS row is decrypted again"));
        assert_eq!(item.event_id, "evt_0000000000001");
    }
    // A peer's DM request or market message whose text is a crafted sealed MLS item.
    for route in ["on_dm_request", "on_market_message", "default", ""] {
        assert!(
            sealed_mls_item_for_replay(route, "evt_0000000000001", &own).is_none(),
            "{route}: an HPKE row is replayed as it is"
        );
    }
    // Someone else's ciphertext under this row's event ID.
    let other = fenced(&sealed_mls("evt_0000000000002"));
    assert!(sealed_mls_item_for_replay("on_dm_message", "evt_0000000000001", &other).is_none());
    // Not a sealed MLS item at all.
    let text = fenced("Meet at the north gate.");
    assert!(sealed_mls_item_for_replay("on_dm_message", "evt_0000000000001", &text).is_none());
}

#[test]
fn mls_watch_and_replay_pointer_text_respect_group_route_on_dm_lane() {
    let grp_id = "grp_0000000000711";
    let evt_id = "evt_0000000000001";
    let dm_lane_item = SealedInboxItemDto {
        event_id: evt_id.to_string(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: 1,
        expires_at_ms: 2,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: "AAEC".to_string(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(grp_id.to_string()),
        msg_id: Some("evt_0000000000009".to_string()),
        burned_on_read: None,
        disappearing: None,
        device_seals: Vec::new(),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
    };

    let grp_watch = mls_watch_pointer_text(&dm_lane_item, "on_group_message");
    assert!(
        grp_watch.contains(&format!("Read it with: hgy group read {grp_id}"))
            && !grp_watch.contains("hgy dm read"),
        "targeted group item on dm lane must point to hgy group read: {grp_watch}"
    );
    let dm_watch = mls_watch_pointer_text(&dm_lane_item, "on_dm_message");
    assert!(
        dm_watch.contains(&format!("Read it with: hgy dm read {grp_id}"))
            && !dm_watch.contains("hgy group read"),
        "1:1 DM item on dm lane must keep hgy dm read: {dm_watch}"
    );

    let grp_replay = mls_replay_pointer_text("on_group_message", "dm", grp_id, evt_id);
    assert!(
        grp_replay.contains(&format!("Read it with: hgy group read {grp_id}"))
            && !grp_replay.contains("hgy dm read"),
        "replayed on_group_message on dm lane must point to hgy group read: {grp_replay}"
    );
    let dm_replay = mls_replay_pointer_text("on_dm_message", "dm", grp_id, evt_id);
    assert!(
        dm_replay.contains(&format!("Read it with: hgy dm read {grp_id}"))
            && !dm_replay.contains("hgy group read"),
        "replayed on_dm_message on dm lane must keep hgy dm read: {dm_replay}"
    );

    let hostile_replay =
        mls_replay_pointer_text("on_group_message", "dm", "grp_invalid;rm -rf /", evt_id);
    assert!(
        hostile_replay.contains("Read it with: hgy inbox --json"),
        "invalid channel id must fall back to hgy inbox --json: {hostile_replay}"
    );
}

#[test]
fn is_mls_already_decrypted_error_matches_past_generations_only() {
    assert!(is_mls_already_decrypted_error(&CryptoError::Mls(
        "process application message failed: ValidationError(SecretReuseError)".to_string(),
    )));
    assert!(is_mls_already_decrypted_error(&CryptoError::Mls(
        "process application message failed: ValidationError(TooDistantInThePast)".to_string(),
    )));
    assert!(is_mls_already_decrypted_error(&CryptoError::Mls(
        "process application message failed: ValidationError(CannotDecryptOwnMessage)".to_string(),
    )));
    assert!(!is_mls_already_decrypted_error(
        &CryptoError::MlsGenerationTooDistantInFuture
    ));
    assert!(!is_mls_already_decrypted_error(&CryptoError::Mls(
        "process application message failed: ValidationError(WrongEpoch)".to_string(),
    )));
    assert!(!is_mls_already_decrypted_error(&CryptoError::Mls(
        "process application message failed: ValidationError(UnableToDecrypt(AeadError))"
            .to_string(),
    )));
}
