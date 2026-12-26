//! The kept set never drops a message whose `[post_decrypt]` hook failed before its own deadline
//! (design doc 07 §4, doc 05 §4.3): a timer row turning `hook_deferred` takes the message's own
//! expiry instead of its 24-hour retry window, a refetch of its ciphertext never shortens that, and
//! trimming the core state for size never takes a row holding plaintext.

use crate::common::files::now_unix_ms;
use bba_cli::keystore::LocalKeystoreState;
use bba_cli::mls_state::{LocalMlsStateV2, acquire_mls_state_lock, load_or_init_mls_state};
use bba_proto::{
    CipherSuiteId, EncryptedGroupMessageViewDto, IdKind, WIRE_PROTOCOL_VERSION_V2, b64_encode,
    format_typed_id,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const DAY_MS: u64 = 86_400_000;

/// A fresh local MLS state for one device, in its own temp directory.
fn fresh_state(
    label: &str,
) -> Result<(std::path::PathBuf, LocalMlsStateV2), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!(
        "hgy-kept-retention-{label}-{}-{}",
        std::process::id(),
        now_unix_ms()
    ));
    std::fs::create_dir_all(&dir)?;
    let mut ks = LocalKeystoreState::generate("kept-retention")?;
    let agent = format_typed_id(IdKind::Agent, 7101);
    let device = format_typed_id(IdKind::Device, 7102);
    ks.agent_id = Some(agent.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device.clone());
    let signer = ks.device_signer()?;
    let path = dir.join("mls-state.enc");
    let lock = acquire_mls_state_lock(&path)?;
    let loaded = load_or_init_mls_state(
        &path,
        b"kept-retention-pass",
        &agent,
        &device,
        "http://127.0.0.1:9",
        &signer,
        now_unix_ms(),
        &lock,
    )?;
    Ok((dir, loaded.state))
}

fn wire(
    raw: u64,
    now: u64,
    expires_in_ms: Option<u64>,
    ciphertext: bool,
) -> EncryptedGroupMessageViewDto {
    EncryptedGroupMessageViewDto {
        protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
        msg_id: format_typed_id(IdKind::Event, raw),
        sender_agent_id: format_typed_id(IdKind::Agent, 7201),
        mls_epoch: 1,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: if ciphertext {
            b64_encode(&[0x5A; 64])
        } else {
            String::new()
        },
        author_signature_b64: String::new(),
        silent: false,
        created_at_ms: now,
        expires_at_ms: now + expires_in_ms.unwrap_or(30 * DAY_MS),
        expires_in_ms,
        delete_after_read_ms: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
    }
}

fn retain_until(state: &LocalMlsStateV2, grp: &str, raw: u64) -> Option<u64> {
    let id = format_typed_id(IdKind::Event, raw);
    state
        .pending_undecrypted_messages
        .get(grp)?
        .iter()
        .find(|m| m.msg_id == id)
        .map(|m| m.retain_until_ms)
}

/// Codex's #7: a seven-day timer message staged with a 24-hour window, whose hook then fails,
/// is kept for its seven days; a refetch of its ciphertext doesn't shorten that.
#[test]
fn a_hook_deferred_row_keeps_the_messages_own_deadline() -> TestResult {
    let (dir, mut state) = fresh_state("deadline")?;
    let grp = format_typed_id(IdKind::Channel, 7301);
    let now = now_unix_ms();
    let week = 7 * DAY_MS;
    let msg = wire(501, now, Some(week), false);

    state.store_decrypted_kept_message(&grp, &msg, b"plain".to_vec(), None, false, now, None);
    let staged = retain_until(&state, &grp, 501).ok_or("staged row")?;
    assert!(
        staged <= now + DAY_MS,
        "a staged timer row waits at most 24 h: {staged}"
    );

    state.store_decrypted_kept_message(&grp, &msg, b"plain".to_vec(), None, true, now, None);
    assert_eq!(
        retain_until(&state, &grp, 501),
        Some(now + week),
        "a failed hook keeps the message until its own expiry"
    );

    state.record_pending_undecrypted_message_with_headroom(
        &grp,
        &wire(501, now, Some(week), true),
        now,
        0,
        0,
    );
    assert_eq!(
        retain_until(&state, &grp, 501),
        Some(now + week),
        "a refetch of its ciphertext never shortens it"
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

/// Codex's #9: trimming the core state for size takes refetchable rows, never one holding
/// plaintext (it can't be decrypted again).
#[test]
fn core_trimming_never_takes_a_row_holding_plaintext() -> TestResult {
    let (dir, mut state) = fresh_state("trim")?;
    let grp = format_typed_id(IdKind::Channel, 7302);
    let now = now_unix_ms();
    state.store_decrypted_kept_message(
        &grp,
        &wire(601, now, None, false),
        b"plain".to_vec(),
        None,
        true,
        now,
        None,
    );
    let _ = state.evict_disposables_for_state_budget(usize::MAX);
    assert!(
        retain_until(&state, &grp, 601).is_some(),
        "the hook_deferred row holding plaintext survives trimming"
    );
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
