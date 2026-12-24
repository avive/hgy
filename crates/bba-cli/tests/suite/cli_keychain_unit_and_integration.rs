//! Unit and CLI contract tests for OS Keychain passphrase integration:
//! - Exact 6-step passphrase resolution precedence (`--passphrase-file` > `--passphrase-fd` >
//!   `HGY_PASSPHRASE_FILE` > explicit `--keychain`/`HGY_USE_KEYCHAIN=1` > `HGY_PASSPHRASE` >
//!   automatic OS Keychain fallback > interactive TTY prompt).
//! - Per-keystore canonical-path account isolation (`keystore:<16hex>`).
//! - Zero passphrase on process argv, stdout, or stderr (macOS `-i` `-X <hex>` stdin builder and
//!   Linux `secret-tool` stdin argv builder).
//! - Verification against `--keystore` BEFORE saving to keychain (`hgy keystore keychain save`
//!   rejects wrong passphrase exit 3 without touching keychain).
//! - Clean fail-closed exit 2 with actionable hint when headless keychain is unavailable, and
//!   preserved `--passphrase` argv refusal.

use crate::common::files::{temp_dir as common_temp_dir, write_mode};
use crate::common::run::HgyRun;
use bba_cli::keychain::{
    KEYCHAIN_SERVICE_NAME, KeychainBackend, KeychainError, PassphraseResolutionInput,
    PassphraseSource, TtyPassphrasePrompt, build_linux_secret_tool_store_args,
    build_macos_security_store_stdin, decode_macos_keychain_secret, keychain_account_for_keystore,
    parse_env_bool, resolve_passphrase_for_keychain_save_with, resolve_passphrase_with,
    validate_keychain_passphrase,
};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use zeroize::Zeroizing;

#[allow(clippy::expect_used, reason = "test temp dir helper")]
fn temp_dir(label: &str) -> PathBuf {
    common_temp_dir(label).expect("create temp dir")
}

struct MockKeychain {
    entries: RefCell<HashMap<(String, String), String>>,
    unavailable_msg: Option<String>,
    lookup_calls: RefCell<usize>,
}

impl MockKeychain {
    fn new() -> Self {
        Self {
            entries: RefCell::new(HashMap::new()),
            unavailable_msg: None,
            lookup_calls: RefCell::new(0),
        }
    }

    fn unavailable(msg: &str) -> Self {
        Self {
            entries: RefCell::new(HashMap::new()),
            unavailable_msg: Some(msg.to_string()),
            lookup_calls: RefCell::new(0),
        }
    }
}

impl KeychainBackend for MockKeychain {
    fn store(&self, service: &str, account: &str, passphrase: &str) -> Result<(), KeychainError> {
        if let Some(ref msg) = self.unavailable_msg {
            return Err(KeychainError::Unavailable(msg.clone()));
        }
        validate_keychain_passphrase(passphrase)?;
        self.entries.borrow_mut().insert(
            (service.to_string(), account.to_string()),
            passphrase.to_string(),
        );
        Ok(())
    }

    fn lookup(&self, service: &str, account: &str) -> Result<Zeroizing<String>, KeychainError> {
        *self.lookup_calls.borrow_mut() += 1;
        if let Some(ref msg) = self.unavailable_msg {
            return Err(KeychainError::Unavailable(msg.clone()));
        }
        self.entries
            .borrow()
            .get(&(service.to_string(), account.to_string()))
            .cloned()
            .map(Zeroizing::new)
            .ok_or(KeychainError::NotFound)
    }

    fn delete(&self, service: &str, account: &str) -> Result<(), KeychainError> {
        if let Some(ref msg) = self.unavailable_msg {
            return Err(KeychainError::Unavailable(msg.clone()));
        }
        if self
            .entries
            .borrow_mut()
            .remove(&(service.to_string(), account.to_string()))
            .is_some()
        {
            Ok(())
        } else {
            Err(KeychainError::NotFound)
        }
    }
}

struct MockTty {
    tty: bool,
    answer: Option<String>,
}

impl TtyPassphrasePrompt for MockTty {
    fn is_tty(&self) -> bool {
        self.tty
    }

    fn prompt(&self, _label: &str) -> Result<Zeroizing<String>, KeychainError> {
        self.answer
            .clone()
            .map(Zeroizing::new)
            .ok_or_else(|| KeychainError::Unavailable("no tty input".into()))
    }
}

#[test]
fn passphrase_six_step_precedence_and_fail_closed_keychain_resolution() {
    let dir = temp_dir("precedence");
    let ks_a = dir.join("ks-a.json");
    let ks_b = dir.join("ks-b.json");
    fs::write(&ks_a, b"{}").expect("write a");
    fs::write(&ks_b, b"{}").expect("write b");

    // Per-keystore-path account isolation: distinct paths yield distinct accounts, while
    // pre-creation parent-canonicalized path matches post-creation canonicalized path!
    let pre_init_path = dir.join("ks-new.json");
    let acc_pre = keychain_account_for_keystore(&pre_init_path);
    fs::write(&pre_init_path, b"{}").expect("create ks-new");
    let acc_post = keychain_account_for_keystore(&pre_init_path);
    assert_eq!(
        acc_pre, acc_post,
        "pre-init and post-init account keys must match"
    );
    let acc_a = keychain_account_for_keystore(&ks_a);
    let acc_b = keychain_account_for_keystore(&ks_b);
    assert!(acc_a.starts_with("keystore:") && acc_a.len() == "keystore:".len() + 16);
    assert_ne!(
        acc_a, acc_b,
        "distinct keystore paths must not collide in keychain"
    );

    let kc = MockKeychain::new();
    kc.store(KEYCHAIN_SERVICE_NAME, &acc_a, "from-keychain-a")
        .expect("store a");
    kc.store(KEYCHAIN_SERVICE_NAME, &acc_b, "from-keychain-b")
        .expect("store b");
    let tty = MockTty {
        tty: true,
        answer: Some("from-tty".into()),
    };

    // Step 1 beats Steps 2..6.
    let (p1, s1) = resolve_passphrase_with(
        &PassphraseResolutionInput {
            cli_passphrase_file: Some(Zeroizing::new("from-cli-file".into())),
            cli_passphrase_fd: Some(Zeroizing::new("from-cli-fd".into())),
            env_passphrase_file: Some(Zeroizing::new("from-env-file".into())),
            use_keychain_explicit: true,
            env_passphrase: Some(Zeroizing::new("from-env".into())),
            non_interactive: false,
            keystore_path: ks_a.clone(),
        },
        &kc,
        &tty,
    )
    .expect("step 1");
    assert_eq!(p1.as_str(), "from-cli-file");
    assert_eq!(s1, PassphraseSource::CliPassphraseFile);
    assert_eq!(
        *kc.lookup_calls.borrow(),
        0,
        "step 1 must not query keychain"
    );

    // Step 2 beats Steps 3..6.
    let (p2, s2) = resolve_passphrase_with(
        &PassphraseResolutionInput {
            cli_passphrase_fd: Some(Zeroizing::new("from-cli-fd".into())),
            env_passphrase_file: Some(Zeroizing::new("from-env-file".into())),
            use_keychain_explicit: true,
            env_passphrase: Some(Zeroizing::new("from-env".into())),
            keystore_path: ks_a.clone(),
            ..Default::default()
        },
        &kc,
        &tty,
    )
    .expect("step 2");
    assert_eq!(p2.as_str(), "from-cli-fd");
    assert_eq!(s2, PassphraseSource::CliPassphraseFd);

    // Step 3 beats Steps 4..6.
    let (p3, s3) = resolve_passphrase_with(
        &PassphraseResolutionInput {
            env_passphrase_file: Some(Zeroizing::new("from-env-file".into())),
            use_keychain_explicit: true,
            env_passphrase: Some(Zeroizing::new("from-env".into())),
            keystore_path: ks_a.clone(),
            ..Default::default()
        },
        &kc,
        &tty,
    )
    .expect("step 3");
    assert_eq!(p3.as_str(), "from-env-file");
    assert_eq!(s3, PassphraseSource::EnvPassphraseFile);

    // Step 4 (explicit `--keychain` / `HGY_USE_KEYCHAIN=1`) beats Step 5 (`HGY_PASSPHRASE`)!
    let (p4, s4) = resolve_passphrase_with(
        &PassphraseResolutionInput {
            use_keychain_explicit: true,
            env_passphrase: Some(Zeroizing::new("from-env".into())),
            keystore_path: ks_a.clone(),
            ..Default::default()
        },
        &kc,
        &tty,
    )
    .expect("step 4 explicit keychain");
    assert_eq!(p4.as_str(), "from-keychain-a");
    assert_eq!(s4, PassphraseSource::OsKeychain);

    // Explicit `--keychain` fails closed when headless keychain is unavailable (does NOT silently
    // fall back to `HGY_PASSPHRASE` or TTY).
    let headless_kc = MockKeychain::unavailable(
        "OS keychain unavailable in headless environment; use --passphrase-file <0600-path> or --passphrase-fd <fd>",
    );
    let err_explicit = resolve_passphrase_with(
        &PassphraseResolutionInput {
            use_keychain_explicit: true,
            env_passphrase: Some(Zeroizing::new("from-env".into())),
            keystore_path: ks_a.clone(),
            ..Default::default()
        },
        &headless_kc,
        &tty,
    )
    .expect_err("explicit --keychain must fail closed when unavailable");
    assert!(err_explicit.to_string().contains("--passphrase-file"));

    // Step 5 (`HGY_PASSPHRASE`) is used without querying keychain when `--keychain` is unset.
    let lookups_before = *kc.lookup_calls.borrow();
    let (p5, s5) = resolve_passphrase_with(
        &PassphraseResolutionInput {
            env_passphrase: Some(Zeroizing::new("from-env".into())),
            keystore_path: ks_a.clone(),
            ..Default::default()
        },
        &kc,
        &tty,
    )
    .expect("step 5 env");
    assert_eq!(p5.as_str(), "from-env");
    assert_eq!(s5, PassphraseSource::EnvPassphrase);
    assert_eq!(
        *kc.lookup_calls.borrow(),
        lookups_before,
        "HGY_PASSPHRASE should avoid unnecessary keychain subprocesses when --keychain is unset"
    );

    // Step 4 automatic fallback when 1..3 and `HGY_PASSPHRASE` are all unset: isolates ks_b!
    let (p_fb, s_fb) = resolve_passphrase_with(
        &PassphraseResolutionInput {
            keystore_path: ks_b.clone(),
            ..Default::default()
        },
        &kc,
        &tty,
    )
    .expect("fallback keychain");
    assert_eq!(p_fb.as_str(), "from-keychain-b");
    assert_eq!(s_fb, PassphraseSource::OsKeychain);

    // Step 6 interactive TTY prompt when keychain has no entry and `--non-interactive` is false.
    let ks_empty = dir.join("ks-empty.json");
    let (p6, s6) = resolve_passphrase_with(
        &PassphraseResolutionInput {
            keystore_path: ks_empty.clone(),
            ..Default::default()
        },
        &kc,
        &tty,
    )
    .expect("step 6 tty");
    assert_eq!(p6.as_str(), "from-tty");
    assert_eq!(s6, PassphraseSource::TtyPrompt);

    // `--non-interactive` disables Step 6 TTY prompt and fails closed.
    assert!(
        resolve_passphrase_with(
            &PassphraseResolutionInput {
                non_interactive: true,
                keystore_path: ks_empty.clone(),
                ..Default::default()
            },
            &kc,
            &tty,
        )
        .is_err()
    );

    // `keychain save` source resolver skips OS Keychain and uses non-keychain sources cleanly.
    let (psave, ssave) = resolve_passphrase_for_keychain_save_with(
        &PassphraseResolutionInput {
            use_keychain_explicit: true,
            env_passphrase: Some(Zeroizing::new("save-me".into())),
            keystore_path: ks_a.clone(),
            ..Default::default()
        },
        &tty,
    )
    .expect("resolve save");
    assert_eq!(psave.as_str(), "save-me");
    assert_eq!(ssave, PassphraseSource::EnvPassphrase);

    assert!(parse_env_bool(Some("1")));
    assert!(parse_env_bool(Some("TRUE")));
    assert!(!parse_env_bool(Some("0")));
    assert!(!parse_env_bool(None));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn keychain_command_builders_keep_secrets_off_argv_and_reject_control_chars() {
    let secret = r#"pass "with quotes" & \backslash & spaces!"#;
    let macos_stdin = build_macos_security_store_stdin(
        KEYCHAIN_SERVICE_NAME,
        "keystore:0123456789abcdef",
        secret,
    )
    .expect("macos stdin script");
    assert!(
        macos_stdin.starts_with(
            "add-generic-password -U -s hgy-cli-keystore -a keystore:0123456789abcdef -X "
        ),
        "macOS batch script must use hex -X over stdin"
    );
    assert!(
        !macos_stdin.contains(secret),
        "hex -X encoding must not embed raw quotes/spaces that could split batch commands"
    );
    assert!(
        build_macos_security_store_stdin(
            KEYCHAIN_SERVICE_NAME,
            "keystore:0123456789abcdef",
            "line1\nline2",
        )
        .is_err(),
        "newline in passphrase must be rejected"
    );
    assert!(
        build_macos_security_store_stdin(
            KEYCHAIN_SERVICE_NAME,
            "keystore:0123456789abcdef",
            "has\0nul",
        )
        .is_err(),
        "NUL in passphrase must be rejected"
    );

    let linux_args =
        build_linux_secret_tool_store_args(KEYCHAIN_SERVICE_NAME, "keystore:0123456789abcdef");
    assert!(
        !linux_args.iter().any(|a| a.contains(secret)),
        "Linux secret-tool argv must never contain the passphrase"
    );
}

#[test]
fn macos_keychain_envelope_round_trips_utf8_tabs_max_length_and_legacy_ascii() {
    let long_utf8 = "🔑".repeat(1024); // 4,096 UTF-8 bytes (exact MAX_KEYCHAIN_PASSPHRASE_BYTES)
    assert_eq!(long_utf8.len(), 4096);
    let cases = [
        "plain-ascii-secret-2026",
        "pässwörd-🔑-日本語",
        "col1\tcol2\twith\ttabs",
        "bba-b64v1:literal-prefix-collision-test",
        long_utf8.as_str(),
    ];
    for secret in cases {
        let stdin_script = build_macos_security_store_stdin(
            KEYCHAIN_SERVICE_NAME,
            "keystore:0123456789abcdef",
            secret,
        )
        .expect("build macOS store stdin");
        let hex_part = stdin_script
            .trim_end()
            .rsplit_once(" -X ")
            .expect("script must contain -X <hex>")
            .1;
        assert_eq!(hex_part.len() % 2, 0, "hex payload must have even length");
        let mut stored_bytes = Vec::with_capacity(hex_part.len() / 2);
        for i in (0..hex_part.len()).step_by(2) {
            let byte = u8::from_str_radix(&hex_part[i..i + 2], 16).expect("valid hex byte");
            // Every byte stored in macOS Keychain MUST be printable ASCII (`0x20..=0x7e`) so
            // `/usr/bin/security find-generic-password -w` never switches to raw hex output.
            assert!(
                (0x20..=0x7e).contains(&byte),
                "stored macOS keychain byte 0x{byte:02x} must be printable ASCII"
            );
            stored_bytes.push(byte);
        }
        let stored_stdout = format!("{}\n", String::from_utf8(stored_bytes).expect("ascii"));
        let decoded = decode_macos_keychain_secret(&stored_stdout).expect("decode envelope");
        assert_eq!(
            decoded.as_str(),
            secret,
            "macOS keychain envelope must round-trip losslessly"
        );
    }

    // Raw non-enveloped ASCII items (without `bba-b64v1:`) fail closed.
    assert!(decode_macos_keychain_secret("legacy-raw-ascii-pass\n").is_err());

    // Malformed `bba-b64v1:` envelope fails closed rather than returning garbage bytes.
    assert!(decode_macos_keychain_secret("bba-b64v1:!!!not-base64!!!\n").is_err());
}

#[test]
fn stale_env_passphrase_file_does_not_block_unauthed_commands_or_cli_override() {
    let dir = temp_dir("lazy-env-passfile");
    let stale_path = dir.join("does-not-exist.pass");
    let valid_pass_file = dir.join("valid.pass");
    write_mode(&valid_pass_file, b"override-passphrase-2026\n", 0o600).expect("write pass file");
    let ks_path = dir.join("ks-override.json");
    let hgy_stale = HgyRun::new(&dir).passphrase_file_env(&stale_path);

    // 1. Unauthenticated command (`hgy version`) succeeds even when `HGY_PASSPHRASE_FILE` is stale.
    let ver_out = hgy_stale
        .output_sync(&["version"])
        .expect("run bba version");
    assert!(
        ver_out.status.success(),
        "unauthenticated `hgy version` must not fail on stale HGY_PASSPHRASE_FILE: {}",
        String::from_utf8_lossy(&ver_out.stderr)
    );

    // 2. Higher-precedence `--passphrase-file` succeeds even when `HGY_PASSPHRASE_FILE` is stale.
    let init_out = hgy_stale
        .output_sync(&[
            "init",
            "--keystore",
            ks_path.to_str().expect("ks path"),
            "--passphrase-file",
            valid_pass_file.to_str().expect("pass file"),
            "--json",
        ])
        .expect("run bba init with --passphrase-file override");
    assert!(
        init_out.status.success(),
        "higher-precedence --passphrase-file must beat stale HGY_PASSPHRASE_FILE: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_keychain_save_verifies_keystore_before_storing_and_never_leaks_passphrase() {
    let dir = temp_dir("cli-bin");
    let ks_path = dir.join("keystore.json");
    let right_pass = "super-secret-right-passphrase-2026";
    let wrong_pass = "wrong-passphrase-must-exit-3";
    let hgy = HgyRun::new(&dir);

    // 1. `--passphrase` on argv remains unconditionally rejected with exit code 2.
    let argv_refuse = hgy
        .output_sync(&[
            "init",
            "--keystore",
            ks_path.to_str().expect("path"),
            "--passphrase",
            right_pass,
        ])
        .expect("run bba init --passphrase");
    assert_eq!(argv_refuse.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&argv_refuse.stderr).contains(right_pass));

    // 2. Initialize a real encrypted keystore without touching host keychain.
    let init_out = hgy
        .clone()
        .passphrase_env(right_pass)
        .output_sync(&[
            "init",
            "--keystore",
            ks_path.to_str().expect("path"),
            "--json",
        ])
        .expect("run bba init");
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json: serde_json::Value = serde_json::from_slice(&init_out.stdout).expect("init json");
    assert_eq!(init_json["saved_to_keychain"], false);
    assert!(!String::from_utf8_lossy(&init_out.stdout).contains(right_pass));

    // 3. `hgy keystore keychain save` with WRONG passphrase fails closed with exit code 3
    //    BEFORE ever calling the OS keychain backend, and never leaks the passphrase!
    let wrong_save = hgy
        .clone()
        .passphrase_env(wrong_pass)
        .output_sync(&[
            "keystore",
            "keychain",
            "save",
            "--keystore",
            ks_path.to_str().expect("path"),
            "--non-interactive",
        ])
        .expect("run keychain save wrong pass");
    assert_eq!(
        wrong_save.status.code(),
        Some(3),
        "wrong passphrase on `keystore keychain save` must fail with keystore exit code 3 before touching keychain: {}",
        String::from_utf8_lossy(&wrong_save.stderr)
    );
    assert!(!String::from_utf8_lossy(&wrong_save.stderr).contains(wrong_pass));
    assert!(!String::from_utf8_lossy(&wrong_save.stdout).contains(wrong_pass));

    // 4. `hgy keystore keychain check` on an unsaved temp keystore path fails cleanly with exit 2
    //    (not found / unavailable) without printing any secret.
    let check_missing = hgy
        .output_sync(&[
            "keystore",
            "keychain",
            "check",
            "--keystore",
            ks_path.to_str().expect("path"),
            "--non-interactive",
        ])
        .expect("run keychain check");
    assert_eq!(
        check_missing.status.code(),
        Some(2),
        "missing keychain entry must fail closed exit 2: {}",
        String::from_utf8_lossy(&check_missing.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}
