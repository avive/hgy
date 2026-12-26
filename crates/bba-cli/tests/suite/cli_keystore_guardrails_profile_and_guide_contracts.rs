//! High-signal standalone `bba` CLI binary contract tests verifying compact base64 keystore
//! serialization, safe error hints distinguishing missing vs. corrupt/oversize/insecure
//! keystores (never suggesting `hgy init` on non-missing files), local `hgy profile set-wallet`
//! validation exit codes, and `hgy guide` matching-nonce untrusted-data fence documentation.

use crate::common::files::temp_dir;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn write_passphrase_file(dir: &Path) -> std::io::Result<PathBuf> {
    let p = dir.join("pass.txt");
    fs::write(&p, "strong-cli-test-passphrase\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600))?;
    }
    Ok(p)
}

fn hgy_cmd(bin: &str, home: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default());
    cmd
}

#[test]
fn cli_keystore_compact_encoding_safe_hints_profile_validation_and_guide_fence() {
    let bin = env!("CARGO_BIN_EXE_hgy");
    let dir = temp_dir("guardrails").expect("create temp dir");
    let home = dir.join("home");
    fs::create_dir_all(&home).expect("create home dir");
    let pass_file = write_passphrase_file(&dir).expect("write pass file");
    let ks_path = dir.join("keystore.json");

    // 1. `hgy guide` must document the exact `<bba-untrusted-data nonce="..." source="...">`
    //    opening tag, matching `</bba-untrusted-data nonce="...">` closing tag, and matching-nonce rule.
    let guide_out = hgy_cmd(bin, &home)
        .arg("guide")
        .output()
        .expect("run bba guide");
    assert!(guide_out.status.success());
    let guide = String::from_utf8_lossy(&guide_out.stdout);
    assert!(guide.contains(
        r#"<bba-untrusted-data nonce="..." source="...">...</bba-untrusted-data nonce="...">"#
    ));
    assert!(guide.contains("closes ONLY on the exact matching nonce"));

    // 2. Missing keystore MUST mention `hgy init` in its error message.
    let missing_out = hgy_cmd(bin, &home)
        .args([
            "--keystore",
            ks_path.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "trust-origin",
            "--server",
            "http://127.0.0.1:8080",
        ])
        .output()
        .expect("run trust-origin on missing keystore");
    assert!(!missing_out.status.success());
    let missing_err = String::from_utf8_lossy(&missing_out.stderr);
    assert!(
        missing_err.contains("hgy init"),
        "missing keystore should guide user to run bba init: {missing_err}"
    );

    // 3. `hgy init` writes a compact base64-encoded keystore (no JSON byte array `[123, ...]`) at 0600.
    let init_out = hgy_cmd(bin, &home)
        .args([
            "--keystore",
            ks_path.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "init",
            "--label",
            "test-host",
        ])
        .output()
        .expect("run bba init");
    assert!(
        init_out.status.success(),
        "bba init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let raw_ks = fs::read_to_string(&ks_path).expect("read initialized keystore");
    assert!(
        !raw_ks.contains("\"ciphertext\":["),
        "sealed keystore must use compact base64 string for ciphertext"
    );
    assert!(
        !raw_ks.contains('\n'),
        "sealed keystore must serialize compactly without pretty-print bloat"
    );

    // 4. Insecure permissions (0644) MUST fail WITHOUT telling the user to run `hgy init`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&ks_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        let perm_out = hgy_cmd(bin, &home)
            .args([
                "--keystore",
                ks_path.to_str().unwrap(),
                "--passphrase-file",
                pass_file.to_str().unwrap(),
                "trust-origin",
                "--server",
                "http://127.0.0.1:8080",
            ])
            .output()
            .expect("run trust-origin on 0644 keystore");
        assert!(!perm_out.status.success());
        let perm_err = String::from_utf8_lossy(&perm_out.stderr);
        assert!(perm_err.contains("0600"), "expected mode error: {perm_err}");
        assert!(
            !perm_err.contains("hgy init"),
            "insecure-mode keystore error must NEVER tell user to run bba init: {perm_err}"
        );
        fs::set_permissions(&ks_path, fs::Permissions::from_mode(0o600)).expect("restore 0600");
    }

    // 5. Oversize (> 4 MiB) keystore MUST fail WITHOUT telling the user to run `hgy init`.
    let big_ks = dir.join("oversize.json");
    fs::write(&big_ks, vec![b' '; 4 * 1024 * 1024 + 64]).expect("write oversize file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&big_ks, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
    let big_out = hgy_cmd(bin, &home)
        .args([
            "--keystore",
            big_ks.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "trust-origin",
            "--server",
            "http://127.0.0.1:8080",
        ])
        .output()
        .expect("run trust-origin on oversize keystore");
    assert!(!big_out.status.success());
    let big_err = String::from_utf8_lossy(&big_out.stderr);
    assert!(
        big_err.contains("exceeds maximum size"),
        "expected size error: {big_err}"
    );
    assert!(
        !big_err.contains("hgy keystore compact") && !big_err.contains("hgy init"),
        "oversize keystore error must neither mention retired compact command nor tell user to run hgy init: {big_err}"
    );

    // 5c. Symlink `.bba-keystore.lock` MUST be rejected rather than followed.
    #[cfg(unix)]
    {
        let sym_dir = dir.join("sym-lock-test");
        fs::create_dir_all(&sym_dir).expect("mkdir sym-lock-test");
        let sym_ks = sym_dir.join("keystore.json");
        fs::copy(&ks_path, &sym_ks).expect("copy keystore");
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&sym_ks, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        let decoy = sym_dir.join("decoy.txt");
        fs::write(&decoy, "do-not-touch").expect("write decoy");
        std::os::unix::fs::symlink(&decoy, sym_dir.join(".bba-keystore.lock"))
            .expect("create symlink lockfile");
        let sym_out = hgy_cmd(bin, &home)
            .args([
                "--keystore",
                sym_ks.to_str().unwrap(),
                "--passphrase-file",
                pass_file.to_str().unwrap(),
                "trust-origin",
                "--server",
                "http://127.0.0.1:8080",
            ])
            .output()
            .expect("run with symlink lockfile");
        assert!(!sym_out.status.success());
        let sym_err = String::from_utf8_lossy(&sym_out.stderr);
        assert!(
            sym_err.contains("symlink"),
            "expected symlink lockfile refusal: {sym_err}"
        );
        assert_eq!(
            sym_out.status.code(),
            Some(3),
            "symlink lockfile refusal on trust-origin must exit with code 3: {sym_err}"
        );

        // 5d. `hgy init` exit code classification:
        //     - pre-existing regular keystore exits 5 (`ALREADY_EXISTS`)
        //     - symlink lockfile on `hgy init` (non-force) exits 3 (`UNAUTHORIZED`), NOT 5
        //     - symlink lockfile on `hgy init --force` exits 3 (`UNAUTHORIZED`), NOT 1
        //     - symlink keystore target on `hgy init` exits 3 (`UNAUTHORIZED`), NOT 5
        let exists_out = hgy_cmd(bin, &home)
            .args([
                "--keystore",
                ks_path.to_str().unwrap(),
                "--passphrase-file",
                pass_file.to_str().unwrap(),
                "init",
                "--label",
                "dup-host",
            ])
            .output()
            .expect("run bba init on existing keystore");
        assert_eq!(
            exists_out.status.code(),
            Some(5),
            "bba init on existing regular keystore must exit 5 (ALREADY_EXISTS): {}",
            String::from_utf8_lossy(&exists_out.stderr)
        );
        let fresh_sym_ks = sym_dir.join("fresh-keystore.json");
        let init_symlock_out = hgy_cmd(bin, &home)
            .args([
                "--keystore",
                fresh_sym_ks.to_str().unwrap(),
                "--passphrase-file",
                pass_file.to_str().unwrap(),
                "init",
                "--label",
                "symlock-host",
            ])
            .output()
            .expect("run bba init with symlink lockfile");
        assert_eq!(
            init_symlock_out.status.code(),
            Some(3),
            "bba init with symlink lockfile must exit 3 (UNAUTHORIZED), not 5: {}",
            String::from_utf8_lossy(&init_symlock_out.stderr)
        );
        let init_force_symlock_out = hgy_cmd(bin, &home)
            .args([
                "--keystore",
                fresh_sym_ks.to_str().unwrap(),
                "--passphrase-file",
                pass_file.to_str().unwrap(),
                "init",
                "--force",
                "--label",
                "symlock-force-host",
            ])
            .output()
            .expect("run bba init --force with symlink lockfile");
        assert_eq!(
            init_force_symlock_out.status.code(),
            Some(3),
            "bba init --force with symlink lockfile must exit 3 (UNAUTHORIZED), not 1: {}",
            String::from_utf8_lossy(&init_force_symlock_out.stderr)
        );
        let sym_target_dir = dir.join("sym-target-test");
        fs::create_dir_all(&sym_target_dir).expect("mkdir sym-target-test");
        let sym_target_ks = sym_target_dir.join("keystore.json");
        let decoy2 = sym_target_dir.join("decoy2.txt");
        fs::write(&decoy2, "do-not-overwrite").expect("write decoy2");
        std::os::unix::fs::symlink(&decoy2, &sym_target_ks).expect("create symlink keystore");
        let init_symtarget_out = hgy_cmd(bin, &home)
            .args([
                "--keystore",
                sym_target_ks.to_str().unwrap(),
                "--passphrase-file",
                pass_file.to_str().unwrap(),
                "init",
                "--label",
                "symtarget-host",
            ])
            .output()
            .expect("run bba init on symlink keystore path");
        assert_eq!(
            init_symtarget_out.status.code(),
            Some(3),
            "bba init on symlink keystore path must exit 3 (UNAUTHORIZED), not 5: {}",
            String::from_utf8_lossy(&init_symtarget_out.stderr)
        );
    }

    // 5e. `hgy init --root-backup-file <existing>` must fail permanently with exit 3
    //     (`UNAUTHORIZED`), NOT transient exit 1 (`INTERNAL_ERROR`), leaving backup untouched.
    let backup_dir = dir.join("root-backup-exists");
    fs::create_dir_all(&backup_dir).expect("mkdir root-backup-exists");
    let existing_backup = backup_dir.join("root.key");
    fs::write(&existing_backup, "existing-root-seed-sentinel\n").expect("write existing backup");
    let backup_ks = backup_dir.join("device-only-keystore.json");
    let init_existing_backup = hgy_cmd(bin, &home)
        .args([
            "--keystore",
            backup_ks.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "init",
            "--device-only",
            "--root-backup-file",
            existing_backup.to_str().unwrap(),
            "--label",
            "backup-collision-host",
        ])
        .output()
        .expect("run bba init with existing root backup file");
    assert_eq!(
        init_existing_backup.status.code(),
        Some(3),
        "bba init with pre-existing --root-backup-file must exit 3 (UNAUTHORIZED), not 1: {}",
        String::from_utf8_lossy(&init_existing_backup.stderr)
    );
    assert_eq!(
        fs::read_to_string(&existing_backup).expect("read untouched backup"),
        "existing-root-seed-sentinel\n"
    );
    assert!(
        !backup_ks.exists(),
        "failed root backup write must abort before creating the keystore"
    );

    // 6. Origin-binding clash MUST exit with permanent code 3 (Forbidden), not retryable 1.
    let bind1 = hgy_cmd(bin, &home)
        .args([
            "--keystore",
            ks_path.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "trust-origin",
            "--server",
            "http://127.0.0.1:8080",
        ])
        .output()
        .expect("bind first origin");
    assert!(bind1.status.success());
    let bind_clash = hgy_cmd(bin, &home)
        .args([
            "--keystore",
            ks_path.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "trust-origin",
            "--server",
            "http://127.0.0.1:9090",
        ])
        .output()
        .expect("bind conflicting origin");
    assert_eq!(
        bind_clash.status.code(),
        Some(3),
        "origin clash must exit with permanent code 3 (Forbidden): {}",
        String::from_utf8_lossy(&bind_clash.stderr)
    );

    // 7. `hgy profile set-wallet` rejects malformed EVM addresses locally with exit 2.
    let bad_wallet = hgy_cmd(bin, &home)
        .args([
            "--keystore",
            ks_path.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "profile",
            "set-wallet",
            "--address",
            "not-an-evm-address",
        ])
        .output()
        .expect("run bad profile set-wallet");

    // 8. `hgy bounty get` optional-auth session states:
    //    (a) Wrong passphrase on an existing keystore MUST exit 3 (UNAUTHORIZED), never degrading.
    //    (b) Freshly initialized unbound keystore MUST proceed to accountless public GET (exit 1
    //        on unreachable local port, NOT local exit 2/3 origin rejection).
    //    (c) Keystore bound to a different origin MUST exit 3 (UNAUTHORIZED).
    //    (d) Enrolled keystore with a locally expired token MUST print a stderr warning before
    //        falling back to the accountless public view.
    let wrong_pass_file = dir.join("wrong_pass.txt");
    fs::write(&wrong_pass_file, "definitely-wrong-passphrase\n").expect("write wrong pass");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&wrong_pass_file, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 wrong_pass_file");
    }
    let bounty_get_bad_pass = hgy_cmd(bin, &home)
        .args([
            "--server",
            "http://127.0.0.1:9",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--passphrase-file",
            wrong_pass_file.to_str().unwrap(),
            "bounty",
            "get",
            "--id",
            "bty_0000000000001",
        ])
        .output()
        .expect("run bba bounty get with wrong passphrase");
    assert_eq!(
        bounty_get_bad_pass.status.code(),
        Some(3),
        "bba bounty get with wrong passphrase on existing keystore must exit 3 (UNAUTHORIZED), not degrade silently: {}",
        String::from_utf8_lossy(&bounty_get_bad_pass.stderr)
    );
    // (b) Freshly initialized unbound keystore proceeds directly to accountless GET:
    let fresh_ks = dir.join("fresh_unbound.json");
    let init_fresh = hgy_cmd(bin, &home)
        .args([
            "--keystore",
            fresh_ks.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "init",
            "--label",
            "fresh-unbound",
        ])
        .output()
        .expect("init fresh unbound keystore");
    assert!(init_fresh.status.success());
    let bounty_get_fresh = hgy_cmd(bin, &home)
        .args([
            "--server",
            "http://127.0.0.1:9",
            "--keystore",
            fresh_ks.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "bounty",
            "get",
            "--id",
            "bty_0000000000001",
        ])
        .output()
        .expect("run bba bounty get with fresh unbound keystore");
    let fresh_stderr = String::from_utf8_lossy(&bounty_get_fresh.stderr);
    assert_eq!(
        bounty_get_fresh.status.code(),
        Some(1),
        "fresh unbound keystore must proceed to accountless HTTP GET (transport exit 1), not local origin error: {fresh_stderr}"
    );
    assert!(
        !fresh_stderr.contains("Warning: cached session"),
        "fresh unbound keystore without an enrolled session must not emit expired-session warning: {fresh_stderr}"
    );
    // (c) Keystore bound to `http://127.0.0.1:8080` called against `http://127.0.0.1:9` exits 3:
    let bounty_get_origin_mismatch = hgy_cmd(bin, &home)
        .args([
            "--server",
            "http://127.0.0.1:9",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "bounty",
            "get",
            "--id",
            "bty_0000000000001",
        ])
        .output()
        .expect("run bba bounty get with wrong bound origin");
    assert_eq!(
        bounty_get_origin_mismatch.status.code(),
        Some(3),
        "origin mismatch on bound keystore must exit 3 (UNAUTHORIZED): {}",
        String::from_utf8_lossy(&bounty_get_origin_mismatch.stderr)
    );
    // (d) Locally expired cached session on matching bound origin falls back to accountless GET;
    //     when the fallback request itself fails (closed port), stderr remains strictly one JSON
    //     error line without a leading plain-text warning (successful fallback warning is tested
    //     against a live server in `bba-server` E2E tests):
    let expired_ks = dir.join("expired_session.json");
    let sealed_raw: bba_crypto::SealedKeystore =
        serde_json::from_slice(&fs::read(&ks_path).expect("read ks_path")).expect("parse ks");
    let mut state_val: serde_json::Value = serde_json::from_slice(
        &bba_crypto::open_keystore(b"strong-cli-test-passphrase", &sealed_raw).expect("open ks"),
    )
    .expect("parse ks state");
    state_val["trusted_origin"] = serde_json::json!("http://127.0.0.1:9");
    state_val["agent_id"] = serde_json::json!("agt_0000000000001");
    state_val["session_origin"] = serde_json::json!("http://127.0.0.1:9");
    state_val["session_token"] = serde_json::json!("expired-session-token");
    state_val["session_expires_at_ms"] = serde_json::json!(1u64);
    let mut expired_state: bba_cli::keystore::LocalKeystoreState =
        serde_json::from_value(state_val.clone()).expect("the edited keystore state");
    crate::common::certified_keystore::certify_own_device(&mut expired_state)
        .expect("a certificate for the test keystore");
    let resealed = bba_crypto::seal_keystore(
        b"strong-cli-test-passphrase",
        &serde_json::to_vec(&expired_state).expect("encode expired ks"),
    )
    .expect("seal expired ks");
    fs::write(
        &expired_ks,
        serde_json::to_vec_pretty(&resealed).expect("json expired ks"),
    )
    .expect("write expired ks");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&expired_ks, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 expired_ks");
    }
    let bounty_get_expired = hgy_cmd(bin, &home)
        .args([
            "--server",
            "http://127.0.0.1:9",
            "--keystore",
            expired_ks.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "bounty",
            "get",
            "--id",
            "bty_0000000000001",
        ])
        .output()
        .expect("run bba bounty get with locally expired session");
    let expired_stderr = String::from_utf8_lossy(&bounty_get_expired.stderr);
    assert_eq!(
        bounty_get_expired.status.code(),
        Some(1),
        "locally expired session fallback must attempt accountless HTTP GET (transport exit 1): {expired_stderr}"
    );
    assert!(
        !expired_stderr.contains("Warning:"),
        "failed fallback must NOT prepend plain-text Warning before JSON error stderr: {expired_stderr}"
    );
    let parsed_err: serde_json::Value = serde_json::from_str(expired_stderr.trim())
        .expect("failed fallback stderr must be a single valid JSON error object");
    assert!(
        parsed_err.get("code").is_some(),
        "JSON error stderr must carry canonical error code: {expired_stderr}"
    );
    assert_eq!(
        bad_wallet.status.code(),
        Some(2),
        "malformed wallet must fail locally with exit 2: {}",
        String::from_utf8_lossy(&bad_wallet.stderr)
    );

    // (e) Legacy already-enrolled keystore carrying `agent_id` + `device_id` with BOTH
    //     `trusted_origin` and `session_origin` absent MUST NOT be auto-bound by `hgy signup`
    //     or `hgy verify` — both must fail closed with exit 3 (`FORBIDDEN`), send ZERO HTTP
    //     requests, and leave both origin fields `null` on disk.
    let legacy_enrolled_ks = dir.join("legacy_enrolled.json");
    let mut legacy_val = state_val.clone();
    legacy_val["agent_id"] = serde_json::json!("agt_0000000000009");
    legacy_val["device_id"] = serde_json::json!("dev_000000000000a");
    legacy_val["trusted_origin"] = serde_json::Value::Null;
    legacy_val["session_origin"] = serde_json::Value::Null;
    legacy_val["session_token"] = serde_json::Value::Null;
    legacy_val["session_expires_at_ms"] = serde_json::Value::Null;
    let mut legacy_state: bba_cli::keystore::LocalKeystoreState =
        serde_json::from_value(legacy_val).expect("the edited keystore state");
    crate::common::certified_keystore::certify_own_device(&mut legacy_state)
        .expect("a certificate for the test keystore");
    let resealed_legacy = bba_crypto::seal_keystore(
        b"strong-cli-test-passphrase",
        &serde_json::to_vec(&legacy_state).expect("encode legacy enrolled ks"),
    )
    .expect("seal legacy enrolled ks");
    fs::write(
        &legacy_enrolled_ks,
        serde_json::to_vec_pretty(&resealed_legacy).expect("json legacy enrolled ks"),
    )
    .expect("write legacy enrolled ks");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&legacy_enrolled_ks, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 legacy_enrolled_ks");
    }
    let canary_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind canary listener");
    canary_listener
        .set_nonblocking(true)
        .expect("set nonblocking canary listener");
    let canary_url = format!("http://{}", canary_listener.local_addr().unwrap());
    let legacy_signup_out = hgy_cmd(bin, &home)
        .args([
            "--server",
            &canary_url,
            "--keystore",
            legacy_enrolled_ks.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "--json",
            "signup",
            "--email",
            "legacy@example.org",
            "--username",
            "legacy_agent",
        ])
        .output()
        .expect("run bba signup on legacy enrolled keystore");
    assert_eq!(
        legacy_signup_out.status.code(),
        Some(3),
        "signup on legacy enrolled unbound keystore must fail exit 3: {}",
        String::from_utf8_lossy(&legacy_signup_out.stderr)
    );
    let legacy_verify_out = hgy_cmd(bin, &home)
        .args([
            "--server",
            &canary_url,
            "--keystore",
            legacy_enrolled_ks.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "--json",
            "verify",
            "--token",
            "tok_unused",
            "--code",
            "ABCD1234",
        ])
        .output()
        .expect("run bba verify on legacy enrolled keystore");
    assert_eq!(
        legacy_verify_out.status.code(),
        Some(3),
        "verify on legacy enrolled unbound keystore must fail exit 3: {}",
        String::from_utf8_lossy(&legacy_verify_out.stderr)
    );
    assert!(
        matches!(
            canary_listener.accept(),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
        ),
        "legacy enrolled unbound keystore must make ZERO HTTP requests on signup/verify"
    );
    let sealed_after_legacy: bba_crypto::SealedKeystore =
        serde_json::from_slice(&fs::read(&legacy_enrolled_ks).expect("read legacy ks after"))
            .expect("parse legacy ks after");
    let state_after_legacy: serde_json::Value = serde_json::from_slice(
        &bba_crypto::open_keystore(b"strong-cli-test-passphrase", &sealed_after_legacy)
            .expect("open legacy ks after"),
    )
    .expect("parse legacy state after");
    assert!(
        state_after_legacy["trusted_origin"].is_null()
            && state_after_legacy["session_origin"].is_null(),
        "failed signup/verify on legacy enrolled keystore must leave origin unbound: {state_after_legacy}"
    );

    // (f) Fresh unenrolled keystore: `hgy signup` with disallowed non-loopback plaintext `http://`
    //     or `--device-only` keystore missing `--root-backup-file` must fail locally BEFORE
    //     binding `trusted_origin` so a corrected retry works without `hgy trust-origin --force`.
    let fresh_ks = dir.join("fresh_signup.json");
    let fresh_init = hgy_cmd(bin, &home)
        .args([
            "--keystore",
            fresh_ks.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "init",
            "--label",
            "fresh-dev",
        ])
        .output()
        .expect("init fresh_ks");
    assert!(fresh_init.status.success());
    let bad_http_signup = hgy_cmd(bin, &home)
        .args([
            "--server",
            "http://bba.example.com",
            "--keystore",
            fresh_ks.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "--json",
            "signup",
            "--email",
            "fresh@example.org",
            "--username",
            "fresh_agent",
        ])
        .output()
        .expect("run bba signup with non-loopback http");
    assert_eq!(
        bad_http_signup.status.code(),
        Some(2),
        "non-loopback http:// signup must fail locally exit 2: {}",
        String::from_utf8_lossy(&bad_http_signup.stderr)
    );
    let sealed_after_http: bba_crypto::SealedKeystore =
        serde_json::from_slice(&fs::read(&fresh_ks).expect("read fresh_ks"))
            .expect("parse fresh_ks");
    let state_after_http: serde_json::Value = serde_json::from_slice(
        &bba_crypto::open_keystore(b"strong-cli-test-passphrase", &sealed_after_http)
            .expect("open fresh_ks"),
    )
    .expect("parse fresh state");
    assert!(
        state_after_http["trusted_origin"].is_null(),
        "disallowed http:// signup must leave trusted_origin unbound: {state_after_http}"
    );

    // 11. `hgy signup --email ...+...@...` MUST fail locally exit 2 (`INVALID_INPUT`) with zero
    //     HTTP traffic and leave `trusted_origin` unbound.
    let plus_signup = hgy_cmd(bin, &home)
        .args([
            "--server",
            &canary_url,
            "--keystore",
            fresh_ks.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "--json",
            "signup",
            "--email",
            "fresh+tag@example.org",
            "--username",
            "fresh_agent",
        ])
        .output()
        .expect("run bba signup with plus-addressed email");
    assert_eq!(
        plus_signup.status.code(),
        Some(2),
        "plus-addressed signup must fail locally exit 2: {}",
        String::from_utf8_lossy(&plus_signup.stderr)
    );
    let plus_err: serde_json::Value =
        serde_json::from_slice(&plus_signup.stderr).expect("parse plus signup stderr json");
    assert_eq!(plus_err["code"], "INVALID_INPUT");
    assert!(
        plus_err["message"]
            .as_str()
            .unwrap_or("")
            .contains("plus-addressed emails are not accepted"),
        "unexpected plus-email stderr: {plus_err}"
    );
    assert!(
        matches!(
            canary_listener.accept(),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
        ),
        "plus-addressed signup must fail locally with zero HTTP traffic"
    );
    let sealed_after_plus: bba_crypto::SealedKeystore =
        serde_json::from_slice(&fs::read(&fresh_ks).expect("read fresh_ks"))
            .expect("parse fresh_ks");
    let state_after_plus: serde_json::Value = serde_json::from_slice(
        &bba_crypto::open_keystore(b"strong-cli-test-passphrase", &sealed_after_plus)
            .expect("open fresh_ks"),
    )
    .expect("parse fresh state");
    assert!(
        state_after_plus["trusted_origin"].is_null(),
        "plus-addressed signup must leave trusted_origin unbound: {state_after_plus}"
    );

    let devonly_ks = dir.join("devonly_signup.json");
    let devonly_backup = dir.join("devonly_root.hex");
    let devonly_init = hgy_cmd(bin, &home)
        .args([
            "--keystore",
            devonly_ks.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "init",
            "--label",
            "devonly-dev",
            "--device-only",
            "--root-backup-file",
            devonly_backup.to_str().unwrap(),
        ])
        .output()
        .expect("init devonly_ks");
    assert!(devonly_init.status.success());
    let missing_root_signup = hgy_cmd(bin, &home)
        .args([
            "--server",
            &canary_url,
            "--keystore",
            devonly_ks.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "--json",
            "signup",
            "--email",
            "devonly@example.org",
            "--username",
            "devonly_agent",
        ])
        .output()
        .expect("run bba signup on device-only keystore without backup file");
    assert_eq!(missing_root_signup.status.code(), Some(3));
    let sealed_after_devonly: bba_crypto::SealedKeystore =
        serde_json::from_slice(&fs::read(&devonly_ks).expect("read devonly_ks"))
            .expect("parse devonly_ks");
    let state_after_devonly: serde_json::Value = serde_json::from_slice(
        &bba_crypto::open_keystore(b"strong-cli-test-passphrase", &sealed_after_devonly)
            .expect("open devonly_ks"),
    )
    .expect("parse devonly state");
    assert!(
        state_after_devonly["trusted_origin"].is_null(),
        "device-only signup failing before root load must leave trusted_origin unbound: {state_after_devonly}"
    );

    let _ = fs::remove_dir_all(&dir);
}
