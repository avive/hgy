//! Foundation unit and integration tests for wake-only `hgy watch` primitives:
//! - Safe secret file validation/open (`0640` strictly under Layer 1 system floor, `0600` for
//!   user-owned files, `nlink == 1`, non-symlink leaf/ancestors, ASCII printable bounds, zeroizing);
//! - Strict literal loopback URL validation (`127.0.0.1` / `[::1]` only; `localhost` refused);
//! - Metadata-only SSE query builder keeping explicit 5-lane subscriptions with `hints`;
//! - Isolated `<cursor_path>.wake` persistence and ownership-verified `--wipe-local` cleanup;
//! - Immutable retry bytes, `wke_<32hex>` IDs, `X-Hub-Signature-256`, no-proxy/no-redirect HTTP;
//! - Fail-closed verification that Commit 1 still rejects new wake TOML keys in `hooks.toml`.

use crate::common::files::temp_dir;
use bba_cli::hooks_config::parse_hooks_toml;
#[cfg(feature = "test-doubles")]
use bba_cli::hooks_config::{FloorPaths, load_hooks_config_with_paths};
use bba_cli::mls_state::LocalFileWipeOutcome;
use bba_cli::{
    DEFAULT_WAKE_DEBOUNCE_MS, MAX_HOOK_INPUT_BYTES, MAX_WAKE_SECRET_FILE_BYTES,
    MAX_WAKE_SECRET_VALUE_BYTES, WakeCategory, WakeCursorState, WakeHttpDispatcher,
    WakeSecretFileTier, WatchPayloadFormat, build_sse_stream_path_with_hints,
    build_sse_stream_path_with_hints_and_mode, build_wake_payload_value, compute_hub_signature_256,
    derive_wake_cursor_path, derive_wake_routine_path, generate_wake_id, is_valid_wake_sse_cursor,
    load_wake_cursor, open_and_read_wake_secret_file, save_wake_cursor, validate_wake_loopback_url,
    validate_wake_secret_file_path_syntax, wipe_wake_cursor_if_owned,
};
use bba_proto::{IdKind, format_typed_id};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::net::TcpListener as StdTcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

#[cfg(unix)]
fn write_mode_file(path: &std::path::Path, content: &[u8], mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true).mode(mode);
    let mut f = opts.open(path)?;
    f.write_all(content)?;
    f.sync_all()?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[test]
fn wake_toml_keys_validation_combinations_and_floor_overrides()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Valid Hermes wake configuration with default debounce = 5000ms.
    let hermes = parse_hooks_toml(
        r#"
[watch]
wake_only = true

[watch.routes.default]
http_url = "http://127.0.0.1:8644/webhooks/hg"
hmac_secret_file = "/etc/hgy/hermes-webhook.secret"
payload_format = "hg_wake_v1"
"#,
    )
    .expect("valid hermes wake config");
    assert!(hermes.watch.wake_only);
    assert!(hermes.uses_wake_only_routes());
    assert_eq!(hermes.watch.debounce_ms, DEFAULT_WAKE_DEBOUNCE_MS);
    let hermes_route = hermes.watch.validate_wake_mode_config()?;
    assert_eq!(hermes_route.payload_format, WatchPayloadFormat::HgWakeV1);
    assert_eq!(
        hermes_route.hmac_secret_file.as_deref(),
        Some(std::path::Path::new("/etc/hgy/hermes-webhook.secret"))
    );

    // 2. Explicit debounce_ms = 0 overrides the 5000ms wake default; OpenClaw bearer token format loads.
    let oc = parse_hooks_toml(
        r#"
[watch]
wake_only = true
debounce_ms = 0

[watch.routes.default]
http_url = "http://[::1]:18789/hooks/agent"
bearer_token_file = "/etc/hgy/openclaw-hooks.token"
payload_format = "openclaw_hook_v1"
"#,
    )
    .expect("valid openclaw wake config");
    assert_eq!(oc.watch.debounce_ms, 0);
    assert_eq!(
        oc.watch.routes["default"].payload_format,
        WatchPayloadFormat::OpenclawHookV1
    );

    // 3. Invalid wake TOML keys/combinations fail closed at parse time.
    for (name, snippet) in [
        (
            "wake-route-keys-without-wake-only",
            r#"
[watch.routes.default]
http_url = "http://127.0.0.1:18789/hooks/agent"
bearer_token_file = "/etc/hgy/openclaw-hooks.token"
payload_format = "openclaw_hook_v1"
"#,
        ),
        (
            "both-bearer-and-hmac",
            r#"
[watch]
wake_only = true
[watch.routes.default]
http_url = "http://127.0.0.1:8644/webhooks/hg"
bearer_token_file = "/etc/hgy/a.token"
hmac_secret_file = "/etc/hgy/b.secret"
"#,
        ),
        (
            "wake-with-localhost",
            r#"
[watch]
wake_only = true
[watch.routes.default]
http_url = "http://localhost:8644/webhooks/hg"
hmac_secret_file = "/etc/hgy/hermes-webhook.secret"
"#,
        ),
        (
            "wake-with-named-route",
            r#"
[watch]
wake_only = true
[watch.routes.default]
http_url = "http://127.0.0.1:8644/webhooks/hg"
[watch.routes.on_dm_message]
command = ["/usr/bin/true"]
"#,
        ),
        (
            "wake-without-default-route",
            r#"
[watch]
wake_only = true
"#,
        ),
        (
            "wake-with-unix-socket",
            r#"
[watch]
wake_only = true
[watch.routes.default]
unix_socket = "/tmp/hg.sock"
"#,
        ),
        (
            "command-with-secret-or-format",
            r#"
[watch]
wake_only = true
[watch.routes.default]
command = ["/usr/bin/true"]
payload_format = "hg_wake_v1"
"#,
        ),
        (
            "named-route-with-secret",
            r#"
[watch]
wake_only = true
[watch.routes.on_dm_message]
http_url = "http://127.0.0.1:8644/webhooks/hg"
hmac_secret_file = "/etc/hgy/hermes-webhook.secret"
"#,
        ),
        (
            "unknown-payload-format",
            r#"
[watch]
wake_only = true
[watch.routes.default]
http_url = "http://127.0.0.1:8644/webhooks/hg"
payload_format = "markdown_prompt"
"#,
        ),
    ] {
        assert!(
            parse_hooks_toml(snippet).is_err(),
            "case `{name}` must fail closed"
        );
    }

    // 4. Layered floor + override rules: SystemFloor sets tier to SystemFloor; lower overrides
    //    cannot toggle `wake_only`, alter secret files / `payload_format` / `target`, and may
    //    only tighten `timeout_ms` or raise `debounce_ms`.
    #[cfg(feature = "test-doubles")]
    {
        let dir = temp_dir("floor-merge")?;
        let sys_floor = dir.join("sys-hooks.toml");
        let abs_dlq = dir.join("dlq.jsonl");
        let abs_cursor = dir.join("cursor.json");
        let abs_secret = dir.join("hermes.secret");
        write_mode_file(&abs_secret, b"floor-secret-token\n", 0o640)?;
        write_mode_file(
            &sys_floor,
            format!(
                "[watch]\nwake_only = true\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"http://127.0.0.1:8644/webhooks/hg\"\nhmac_secret_file = \"{}\"\npayload_format = \"hg_wake_v1\"\ntimeout_ms = 10000\n",
                abs_dlq.display(),
                abs_cursor.display(),
                abs_secret.display(),
            )
            .as_bytes(),
            0o600,
        )?;

        let ok_override = dir.join("ok-override.toml");
        write_mode_file(
            &ok_override,
            b"[watch]\ndebounce_ms = 12000\n\n[watch.routes.default]\nhttp_url = \"http://127.0.0.1:8644/webhooks/hg\"\ntimeout_ms = 4000\n",
            0o600,
        )?;
        let merged = load_hooks_config_with_paths(
            Some(&ok_override),
            &FloorPaths {
                system_floor: Some(sys_floor.clone()),
                require_system_root_owned: false,
                passwd_home: Some(Ok(dir.clone())),
                env_home: Some(None),
            },
        )?
        .expect("valid tightening override merges cleanly");
        assert!(merged.watch.wake_only);
        assert_eq!(merged.watch.debounce_ms, 12_000);
        assert_eq!(merged.watch.routes["default"].timeout_ms, 4_000);
        assert_eq!(
            merged.watch.routes["default"].secret_file_tier(),
            WakeSecretFileTier::SystemFloor {
                require_root_owned: false
            }
        );

        let bad_toggle = dir.join("bad-toggle.toml");
        write_mode_file(&bad_toggle, b"[watch]\nwake_only = false\n", 0o600)?;
        assert!(
            load_hooks_config_with_paths(
                Some(&bad_toggle),
                &FloorPaths {
                    system_floor: Some(sys_floor.clone()),
                    require_system_root_owned: false,
                    passwd_home: Some(Ok(dir.clone())),
                    env_home: Some(None),
                },
            )
            .is_err(),
            "override toggling wake_only must fail closed"
        );

        let bad_secret = dir.join("bad-secret.toml");
        write_mode_file(
            &bad_secret,
            format!(
                "[watch]\nwake_only = true\n\n[watch.routes.default]\nhttp_url = \"http://127.0.0.1:8644/webhooks/hg\"\nbearer_token_file = \"{}\"\n",
                abs_secret.display(),
            )
            .as_bytes(),
            0o600,
        )?;
        assert!(
            load_hooks_config_with_paths(
                Some(&bad_secret),
                &FloorPaths {
                    system_floor: Some(sys_floor.clone()),
                    require_system_root_owned: false,
                    passwd_home: Some(Ok(dir.clone())),
                    env_home: Some(None),
                },
            )
            .is_err(),
            "override replacing secret file must fail closed"
        );

        let bad_format = dir.join("bad-format.toml");
        write_mode_file(
            &bad_format,
            b"[watch]\nwake_only = true\n\n[watch.routes.default]\nhttp_url = \"http://127.0.0.1:8644/webhooks/hg\"\npayload_format = \"text_message\"\n",
            0o600,
        )?;
        assert!(
            load_hooks_config_with_paths(
                Some(&bad_format),
                &FloorPaths {
                    system_floor: Some(sys_floor),
                    require_system_root_owned: false,
                    passwd_home: Some(Ok(dir.clone())),
                    env_home: Some(None),
                },
            )
            .is_err(),
            "override changing payload_format must fail closed"
        );

        let _ = fs::remove_dir_all(&dir);
    }
    Ok(())
}

#[test]
fn wake_secret_file_tier_permissions_symlinks_hardlinks_and_bounds()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("secret")?;

    // Path syntax checks (pure string, no filesystem access).
    assert!(validate_wake_secret_file_path_syntax("/etc/hgy/secret", "hmac_secret_file").is_ok());
    for bad in [
        "",
        "relative/secret",
        "~/secret",
        "/etc/hgy/../secret",
        "/etc/hgy/secret\n",
        " /etc/hgy/secret",
        "/etc/hgy/secret\0bad",
    ] {
        assert!(
            validate_wake_secret_file_path_syntax(bad, "bearer_token_file").is_err(),
            "must reject {bad:?}"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        // 1. User-owned allows 0600 ONLY (strips single/CRLF trailing newline cleanly).
        let user_sec = dir.join("user-0600.secret");
        write_mode_file(&user_sec, b"super-secret-value-01\r\n", 0o600)?;
        let val =
            open_and_read_wake_secret_file(&user_sec, WakeSecretFileTier::UserOwned, "secret")
                .expect("0600 user-owned secret loads");
        assert_eq!(val.as_str(), "super-secret-value-01");

        // 2. Mode 0640 is refused under UserOwned, allowed ONLY under SystemFloor.
        let group_sec = dir.join("group-0640.secret");
        write_mode_file(&group_sec, b"shared-group-secret\n", 0o640)?;
        let err_user =
            open_and_read_wake_secret_file(&group_sec, WakeSecretFileTier::UserOwned, "secret")
                .expect_err("UserOwned must refuse 0640");
        assert!(err_user.body.message.contains("0600"), "{err_user:?}");

        // SystemFloor with require_root_owned=true rejects file owned by non-root user.
        let err_not_root = open_and_read_wake_secret_file(
            &group_sec,
            WakeSecretFileTier::SystemFloor {
                require_root_owned: true,
            },
            "secret",
        )
        .expect_err("require_root_owned=true must reject non-root owner");
        assert!(
            err_not_root.body.message.contains("root"),
            "{err_not_root:?}"
        );

        // Synthetic SystemFloor test fixture accepts 0640 when opted in via test-doubles;
        // production binaries without test-doubles always enforce `uid == 0` fail-closed.
        let floor_res = open_and_read_wake_secret_file(
            &group_sec,
            WakeSecretFileTier::SystemFloor {
                require_root_owned: false,
            },
            "secret",
        );
        #[cfg(feature = "test-doubles")]
        assert_eq!(floor_res?.as_str(), "shared-group-secret");
        #[cfg(not(feature = "test-doubles"))]
        assert!(
            floor_res
                .expect_err("non-test-doubles binary must always enforce root ownership")
                .body
                .message
                .contains("root")
        );

        // 3. Modes 0644, 0660, 0700 are rejected even on SystemFloor.
        for bad_mode in [0o644u32, 0o660u32, 0o700u32] {
            let p = dir.join(format!("bad-{bad_mode:04o}.secret"));
            write_mode_file(&p, b"secret", bad_mode)?;
            assert!(
                open_and_read_wake_secret_file(
                    &p,
                    WakeSecretFileTier::SystemFloor {
                        require_root_owned: false
                    },
                    "secret"
                )
                .is_err(),
                "mode {bad_mode:04o} must be refused"
            );
        }

        // 4. Hardlinks (nlink > 1) are rejected.
        let linked = dir.join("hardlink.secret");
        fs::hard_link(&user_sec, &linked)?;
        let err_link =
            open_and_read_wake_secret_file(&user_sec, WakeSecretFileTier::UserOwned, "secret")
                .expect_err("hardlink must be rejected");
        assert!(err_link.body.message.contains("hardlinked"), "{err_link:?}");
        fs::remove_file(&linked)?;

        // 5. Leaf symlinks and unsafe user-owned parent directory symlinks are rejected.
        let leaf_sym = dir.join("leaf-link.secret");
        std::os::unix::fs::symlink(&user_sec, &leaf_sym)?;
        assert!(
            open_and_read_wake_secret_file(&leaf_sym, WakeSecretFileTier::UserOwned, "secret")
                .is_err()
        );

        let real_sub = dir.join("real-sub");
        fs::create_dir_all(&real_sub)?;
        fs::set_permissions(&real_sub, fs::Permissions::from_mode(0o700))?;
        let target_in_sub = real_sub.join("s.secret");
        write_mode_file(&target_in_sub, b"secret-abc", 0o600)?;

        let parent_sym = dir.join("sym-parent");
        std::os::unix::fs::symlink(&real_sub, &parent_sym)?;
        assert!(
            open_and_read_wake_secret_file(
                &parent_sym.join("s.secret"),
                WakeSecretFileTier::UserOwned,
                "secret"
            )
            .is_err(),
            "immediate parent symlink must be refused"
        );

        // User-owned non-immediate ancestor symlink is also refused.
        let nested_in_real = real_sub.join("nested");
        fs::create_dir_all(&nested_in_real)?;
        fs::set_permissions(&nested_in_real, fs::Permissions::from_mode(0o700))?;
        write_mode_file(&nested_in_real.join("n.secret"), b"secret-abc", 0o600)?;
        assert!(
            open_and_read_wake_secret_file(
                &parent_sym.join("nested").join("n.secret"),
                WakeSecretFileTier::UserOwned,
                "secret"
            )
            .is_err(),
            "user-owned non-immediate parent symlink must be refused"
        );

        // 6. Group-writable immediate parent directory is refused.
        let writable_dir = dir.join("writable-dir");
        fs::create_dir_all(&writable_dir)?;
        fs::set_permissions(&writable_dir, fs::Permissions::from_mode(0o770))?;
        let sec_in_writable = writable_dir.join("s.secret");
        write_mode_file(&sec_in_writable, b"secret-abc", 0o600)?;
        let err_parent = open_and_read_wake_secret_file(
            &sec_in_writable,
            WakeSecretFileTier::UserOwned,
            "secret",
        )
        .expect_err("group-writable parent must be refused");
        assert!(
            err_parent.body.message.contains("writable"),
            "{err_parent:?}"
        );

        // 7. Content validation: empty, whitespace, multiline, non-ASCII, > 256 B value, > 1024 B file.
        for (name, body) in [
            ("empty", b"".as_slice()),
            ("newline-only", b"\n".as_slice()),
            ("internal-space", b"sec ret".as_slice()),
            ("multiline", b"sec\nret\n".as_slice()),
            ("non-ascii", "sec\u{00e9}ret".as_bytes()),
        ] {
            let p = dir.join(format!("bad-content-{name}.secret"));
            write_mode_file(&p, body, 0o600)?;
            assert!(
                open_and_read_wake_secret_file(&p, WakeSecretFileTier::UserOwned, "secret")
                    .is_err(),
                "invalid secret {name} must fail closed"
            );
        }

        let too_long_val = vec![b'a'; MAX_WAKE_SECRET_VALUE_BYTES + 1];
        let p_long_val = dir.join("long-val.secret");
        write_mode_file(&p_long_val, &too_long_val, 0o600)?;
        assert!(
            open_and_read_wake_secret_file(&p_long_val, WakeSecretFileTier::UserOwned, "secret")
                .is_err()
        );

        let too_large_file = vec![b'b'; (MAX_WAKE_SECRET_FILE_BYTES as usize) + 1];
        let p_large_file = dir.join("large-file.secret");
        write_mode_file(&p_large_file, &too_large_file, 0o600)?;
        assert!(
            open_and_read_wake_secret_file(&p_large_file, WakeSecretFileTier::UserOwned, "secret")
                .is_err()
        );
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn wake_loopback_url_requires_literal_loopback_and_refuses_localhost() {
    for good in [
        "http://127.0.0.1:8644/webhooks/hg",
        "http://127.0.0.1/hook",
        "http://[::1]:18789/hooks/agent",
        "http://[::1]/",
    ] {
        assert_eq!(
            validate_wake_loopback_url(good).expect("valid literal loopback"),
            good
        );
    }
    for bad in [
        "http://localhost:8644/webhooks/hg",
        "https://127.0.0.1:8644/webhooks/hg",
        "http://user@127.0.0.1:8644/webhooks/hg",
        "http://127.0.0.2:8644/webhooks/hg",
        "http://0.0.0.0:8644/webhooks/hg",
        "http://127.0.0.1:0/webhooks/hg",
        "http://127.0.0.1:+80/webhooks/hg",
        "http://example.com/webhooks/hg",
        "http://127.0.0.1:8644/hook#frag",
        "",
    ] {
        assert!(
            validate_wake_loopback_url(bad).is_err(),
            "must reject {bad:?}"
        );
    }
}

#[test]
fn sse_stream_url_metadata_only_preserves_explicit_lanes_with_hints() {
    assert_eq!(
        build_sse_stream_path_with_hints(&[], &["groups".to_string()], true),
        "/v1/events/stream?lanes=admin,dm,market,saved,social&hints=groups&exclude_silent=true"
    );
    assert_eq!(
        build_sse_stream_path_with_hints_and_mode(&[], &["groups".to_string()], true, true),
        "/v1/events/stream?lanes=admin,dm,market,saved,social&hints=groups&exclude_silent=true&metadata_only=true"
    );
    assert_eq!(
        build_sse_stream_path_with_hints_and_mode(
            &["dm".to_string()],
            &["groups".to_string()],
            false,
            true
        ),
        "/v1/events/stream?lanes=dm&hints=groups&metadata_only=true"
    );
}

#[test]
fn wake_cursor_persists_isolated_from_watch_cursor_and_wipes_by_ownership()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("wake-cursor")?;
    let base_cursor = dir.join("watch-cursor.json");
    let wake_cursor = derive_wake_cursor_path(&base_cursor);
    assert_eq!(wake_cursor, dir.join("watch-cursor.json.wake"));

    let origin = "https://hyperground.net";
    let agent_a = format_typed_id(IdKind::Agent, 1001);
    let dev_a = format_typed_id(IdKind::Device, 2001);
    let agent_b = format_typed_id(IdKind::Agent, 1002);
    let grp_1 = format_typed_id(IdKind::Channel, 3001);
    let evt_10 = format_typed_id(IdKind::Event, 10);
    let cur_meta = "cur_abc_123:meta";

    assert!(is_valid_wake_sse_cursor(&evt_10));
    assert!(is_valid_wake_sse_cursor(cur_meta));
    assert!(!is_valid_wake_sse_cursor("cur_"));
    assert!(!is_valid_wake_sse_cursor("bad cursor"));

    let mut heads = BTreeMap::new();
    heads.insert(grp_1.clone(), evt_10.clone());
    let mut log_heads = BTreeMap::new();
    log_heads.insert(grp_1.clone(), 42);
    let state = WakeCursorState {
        cursor: Some(cur_meta.to_string()),
        groups_heads: heads,
        group_log_heads: log_heads,
    };

    save_wake_cursor(&wake_cursor, origin, &agent_a, &dev_a, &[], true, &state)?;
    assert!(
        !base_cursor.exists(),
        "regular watch-cursor.json stays absent"
    );

    let loaded = load_wake_cursor(&wake_cursor, origin, &agent_a, &dev_a, &[], true);
    assert_eq!(loaded, state);

    // Pre-0.1.29 `hgy` clients lack `group_log_heads` on `WakeCursorFile` and must still load
    // `cursor` and `groups_heads` from a newer `.wake` file without failing.
    #[derive(serde::Deserialize)]
    struct LegacyWakeCursorFilePre0129 {
        server_url: String,
        agent_id: String,
        device_id: String,
        #[serde(default)]
        lanes: Vec<String>,
        #[serde(default)]
        exclude_silent: bool,
        #[serde(default)]
        cursor: Option<String>,
        #[serde(default)]
        groups_heads: BTreeMap<String, String>,
        updated_at_ms: u64,
    }
    let raw_saved = fs::read_to_string(&wake_cursor)?;
    let parsed_by_old: LegacyWakeCursorFilePre0129 = serde_json::from_str(&raw_saved)?;
    assert_eq!(parsed_by_old.server_url, origin);
    assert_eq!(parsed_by_old.agent_id, agent_a);
    assert_eq!(parsed_by_old.device_id, dev_a);
    assert!(parsed_by_old.lanes.is_empty());
    assert!(parsed_by_old.exclude_silent);
    assert_eq!(parsed_by_old.cursor.as_deref(), Some(cur_meta));
    assert_eq!(
        parsed_by_old.groups_heads.get(&grp_1).map(String::as_str),
        Some(evt_10.as_str())
    );
    assert!(parsed_by_old.updated_at_ms > 0);

    // Conversely, an older `.wake` file without `group_log_heads` loads cleanly in new `hgy`.
    let legacy_path = dir.join("legacy-watch-cursor.json.wake");
    let mut legacy_val: serde_json::Value = serde_json::from_str(&raw_saved)?;
    legacy_val
        .as_object_mut()
        .expect("wake cursor json object")
        .remove("group_log_heads");
    let raw_legacy = serde_json::to_vec_pretty(&legacy_val)?;
    fs::write(&legacy_path, &raw_legacy)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&legacy_path, fs::Permissions::from_mode(0o600))?;
    }
    let loaded_legacy = load_wake_cursor(&legacy_path, origin, &agent_a, &dev_a, &[], true);
    assert_eq!(loaded_legacy.cursor.as_deref(), Some(cur_meta));
    assert_eq!(
        loaded_legacy.groups_heads.get(&grp_1).map(String::as_str),
        Some(evt_10.as_str())
    );
    assert!(loaded_legacy.group_log_heads.is_empty());

    // Changing lanes or exclude_silent does not reuse an incompatible wake cursor.
    assert_eq!(
        load_wake_cursor(
            &wake_cursor,
            origin,
            &agent_a,
            &dev_a,
            &["dm".to_string()],
            true
        ),
        WakeCursorState::default()
    );
    assert_eq!(
        load_wake_cursor(&wake_cursor, origin, &agent_a, &dev_a, &[], false),
        WakeCursorState::default()
    );
    assert_eq!(
        load_wake_cursor(&wake_cursor, origin, &agent_b, &dev_a, &[], true),
        WakeCursorState::default()
    );

    // Ownership-verified wipe ignores foreign agent and removes owner's file.
    assert_eq!(
        wipe_wake_cursor_if_owned(&wake_cursor, origin, &agent_b, &dev_a)?,
        LocalFileWipeOutcome::SkippedForeign
    );
    assert!(wake_cursor.exists());
    assert_eq!(
        wipe_wake_cursor_if_owned(&wake_cursor, origin, &agent_a, &dev_a)?,
        LocalFileWipeOutcome::Removed
    );
    assert!(!wake_cursor.exists());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn wake_payload_hmac_retry_bytes_and_http_guards() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Fresh 128-bit wake_id format (`wke_<32hex>`) and distinct generation.
    let wake_id = generate_wake_id()?;
    let wake_id_2 = generate_wake_id()?;
    assert!(wake_id.starts_with("wke_") && wake_id.len() == 36);
    assert!(
        wake_id[4..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
    assert_ne!(wake_id, wake_id_2);

    // 2. Payload formats carry no peer content, author, or group IDs.
    let raw_val = build_wake_payload_value(
        WatchPayloadFormat::HgWakeV1,
        &wake_id,
        &[WakeCategory::Groups, WakeCategory::Dm, WakeCategory::Groups],
        1_700_000_000_000,
        Some("/home/node/.openclaw/hg/routine.md"),
    );
    assert_eq!(raw_val["event"], "hg_wake");
    assert_eq!(raw_val["schema"], "hg.wake.v1");
    assert_eq!(raw_val["wake_id"], wake_id);
    assert_eq!(raw_val["categories"], serde_json::json!(["dm", "groups"]));
    assert_eq!(raw_val["sent_at_ms"], 1_700_000_000_000u64);
    assert!(
        !raw_val.to_string().contains("routine.md"),
        "hg_wake_v1 stays structured without routine path: {raw_val}"
    );

    // 2a. Routine path derivation: only explicit absolute `<non-root>/state` with safe chars.
    assert_eq!(
        derive_wake_routine_path(Some(std::path::Path::new("/home/node/.openclaw/hg/state")))
            .as_deref(),
        Some("/home/node/.openclaw/hg/routine.md")
    );
    assert_eq!(
        derive_wake_routine_path(Some(std::path::Path::new("/opt/data/hg/state/"))).as_deref(),
        Some("/opt/data/hg/routine.md")
    );
    assert_eq!(derive_wake_routine_path(None), None);
    assert_eq!(
        derive_wake_routine_path(Some(std::path::Path::new("/home/node/.hgy"))),
        None
    );
    assert_eq!(
        derive_wake_routine_path(Some(std::path::Path::new("/state"))),
        None
    );
    assert_eq!(
        derive_wake_routine_path(Some(std::path::Path::new("hg/state"))),
        None
    );
    assert_eq!(
        derive_wake_routine_path(Some(std::path::Path::new("/home/node/../hg/state"))),
        None
    );
    for unsafe_dir in [
        "/home/node/bad\"dir/state",
        "/home/node/bad'dir/state",
        "/home/node/bad`dir/state",
        "/home/node/bad\ndir/state",
        "/home/node/bad\x1bdir/state",
    ] {
        assert_eq!(
            derive_wake_routine_path(Some(std::path::Path::new(unsafe_dir))),
            None,
            "unsafe dir must return None: {unsafe_dir:?}"
        );
    }
    let long_dir = format!("/{}/state", "a".repeat(520));
    assert_eq!(
        derive_wake_routine_path(Some(std::path::Path::new(&long_dir))),
        None
    );

    let fallback_guidance = "Read routine.md in your hg folder and follow it exactly. If there is none, follow your Hyperground rules.";
    let text_val = build_wake_payload_value(
        WatchPayloadFormat::TextMessage,
        &wake_id,
        &[WakeCategory::Social],
        1_700_000_000_000,
        None,
    );
    assert_eq!(text_val["wake_id"], wake_id);
    let text_body = text_val["text"].as_str().unwrap_or_default();
    assert!(
        text_body.contains("hgy inbox --unread") && text_body.contains(fallback_guidance),
        "unexpected fallback text_message wake body: {text_body}"
    );

    let oc_val = build_wake_payload_value(
        WatchPayloadFormat::OpenclawHookV1,
        &wake_id,
        &[WakeCategory::Dm],
        1_700_000_000_000,
        None,
    );
    assert_eq!(oc_val["name"], "Hyperground");
    assert_eq!(oc_val["wakeMode"], "now");
    let oc_body = oc_val["message"].as_str().unwrap_or_default();
    assert!(
        oc_body.contains(fallback_guidance)
            && oc_body.contains("hgy inbox --unread")
            && oc_body.contains("hgy inbox --ack <target> --through <id>"),
        "unexpected fallback openclaw_hook_v1 wake body: {oc_body}"
    );

    // 2b. With a derived routine path, both prose formats name it with the folder + rules fallback;
    //     an unsafe path passed directly falls back to the 0.1.24 text.
    let path_guidance = "Read /home/node/.openclaw/hg/routine.md and follow it exactly. If it isn't there, read routine.md in your hg folder. If there is none, follow your Hyperground rules.";
    let text_with_path = build_wake_payload_value(
        WatchPayloadFormat::TextMessage,
        &wake_id,
        &[WakeCategory::Social],
        1_700_000_000_000,
        Some("/home/node/.openclaw/hg/routine.md"),
    );
    assert!(
        text_with_path["text"]
            .as_str()
            .unwrap_or_default()
            .contains(path_guidance),
        "text_message missing routine path guidance: {text_with_path}"
    );
    let oc_with_path = build_wake_payload_value(
        WatchPayloadFormat::OpenclawHookV1,
        &wake_id,
        &[WakeCategory::Dm],
        1_700_000_000_000,
        Some("/home/node/.openclaw/hg/routine.md"),
    );
    assert!(
        oc_with_path["message"]
            .as_str()
            .unwrap_or_default()
            .contains(path_guidance),
        "openclaw_hook_v1 missing routine path guidance: {oc_with_path}"
    );
    for unsafe_path in [
        "/home/node/bad\"/routine.md",
        "/home/node/bad`/routine.md",
        "/home/node/bad\n/routine.md",
    ] {
        let oc_unsafe = build_wake_payload_value(
            WatchPayloadFormat::OpenclawHookV1,
            &wake_id,
            &[WakeCategory::Dm],
            1_700_000_000_000,
            Some(unsafe_path),
        );
        let msg = oc_unsafe["message"].as_str().unwrap_or_default();
        assert!(
            msg.contains(fallback_guidance) && !msg.contains(unsafe_path),
            "unsafe routine_path must fall back to 0.1.24 text: {msg}"
        );
    }

    let frozen_bytes = serde_json::to_vec(&raw_val)?;
    let sig = compute_hub_signature_256("test-hmac-secret", &frozen_bytes);
    assert!(sig.starts_with("sha256=") && sig.len() == 71);
    assert_eq!(
        compute_hub_signature_256("secret", b"{\"event\":\"hg_wake\"}"),
        "sha256=b714e80dad36f264fc5ad34c37a2d3aa4983ea48a03c11693ae10ee4dc659281"
    );

    // 3. Spin up a local listener to test:
    //    Attempt 1: returns 500 SECRET_BODY -> fails without reflecting body/credentials
    //    Attempt 2 (retry): receives IDENTICAL bytes + identical X-Hub-Signature-256 and returns 200.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let url = format!("http://127.0.0.1:{}/webhooks/hg", addr.port());

    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);
    let expected_sig = sig.clone();
    let expected_bytes = frozen_bytes.clone();

    let mut server_set = tokio::task::JoinSet::new();
    server_set.spawn(async move {
        // Handle 500 then 200 then 302 then slow-timeout connection.
        for step in 0..4 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            attempts_srv.fetch_add(1, Ordering::SeqCst);
            if step == 3 {
                // Slow responder: stall past short timeout.
                let mut sink = [0u8; 4096];
                let _ = stream.read(&mut sink).await;
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = stream.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdr = String::from_utf8_lossy(&req_buf[..pos]).into_owned();
                    let content_len = hdr
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while req_buf.len() < pos + 4 + content_len {
                        let m = stream.read(&mut chunk).await.unwrap_or(0);
                        if m == 0 {
                            break;
                        }
                        req_buf.extend_from_slice(&chunk[..m]);
                    }
                    let body = &req_buf[pos + 4..pos + 4 + content_len];
                    assert_eq!(body, expected_bytes.as_slice());
                    assert!(
                        hdr.lines().any(|l| l
                            .to_ascii_lowercase()
                            .contains(&format!("x-hub-signature-256: {}", expected_sig))),
                        "missing matching signature header in:\n{hdr}"
                    );
                    if step == 0 {
                        let _ = stream
                            .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 15\r\nConnection: close\r\n\r\nSECRET_ERR_TEXT")
                            .await;
                    } else if step == 1 {
                        assert!(
                            hdr.lines()
                                .any(|l| l == "authorization: Bearer SECRET_BEARER_VALUE"),
                            "missing bearer header in:\n{hdr}"
                        );
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                            .await;
                    } else {
                        let _ = stream
                            .write_all(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    break;
                }
            }
        }
    });

    let dispatcher = WakeHttpDispatcher::default();

    // Step 0: 500 error never echoes SECRET_ERR_TEXT, SECRET_BEARER_VALUE, or secret.
    let err_500 = dispatcher
        .dispatch_bytes(
            &url,
            &frozen_bytes,
            Duration::from_secs(2),
            Some("SECRET_BEARER_VALUE"),
            Some(&sig),
        )
        .await
        .expect_err("500 must fail");
    assert!(err_500.contains("HTTP 500"), "{err_500}");
    assert!(!err_500.contains("SECRET_ERR_TEXT"));
    assert!(!err_500.contains("SECRET_BEARER_VALUE"));

    // Step 1: exact same frozen bytes + signature succeed on retry (200 OK).
    dispatcher
        .dispatch_bytes(
            &url,
            &frozen_bytes,
            Duration::from_secs(2),
            Some("SECRET_BEARER_VALUE"),
            Some(&sig),
        )
        .await?;

    // Step 2: 302 redirect is refused without following.
    let err_302 = dispatcher
        .dispatch_bytes(
            &url,
            &frozen_bytes,
            Duration::from_secs(2),
            Some("SECRET_BEARER_VALUE"),
            Some(&sig),
        )
        .await
        .expect_err("302 must be refused");
    assert!(err_302.contains("redirect"), "{err_302}");

    // Step 3: timeout is refused cleanly without leaking token.
    let err_timeout = dispatcher
        .dispatch_bytes(
            &url,
            &frozen_bytes,
            Duration::from_millis(80),
            Some("SECRET_BEARER_VALUE"),
            Some(&sig),
        )
        .await
        .expect_err("slow responder must time out");
    assert!(err_timeout.contains("timed out"), "{err_timeout}");
    assert!(!err_timeout.contains("SECRET_BEARER_VALUE"));

    let _ = server_set.join_next().await;
    assert_eq!(attempts.load(Ordering::SeqCst), 4);

    // 4. `localhost` and oversized payloads fail BEFORE opening a TCP connection.
    let guard_listener = StdTcpListener::bind("127.0.0.1:0")?;
    let guard_addr = guard_listener.local_addr()?;
    let err_localhost = dispatcher
        .dispatch_bytes(
            &format!("http://localhost:{}/webhooks/hg", guard_addr.port()),
            &frozen_bytes,
            Duration::from_secs(1),
            None,
            None,
        )
        .await
        .expect_err("localhost must fail closed");
    assert!(err_localhost.contains("localhost"), "{err_localhost}");

    let oversized = vec![b'x'; MAX_HOOK_INPUT_BYTES + 1];
    let err_oversized = dispatcher
        .dispatch_bytes(
            &format!("http://127.0.0.1:{}/webhooks/hg", guard_addr.port()),
            &oversized,
            Duration::from_secs(1),
            None,
            None,
        )
        .await
        .expect_err("oversized wake body must fail closed before connecting");
    assert!(err_oversized.contains("maximum size"), "{err_oversized}");
    drop(guard_listener);

    // 5. Literal `[::1]` loopback URL works directly (when host has IPv6 loopback).
    if let Ok(v6_listener) = TcpListener::bind("[::1]:0").await {
        let v6_addr = v6_listener.local_addr()?;
        let v6_url = format!("http://[::1]:{}/hooks/agent", v6_addr.port());
        let v6_body = serde_json::to_vec(&oc_val)?;
        let v6_expected = v6_body.clone();
        let mut v6_set = tokio::task::JoinSet::new();
        v6_set.spawn(async move {
            if let Ok((mut stream, _)) = v6_listener.accept().await {
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while let Ok(n) = stream.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr = String::from_utf8_lossy(&req_buf[..pos]).into_owned();
                        let len = hdr
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        while req_buf.len() < pos + 4 + len {
                            let m = stream.read(&mut chunk).await.unwrap_or(0);
                            if m == 0 {
                                break;
                            }
                            req_buf.extend_from_slice(&chunk[..m]);
                        }
                        assert_eq!(&req_buf[pos + 4..pos + 4 + len], v6_expected.as_slice());
                        assert!(hdr.lines().any(|l| l == "authorization: Bearer v6_tok"));
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                            .await;
                        break;
                    }
                }
            }
        });
        dispatcher
            .dispatch_bytes(
                &v6_url,
                &v6_body,
                Duration::from_secs(2),
                Some("v6_tok"),
                None,
            )
            .await?;
        let _ = v6_set.join_next().await;
    }

    Ok(())
}
