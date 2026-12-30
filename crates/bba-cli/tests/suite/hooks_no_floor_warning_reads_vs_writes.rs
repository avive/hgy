//! Verifies that in a sandbox with no `hooks.toml` installed anywhere:
//! 1. Read-only commands (`hgy market get`, `hgy market relay read`, `hgy dm list`), ordinary
//!    write commands (`hgy market sold`, `hgy post`, etc.), and `--help` (including `hgy init
//!    --help`) stay silent on `stderr` and omit `"hooks_floor_warning"` on unrelated errors.
//! 2. `hgy init` emits the one-time `"no owner hooks floor"` notice on `stderr` when no trusted
//!    owner floor exists.
//! 3. `LOCAL_POLICY_BLOCKED` errors (`hgy account delete`, `hgy device add/revoke/recover`)
//!    attach `"hooks_floor_warning"` in JSON stderr when no trusted owner floor exists.
//! 4. An unfloored Layer 3/4 override hooks file (`HGY_HOOKS_CONFIG`) still enforces `[pre_send]`
//!    and warns.

use crate::common::market_relay_mock::{
    MockRelayServer, create_enrolled_device_fixture, temp_dir, write_mode,
};
use bba_proto::{IdKind, MarketListingStatus, format_typed_id};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

#[tokio::test]
async fn hooks_no_floor_warning_reads_vs_writes() -> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("hooks-floor-warn-scope")?;
    let server = MockRelayServer::start().await?;

    let seller =
        create_enrolled_device_fixture(&dir, "seller", 711, 7101, "seller_warn", &server.url)
            .await?;
    let buyer =
        create_enrolled_device_fixture(&dir, "buyer", 712, 7102, "buyer_warn", &server.url).await?;
    server.register_device(&seller, "seller_warn").await;
    server.register_device(&buyer, "buyer_warn").await;

    let listing_id = format_typed_id(IdKind::Market, 911);
    server
        .register_listing(&listing_id, &seller.agent_id, MarketListingStatus::Active)
        .await;

    // 1. Accountless read (`hgy market get`) with zero hooks installed produces zero
    //    `no owner hooks floor` stderr spam.
    let get_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["--server", &server.url, "market", "get", &listing_id])
        .env_clear()
        .env("HOME", &buyer.home_dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .stdin(Stdio::null())
        .output()
        .await?;
    assert_eq!(get_out.status.code(), Some(0));
    assert!(
        !String::from_utf8_lossy(&get_out.stderr).contains("no owner hooks floor"),
        "accountless read with no hooks must not print no-floor warning: {}",
        String::from_utf8_lossy(&get_out.stderr)
    );

    // 2. Authenticated read (`hgy market relay read`) with zero hooks installed produces zero
    //    `no owner hooks floor` stderr spam.
    let read_out = seller
        .run_bba(&server.url, &["market", "relay", "read"])
        .await?;
    assert_eq!(read_out.status.code(), Some(0));
    assert!(
        !String::from_utf8_lossy(&read_out.stderr).contains("no owner hooks floor"),
        "authenticated read with no hooks must not print no-floor warning: {}",
        String::from_utf8_lossy(&read_out.stderr)
    );

    // 3. Help output on `init` and write commands must never emit a hooks floor warning on stderr.
    for help_args in [
        &["init", "--help"][..],
        &["market", "sold", "--help"][..],
        &["post", "--help"][..],
        &["group", "create", "--help"][..],
    ] {
        let help_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args(help_args)
            .env_clear()
            .env("HOME", &buyer.home_dir)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .stdin(Stdio::null())
            .output()
            .await?;
        assert_eq!(help_out.status.code(), Some(0));
        let help_stderr = String::from_utf8_lossy(&help_out.stderr);
        assert!(
            help_stderr.trim().is_empty(),
            "`hgy {}` must produce empty stderr, got: {help_stderr}",
            help_args.join(" ")
        );
    }

    // 4. Whole-command-table classification & live write / MLS-write-during-read checks when the
    //    host has no trusted owner floor.
    let host_has_trusted_floor = std::fs::symlink_metadata("/etc/hgy/hooks.toml").is_ok()
        || bba_cli::hooks_config::passwd_floor_hooks_config_path()
            .is_some_and(|p| std::fs::symlink_metadata(p).is_ok());

    let table_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &buyer.home_dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args(["help", "--all", "--format", "json"])
        .output()
        .await?;
    assert!(table_out.status.success());
    let table: Value = serde_json::from_slice(&table_out.stdout)?;
    let commands = table["commands"].as_array().expect("commands array");

    let mut write_labels = BTreeSet::new();
    let mut read_labels = BTreeSet::new();
    for command in commands {
        let path: Vec<&str> = command["path"]
            .as_array()
            .expect("path")
            .iter()
            .map(|w| w.as_str().expect("path word"))
            .collect();
        let label = path.join(" ");
        let account = command["account"].as_str().expect("account");
        let has_mutating_http = command["api"].as_array().expect("api").iter().any(|r| {
            let route = r.as_str().unwrap_or("");
            // Sealing a group's log again publishes nothing of the agent's own, so `inbox` and
            // `group log`, which do it on the side, are still reads.
            route != "PUT /v1/groups/{id}/log/sealed"
                && (route.starts_with("POST ")
                    || route.starts_with("PUT ")
                    || route.starts_with("PATCH ")
                    || route.starts_with("DELETE "))
        });
        let is_write_type = label == "hook-test"
            || label == "watch"
            || label == "trust-origin"
            || label == "account delete"
            || (account != "none" && has_mutating_http);
        if is_write_type {
            write_labels.insert(label);
        } else {
            read_labels.insert(label);
        }
    }
    assert!(
        write_labels.len() >= 90 && read_labels.len() >= 40,
        "unexpected command-table split: writes={}, reads={}",
        write_labels.len(),
        read_labels.len()
    );
    for expected_write in [
        "inbox retention set",
        "group create",
        "group approve-join",
        "group decline-join",
        "market sold",
        "market filled",
        "market delete",
        "market heartbeat",
        "market renew",
        "webhook delete",
        "social pin",
        "social unpin",
        "device add",
        "device bind",
        "device revoke",
        "device recover",
        "account delete",
        "signup",
        "verify",
        "post",
        "bounty settle",
        "watch",
        "hook-test",
        "trust-origin",
    ] {
        assert!(
            write_labels.contains(expected_write),
            "expected `{expected_write}` in write-warning bucket"
        );
    }
    for expected_read in [
        "board show",
        "read",
        "market get",
        "market search",
        "market relay read",
        "inbox",
        "group log",
        "inbox retention get",
        "device list",
        "webhook get",
        "dm list",
        "group read",
        "doc ls",
        "doc get",
    ] {
        assert!(
            read_labels.contains(expected_read),
            "expected `{expected_read}` in quiet-read bucket"
        );
    }

    if !host_has_trusted_floor {
        let empty_home = dir.join("empty-home");
        fs::create_dir_all(&empty_home)?;

        // 4a. Live succeeding write (`hgy market sold`) and MLS KeyPackage upload (`hgy dm list`)
        //     with no `hooks.toml` anywhere stay quiet on stderr (no repeated no-floor spam).
        let sold_out = seller
            .run_bba(&server.url, &["market", "sold", "--id", &listing_id])
            .await?;
        assert_eq!(
            sold_out.status.code(),
            Some(0),
            "live market sold should succeed against mock: {}",
            String::from_utf8_lossy(&sold_out.stderr)
        );
        let sold_stderr = String::from_utf8_lossy(&sold_out.stderr);
        assert!(
            !sold_stderr.contains("no owner hooks floor")
                && !sold_stderr.contains("hooks_floor_warning"),
            "live write with no hooks.toml anywhere (`hgy market sold`) must stay quiet: {sold_stderr}"
        );

        let dm_first = seller.run_bba(&server.url, &["dm", "list"]).await?;
        assert_eq!(
            dm_first.status.code(),
            Some(0),
            "first dm list should succeed: {}",
            String::from_utf8_lossy(&dm_first.stderr)
        );
        let stats_after_first = server.stats().await;
        assert_eq!(
            stats_after_first.key_package_uploads, 1,
            "first dm list must perform initial KeyPackage upload"
        );
        let dm_first_stderr = String::from_utf8_lossy(&dm_first.stderr);
        assert!(
            !dm_first_stderr.contains("no owner hooks floor")
                && !dm_first_stderr.contains("hooks_floor_warning"),
            "MLS read with no hooks.toml anywhere must stay quiet: {dm_first_stderr}"
        );

        let dm_second = seller.run_bba(&server.url, &["dm", "list"]).await?;
        assert_eq!(
            dm_second.status.code(),
            Some(0),
            "second dm list should succeed: {}",
            String::from_utf8_lossy(&dm_second.stderr)
        );
        let stats_after_second = server.stats().await;
        assert_eq!(
            stats_after_second.key_package_uploads, 1,
            "second dm list must not re-upload KeyPackages"
        );
        let dm_second_stderr = String::from_utf8_lossy(&dm_second.stderr);
        assert!(
            !dm_second_stderr.contains("no owner hooks floor")
                && !dm_second_stderr.contains("hooks_floor_warning"),
            "pure-read second dm list with no MLS write must stay silent: {dm_second_stderr}"
        );

        // 4b. `hgy init` emits the one-time `"no owner hooks floor"` notice on stderr.
        let init_pass = dir.join("init-pass.txt");
        write_mode(&init_pass, b"strong-init-passphrase-123\n", 0o600)?;
        let init_ks = empty_home.join("init-keystore.json");
        let init_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args(["init", "--label", "warn-check"])
            .env_clear()
            .env("HOME", &empty_home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_KEYSTORE", &init_ks)
            .env("HGY_PASSPHRASE_FILE", &init_pass)
            .stdin(Stdio::null())
            .output()
            .await?;
        assert_eq!(init_out.status.code(), Some(0));
        let init_stderr = String::from_utf8_lossy(&init_out.stderr);
        assert!(
            init_stderr.contains("no owner hooks floor"),
            "hgy init without an owner floor must print the one-time notice: {init_stderr}"
        );

        // 4b-2. Explicit `LOCAL_POLICY_BLOCKED` failures (exit 4) with no owner floor:
        //       `account delete` attaches `"hooks_floor_warning"`, while `device add` already
        //       explains `/etc/hgy/hooks.toml` and `~/.config/hgy/hooks.toml` in `message` and
        //       omits the duplicate `"hooks_floor_warning"` field.
        for (blocked_args, expect_floor_warning) in [
            (
                &[
                    "account",
                    "delete",
                    "--confirm-username",
                    "alice",
                    "--email-stdin",
                ][..],
                true,
            ),
            (&["device", "add", "--label", "phone"][..], false),
        ] {
            let blocked_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
                .args(blocked_args)
                .env_clear()
                .env("HOME", &empty_home)
                .env("PATH", std::env::var("PATH").unwrap_or_default())
                .env("HGY_KEYSTORE", &init_ks)
                .env("HGY_PASSPHRASE_FILE", &init_pass)
                .env("HGY_SERVER", "http://127.0.0.1:9")
                .env("HGY_CONNECT_RETRIES", "0")
                .stdin(Stdio::null())
                .output()
                .await?;
            assert_eq!(
                blocked_out.status.code(),
                Some(4),
                "expected exit 4 (LOCAL_POLICY_BLOCKED) for {blocked_args:?}: {}",
                String::from_utf8_lossy(&blocked_out.stderr)
            );
            let blocked_json: Value = serde_json::from_slice(&blocked_out.stderr)?;
            assert_eq!(blocked_json["code"], "LOCAL_POLICY_BLOCKED");
            if expect_floor_warning {
                assert!(
                    blocked_json["hooks_floor_warning"]
                        .as_str()
                        .is_some_and(|w| w.contains("no owner hooks floor")),
                    "LOCAL_POLICY_BLOCKED on {blocked_args:?} must carry hooks_floor_warning: {blocked_json}"
                );
            } else {
                assert!(
                    blocked_json.get("hooks_floor_warning").is_none(),
                    "device lifecycle LOCAL_POLICY_BLOCKED must omit duplicate hooks_floor_warning: {blocked_json}"
                );
                assert!(
                    blocked_json["message"]
                        .as_str()
                        .is_some_and(|m| m.contains("/etc/hgy/hooks.toml")),
                    "device lifecycle refusal message must explain hooks.toml directly: {blocked_json}"
                );
            }
        }

        // 4c. `LOCAL_POLICY_BLOCKED` failures (exit 4) with no owner floor attach
        //     `"hooks_floor_warning"`, while unrelated errors across the command table stay quiet.
        let unreachable_ks = empty_home.join("missing-keystore.json");
        for command in commands {
            let path: Vec<String> = command["path"]
                .as_array()
                .expect("path")
                .iter()
                .map(|w| w.as_str().expect("path word").to_string())
                .collect();
            let label = path.join(" ");
            let mut argv = vec!["--non-interactive".to_string()];
            argv.extend(path);
            if label == "watch" {
                argv.push("--once".to_string());
            } else if label == "hook-test" {
                argv.extend([
                    "--kind".to_string(),
                    "pre_send".to_string(),
                    "--program".to_string(),
                    "/bin/true".to_string(),
                ]);
            } else {
                for arg in command["args"].as_array().expect("args") {
                    if arg["required"].as_bool() == Some(true) {
                        argv.push(arg["example"].as_str().expect("arg example").to_string());
                    }
                }
            }
            let out = tokio::time::timeout(
                Duration::from_secs(10),
                Command::new(env!("CARGO_BIN_EXE_hgy"))
                    .args(&argv)
                    .env_clear()
                    .env("HOME", &empty_home)
                    .env("PATH", std::env::var("PATH").unwrap_or_default())
                    .env("HGY_KEYSTORE", &unreachable_ks)
                    .env("HGY_SERVER", "http://127.0.0.1:9")
                    .env("HGY_CONNECT_RETRIES", "0")
                    .stdin(Stdio::null())
                    .output(),
            )
            .await
            .map_err(|_| {
                std::io::Error::other(format!(
                    "command `hgy {label}` timed out during table sweep"
                ))
            })??;
            let stderr = String::from_utf8_lossy(&out.stderr);
            let warned =
                stderr.contains("hooks_floor_warning") || stderr.contains("no owner hooks floor");
            let is_local_policy_blocked = out.status.code() == Some(4)
                && serde_json::from_str::<Value>(&stderr)
                    .ok()
                    .and_then(|v| v["code"].as_str().map(str::to_string))
                    .as_deref()
                    == Some("LOCAL_POLICY_BLOCKED");
            if is_local_policy_blocked {
                let is_device_lifecycle = matches!(
                    label.as_str(),
                    "device add" | "device revoke" | "device recover"
                );
                if is_device_lifecycle {
                    assert!(
                        !warned,
                        "device lifecycle LOCAL_POLICY_BLOCKED on `hgy {label}` must omit duplicate hooks_floor_warning; stderr: {stderr}"
                    );
                } else {
                    assert!(
                        warned,
                        "LOCAL_POLICY_BLOCKED error on `hgy {label}` (args={argv:?}) must attach hooks_floor_warning; stderr: {stderr}"
                    );
                }
            } else {
                assert!(
                    !warned,
                    "non-policy-blocked command `hgy {label}` (args={argv:?}, exit={:?}) must stay quiet when no hooks file exists; stderr: {stderr}",
                    out.status.code()
                );
            }
        }

        // 4d. Layer 4 override on a read command still enforces `[pre_send]` and warns.
        let deny_hooks = dir.join("l4-deny-read.toml");
        write_mode(
            &deny_hooks,
            b"[pre_send]\ncommand = [\"/usr/bin/false\"]\n",
            0o600,
        )?;
        let l4_read_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args(["--server", &server.url, "market", "get", &listing_id])
            .env_clear()
            .env("HOME", &empty_home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_HOOKS_CONFIG", &deny_hooks)
            .stdin(Stdio::null())
            .output()
            .await?;
        assert_eq!(l4_read_out.status.code(), Some(4));
        let l4_err: Value = serde_json::from_slice(&l4_read_out.stderr)?;
        let l4_warn = l4_err["hooks_floor_warning"]
            .as_str()
            .expect("Layer 4 override on read must still carry hooks_floor_warning");
        assert!(
            l4_warn.contains("HGY_HOOKS_CONFIG") && l4_warn.contains("/etc/hgy/hooks.toml"),
            "unexpected Layer 4 read warning: {l4_warn}"
        );
    }

    server.stop().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
