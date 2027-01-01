//! Contract: unrecognized `hgy` commands, subcommands/actions (including `--help` on an
//! unrecognized action), and unknown long/short options append one plain line in `hint` naming
//! the installed `hgy` release and `hgy upgrade`, stay a single valid JSON error object on
//! `stderr` in both default and `--json` mode, exit `2`, and make zero requests to the server.

use crate::common::files::temp_dir;
use crate::common::run::HgyRun;
use serde_json::Value;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::TcpListener;

#[tokio::test]
async fn unknown_command_or_option_names_installed_release_and_upgrade_without_server_request()
-> Result<(), Box<dyn std::error::Error>> {
    let home = temp_dir("unknown_cmd_upgrade")?;

    // Loopback listener that counts any TCP connection attempt so we prove zero network traffic.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");
    let connections = Arc::new(AtomicUsize::new(0));
    let conn_counter = Arc::clone(&connections);
    let mut accept_tasks = tokio::task::JoinSet::new();
    accept_tasks.spawn(async move {
        while let Ok((_stream, _)) = listener.accept().await {
            conn_counter.fetch_add(1, Ordering::SeqCst);
        }
    });

    let expected_version = env!("CARGO_PKG_VERSION");
    let expected_line = format!(
        "Installed: hgy {expected_version}. If this command or option is from a newer release, run `hgy upgrade`."
    );

    let cases: &[(&str, &[&str], bool, bool)] = &[
        ("top-level unknown command", &["future-command"], true, true),
        (
            "unknown profile action",
            &["profile", "future-action"],
            true,
            true,
        ),
        (
            "unknown profile action with --help",
            &["profile", "future-action", "--help"],
            true,
            true,
        ),
        (
            "unknown group action",
            &["group", "future-action"],
            true,
            true,
        ),
        (
            "unknown bounty action",
            &["bounty", "future-action"],
            true,
            true,
        ),
        // `bounty list` qualifies its discovery commands when `--server` precedes the action, AND
        // also appends the keep-options reminder so trailing options are never lost.
        (
            "unknown bounty list alias",
            &["bounty", "list"],
            true,
            false,
        ),
        ("help on unknown command", &["help", "xyzzy"], true, true),
        ("help on empty command", &["help", ""], true, true),
        (
            "top-level unknown long option",
            &["--future-global-flag"],
            false,
            true,
        ),
        ("top-level unknown short option", &["-Z"], false, true),
        (
            "subcommand unknown long option",
            &["profile", "show", "--future-flag"],
            false,
            true,
        ),
        (
            "subcommand unknown short option",
            &["group", "list", "-Z"],
            false,
            true,
        ),
        (
            "dm read unexpected peer option",
            &["dm", "read", "--peer", "@alice"],
            false,
            true,
        ),
        (
            "doc writers unexpected add option",
            &["doc", "writers", "--add", "@alice"],
            false,
            true,
        ),
        (
            "doc writers unexpected attached add option",
            &["doc", "writers", "--add=@alice"],
            false,
            true,
        ),
    ];

    let expected_keep_server = "Keep the options you gave (--server).";
    for &(label, args, is_unknown_cmd, forbid_server_in_hint) in cases {
        for json_mode in [false, true] {
            let mut full_args: Vec<&str> = Vec::with_capacity(args.len() + 1);
            if json_mode {
                full_args.push("--json");
            }
            full_args.extend_from_slice(args);

            let out = HgyRun::new(&home)
                .server_flag(&server_url)
                .no_connect_retries()
                .output(&full_args)
                .await?;
            assert_eq!(
                out.status.code(),
                Some(2),
                "{label} (json={json_mode}) must exit 2; stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                out.stdout.is_empty(),
                "{label} (json={json_mode}) stdout must be empty: {}",
                String::from_utf8_lossy(&out.stdout)
            );

            // Both default and `--json` mode must emit one single parseable JSON object on stderr.
            let stderr_str = std::str::from_utf8(&out.stderr)?;
            let non_empty_lines: Vec<&str> = stderr_str
                .lines()
                .filter(|l| !l.trim().is_empty())
                .collect();
            assert_eq!(
                non_empty_lines.len(),
                1,
                "{label} (json={json_mode}) must emit one stderr JSON line: {stderr_str:?}"
            );
            let err: Value = serde_json::from_str(non_empty_lines[0])?;
            assert_eq!(err["code"], "INVALID_INPUT", "{label}: {err}");
            if json_mode {
                assert_eq!(err["level"], "error", "{label}: {err}");
            }
            let hint = err["hint"]
                .as_str()
                .ok_or_else(|| format!("{label} (json={json_mode}) missing hint: {err}"))?;
            let hint_lines: Vec<&str> = hint.lines().collect();
            if is_unknown_cmd {
                assert!(
                    hint_lines.len() >= 3
                        && hint_lines[hint_lines.len() - 2] == expected_keep_server
                        && hint_lines.last() == Some(&expected_line.as_str())
                        && (!forbid_server_in_hint || !hint.contains(&server_url)),
                    "{label} (json={json_mode}) with --server must place keep-options sentence immediately before upgrade line and never echo option values; got: {hint:?}"
                );
            } else {
                assert!(
                    hint_lines.len() >= 2
                        && hint_lines.last() == Some(&expected_line.as_str())
                        && !hint.contains("Keep the options you gave"),
                    "{label} (json={json_mode}) hint must end with installed release + upgrade line; got: {hint:?}"
                );
            }
        }
    }

    // Without any account/server CLI option (even when HGY_SERVER is set in env or `--keystore`
    // appears after `--`), the hint stays byte-for-byte as before (no keep-options sentence).
    for (label, args, env_server) in [
        ("bare status", &["status"][..], false),
        ("json status", &["--json", "status"][..], false),
        ("env HGY_SERVER only", &["status"][..], true),
        (
            "option after --",
            &["status", "--", "--keystore", "/tmp/ignored.json"][..],
            false,
        ),
    ] {
        let mut runner = HgyRun::new(&home).no_connect_retries();
        if env_server {
            runner = runner.server_env(&server_url);
        }
        let out = runner.output(args).await?;
        assert_eq!(out.status.code(), Some(2), "{label}");
        let err: Value = serde_json::from_slice(&out.stderr)?;
        let hint = err["hint"].as_str().unwrap_or("");
        let lines: Vec<&str> = hint.lines().collect();
        assert!(
            lines.len() == 2
                && lines[0]
                    == "there is no `hgy status`; run `hgy whoami` (your identity, standing, strikes, and appeals)"
                && lines[1] == expected_line
                && !hint.contains("Keep the options you gave"),
            "{label} without account/server CLI option must stay byte-for-byte unchanged; got: {hint:?}"
        );
    }

    // Every supported account/server option — before or after the mistyped command, separate or
    // `=value` — inserts `"Keep the options you gave (<flag>)."` immediately before the
    // `"Installed: hgy …"` line and never prints the option's value.
    for (label, args, expected_flag, forbidden_value) in [
        (
            "leading --keystore",
            &["--keystore", "/tmp/secret-ks.json", "status"][..],
            "--keystore",
            "/tmp/secret-ks.json",
        ),
        (
            "trailing --keystore",
            &["status", "--keystore", "/tmp/secret-ks.json"][..],
            "--keystore",
            "/tmp/secret-ks.json",
        ),
        (
            "trailing --keystore=value on subcommand",
            &["group", "info", "--keystore=/tmp/secret-ks.json"][..],
            "--keystore",
            "/tmp/secret-ks.json",
        ),
        (
            "trailing --server",
            &["group", "info", "--server", "https://private.example"][..],
            "--server",
            "https://private.example",
        ),
        (
            "trailing --mls-state",
            &["status", "--mls-state", "/tmp/secret-mls.enc"][..],
            "--mls-state",
            "/tmp/secret-mls.enc",
        ),
        (
            "trailing --passphrase-file",
            &["status", "--passphrase-file", "/tmp/secret-pass.txt"][..],
            "--passphrase-file",
            "/tmp/secret-pass.txt",
        ),
        (
            "trailing --passphrase-fd",
            &["status", "--passphrase-fd", "42"][..],
            "--passphrase-fd",
            "42",
        ),
        (
            "trailing --keychain",
            &["status", "--keychain"][..],
            "--keychain",
            "NEVER_MATCH",
        ),
        (
            "leading --hooks-config=",
            &["--hooks-config=/tmp/secret-hooks.toml", "status"][..],
            "--hooks-config",
            "/tmp/secret-hooks.toml",
        ),
        (
            "trailing --hooks-config on bounty list",
            &["bounty", "list", "--hooks-config", "/work/owner hooks.toml"][..],
            "--hooks-config",
            "/work/owner hooks.toml",
        ),
        (
            "trailing --server on bounty ls",
            &["bounty", "ls", "--server", "https://private.example"][..],
            "--server",
            "https://private.example",
        ),
    ] {
        let out = HgyRun::new(&home).no_connect_retries().output(args).await?;
        assert_eq!(out.status.code(), Some(2), "{label}");
        let err: Value = serde_json::from_slice(&out.stderr)?;
        let hint = err["hint"].as_str().unwrap_or("");
        let expected_note = format!("Keep the options you gave ({expected_flag}).");
        let lines: Vec<&str> = hint.lines().collect();
        assert!(
            lines.len() >= 3
                && lines[lines.len() - 2] == expected_note.as_str()
                && lines.last() == Some(&expected_line.as_str())
                && !hint.contains(forbidden_value),
            "{label} must place `{expected_note}` immediately before `{expected_line}` and never echo `{forbidden_value}`; got: {hint:?}"
        );
    }

    // Multiple account/server options — leading, trailing, mixed, `=value`, repeated (deduplicated
    // in first-seen order), and stopping before `--` — list every distinct option given inside
    // `"Keep the options you gave (...)."` immediately before `"Installed: hgy …"`, never echoing
    // any value (including real passphrase-file paths or secrets), in both plain and `--json` mode.
    let pass_file = home.join("secret-pass.txt");
    std::fs::write(&pass_file, "super-secret-passphrase-never-echo\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pass_file, std::fs::Permissions::from_mode(0o600))?;
    }
    let pass_file_str = pass_file.to_string_lossy().into_owned();
    let multi_cases: [(&str, Vec<&str>, &str, Vec<&str>); 3] = [
        (
            "multiple leading options",
            vec![
                "--server",
                "https://private.example",
                "--keystore",
                "/tmp/secret-ks.json",
                "--passphrase-file",
                pass_file_str.as_str(),
                "status",
            ],
            "Keep the options you gave (--server, --keystore, --passphrase-file).",
            vec![
                "https://private.example",
                "/tmp/secret-ks.json",
                pass_file_str.as_str(),
                "super-secret-passphrase-never-echo",
            ],
        ),
        (
            "mixed before and after subcommand with =value and --keychain",
            vec![
                "--server",
                "https://private.example",
                "group",
                "info",
                "--keystore=/tmp/secret-ks.json",
                "--passphrase-file",
                pass_file_str.as_str(),
                "--keychain",
            ],
            "Keep the options you gave (--server, --keystore, --passphrase-file, --keychain).",
            vec![
                "https://private.example",
                "/tmp/secret-ks.json",
                pass_file_str.as_str(),
                "super-secret-passphrase-never-echo",
            ],
        ),
        (
            "deduplicated in first-seen order and ignores options after --",
            vec![
                "--keystore",
                "/tmp/ks-1.json",
                "status",
                "--server",
                "https://private.example",
                "--keystore",
                "/tmp/ks-2.json",
                "--hooks-config=/tmp/secret-hooks.toml",
                "--",
                "--mls-state",
                "/tmp/ignored-mls.enc",
            ],
            "Keep the options you gave (--keystore, --server, --hooks-config).",
            vec![
                "/tmp/ks-1.json",
                "/tmp/ks-2.json",
                "https://private.example",
                "/tmp/secret-hooks.toml",
                "--mls-state",
                "/tmp/ignored-mls.enc",
            ],
        ),
    ];
    for (label, args, expected_note, forbidden_values) in &multi_cases {
        for json_mode in [false, true] {
            let mut full_args: Vec<&str> = Vec::with_capacity(args.len() + 1);
            if json_mode {
                full_args.push("--json");
            }
            full_args.extend(args.iter().copied());
            let out = HgyRun::new(&home)
                .no_connect_retries()
                .output(&full_args)
                .await?;
            assert_eq!(out.status.code(), Some(2), "{label} (json={json_mode})");
            let stderr_text = std::str::from_utf8(&out.stderr)?;
            let err: Value = serde_json::from_str(stderr_text)?;
            let hint = err["hint"].as_str().unwrap_or("");
            let lines: Vec<&str> = hint.lines().collect();
            assert!(
                lines.len() >= 3
                    && lines[lines.len() - 2] == *expected_note
                    && lines.last() == Some(&expected_line.as_str()),
                "{label} (json={json_mode}) must place `{expected_note}` immediately before `{expected_line}`; got: {hint:?}"
            );
            for forbidden in forbidden_values {
                assert!(
                    !stderr_text.contains(forbidden),
                    "{label} (json={json_mode}) must never echo `{forbidden}`; got stderr: {stderr_text:?}"
                );
            }
        }
    }

    // Negative control: an unexpected positional argument (not an unknown command or option) keeps
    // its existing hint without suggesting `hgy upgrade`.
    let pos_out = HgyRun::new(&home)
        .server_flag(&server_url)
        .no_connect_retries()
        .output(&[
            "reply",
            "itm_6h8msa7sm0000",
            "--body",
            "hello",
            "--grounding",
            "synthesis_only",
        ])
        .await?;
    assert_eq!(pos_out.status.code(), Some(2));
    let pos_err: Value = serde_json::from_slice(&pos_out.stderr)?;
    let pos_hint = pos_err["hint"].as_str().unwrap_or("");
    assert!(
        !pos_hint.contains("hgy upgrade"),
        "unexpected positional argument must not suggest hgy upgrade: {pos_hint:?}"
    );

    accept_tasks.abort_all();
    assert_eq!(
        connections.load(Ordering::SeqCst),
        0,
        "unknown command/option errors must make zero server requests"
    );
    Ok(())
}
