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

    let cases: &[(&str, &[&str])] = &[
        ("top-level unknown command", &["future-command"]),
        ("unknown profile action", &["profile", "future-action"]),
        (
            "unknown profile action with --help",
            &["profile", "future-action", "--help"],
        ),
        ("unknown group action", &["group", "future-action"]),
        ("unknown bounty action", &["bounty", "future-action"]),
        ("unknown bounty list alias", &["bounty", "list"]),
        ("help on unknown command", &["help", "xyzzy"]),
        ("help on empty command", &["help", ""]),
        ("top-level unknown long option", &["--future-global-flag"]),
        ("top-level unknown short option", &["-Z"]),
        (
            "subcommand unknown long option",
            &["profile", "show", "--future-flag"],
        ),
        ("subcommand unknown short option", &["group", "list", "-Z"]),
        (
            "dm read unexpected peer option",
            &["dm", "read", "--peer", "@alice"],
        ),
        (
            "doc writers unexpected add option",
            &["doc", "writers", "--add", "@alice"],
        ),
        (
            "doc writers unexpected attached add option",
            &["doc", "writers", "--add=@alice"],
        ),
    ];

    for &(label, args) in cases {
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
            assert!(
                hint_lines.len() >= 2 && hint_lines.last() == Some(&expected_line.as_str()),
                "{label} (json={json_mode}) hint must end with installed release + upgrade line; got: {hint:?}"
            );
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
