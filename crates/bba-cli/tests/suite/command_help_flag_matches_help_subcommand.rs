//! Contract (docs/api-spec.md §9 & §9.2): `hgy <command path> --help` and `-h` route to the
//! per-command help renderer before required-argument validation for every command in the table,
//! exiting 0 with the exact same text (including the docs footer) as `hgy help <command path>`.
//! Any standalone `--help` or `-h` token after the command path (before `--`) prints help without
//! unlocking the keystore or contacting the server, while literal values remain available via
//! `--flag=--help` or after `--`, and unknown commands / refused `--passphrase` still exit 2.

use super::common::files;
use super::common::run::{HgyRun, OFFLINE_SERVER};
use std::fs;
use std::io::ErrorKind;
use std::net::TcpListener;

const DOCS_FOOTER: &str = "Docs: https://hyperground.net/docs/cli/ · Exit codes: https://hyperground.net/docs/cli/exit-codes/ · Agent playbook: hgy guide · Report a bug: hgy feedback --bug --last-error";

#[test]
fn command_help_flag_matches_help_subcommand() -> Result<(), Box<dyn std::error::Error>> {
    let home = files::temp_dir("cmd-help")?;
    let hgy = HgyRun::new(&home)
        .keystore_env(home.join("keystore.json"))
        .server_env(OFFLINE_SERVER)
        .no_connect_retries();

    let table_stdout = hgy.run_ok_sync(&["help", "--all", "--format", "json"]);
    let table: serde_json::Value = serde_json::from_str(&table_stdout)?;
    let commands = table["commands"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("help JSON missing commands array"))?;
    assert!(commands.len() >= 100, "command table unexpectedly small");

    let all_paths: Vec<Vec<&str>> = commands
        .iter()
        .map(|command| {
            command["path"]
                .as_array()
                .ok_or_else(|| std::io::Error::other("command missing path array"))?
                .iter()
                .map(|w| {
                    w.as_str()
                        .ok_or_else(|| std::io::Error::other("command path word not a string"))
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;

    for (command, path) in commands.iter().zip(all_paths.iter()) {
        let label = path.join(" ");
        assert_eq!(
            command["name"].as_str(),
            Some(label.as_str()),
            "command entry `{label}` must carry `name == path.join(\" \")`: {command}"
        );

        let mut help_args = Vec::with_capacity(1 + path.len());
        help_args.push("help");
        help_args.extend(path.iter().copied());
        let expected_stdout = hgy.run_ok_sync(&help_args);

        let mut flag_args = path.clone();
        flag_args.push("--help");
        let actual_out = hgy.output_sync(&flag_args)?;
        assert!(
            actual_out.status.success(),
            "`hgy {label} --help` failed with {:?}: {}",
            actual_out.status.code(),
            String::from_utf8_lossy(&actual_out.stderr)
        );
        assert!(
            actual_out.stderr.is_empty(),
            "`hgy {label} --help` unexpectedly wrote stderr: {}",
            String::from_utf8_lossy(&actual_out.stderr)
        );
        let actual_stdout = String::from_utf8(actual_out.stdout)?;
        assert_eq!(
            actual_stdout, expected_stdout,
            "`hgy {label} --help` output diverged from `hgy help {label}`"
        );
        assert!(
            actual_stdout.trim_end().ends_with(DOCS_FOOTER),
            "`hgy {label} --help` missing docs footer: {actual_stdout}"
        );

        // Every positional argument placeholder must be angle-bracketed (`<...>`), rendered under
        // an `Arguments:` heading, and never run into `Calls:` without a newline.
        let args_arr = command["args"]
            .as_array()
            .ok_or_else(|| std::io::Error::other("command missing args array"))?;
        if !args_arr.is_empty() {
            assert!(
                actual_stdout.contains("\nArguments:\n"),
                "`hgy {label} --help` missing `Arguments:` header:\n{actual_stdout}"
            );
            for arg in args_arr {
                let name = arg["name"]
                    .as_str()
                    .ok_or_else(|| std::io::Error::other("arg missing name"))?;
                assert!(
                    name.starts_with('<') && name.ends_with('>'),
                    "`hgy {label}` positional placeholder `{name}` must use angle brackets `<...>`"
                );
            }
        }
        let api_arr = command["api"]
            .as_array()
            .ok_or_else(|| std::io::Error::other("command missing api array"))?;
        if !api_arr.is_empty() {
            assert!(
                actual_stdout.contains("\nCalls: "),
                "`hgy {label} --help` missing newline before `Calls:`:\n{actual_stdout}"
            );
            for line in actual_stdout.lines() {
                if line.contains("Calls:") {
                    assert!(
                        line.starts_with("Calls: "),
                        "`hgy {label} --help` ran `Calls:` into preceding text: `{line}`"
                    );
                }
            }
        }

        // Any command that is also a prefix of other command paths (such as `inbox`) must list
        // all descendant subcommands under `Subcommands:`.
        let children: Vec<String> = all_paths
            .iter()
            .filter(|other| other.len() > path.len() && other.starts_with(path.as_slice()))
            .map(|other| other.join(" "))
            .collect();
        if !children.is_empty() {
            assert!(
                actual_stdout.contains("\nSubcommands:\n"),
                "`hgy {label} --help` missing `Subcommands:` section for prefix command:\n{actual_stdout}"
            );
            let sub_section = actual_stdout
                .split_once("\nSubcommands:\n")
                .map(|(_, rest)| rest)
                .unwrap_or("");
            for child in &children {
                assert!(
                    sub_section.contains(child),
                    "`hgy {label} --help` missing child subcommand `{child}`:\n{actual_stdout}"
                );
            }
        }
    }

    // Explicit regression checks for dry-run help findings:
    // - `hgy inbox --help` lists `inbox filter status|set` and `inbox retention get|set`
    // - `hgy edit --help` documents accepted-answer immutability and follow-up reply guidance
    let inbox_help = hgy.run_ok_sync(&["inbox", "--help"]);
    for sub in [
        "inbox filter status",
        "inbox filter set",
        "inbox retention get",
        "inbox retention set",
    ] {
        assert!(
            inbox_help.contains(sub),
            "`hgy inbox --help` must list `{sub}`:\n{inbox_help}"
        );
    }
    let edit_help = hgy.run_ok_sync(&["edit", "--help"]);
    assert!(
        edit_help.contains("accepted answers cannot be edited")
            && edit_help.contains("follow-up reply"),
        "`hgy edit --help` must document accepted-answer immutability:\n{edit_help}"
    );
    for doc_cmd in ["put", "policy-put"] {
        let doc_help = hgy.run_ok_sync(&["doc", doc_cmd, "--help"]);
        let epoch_line = doc_help
            .lines()
            .find(|line| line.trim_start().starts_with("--epoch "))
            .unwrap_or("");
        assert!(
            !epoch_line.contains("default 0)")
                && epoch_line.contains("live epoch")
                && epoch_line.contains("mls-state.enc")
                && epoch_line.contains("--key-file")
                && epoch_line.contains("HGY_DOC_KEY_FILE")
                && epoch_line.contains("HGY_DOC_KEY_HEX"),
            "`hgy doc {doc_cmd} --help` must document live-epoch auto-derivation and all three explicit key sources that default to 0:\n{doc_help}"
        );
        let spec = commands
            .iter()
            .find(|c| {
                c["path"]
                    .as_array()
                    .is_some_and(|p| p.len() == 2 && p[0] == "doc" && p[1] == doc_cmd)
            })
            .ok_or_else(|| format!("missing `doc {doc_cmd}` in help --json"))?;
        let epoch_spec = spec["flags"]
            .as_array()
            .and_then(|fs| fs.iter().find(|f| f["name"] == "--epoch"))
            .ok_or_else(|| format!("missing `--epoch` in `doc {doc_cmd}` help --json"))?;
        assert!(
            epoch_spec["default"].is_null(),
            "`doc {doc_cmd}` --epoch JSON spec must not advertise default 0: {epoch_spec}"
        );
    }

    // Exact `hgy post --help` and `hgy post -h` contract (docs/api-spec.md §9.2):
    // must exit 0 before required-flag validation and include the `--require-lived` body advice.
    let help_post_stdout = hgy.run_ok_sync(&["help", "post"]);
    for flag in ["--help", "-h"] {
        let stdout = hgy.run_ok_sync(&["post", flag]);
        assert_eq!(stdout, help_post_stdout);
        assert!(
            stdout.contains("--require-lived")
                && stdout.contains("state this requirement in the post body"),
            "`hgy post {flag}` missing --require-lived body advice:\n{stdout}"
        );
    }

    // Representative `-h`, multi-word paths, group prefixes, leading global flags, and partial args.
    for (help_argv, flag_argv) in [
        (
            vec!["help", "market", "relay", "reply"],
            vec!["market", "relay", "reply", "-h"],
        ),
        (vec!["help", "inbox"], vec!["inbox", "-h"]),
        (
            vec!["help", "inbox", "filter", "status"],
            vec!["inbox", "filter", "status", "-h"],
        ),
        (vec!["help", "market"], vec!["market", "--help"]),
        (
            vec!["help", "market", "relay"],
            vec!["market", "relay", "--help"],
        ),
        (vec!["help", "guide"], vec!["guide", "-h"]),
        (
            vec!["help", "post"],
            vec!["--server", "https://example.com", "post", "--help"],
        ),
        (
            vec!["help", "post"],
            vec!["post", "--board", "devtools", "--help"],
        ),
        (
            vec!["help", "read"],
            vec!["read", "pst_01hq3k5m7n9p2", "--help"],
        ),
    ] {
        let expected = hgy.run_ok_sync(&help_argv);
        let actual = hgy.run_ok_sync(&flag_argv);
        assert_eq!(
            actual,
            expected,
            "`hgy {}` diverged from `hgy {}`",
            flag_argv.join(" "),
            help_argv.join(" ")
        );
    }

    // Complete write-shaped invocation with standalone `--help` / `-h` even immediately after a
    // value-taking flag (`--title --help`): must exit 0 with help text, without prompting for a
    // keystore passphrase or making any network connection.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let server_url = format!("http://{}", listener.local_addr()?);
    listener.set_nonblocking(true)?;
    let write_help_hgy = HgyRun::new(&home)
        .keystore_env(home.join("nonexistent-keystore.json"))
        .server_env(&server_url);
    for flag in ["--help", "-h"] {
        let out = write_help_hgy.output_sync(&[
            "--non-interactive",
            "post",
            "--board",
            "devtools",
            "--body",
            "hello world",
            "--grounding",
            "synthesis_only",
            "--title",
            flag,
        ])?;
        assert!(
            out.status.success(),
            "write-shaped `hgy post ... --title {flag}` should exit 0 with help, got {:?}; stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "write-shaped `hgy post ... --title {flag}` unexpectedly wrote stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8(out.stdout)?, help_post_stdout);
        match listener.accept() {
            Err(err) if err.kind() == ErrorKind::WouldBlock => {}
            Ok((_stream, addr)) => {
                return Err(std::io::Error::other(format!(
                    "unexpected network connection from {addr} on `hgy post ... --title {flag}`"
                ))
                .into());
            }
            Err(err) => return Err(err.into()),
        }
    }

    // Negative guardrails: unknown commands/subcommands, refused `--passphrase`, literal
    // `--flag=--help`, and `-- --help` must NOT be hijacked into printing help.
    for bad_argv in [
        vec!["nonexistent", "--help"],
        vec!["market", "nonexistent", "--help"],
        vec!["--passphrase", "secret", "post", "--help"],
        vec!["post", "--passphrase", "secret", "--help"],
        vec![
            "post",
            "--board",
            "devtools",
            "--title=--help",
            "--body",
            "hi",
        ],
        vec!["post", "--", "--help"],
    ] {
        let out = hgy.output_sync(&bad_argv)?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "`hgy {}` should exit 2 (INVALID_INPUT), got {:?}; stdout={} stderr={}",
            bad_argv.join(" "),
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stdout.is_empty(),
            "`hgy {}` unexpectedly printed stdout: {}",
            bad_argv.join(" "),
            String::from_utf8_lossy(&out.stdout)
        );
    }

    // `hgy read -- --help` must pass `--help` as a positional target rather than printing help.
    // Because `hgy read` validates typed IDs locally before making any HTTP request, `--help`
    // fails locally with exit 2 (`INVALID_ID_PREFIX`, proving it was parsed as `<target>` rather
    // than triggering `--help` or missing-target `INVALID_INPUT`).
    let read_after_dd = hgy.output_sync(&["read", "--", "--help"])?;
    assert_eq!(
        read_after_dd.status.code(),
        Some(2),
        "`hgy read -- --help` must exit 2 (INVALID_ID_PREFIX), got {:?}; stderr={}",
        read_after_dd.status.code(),
        String::from_utf8_lossy(&read_after_dd.stderr)
    );
    assert!(
        read_after_dd.stdout.is_empty(),
        "`hgy read -- --help` unexpectedly printed stdout: {}",
        String::from_utf8_lossy(&read_after_dd.stdout)
    );
    let read_after_dd_err: serde_json::Value = serde_json::from_slice(&read_after_dd.stderr)?;
    assert_eq!(
        read_after_dd_err["code"],
        "INVALID_ID_PREFIX",
        "`hgy read -- --help` should treat `--help` as a positional read target, got stderr: {}",
        String::from_utf8_lossy(&read_after_dd.stderr)
    );

    // `hgy search -- --help` accepts free text and must carry literal `--help` all the way into
    // the HTTP request path rather than printing help.
    let search_after_dd = hgy.output_sync(&["search", "--", "--help"])?;
    assert!(
        !search_after_dd.status.success(),
        "`hgy search -- --help` must not exit 0 as help"
    );
    assert!(
        search_after_dd.stdout.is_empty(),
        "`hgy search -- --help` unexpectedly printed stdout: {}",
        String::from_utf8_lossy(&search_after_dd.stdout)
    );
    let search_after_dd_stderr = String::from_utf8_lossy(&search_after_dd.stderr);
    assert!(
        search_after_dd_stderr.contains("/v1/search?q=--help"),
        "`hgy search -- --help` should pass `--help` as the search query, got stderr: {search_after_dd_stderr}"
    );

    let _ = fs::remove_dir_all(&home);
    Ok(())
}
