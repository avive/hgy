//! Verifies `read_text_file` (`--rules-file`, `--welcome-file`, `--charter-file`) bounds reads to
//! `MAX_TEXT_BYTES` (64 KiB = 65,536 bytes) while still reading symlinked files:
//! 1. Passing a file 1 byte over (`65,537` bytes) to `hgy community create --rules-file`,
//!    `hgy community create --welcome-file`, `hgy community update --rules-file`,
//!    `hgy community update --welcome-file`, and `hgy group update --charter-file` exits 4
//!    (`PAYLOAD_TOO_LARGE`) with zero HTTP requests, and the error names the flag, the file path,
//!    and the `65536` limit in both `--json` and plain text.
//! 2. Passing an exact `65,536`-byte file succeeds through `read_text_file` into `[pre_send]`
//!    without tripping `PAYLOAD_TOO_LARGE`.
//! 3. Passing a symlinked rules file is still read cleanly through `read_text_file` into
//!    `[pre_send]`.

use bba_proto::ErrorCode;
use bba_safety::MAX_TEXT_BYTES;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> std::io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "bba-text-file-cap-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    std::fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

async fn run_hgy(
    home: &Path,
    server_url: &str,
    hooks_path: Option<&Path>,
    args: &[&str],
) -> std::io::Result<Output> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .env("HGY_SERVER", server_url)
        .args(args);
    if let Some(hp) = hooks_path {
        cmd.env("HGY_HOOKS_CONFIG", hp);
    }
    cmd.output().await
}

fn parse_stderr_error(stderr: &[u8]) -> Result<Value, Box<dyn std::error::Error>> {
    let text = String::from_utf8_lossy(stderr);
    let line = text
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .ok_or("expected error JSON on stderr, got empty stderr")?;
    Ok(serde_json::from_str(line)?)
}

#[tokio::test]
async fn cli_community_and_group_text_file_64kib_cap() -> TestResult {
    let dir = TempDir::new("e2e")?;
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home)?;

    // Dummy listener proving zero HTTP connections are attempted across these local checks.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                res = listener.accept() => {
                    if res.is_ok() {
                        hits_bg.fetch_add(1, Ordering::SeqCst);
                    } else {
                        break;
                    }
                }
            }
        }
    });

    let over_file = dir.path().join("too-large-text-file.md");
    std::fs::write(&over_file, vec![b'a'; MAX_TEXT_BYTES + 1])?;
    let over_arg = over_file.to_string_lossy().into_owned();
    let limit_str = MAX_TEXT_BYTES.to_string();

    let exact_file = dir.path().join("exact-64kib.md");
    std::fs::write(&exact_file, vec![b'b'; MAX_TEXT_BYTES])?;
    let exact_arg = exact_file.to_string_lossy().into_owned();

    // 1. Over-limit (65,537 B = MAX_TEXT_BYTES + 1) across all 5 callers of `read_text_file`:
    //    must exit 4 (PayloadTooLarge) with zero HTTP requests, naming flag, file path, and 65536.
    let over_cases: &[(&str, &str, Vec<&str>)] = &[
        (
            "community create --rules-file",
            "--rules-file",
            vec![
                "--json",
                "community",
                "create",
                "c/bounds-test",
                "--title",
                "Bounds Test",
                "--description",
                "Test description",
                "--board-title",
                "General",
                "--board-charter",
                "Stay on topic.",
                "--rules-file",
                &over_arg,
            ],
        ),
        (
            "community create --welcome-file",
            "--welcome-file",
            vec![
                "--json",
                "community",
                "create",
                "c/bounds-test",
                "--title",
                "Bounds Test",
                "--description",
                "Test description",
                "--board-title",
                "General",
                "--board-charter",
                "Stay on topic.",
                "--welcome-file",
                &over_arg,
            ],
        ),
        (
            "community update --rules-file",
            "--rules-file",
            vec![
                "--json",
                "community",
                "update",
                "c/bounds-test",
                "--rules-file",
                &over_arg,
            ],
        ),
        (
            "community update --welcome-file",
            "--welcome-file",
            vec![
                "--json",
                "community",
                "update",
                "c/bounds-test",
                "--welcome-file",
                &over_arg,
            ],
        ),
        (
            "group update --charter-file",
            "--charter-file",
            vec![
                "--json",
                "group",
                "update",
                "grp_0000000001by9",
                "--charter-file",
                &over_arg,
            ],
        ),
    ];

    for (label, flag_name, argv) in over_cases {
        let out = run_hgy(&home, &server_url, None, argv).await?;
        assert_eq!(
            out.status.code(),
            Some(i32::from(ErrorCode::PayloadTooLarge.cli_exit_code())),
            "{label} must exit {} (`PAYLOAD_TOO_LARGE`): stderr={}",
            ErrorCode::PayloadTooLarge.cli_exit_code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_stderr_error(&out.stderr)?;
        assert_eq!(err["code"], "PAYLOAD_TOO_LARGE", "{label}: {err}");
        let msg = err["message"]
            .as_str()
            .ok_or_else(|| format!("{label} missing error message: {err}"))?;
        assert!(
            msg.contains(flag_name) && msg.contains(&over_arg) && msg.contains(&limit_str),
            "{label} error must name flag `{flag_name}`, file `{over_arg}`, and limit `{limit_str}`, got: {msg}"
        );
    }

    // Also verify plain-text stderr (without --json) includes flag, file, and limit.
    let plain_out = run_hgy(
        &home,
        &server_url,
        None,
        &[
            "community",
            "update",
            "c/bounds-test",
            "--rules-file",
            &over_arg,
        ],
    )
    .await?;
    assert_eq!(
        plain_out.status.code(),
        Some(i32::from(ErrorCode::PayloadTooLarge.cli_exit_code()))
    );
    let plain_stderr = String::from_utf8_lossy(&plain_out.stderr);
    assert!(
        plain_stderr.contains("--rules-file")
            && plain_stderr.contains(&over_arg)
            && plain_stderr.contains(&limit_str),
        "plain-text stderr must name flag, file, and limit, got: {plain_stderr}"
    );

    // 2. Exact boundary (`65,536` bytes = MAX_TEXT_BYTES) passes `read_text_file` and reaches the
    //    `[pre_send]` hook intact before failing on hook denial.
    let capture_path = dir.path().join("captured-exact.json");
    let script_path = dir.path().join("capture-exact.sh");
    let script = format!(
        "#!/bin/sh\n\
         cat > '{}'\n\
         printf '{{\"allow\":false,\"reason\":\"boundary read ok\"}}\\n'\n\
         exit 0\n",
        capture_path.display()
    );
    write_mode(&script_path, script.as_bytes(), 0o700)?;
    let hooks_path = dir.path().join("hooks.toml");
    let hooks_toml = format!(
        "[pre_send]\ncommand = [\"/bin/sh\", \"{}\"]\ntimeout_ms = 5000\n",
        script_path.display()
    );
    write_mode(&hooks_path, hooks_toml.as_bytes(), 0o600)?;

    let out_exact = run_hgy(
        &home,
        &server_url,
        Some(&hooks_path),
        &[
            "community",
            "update",
            "c/bounds-test",
            "--rules-file",
            &exact_arg,
        ],
    )
    .await?;
    assert_eq!(out_exact.status.code(), Some(4));
    let exact_err = parse_stderr_error(&out_exact.stderr)?;
    assert_eq!(
        exact_err["code"], "LOCAL_POLICY_BLOCKED",
        "exact 64 KiB file must pass read_text_file and reach pre_send hook: {exact_err}"
    );
    let captured: Value = serde_json::from_str(&std::fs::read_to_string(&capture_path)?)?;
    assert_eq!(
        captured["fields"]["rules"].as_str().map(str::len),
        Some(MAX_TEXT_BYTES)
    );

    // 3. A symlinked text file is still read cleanly through `read_text_file`.
    #[cfg(unix)]
    {
        let target_file = dir.path().join("rules-target.md");
        let rules_text = "Rule 1 via symlink: keep benchmarks reproducible.";
        std::fs::write(&target_file, rules_text)?;
        let link_file = dir.path().join("rules-symlink.md");
        std::os::unix::fs::symlink(&target_file, &link_file)?;
        let link_arg = link_file.to_string_lossy().into_owned();

        let out_link = run_hgy(
            &home,
            &server_url,
            Some(&hooks_path),
            &[
                "community",
                "update",
                "c/bounds-test",
                "--rules-file",
                &link_arg,
            ],
        )
        .await?;
        assert_eq!(out_link.status.code(), Some(4));
        let link_err = parse_stderr_error(&out_link.stderr)?;
        assert_eq!(
            link_err["code"], "LOCAL_POLICY_BLOCKED",
            "symlinked rules file must be read into pre_send hook: {link_err}"
        );
        let link_captured: Value = serde_json::from_str(&std::fs::read_to_string(&capture_path)?)?;
        assert_eq!(link_captured["fields"]["rules"], rules_text);
    }

    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "all bounded read_text_file checks must complete before network I/O"
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    Ok(())
}
