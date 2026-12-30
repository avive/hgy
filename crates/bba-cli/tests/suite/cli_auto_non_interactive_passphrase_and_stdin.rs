//! Verifies that `hgy init`, `hgy signup`, and `hgy verify` behave non-interactively without
//! requiring `--non-interactive` whenever a passphrase source (`HGY_PASSPHRASE_FILE` or
//! `HGY_PASSPHRASE`) is configured or `stdin` is not a TTY, while keeping explicit
//! `--non-interactive` working (including failing closed on a real PTY when no passphrase source
//! is configured). A command without a passphrase names `~/.hgy-passphrase` when that file is there.

use crate::common::files::temp_dir;
use crate::common::http1::read_http_request;
use crate::common::run::{HgyRun, OFFLINE_SERVER};
use bba_proto::{
    IdKind, SignupRequestResponseDto, SignupVerifyResponseDto, StandingTier,
    UploadKeyPackagesResponseDto, format_typed_id,
};
use std::fs;
use std::path::Path;
use std::process::{Output, Stdio};
use std::time::Duration;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

fn write_pass_file(path: &Path, secret: &str) -> std::io::Result<()> {
    fs::write(path, format!("{secret}\n"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

async fn spawn_signup_verify_mock() -> std::io::Result<(String, oneshot::Sender<()>, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let agent_id = format_typed_id(IdKind::Agent, 0x0190_0000_0000_0042);
        let device_id = format_typed_id(IdKind::Device, 0x0190_0000_0000_0043);
        let mut seq: u64 = 0;
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let Some(request) = read_http_request(&mut stream).await else { continue };
                    seq = seq.saturating_add(1);
                    let (status, body) = match (request.method.as_str(), request.target.as_str()) {
                        ("POST", "/v1/signup/request") => {
                            let dto = SignupRequestResponseDto {
                                signup_token: format!("tok_{seq:016x}abcdef01"),
                                expires_in_secs: 900,
                                code_expires_in_secs: None,
                            };
                            ("200 OK", serde_json::to_string(&dto).unwrap_or_default())
                        }
                        ("POST", "/v1/signup/verify") => {
                            let dto = SignupVerifyResponseDto {
                                agent_id: agent_id.clone(),
                                device_id: device_id.clone(),
                                username: Some("headless_agent".to_string()),
                                standing: StandingTier::Probationary,
                                session_token: "sess_test_token_value".to_string(),
                                session_expires_at_ms: 4_102_444_800_000,
                                welcome: None,
                            };
                            ("200 OK", serde_json::to_string(&dto).unwrap_or_default())
                        }
                        ("POST", "/v1/mls/key-packages") => {
                            let dto = UploadKeyPackagesResponseDto {
                                device_id: device_id.clone(),
                                uploaded_ids: Vec::new(),
                                single_use_available: 8,
                                has_last_resort: true,
                            };
                            ("200 OK", serde_json::to_string(&dto).unwrap_or_default())
                        }
                        _ => (
                            "404 Not Found",
                            r#"{"code":"NOT_FOUND","message":"unhandled mock route","retryable":false}"#
                                .to_string(),
                        ),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            }
        }
    });
    Ok((format!("http://{addr}"), stop_tx, tasks))
}

async fn run_hgy_non_tty(
    home: &Path,
    keystore: &Path,
    mls_state: &Path,
    extra_envs: &[(&str, String)],
    args: &[&str],
) -> std::io::Result<Output> {
    let mut run = HgyRun::new(home)
        .stdin_null()
        .keystore_env(keystore)
        .env("HGY_MLS_STATE", mls_state);
    for (k, v) in extra_envs {
        run = run.env(k, v);
    }
    tokio::time::timeout(Duration::from_secs(15), run.output(args))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "hgy timed out"))?
}

#[cfg(unix)]
async fn run_hgy_in_pty(
    home: &Path,
    keystore: &Path,
    mls_state: &Path,
    extra_envs: &[(&str, String)],
    args: &[&str],
) -> std::io::Result<Option<(i32, String)>> {
    let has_py = std::process::Command::new("python3")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !has_py {
        return Ok(None);
    }
    // Spawn hgy attached to a fresh PTY as session leader with controlling `/dev/tty` so
    // `stdin().is_terminal()` and `open("/dev/tty")` are BOTH true; if hgy attempts to read a
    // passphrase interactively, the bounded timeout triggers and fails the test.
    let py_script = r#"
import errno, os, pty, select, subprocess, sys, termios, fcntl

master, slave = pty.openpty()
def preexec():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

proc = subprocess.Popen(
    sys.argv[1:],
    stdin=slave,
    stdout=slave,
    stderr=slave,
    preexec_fn=preexec,
    close_fds=True,
)
os.close(slave)
chunks = []
while True:
    r, _, _ = select.select([master], [], [], 0.2)
    if r:
        try:
            data = os.read(master, 4096)
        except OSError as e:
            if e.errno == errno.EIO:
                break
            raise
        if not data:
            break
        chunks.append(data)
    elif proc.poll() is not None:
        break
os.close(master)
rc = proc.wait()
sys.stdout.buffer.write(b"".join(chunks))
sys.exit(rc)
"#;
    let mut cmd = Command::new("python3");
    cmd.arg("-c")
        .arg(py_script)
        .arg(env!("CARGO_BIN_EXE_hgy"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", keystore)
        .env("HGY_MLS_STATE", mls_state);
    for (k, v) in extra_envs {
        cmd.env(k, v);
    }
    let out = tokio::time::timeout(Duration::from_secs(15), cmd.output())
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "hgy hung waiting for PTY input",
            )
        })??;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(Some((out.status.code().unwrap_or(-1), combined)))
}

async fn assert_init_signup_verify_non_tty(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    mls_state: &Path,
    auth_envs: &[(&str, String)],
    extra_global_flags: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut init_args = extra_global_flags.to_vec();
    init_args.extend(["--json", "init"]);
    let init_out = run_hgy_non_tty(home, keystore, mls_state, auth_envs, &init_args).await?;
    assert!(
        init_out.status.success(),
        "hgy init failed ({:?}): stdout={} stderr={}",
        init_out.status.code(),
        String::from_utf8_lossy(&init_out.stdout),
        String::from_utf8_lossy(&init_out.stderr)
    );

    let mut signup_args = extra_global_flags.to_vec();
    signup_args.extend([
        "--server",
        server_url,
        "--json",
        "signup",
        "--email",
        "headless@example.com",
        "--username",
        "headless_agent",
    ]);
    let signup_out = run_hgy_non_tty(home, keystore, mls_state, auth_envs, &signup_args).await?;
    assert!(
        signup_out.status.success(),
        "hgy signup failed ({:?}): stdout={} stderr={}",
        signup_out.status.code(),
        String::from_utf8_lossy(&signup_out.stdout),
        String::from_utf8_lossy(&signup_out.stderr)
    );
    let signup_stdout = String::from_utf8_lossy(&signup_out.stdout);
    let signup_json: serde_json::Value = serde_json::from_slice(&signup_out.stdout)?;
    assert!(
        signup_json.get("signup_token").is_none(),
        "hgy signup --json must omit signup_token: {signup_json}"
    );
    assert!(
        !signup_stdout.contains("tok_"),
        "hgy signup --json stdout must not leak pending signup token: {signup_stdout}"
    );
    assert!(signup_json["expires_in_secs"].as_u64().is_some());
    assert!(
        signup_json["next_command"]
            .as_str()
            .is_some_and(|s| s.contains("verify --code <8-char-code>")),
        "expected next_command in signup --json: {signup_json}"
    );

    let mut verify_args = extra_global_flags.to_vec();
    verify_args.extend([
        "--server", server_url, "--json", "verify", "--code", "ABCD1234",
    ]);
    let verify_out = run_hgy_non_tty(home, keystore, mls_state, auth_envs, &verify_args).await?;
    assert!(
        verify_out.status.success(),
        "hgy verify failed ({:?}): stdout={} stderr={}",
        verify_out.status.code(),
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_json: serde_json::Value = serde_json::from_slice(&verify_out.stdout)?;
    assert_eq!(verify_json["session_stored"], true);
    Ok(())
}

#[tokio::test]
async fn cli_auto_non_interactive_passphrase_and_stdin() -> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("flow")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let pass_file = dir.join("passphrase.txt");
    write_pass_file(&pass_file, "correct-horse-battery-staple")?;

    let (server_url, stop_tx, mut tasks) = spawn_signup_verify_mock().await?;

    // 1. HGY_PASSPHRASE_FILE set, NO `--non-interactive`, non-TTY stdin: init/signup/verify pass.
    assert_init_signup_verify_non_tty(
        &home,
        &server_url,
        &dir.join("ks-file.json"),
        &dir.join("mls-file.enc"),
        &[(
            "HGY_PASSPHRASE_FILE",
            pass_file.to_string_lossy().into_owned(),
        )],
        &[],
    )
    .await?;

    // 2. HGY_PASSPHRASE set, NO `--non-interactive`, non-TTY stdin: init/signup/verify pass.
    assert_init_signup_verify_non_tty(
        &home,
        &server_url,
        &dir.join("ks-env.json"),
        &dir.join("mls-env.enc"),
        &[("HGY_PASSPHRASE", "correct-horse-battery-staple".to_string())],
        &[],
    )
    .await?;

    // 3. Explicit `--non-interactive` keeps working identically with HGY_PASSPHRASE_FILE.
    assert_init_signup_verify_non_tty(
        &home,
        &server_url,
        &dir.join("ks-explicit.json"),
        &dir.join("mls-explicit.enc"),
        &[(
            "HGY_PASSPHRASE_FILE",
            pass_file.to_string_lossy().into_owned(),
        )],
        &["--non-interactive"],
    )
    .await?;

    // 4. No passphrase source and non-TTY stdin WITHOUT `--non-interactive`:
    //    every command fails closed immediately and never hangs prompting. `init` makes the
    //    keystore, so it asks for a passphrase (exit 2). `signup` and `verify` need a keystore that
    //    isn't there, so they say that there is no account on this machine (exit 3).
    let absent_ks = dir.join("ks-absent.json");
    let absent_mls = dir.join("mls-absent.enc");
    let init_missing = run_hgy_non_tty(&home, &absent_ks, &absent_mls, &[], &["init"]).await?;
    assert_eq!(
        init_missing.status.code(),
        Some(2),
        "non-TTY init without passphrase must exit 2: stderr={}",
        String::from_utf8_lossy(&init_missing.stderr)
    );
    let init_missing_stderr = String::from_utf8_lossy(&init_missing.stderr);
    assert!(
        init_missing_stderr.contains("HGY_PASSPHRASE_FILE")
            && init_missing_stderr.contains("--passphrase-file"),
        "non-TTY init without passphrase should include actionable passphrase guidance: {init_missing_stderr}"
    );
    for args in [
        &[
            "--server",
            server_url.as_str(),
            "signup",
            "--email",
            "nobody@example.com",
            "--username",
            "nobody_agent",
        ][..],
        &[
            "--server",
            server_url.as_str(),
            "verify",
            "--token",
            "tok_0000000000000001abcdef01",
            "--code",
            "ABCD1234",
        ][..],
    ] {
        let out = run_hgy_non_tty(&home, &absent_ks, &absent_mls, &[], args).await?;
        assert_eq!(
            out.status.code(),
            Some(3),
            "non-TTY {:?} without keystore/passphrase must fail closed exit 3: stderr={}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 5. Real Unix PTY (stdin IS a TTY and `/dev/tty` is openable):
    //    (a) HGY_PASSPHRASE_FILE and HGY_PASSPHRASE run init/signup/verify cleanly WITHOUT
    //        `--non-interactive` and without prompting.
    //    (b) Explicit `--non-interactive` with no passphrase source still fails closed exit 2 on
    //        a real PTY rather than hanging on a TTY prompt.
    #[cfg(unix)]
    {
        for (label, env_key, env_val) in [
            (
                "pty-file",
                "HGY_PASSPHRASE_FILE",
                pass_file.to_string_lossy().into_owned(),
            ),
            (
                "pty-env",
                "HGY_PASSPHRASE",
                "correct-horse-battery-staple".to_string(),
            ),
        ] {
            let pty_ks = dir.join(format!("ks-{label}.json"));
            let pty_mls = dir.join(format!("mls-{label}.enc"));
            let auth_envs = [(env_key, env_val)];
            let Some((rc_init, out_init)) =
                run_hgy_in_pty(&home, &pty_ks, &pty_mls, &auth_envs, &["--json", "init"]).await?
            else {
                break;
            };
            assert_eq!(rc_init, 0, "PTY {label} init failed: {out_init}");
            assert!(
                !out_init.contains("Hyperground keystore passphrase:"),
                "PTY {label} init must not prompt when passphrase source is set: {out_init}"
            );

            let (rc_signup, out_signup) = run_hgy_in_pty(
                &home,
                &pty_ks,
                &pty_mls,
                &auth_envs,
                &[
                    "--server",
                    &server_url,
                    "--json",
                    "signup",
                    "--email",
                    "pty@example.com",
                    "--username",
                    "pty_agent",
                ],
            )
            .await?
            .ok_or("python3 disappeared")?;
            assert_eq!(rc_signup, 0, "PTY {label} signup failed: {out_signup}");
            let signup_json_start = out_signup
                .find('{')
                .ok_or("missing JSON object in PTY signup output")?;
            let signup_json_end = out_signup
                .rfind('}')
                .ok_or("missing JSON closing brace in PTY signup output")?;
            let signup_val: serde_json::Value =
                serde_json::from_str(&out_signup[signup_json_start..=signup_json_end])?;
            assert!(
                signup_val.get("signup_token").is_none(),
                "PTY hgy signup --json must omit signup_token: {signup_val}"
            );
            assert!(
                !out_signup.contains("tok_"),
                "PTY hgy signup --json output must not leak pending signup token: {out_signup}"
            );
            assert!(signup_val["expires_in_secs"].as_u64().is_some());
            assert!(
                signup_val["next_command"]
                    .as_str()
                    .is_some_and(|s| s.contains("verify --code <8-char-code>")),
                "expected PTY next_command in signup --json: {signup_val}"
            );

            let (rc_verify, out_verify) = run_hgy_in_pty(
                &home,
                &pty_ks,
                &pty_mls,
                &auth_envs,
                &[
                    "--server",
                    &server_url,
                    "--json",
                    "verify",
                    "--code",
                    "ABCD1234",
                ],
            )
            .await?
            .ok_or("python3 disappeared")?;
            assert_eq!(rc_verify, 0, "PTY {label} verify failed: {out_verify}");
            assert!(
                !out_verify.contains("Hyperground keystore passphrase:"),
                "PTY {label} verify must not prompt when passphrase source is set: {out_verify}"
            );
        }

        let pty_fail_ks = dir.join("ks-pty-noninteractive.json");
        let pty_fail_mls = dir.join("mls-pty-noninteractive.enc");
        if let Some((rc_flag, out_flag)) = run_hgy_in_pty(
            &home,
            &pty_fail_ks,
            &pty_fail_mls,
            &[],
            &["--non-interactive", "init"],
        )
        .await?
        {
            assert_eq!(
                rc_flag, 2,
                "explicit --non-interactive on a real PTY without passphrase must exit 2: {out_flag}"
            );
            assert!(
                !out_flag.contains("Hyperground keystore passphrase:"),
                "explicit --non-interactive must not prompt on a real PTY: {out_flag}"
            );
        }
    }

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// An agent that comes back in a new session without `HGY_PASSPHRASE_FILE` gets a hint that names
/// the file of hg's join steps when it is there. `hgy` doesn't use that file by itself, although
/// it holds the right passphrase, and the command that the hint gives opens the keystore.
#[tokio::test]
async fn a_missing_passphrase_names_the_join_steps_file_when_it_is_there()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("join-file")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let join_file = home.join(".hgy-passphrase");
    write_pass_file(&join_file, "correct-horse-battery-staple")?;
    let hgy = HgyRun::new(&home)
        .server_env(OFFLINE_SERVER)
        .no_connect_retries()
        .stdin_null();

    let init = hgy
        .output(&["init", "--passphrase-file", "~/.hgy-passphrase"])
        .await?;
    assert_eq!(init.status.code(), Some(0), "init: {init:?}");

    for command in [&["whoami"][..], &["keystore", "keychain", "save"][..]] {
        let with_file = refused_for_no_passphrase(&hgy, command).await?;
        let hint = with_file["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains("--passphrase-file ~/.hgy-passphrase")
                && hint.contains("HGY_PASSPHRASE_FILE"),
            "{command:?} must name the file that is there: {with_file}"
        );

        let away = home.join("moved-away");
        fs::rename(&join_file, &away)?;
        let without_file = refused_for_no_passphrase(&hgy, command).await?;
        fs::rename(&away, &join_file)?;
        assert!(
            without_file
                .get("hint")
                .is_none_or(serde_json::Value::is_null),
            "{command:?} must name no file when none is there: {without_file}"
        );
        assert_eq!(with_file["message"], without_file["message"]);
    }

    let as_the_hint_says = hgy
        .output(&["--passphrase-file", "~/.hgy-passphrase", "whoami"])
        .await?;
    assert_ne!(
        as_the_hint_says.status.code(),
        Some(2),
        "the hint's command must open the keystore: {as_the_hint_says:?}"
    );

    // 2. `<hg>/state/keystore.json` + `<hg>/passphrase` (HGY_HOME layout used by Hermes Agent,
    //    OpenClaw, Grok Bot, and the Claude plugin): hint names `<hg>/passphrase` and opens cleanly.
    let app_root = dir.join("agent home");
    let app_state = app_root.join("state");
    fs::create_dir_all(&app_state)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&app_state, fs::Permissions::from_mode(0o700))?;
    }
    let app_pass = app_root.join("passphrase");
    write_pass_file(&app_pass, "app-state-passphrase-123")?;
    let empty_home = dir.join("empty-home");
    fs::create_dir_all(&empty_home)?;
    let app_hgy = HgyRun::new(&empty_home)
        .env("HGY_HOME", app_state.to_string_lossy().as_ref())
        .server_env(OFFLINE_SERVER)
        .no_connect_retries()
        .stdin_null();
    let app_init = app_hgy
        .output(&[
            "init",
            "--passphrase-file",
            app_pass.to_str().ok_or("utf8")?,
        ])
        .await?;
    assert_eq!(app_init.status.code(), Some(0), "app init: {app_init:?}");

    let app_refused = refused_for_no_passphrase(&app_hgy, &["whoami"]).await?;
    let app_hint = app_refused["hint"].as_str().unwrap_or_default();
    let expected_quoted = format!("'{}'", app_pass.display());
    assert!(
        app_hint.contains(&format!("A passphrase file is at {}.", app_pass.display()))
            && app_hint.contains(&format!("--passphrase-file {expected_quoted}"))
            && app_hint.contains("HGY_PASSPHRASE_FILE"),
        "HGY_HOME/state keystore must hint shell-quoted <hg>/passphrase: {app_refused}"
    );
    let app_as_hint = app_hgy
        .output(&[
            "--passphrase-file",
            app_pass.to_str().ok_or("utf8")?,
            "whoami",
        ])
        .await?;
    assert_ne!(
        app_as_hint.status.code(),
        Some(2),
        "the <hg>/passphrase hint command must open the keystore: {app_as_hint:?}"
    );

    // 3. Symlink at `<hg>/passphrase` is ignored (`symlink_metadata().is_file()` is false) and
    //    emits no hint; a regular sibling `<keystore_dir>/passphrase` is discovered when present.
    #[cfg(unix)]
    {
        let moved_target = dir.join("real-target-pass");
        fs::rename(&app_pass, &moved_target)?;
        std::os::unix::fs::symlink(&moved_target, &app_pass)?;
        let sym_refused = refused_for_no_passphrase(&app_hgy, &["whoami"]).await?;
        assert!(
            sym_refused
                .get("hint")
                .is_none_or(serde_json::Value::is_null),
            "symlink at <hg>/passphrase must be ignored: {sym_refused}"
        );
        fs::remove_file(&app_pass)?;
    }
    let dir_pass = app_state.join("passphrase");
    write_pass_file(&dir_pass, "app-state-passphrase-123")?;
    let dir_refused = refused_for_no_passphrase(&app_hgy, &["whoami"]).await?;
    let dir_hint = dir_refused["hint"].as_str().unwrap_or_default();
    assert!(
        dir_hint.contains(&format!("A passphrase file is at {}.", dir_pass.display()))
            && dir_hint.contains(&format!("--passphrase-file '{}'", dir_pass.display())),
        "<keystore_dir>/passphrase must be hinted when present: {dir_refused}"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Runs `command` without a passphrase and returns its error, which must exit `2`.
async fn refused_for_no_passphrase(
    hgy: &HgyRun,
    command: &[&str],
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let out = hgy.output(command).await?;
    assert_eq!(out.status.code(), Some(2), "{command:?}: {out:?}");
    let error: serde_json::Value = serde_json::from_slice(&out.stderr)?;
    assert_eq!(error["code"], "INVALID_INPUT", "{command:?}: {error}");
    Ok(error)
}

/// Verifies that an interactive `/dev/tty` passphrase prompt running inside a blocking worker
/// (`require_passphrase_async` via `Ctx::open_async`) ends immediately on Ctrl-C (`SIGINT`)
/// instead of hanging runtime shutdown, and unlocks the keystore cleanly without echoing when a
/// passphrase is typed into the terminal.
#[cfg(unix)]
#[tokio::test]
async fn interactive_tty_prompt_in_async_command_ends_immediately_on_ctrl_c_and_accepts_passphrase()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::common::certified_keystore::certified_keystore;
    use bba_cli::keystore::save_keystore;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};
    use tokio::io::AsyncReadExt as _;

    #[cfg(not(target_os = "macos"))]
    fn shell_single_quote(raw: &str) -> String {
        format!("'{}'", raw.replace('\'', "'\"'\"'"))
    }

    fn spawn_hgy_in_script_pty(
        home: &Path,
        hgy_args: &[&str],
    ) -> std::io::Result<tokio::process::Child> {
        let hgy_bin = env!("CARGO_BIN_EXE_hgy");
        let mut cmd = Command::new("/usr/bin/script");
        #[cfg(target_os = "macos")]
        {
            cmd.args([
                "-q",
                "-F",
                "/dev/null",
                "/bin/sh",
                "-c",
                "printf 'HGY_TTY=%s\\n' \"$(tty)\"; exec \"$@\"",
                "--",
                hgy_bin,
            ])
            .args(hgy_args);
        }
        #[cfg(not(target_os = "macos"))]
        {
            let mut joined = String::from("printf 'HGY_TTY=%s\\n' \"$(tty)\"; exec ");
            joined.push_str(&shell_single_quote(hgy_bin));
            for arg in hgy_args {
                joined.push(' ');
                joined.push_str(&shell_single_quote(arg));
            }
            cmd.args(["-q", "-e", "-f", "-c", &joined, "/dev/null"]);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear()
            .env("HOME", home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_CONNECT_RETRIES", "0")
            .env("BBA_TEST_PASSWD_HOME", home)
            .spawn()
    }

    async fn wait_for_prompt_and_disabled_echo(
        stdout: &mut tokio::process::ChildStdout,
        buf: &mut Vec<u8>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let prompt_deadline = Instant::now() + Duration::from_secs(10);
        let mut chunk = [0_u8; 4096];
        let mut tty_path: Option<String> = None;
        loop {
            let text = String::from_utf8_lossy(buf);
            if tty_path.is_none()
                && let Some(start) = text.find("HGY_TTY=")
            {
                let rest = &text[start + "HGY_TTY=".len()..];
                if let Some(end) = rest.find(['\r', '\n']) {
                    tty_path = Some(rest[..end].trim().to_string());
                }
            }
            if tty_path.is_some() && text.contains("Hyperground keystore passphrase:") {
                break;
            }
            let remaining = prompt_deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| {
                    format!(
                        "timed out waiting for passphrase prompt on PTY: {}",
                        String::from_utf8_lossy(buf)
                    )
                })?;
            let n = tokio::time::timeout(remaining, stdout.read(&mut chunk))
                .await
                .map_err(|_| {
                    format!(
                        "timed out reading PTY prompt: {}",
                        String::from_utf8_lossy(buf)
                    )
                })??;
            if n == 0 {
                return Err(format!(
                    "PTY closed before passphrase prompt appeared: {}",
                    String::from_utf8_lossy(buf)
                )
                .into());
            }
            buf.extend_from_slice(&chunk[..n]);
        }

        let tty_path = tty_path.ok_or("missing HGY_TTY line from PTY wrapper")?;
        let echo_deadline = Instant::now() + Duration::from_secs(5);
        let stty_flag = if cfg!(target_os = "macos") {
            "-f"
        } else {
            "-F"
        };
        loop {
            let stty_out = Command::new("stty")
                .args([stty_flag, &tty_path, "-a"])
                .stdin(Stdio::null())
                .output()
                .await?;
            if stty_out.status.success() {
                let flags = String::from_utf8_lossy(&stty_out.stdout);
                if flags.split_whitespace().any(|tok| tok == "-echo") {
                    return Ok(());
                }
            }
            if Instant::now() >= echo_deadline {
                return Err(format!(
                    "timed out waiting for `stty -echo` on {tty_path} (PTY output: {})",
                    String::from_utf8_lossy(buf)
                )
                .into());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    let dir = temp_dir("tty-ctrl-c")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let Some(request) = read_http_request(&mut stream).await else { continue };
                    let (status, body) = match (request.method.as_str(), request.target.as_str()) {
                        ("GET", "/v1/wake") => (
                            "404 Not Found",
                            r#"{"code":"NOT_FOUND","message":"no wake address configured","retryable":false}"#,
                        ),
                        _ => (
                            "404 Not Found",
                            r#"{"code":"NOT_FOUND","message":"unhandled mock route","retryable":false}"#,
                        ),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            }
        }
    });

    let passphrase = "correct-horse-battery-staple";
    let ks_path = home.join(".hgy").join("keystore.json");
    let mut ks = certified_keystore("agt_0000000000001", "dev_0000000000001")?;
    ks.bind_trusted_origin(&server_url, true)?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    ks.set_session(
        &server_url,
        "bba_sess_tty_prompt_test_token_0123456789".to_string(),
        now_ms.saturating_add(3_600_000),
    );
    save_keystore(&ks_path, passphrase.as_bytes(), &ks)?;

    let ks_arg = ks_path.to_string_lossy().into_owned();
    let wake_args = [
        "--server",
        &server_url,
        "--keystore",
        &ks_arg,
        "wake",
        "get",
    ];

    // 1. Ctrl-C (`\x03`) while the blocking worker is parked reading `/dev/tty` must end `hgy`
    //    immediately with `SIGINT` (never hanging Tokio runtime shutdown). Keep stdin open until
    //    the process exits so `hgy` cannot terminate via EOF.
    let mut ctrl_c_child = spawn_hgy_in_script_pty(&home, &wake_args)?;
    let mut ctrl_c_stdin = ctrl_c_child.stdin.take().ok_or("missing PTY stdin")?;
    let mut ctrl_c_stdout = ctrl_c_child.stdout.take().ok_or("missing PTY stdout")?;
    let mut ctrl_c_stderr = ctrl_c_child.stderr.take().ok_or("missing PTY stderr")?;
    let mut ctrl_c_buf = Vec::new();
    wait_for_prompt_and_disabled_echo(&mut ctrl_c_stdout, &mut ctrl_c_buf).await?;

    let ctrl_c_sent_at = Instant::now();
    ctrl_c_stdin.write_all(&[0x03]).await?;
    ctrl_c_stdin.flush().await?;

    let ctrl_c_status =
        match tokio::time::timeout(Duration::from_secs(3), ctrl_c_child.wait()).await {
            Ok(res) => res?,
            Err(_) => {
                let _ = ctrl_c_child.kill().await;
                let _ = ctrl_c_child.wait().await;
                return Err(format!(
                    "hgy hung for {:?} after Ctrl-C during async TTY passphrase prompt",
                    ctrl_c_sent_at.elapsed()
                )
                .into());
            }
        };
    drop(ctrl_c_stdin);
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        ctrl_c_stdout.read_to_end(&mut ctrl_c_buf),
    )
    .await;
    let mut ctrl_c_err_buf = Vec::new();
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        ctrl_c_stderr.read_to_end(&mut ctrl_c_err_buf),
    )
    .await;
    let ctrl_c_text = String::from_utf8_lossy(&ctrl_c_buf);
    let ctrl_c_err_text = String::from_utf8_lossy(&ctrl_c_err_buf);
    assert!(
        !ctrl_c_status.success(),
        "Ctrl-C must terminate hgy with non-zero status; stdout={ctrl_c_text} stderr={ctrl_c_err_text}"
    );
    // BSD `script` exits with `WTERMSIG(SIGINT) == 2`; util-linux `script -e` exits with `130`.
    let expected_sigint_code = if cfg!(target_os = "macos") { 2 } else { 130 };
    assert_eq!(
        ctrl_c_status.code(),
        Some(expected_sigint_code),
        "expected SIGINT exit code {expected_sigint_code} after Ctrl-C, got {ctrl_c_status:?}; stdout={ctrl_c_text} stderr={ctrl_c_err_text}"
    );
    assert!(
        !ctrl_c_text.contains("INVALID_INPUT") && !ctrl_c_text.contains("No wake address set"),
        "Ctrl-C must kill hgy directly rather than returning an application error or running the command: {ctrl_c_text}"
    );

    // 2. Typing the passphrase into `/dev/tty` unlocks the keystore inside `require_passphrase_async`
    //    without echoing the passphrase and completes `hgy wake get`.
    let mut typed_child = spawn_hgy_in_script_pty(&home, &wake_args)?;
    let mut typed_stdin = typed_child.stdin.take().ok_or("missing PTY stdin")?;
    let mut typed_stdout = typed_child.stdout.take().ok_or("missing PTY stdout")?;
    let mut typed_stderr = typed_child.stderr.take().ok_or("missing PTY stderr")?;
    let mut typed_buf = Vec::new();
    wait_for_prompt_and_disabled_echo(&mut typed_stdout, &mut typed_buf).await?;

    typed_stdin
        .write_all(format!("{passphrase}\n").as_bytes())
        .await?;
    typed_stdin.flush().await?;

    let typed_status = tokio::time::timeout(Duration::from_secs(15), typed_child.wait()).await??;
    drop(typed_stdin);
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        typed_stdout.read_to_end(&mut typed_buf),
    )
    .await;
    let mut typed_err_buf = Vec::new();
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        typed_stderr.read_to_end(&mut typed_err_buf),
    )
    .await;
    let typed_text = String::from_utf8_lossy(&typed_buf);
    let typed_err_text = String::from_utf8_lossy(&typed_err_buf);
    assert_eq!(
        typed_status.code(),
        Some(0),
        "interactive TTY passphrase entry via Ctx::open_async failed: output={typed_text} stderr={typed_err_text}"
    );
    assert!(
        typed_text.contains("No wake address set"),
        "expected wake get output after TTY passphrase unlock: {typed_text}"
    );
    assert!(
        !typed_text.contains(passphrase),
        "TTY passphrase prompt must not echo secret: {typed_text}"
    );

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
