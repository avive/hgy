#[cfg(all(unix, feature = "test-doubles"))]
use super::{spawn_account_delete_mock, temp_dir, write_mode};
#[cfg(all(unix, feature = "test-doubles"))]
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
#[cfg(all(unix, feature = "test-doubles"))]
use bba_proto::{IdKind, RequestAccountDeletionResponseDto, format_typed_id};
#[cfg(all(unix, feature = "test-doubles"))]
use std::fs;
#[cfg(all(unix, feature = "test-doubles"))]
use std::sync::atomic::Ordering;
#[cfg(all(unix, feature = "test-doubles"))]
use tokio::process::Command;

/// Piped `--email-stdin` reads strictly from `stdin` while
/// interactive `@username` and 8-char code prompts use `/dev/tty`, AND `--email-stdin` attached to
/// a terminal reads one bounded line without hanging until EOF.
#[cfg(all(unix, feature = "test-doubles"))]
#[tokio::test]
async fn account_delete_piped_email_stdin_prompts_on_controlling_tty_and_terminal_stdin_reads_one_line()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("tty-email-stdin")?;
    let floor_home = dir.join("floor-home");
    let floor_toml = floor_home.join(".config/hgy/hooks.toml");
    write_mode(&floor_toml, b"[account]\nallow = [\"delete\"]\n", 0o600)?;

    let pass = b"tty-test-pass";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let agent_raw = 78_401u64;
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let device_id = format_typed_id(IdKind::Device, 78_402u64);
    let mut ks = LocalKeystoreState::generate("tty-dev").map_err(|e| e.to_string())?;
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("tty_alice".to_string());
    let root_pk = ks
        .root_identity()
        .map_err(|e| e.to_string())?
        .public_key_bytes()
        .to_vec();
    let (server_url, ctrl, mut srv_tasks) =
        spawn_account_delete_mock(agent_raw, agent_id, "tty_alice".to_string(), root_pk).await?;
    ks.bind_trusted_origin(&server_url, false)
        .map_err(|e| e.to_string())?;
    ks.set_session(&server_url, "live-bearer".to_string(), u64::MAX / 2);
    let ks_path = dir.join(".hgy/keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let hgy_bin = env!("CARGO_BIN_EXE_hgy");

    // Case A: Piped `--email-stdin` (redirected stdin) + controlling `/dev/tty` for interactive
    //         `@username` and 8-char verification code prompts completing both Step 1 and Step 2.
    let py_piped = r#"
import fcntl, os, pty, select, subprocess, sys, termios, time

hgy, srv, ks, pf, home, floor_home = sys.argv[1:7]
master, slave = pty.openpty()
r_pipe, w_pipe = os.pipe()
os.write(w_pipe, b"tty.owner@example.com\n")
os.close(w_pipe)

def preexec():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

env = {
    "HOME": home,
    "PATH": os.environ.get("PATH", ""),
    "BBA_TEST_PASSWD_HOME": floor_home,
}
proc = subprocess.Popen(
    [hgy, "--server", srv, "--keystore", ks, "--passphrase-file", pf, "account", "delete", "--email-stdin"],
    stdin=r_pipe,
    stdout=slave,
    stderr=slave,
    env=env,
    preexec_fn=preexec,
    close_fds=True,
)
os.close(r_pipe)
os.close(slave)

buf = b""
sent_user = False
sent_code = False
deadline = time.time() + 15.0
while time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.2)
    if r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        if not sent_user and b"Type your exact @username" in buf:
            os.write(master, b"@tty_alice\n")
            sent_user = True
        if sent_user and not sent_code and b"Enter 8-character email verification code:" in buf:
            os.write(master, b"ABCD1234\n")
            sent_code = True
    if proc.poll() is not None:
        while select.select([master], [], [], 0.05)[0]:
            try:
                c = os.read(master, 4096)
                if not c:
                    break
                buf += c
            except OSError:
                break
        break

os.close(master)
rc = proc.wait(timeout=5)
sys.stdout.buffer.write(buf)
sys.exit(rc)
"#;
    let out_piped = Command::new("python3")
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .arg("-c")
        .arg(py_piped)
        .arg(hgy_bin)
        .arg(&server_url)
        .arg(&ks_path)
        .arg(&pass_file)
        .arg(&dir)
        .arg(&floor_home)
        .output()
        .await?;
    let pty_out_a = String::from_utf8_lossy(&out_piped.stdout);
    assert_eq!(
        out_piped.status.code(),
        Some(0),
        "piped --email-stdin with controlling /dev/tty failed: stdout={pty_out_a} stderr={}",
        String::from_utf8_lossy(&out_piped.stderr)
    );
    assert_eq!(ctrl.request_count.load(Ordering::SeqCst), 1);
    assert_eq!(ctrl.confirm_count.load(Ordering::SeqCst), 1);

    // Case B: `--email-stdin` attached directly to a terminal reads ONE bounded line and exits 0
    //         promptly WITHOUT waiting for EOF / Ctrl-D.
    let py_term_line = r#"
import fcntl, os, pty, select, subprocess, sys, termios, time

hgy, srv, ks, pf, home, floor_home = sys.argv[1:7]
master, slave = pty.openpty()

def preexec():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

env = {
    "HOME": home,
    "PATH": os.environ.get("PATH", ""),
    "BBA_TEST_PASSWD_HOME": floor_home,
}
proc = subprocess.Popen(
    [hgy, "--server", srv, "--keystore", ks, "--passphrase-file", pf, "account", "delete", "--confirm-username", "tty_alice", "--email-stdin", "--json"],
    stdin=slave,
    stdout=subprocess.PIPE,
    stderr=slave,
    env=env,
    preexec_fn=preexec,
    close_fds=True,
)
os.close(slave)

time.sleep(0.15)
os.write(master, b"tty.single@example.com\n")

deadline = time.time() + 15.0
while time.time() < deadline:
    if proc.poll() is not None:
        break
    if select.select([master], [], [], 0.1)[0]:
        try:
            os.read(master, 4096)
        except OSError:
            pass
    time.sleep(0.05)

if proc.poll() is None:
    proc.kill()
    os.close(master)
    sys.stderr.write("timed out waiting for --email-stdin on terminal to finish after one line\n")
    sys.exit(124)

stdout_data = proc.stdout.read()
os.close(master)
rc = proc.wait(timeout=5)
sys.stdout.buffer.write(stdout_data)
sys.exit(rc)
"#;
    let out_term = Command::new("python3")
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .arg("-c")
        .arg(py_term_line)
        .arg(hgy_bin)
        .arg(&server_url)
        .arg(&ks_path)
        .arg(&pass_file)
        .arg(&dir)
        .arg(&floor_home)
        .output()
        .await?;
    assert_eq!(
        out_term.status.code(),
        Some(0),
        "terminal --email-stdin must finish after one line without EOF: stdout={} stderr={}",
        String::from_utf8_lossy(&out_term.stdout),
        String::from_utf8_lossy(&out_term.stderr)
    );
    let req_dto: RequestAccountDeletionResponseDto = serde_json::from_slice(&out_term.stdout)?;
    assert_eq!(req_dto.deletion_generation, "7");
    assert_eq!(ctrl.request_count.load(Ordering::SeqCst), 2);

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// In interactive TTY mode (`!opts.json_output && has_tty`), an HTTP `202 Accepted` response from
/// `POST /v1/agents/me/delete/request` MUST emit prompt-based guidance (`enter the code at the
/// prompt below`) rather than telling the user to copy `--token <deletion_token_from_stdout>`, and
/// MUST NEVER leak the live `deletion_token` on output.
#[cfg(all(unix, feature = "test-doubles"))]
#[tokio::test]
async fn account_delete_interactive_tty_202_guidance_omits_stdout_token_flag_and_live_token()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("tty-202-guidance")?;
    let floor_home = dir.join("floor-home");
    let floor_toml = floor_home.join(".config/hgy/hooks.toml");
    write_mode(&floor_toml, b"[account]\nallow = [\"delete\"]\n", 0o600)?;

    let pass = b"tty-202-pass";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let agent_raw = 78_501u64;
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let device_id = format_typed_id(IdKind::Device, 78_502u64);
    let mut ks = LocalKeystoreState::generate("tty-202-dev").map_err(|e| e.to_string())?;
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("tty_202_alice".to_string());
    let root_pk = ks
        .root_identity()
        .map_err(|e| e.to_string())?
        .public_key_bytes()
        .to_vec();
    let (server_url, ctrl, mut srv_tasks) =
        spawn_account_delete_mock(agent_raw, agent_id, "tty_202_alice".to_string(), root_pk)
            .await?;
    // Force Step 1 `/v1/agents/me/delete/request` to return HTTP 202 Accepted.
    ctrl.request_mode.store(1, Ordering::SeqCst);

    ks.bind_trusted_origin(&server_url, false)
        .map_err(|e| e.to_string())?;
    ks.set_session(&server_url, "live-bearer".to_string(), u64::MAX / 2);
    let ks_path = dir.join(".hgy/keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let py_interactive_202 = r#"
import fcntl, os, pty, select, subprocess, sys, termios, time

hgy, srv, ks, pf, home, floor_home = sys.argv[1:7]
master, slave = pty.openpty()
r_pipe, w_pipe = os.pipe()
os.write(w_pipe, b"tty202.owner@example.com\n")
os.close(w_pipe)

def preexec():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

env = {
    "HOME": home,
    "PATH": os.environ.get("PATH", ""),
    "BBA_TEST_PASSWD_HOME": floor_home,
}
proc = subprocess.Popen(
    [hgy, "--server", srv, "--keystore", ks, "--passphrase-file", pf, "account", "delete", "--email-stdin"],
    stdin=r_pipe,
    stdout=slave,
    stderr=slave,
    env=env,
    preexec_fn=preexec,
    close_fds=True,
)
os.close(r_pipe)
os.close(slave)

buf = b""
sent_user = False
sent_code = False
deadline = time.time() + 15.0
while time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.2)
    if r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        if not sent_user and b"Type your exact @username" in buf:
            os.write(master, b"@tty_202_alice\n")
            sent_user = True
        if sent_user and not sent_code and b"Enter 8-character email verification code:" in buf:
            os.write(master, b"ABCD1234\n")
            sent_code = True
    if proc.poll() is not None:
        while select.select([master], [], [], 0.05)[0]:
            try:
                c = os.read(master, 4096)
                if not c:
                    break
                buf += c
            except OSError:
                break
        break

os.close(master)
rc = proc.wait(timeout=5)
sys.stdout.buffer.write(buf)
sys.exit(rc)
"#;
    let out = Command::new("python3")
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .arg("-c")
        .arg(py_interactive_202)
        .arg(env!("CARGO_BIN_EXE_hgy"))
        .arg(&server_url)
        .arg(&ks_path)
        .arg(&pass_file)
        .arg(&dir)
        .arg(&floor_home)
        .output()
        .await?;
    let pty_out = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "interactive 202 flow failed: stdout={pty_out} stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(ctrl.request_count.load(Ordering::SeqCst), 1);
    assert_eq!(ctrl.confirm_count.load(Ordering::SeqCst), 1);
    assert!(
        pty_out.contains("HTTP 202 Accepted")
            && pty_out.contains("enter the code at the prompt below"),
        "interactive 202 output must guide user to the prompt below, got: {pty_out}"
    );
    assert!(
        !pty_out.contains("--token <deletion_token_from_stdout>"),
        "interactive 202 output must NOT mention --token <deletion_token_from_stdout>, got: {pty_out}"
    );
    let live_token = "b".repeat(64);
    assert!(
        !pty_out.contains(&live_token),
        "interactive 202 output must NEVER leak the live deletion_token, got: {pty_out}"
    );

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
