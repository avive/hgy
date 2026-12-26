//! Shared runner for the compiled `hgy` binary across `bba-cli` integration suites.
//!
//! Every run starts from a cleared environment with `HOME` and `PATH`, so nothing from the
//! caller's shell reaches `hgy`. Settings that select a CLI path (server, keystore, passphrase,
//! hooks config, connect retries, working directory, stdin) are named explicitly by the suite
//! and are never hidden defaults.

use std::ffi::{OsStr, OsString};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use tokio::io::AsyncWriteExt as _;

/// Unroutable local address for offline validation and help suites.
pub const OFFLINE_SERVER: &str = "http://127.0.0.1:9";

/// Compiled `hgy` binary built by Cargo for this test run.
pub fn hgy_bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_hgy"))
}

/// Named settings for running `hgy` in a test.
#[derive(Debug, Clone)]
pub struct HgyRun {
    binary: Option<PathBuf>,
    home: PathBuf,
    current_dir: Option<PathBuf>,
    leading_args: Vec<OsString>,
    envs: Vec<(OsString, OsString)>,
    stdin_null: bool,
    stdin_bytes: Option<Vec<u8>>,
}

impl HgyRun {
    /// Start a clean run with `HOME = home` and the caller's `PATH`.
    pub fn new(home: impl Into<PathBuf>) -> Self {
        Self {
            binary: None,
            home: home.into(),
            current_dir: None,
            leading_args: Vec::new(),
            envs: Vec::new(),
            stdin_null: false,
            stdin_bytes: None,
        }
    }

    /// Run a specific `hgy` binary (such as `released_hgy("0.1.20")`) instead of `CARGO_BIN_EXE_hgy`.
    #[expect(
        dead_code,
        reason = "for hgy suites that run a released hgy binary"
    )]
    pub fn running(mut self, binary: PathBuf) -> Self {
        self.binary = Some(binary);
        self
    }

    /// Pass the server URL in `HGY_SERVER`.
    pub fn server_env(mut self, url: impl AsRef<OsStr>) -> Self {
        self.envs
            .push((OsString::from("HGY_SERVER"), url.as_ref().to_os_string()));
        self
    }

    /// Pass the server URL with `--server`.
    pub fn server_flag(mut self, url: impl AsRef<OsStr>) -> Self {
        self.leading_args.push(OsString::from("--server"));
        self.leading_args.push(url.as_ref().to_os_string());
        self
    }

    /// Pass the keystore path in `HGY_KEYSTORE`.
    pub fn keystore_env(mut self, path: impl AsRef<OsStr>) -> Self {
        self.envs
            .push((OsString::from("HGY_KEYSTORE"), path.as_ref().to_os_string()));
        self
    }

    /// Pass the keystore path with `--keystore`.
    pub fn keystore_flag(mut self, path: impl AsRef<OsStr>) -> Self {
        self.leading_args.push(OsString::from("--keystore"));
        self.leading_args.push(path.as_ref().to_os_string());
        self
    }

    /// Pass the passphrase in `HGY_PASSPHRASE`.
    pub fn passphrase_env(mut self, passphrase: impl AsRef<OsStr>) -> Self {
        self.envs.push((
            OsString::from("HGY_PASSPHRASE"),
            passphrase.as_ref().to_os_string(),
        ));
        self
    }

    /// Pass the passphrase file path in `HGY_PASSPHRASE_FILE`.
    pub fn passphrase_file_env(mut self, path: impl AsRef<OsStr>) -> Self {
        self.envs.push((
            OsString::from("HGY_PASSPHRASE_FILE"),
            path.as_ref().to_os_string(),
        ));
        self
    }

    /// Pass the passphrase file path with `--passphrase-file`.
    pub fn passphrase_file_flag(mut self, path: impl AsRef<OsStr>) -> Self {
        self.leading_args.push(OsString::from("--passphrase-file"));
        self.leading_args.push(path.as_ref().to_os_string());
        self
    }

    /// Pass the hooks config path in `HGY_HOOKS_CONFIG`.
    pub fn hooks_config_env(mut self, path: impl AsRef<OsStr>) -> Self {
        self.envs.push((
            OsString::from("HGY_HOOKS_CONFIG"),
            path.as_ref().to_os_string(),
        ));
        self
    }

    /// Pass the hooks config path with `--hooks-config`.
    pub fn hooks_config_flag(mut self, path: impl AsRef<OsStr>) -> Self {
        self.leading_args.push(OsString::from("--hooks-config"));
        self.leading_args.push(path.as_ref().to_os_string());
        self
    }

    /// Disable connect retries (`HGY_CONNECT_RETRIES=0`) so offline tests fail without waiting.
    pub fn no_connect_retries(mut self) -> Self {
        self.envs
            .push((OsString::from("HGY_CONNECT_RETRIES"), OsString::from("0")));
        self
    }

    /// Set the working directory of the `hgy` process.
    pub fn current_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.current_dir = Some(dir.into());
        self
    }

    /// Add one environment variable for this run.
    pub fn env(mut self, key: impl AsRef<OsStr>, val: impl AsRef<OsStr>) -> Self {
        self.envs
            .push((key.as_ref().to_os_string(), val.as_ref().to_os_string()));
        self
    }

    /// Close stdin (`Stdio::null()`) for this run.
    pub fn stdin_null(mut self) -> Self {
        self.stdin_null = true;
        self
    }

    /// Pipe `bytes` to stdin and close it.
    pub fn stdin_bytes(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.stdin_bytes = Some(bytes.into());
        self
    }

    /// Run `hgy` synchronously and return its raw output, whether it succeeded or failed.
    pub fn output_sync(&self, args: &[&str]) -> std::io::Result<Output> {
        let mut cmd = std::process::Command::new(self.binary.as_deref().unwrap_or(hgy_bin()));
        cmd.env_clear()
            .env("HOME", &self.home)
            .env("PATH", std::env::var("PATH").unwrap_or_default());
        for (k, v) in &self.envs {
            cmd.env(k, v);
        }
        if let Some(dir) = &self.current_dir {
            cmd.current_dir(dir);
        }
        cmd.args(&self.leading_args).args(args);
        if let Some(bytes) = &self.stdin_bytes {
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(bytes)?;
            }
            child.wait_with_output()
        } else {
            if self.stdin_null {
                cmd.stdin(Stdio::null());
            }
            cmd.output()
        }
    }

    /// Run `hgy` synchronously, assert exit 0, and return its UTF-8 stdout.
    #[allow(
        clippy::expect_used,
        reason = "test runner fails loudly on launch error or non-UTF-8 stdout"
    )]
    pub fn run_ok_sync(&self, args: &[&str]) -> String {
        let out = self.output_sync(args).expect("start hgy");
        assert!(
            out.status.success(),
            "{}",
            describe(&self.leading_args, args, &out)
        );
        String::from_utf8(out.stdout).expect("hgy stdout is UTF-8")
    }

    /// Run `hgy` asynchronously and return its raw output, whether it succeeded or failed.
    pub async fn output(&self, args: &[&str]) -> std::io::Result<Output> {
        let mut cmd = tokio::process::Command::new(self.binary.as_deref().unwrap_or(hgy_bin()));
        cmd.env_clear()
            .env("HOME", &self.home)
            .env("PATH", std::env::var("PATH").unwrap_or_default());
        for (k, v) in &self.envs {
            cmd.env(k, v);
        }
        if let Some(dir) = &self.current_dir {
            cmd.current_dir(dir);
        }
        cmd.args(&self.leading_args).args(args);
        if let Some(bytes) = &self.stdin_bytes {
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(bytes).await?;
                stdin.shutdown().await?;
            }
            child.wait_with_output().await
        } else {
            if self.stdin_null {
                cmd.stdin(Stdio::null());
            }
            cmd.output().await
        }
    }

    /// Run `hgy` asynchronously, assert exit 0, and return its UTF-8 stdout.
    #[allow(
        clippy::expect_used,
        reason = "test runner fails loudly on launch error or non-UTF-8 stdout"
    )]
    pub async fn run_ok(&self, args: &[&str]) -> String {
        let out = self.output(args).await.expect("start hgy");
        assert!(
            out.status.success(),
            "{}",
            describe(&self.leading_args, args, &out)
        );
        String::from_utf8(out.stdout).expect("hgy stdout is UTF-8")
    }
}

fn describe(leading_args: &[OsString], args: &[&str], out: &Output) -> String {
    let mut full: Vec<String> = leading_args
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    full.extend(args.iter().map(|s| (*s).to_string()));
    format!(
        "hgy {full:?} ended with {}\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}
