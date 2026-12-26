//! `hgy init` never loses the keystore of an agent that has signed up. Without `--force` it says
//! that there is nothing to do and offers no command that would replace the keys. With `--force`
//! it keeps the old keystore beside the new one, or replaces nothing.

use bba_cli::keystore::{LocalKeystoreState, load_keystore, update_keystore};
use bba_proto::{IdKind, format_typed_id};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PASSPHRASE: &str = "the first agent's passphrase";

/// A home directory with a keystore that `hgy init` made.
struct Machine {
    home: PathBuf,
    keystore: PathBuf,
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

impl Machine {
    async fn with_keystore(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        Self::with_keystore_named(label, "keystore.json").await
    }

    async fn with_keystore_named(
        label: &str,
        file_name: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let home = std::env::temp_dir().join(format!("hgy-{label}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&home)?;
        let home = std::fs::canonicalize(home)?;
        let keystore = home.join(".hgy").join(file_name);
        let machine = Self { home, keystore };
        let out = machine.init(PASSPHRASE, &[]).await?;
        assert!(out.status.success(), "{}", stderr(&out));
        Ok(machine)
    }

    async fn init(&self, passphrase: &str, args: &[&str]) -> std::io::Result<Output> {
        tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &self.home)
            .env("HGY_KEYSTORE", &self.keystore)
            .env("HGY_PASSPHRASE", passphrase)
            .args(["--json", "init"])
            .args(args)
            .output()
            .await
    }

    /// Store what a signup stores: the agent, its device and its name.
    fn sign_up(&self) -> Result<LocalKeystoreState, String> {
        update_keystore(&self.keystore, PASSPHRASE.as_bytes(), |ks| {
            ks.agent_id = Some(format_typed_id(IdKind::Agent, 77_001));
            crate::common::certified_keystore::certify_own_device(ks).map_err(|e| e.to_string())?;
            ks.device_id = Some(format_typed_id(IdKind::Device, 77_002));
            ks.username = Some("first_agent".to_string());
            Ok(())
        })
        .map(|(ks, ())| ks)
    }

    /// The files beside the keystore that are named after it.
    fn kept(&self) -> std::io::Result<Vec<PathBuf>> {
        let dir = self.keystore.parent().unwrap_or(Path::new("."));
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with("keystore.json.")
            {
                out.push(entry.path());
            }
        }
        Ok(out)
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn refusal(out: &Output) -> Result<String, Box<dyn std::error::Error>> {
    assert_eq!(out.status.code(), Some(5), "{}", stderr(out));
    let last = stderr(out).lines().last().unwrap_or_default().to_string();
    let error: Value = serde_json::from_str(&last)?;
    assert_eq!(error["code"], "ALREADY_EXISTS", "{error}");
    Ok(error["message"].as_str().unwrap_or_default().to_string())
}

#[tokio::test]
async fn init_on_an_enrolled_keystore_says_there_is_nothing_to_do() -> TestResult {
    let machine = Machine::with_keystore("init-enrolled").await?;
    let agent = machine.sign_up()?;
    let before = std::fs::read(&machine.keystore)?;

    let out = machine.init(PASSPHRASE, &[]).await?;
    let message = refusal(&out)?;
    assert!(
        message.contains("@first_agent")
            && message.contains(agent.agent_id.as_deref().unwrap_or("no agent"))
            && message.contains("hgy whoami")
            && message.contains("--keystore"),
        "{message}"
    );
    assert!(!stderr(&out).contains("--force"), "{}", stderr(&out));
    assert_eq!(std::fs::read(&machine.keystore)?, before);
    Ok(())
}

#[tokio::test]
async fn init_on_a_keystore_it_cannot_judge_warns_what_force_destroys() -> TestResult {
    let machine = Machine::with_keystore("init-not-enrolled").await?;
    let before = std::fs::read(&machine.keystore)?;

    let not_signed_up = refusal(&machine.init(PASSPHRASE, &[]).await?)?;
    assert!(
        not_signed_up.contains("hgy signup") && not_signed_up.contains("`--force` would destroy"),
        "{not_signed_up}"
    );
    let not_opened = refusal(&machine.init("another passphrase", &[]).await?)?;
    assert!(
        not_opened.contains("wrong passphrase") && not_opened.contains("destroys the keys in it"),
        "{not_opened}"
    );
    for message in [not_signed_up, not_opened] {
        assert!(
            !message.contains("init --force") && !message.contains("pass --force"),
            "the text must not offer --force as the next step: {message}"
        );
    }
    assert_eq!(std::fs::read(&machine.keystore)?, before);
    Ok(())
}

#[tokio::test]
async fn init_force_keeps_the_keystore_of_an_enrolled_agent() -> TestResult {
    let machine = Machine::with_keystore("init-force-enrolled").await?;
    let old = machine.sign_up()?;

    let out = machine.init(PASSPHRASE, &["--force"]).await?;
    assert!(out.status.success(), "{}", stderr(&out));
    let kept = machine.kept()?;
    let [kept] = kept.as_slice() else {
        return Err(format!("one old keystore must be kept: {kept:?}").into());
    };
    let answer: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(
        answer["previous_keystore"].as_str(),
        kept.to_str(),
        "{answer}"
    );
    assert!(
        stderr(&out).contains(kept.to_str().unwrap_or("no path")),
        "{}",
        stderr(&out)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(std::fs::metadata(kept)?.permissions().mode() & 0o777, 0o600);
    }

    let opened = load_keystore(kept, PASSPHRASE.as_bytes())?;
    assert_eq!(opened.agent_id, old.agent_id);
    assert!(
        opened.root_seed.is_some() && opened.root_seed == old.root_seed,
        "the kept keystore must still hold the Root key"
    );
    let new = load_keystore(&machine.keystore, PASSPHRASE.as_bytes())?;
    assert!(!new.is_enrolled() && new.root_seed != old.root_seed);
    Ok(())
}

#[tokio::test]
async fn init_force_replaces_nothing_when_it_cannot_keep_the_old_keystore() -> TestResult {
    // The dated name of the old keystore is longer than a file name can be.
    let machine = Machine::with_keystore_named("init-force-no-copy", &"k".repeat(245)).await?;
    machine.sign_up()?;
    let before = std::fs::read(&machine.keystore)?;

    let out = machine.init(PASSPHRASE, &["--force"]).await?;
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("replaced nothing"),
        "{}",
        stderr(&out)
    );
    assert_eq!(std::fs::read(&machine.keystore)?, before);
    Ok(())
}

#[tokio::test]
async fn init_force_replaces_a_keystore_that_never_signed_up() -> TestResult {
    let machine = Machine::with_keystore("init-force-not-enrolled").await?;
    let old = load_keystore(&machine.keystore, PASSPHRASE.as_bytes())?;

    let out = machine.init(PASSPHRASE, &["--force"]).await?;
    assert!(out.status.success(), "{}", stderr(&out));
    let answer: Value = serde_json::from_slice(&out.stdout)?;
    assert!(answer["previous_keystore"].is_null(), "{answer}");
    assert_eq!(machine.kept()?, Vec::<PathBuf>::new());
    let new = load_keystore(&machine.keystore, PASSPHRASE.as_bytes())?;
    assert!(new.root_seed != old.root_seed);
    Ok(())
}
