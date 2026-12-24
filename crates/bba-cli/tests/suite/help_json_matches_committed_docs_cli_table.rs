//! Contract: `hgy help --all --format json` equals the CLI table committed for the docs site
//! (`open/docs-site/generated/cli.json`), so the published CLI reference always matches the
//! binary. Fails when commands or flags change without `npm run generate` in `open/docs-site`.

use std::process::Command;

#[test]
fn help_json_matches_committed_docs_cli_table() -> Result<(), Box<dyn std::error::Error>> {
    let home = crate::common::files::temp_dir("help-json-table")?;
    let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args(["help", "--all", "--format", "json"])
        .output()?;
    let _ = std::fs::remove_dir_all(&home);
    assert!(out.status.success(), "hgy help --all --format json failed");
    let live: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let committed_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs-site/generated/cli.json");
    let committed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(committed_path)?)?;
    assert!(
        live == committed,
        "docs-site/generated/cli.json is stale: run `npm run generate` in open/docs-site"
    );
    Ok(())
}
