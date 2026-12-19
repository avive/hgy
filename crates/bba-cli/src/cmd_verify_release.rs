//! Offline ML-DSA-87 release checksum verification (`hgy verify-release`).
//!
//! Verifies a release's `SHA384SUMS` manifest signature against the embedded ML-DSA-87 release
//! public key (`open/RELEASE_SIGNING_KEY.pub`) or an explicit `--pubkey-file`, then stream-hashes
//! every listed release artifact (or each explicitly supplied `--file`) using SHA-384. Requires
//! zero keystore, zero passphrase, and zero network access, failing closed with
//! `INVALID_SIGNATURE` (exit `3`) on any signature, version-tag, manifest, or hash mismatch.

use crate::{
    CliError, GlobalOpts, apply_global_flag, bad_input, detect_global_flag, next_str, parse_arg_err,
};
use bba_crypto::{
    MAX_RELEASE_PUBKEY_FILE_BYTES, MAX_RELEASE_SIG_FILE_BYTES, MAX_SHA384SUMS_BYTES,
    parse_release_signature_bytes, parse_release_signing_pubkey, parse_sha384sums, sha384,
    validate_release_version_tag, verify_file_sha384, verify_release_checksums_v1,
};
use bba_proto::ErrorCode;
use lexopt::prelude::*;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};

/// Embedded ML-DSA-87 release signing public key pinned in `open/RELEASE_SIGNING_KEY.pub`.
pub(crate) const EMBEDDED_RELEASE_SIGNING_PUBKEY: &[u8] =
    include_bytes!("../../../RELEASE_SIGNING_KEY.pub");

fn invalid_sig(msg: impl Into<String>) -> CliError {
    CliError::local(ErrorCode::InvalidSignature, msg)
}

fn read_regular_bounded(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>, CliError> {
    let lmeta = std::fs::symlink_metadata(path)
        .map_err(|e| bad_input(format!("failed to stat {label} {}: {e}", path.display())))?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(bad_input(format!(
            "{label} {} must be a regular non-symlink file",
            path.display()
        )));
    }
    if lmeta.len() > max_bytes as u64 {
        return Err(invalid_sig(format!(
            "{label} {} exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    let file = File::open(path)
        .map_err(|e| bad_input(format!("failed to open {label} {}: {e}", path.display())))?;
    let fmeta = file
        .metadata()
        .map_err(|e| bad_input(format!("failed to fstat {label} {}: {e}", path.display())))?;
    if !fmeta.is_file() {
        return Err(bad_input(format!(
            "{label} {} is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(invalid_sig(format!(
                "{label} {} changed concurrently during open",
                path.display()
            )));
        }
    }
    let mut buf = Vec::with_capacity((lmeta.len() as usize).min(max_bytes));
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|e| bad_input(format!("failed to read {label} {}: {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(invalid_sig(format!(
            "{label} {} exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    Ok(buf)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// `hgy verify-release --version <vX.Y.Z> --sums <SHA384SUMS> --sig <SHA384SUMS.mldsa87.sig> [--file <artifact>]... [--pubkey-file <path>]`
pub(crate) fn cmd_verify_release(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut version: Option<String> = None;
    let mut sums_path: Option<PathBuf> = None;
    let mut sig_path: Option<PathBuf> = None;
    let mut pubkey_path: Option<PathBuf> = None;
    let mut explicit_files: Vec<PathBuf> = Vec::new();

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("version") => version = Some(next_str(parser)?),
            Long("sums") => {
                sums_path = Some(crate::expand_user_path(
                    parser.value().map_err(parse_arg_err)?,
                ));
            }
            Long("sig") => {
                sig_path = Some(crate::expand_user_path(
                    parser.value().map_err(parse_arg_err)?,
                ));
            }
            Long("pubkey-file") => {
                pubkey_path = Some(crate::expand_user_path(
                    parser.value().map_err(parse_arg_err)?,
                ));
            }
            Long("file") => {
                explicit_files.push(crate::expand_user_path(
                    parser.value().map_err(parse_arg_err)?,
                ));
            }
            other => return Err(crate::unexpected_arg_err("verify-release", other)),
        }
    }

    let mut missing: Vec<&str> = Vec::new();
    if version.is_none() {
        missing.push("--version <vX.Y.Z>");
    }
    if sums_path.is_none() {
        missing.push("--sums <SHA384SUMS>");
    }
    if sig_path.is_none() {
        missing.push("--sig <SHA384SUMS.mldsa87.sig>");
    }
    if !missing.is_empty() {
        return Err(bad_input(format!(
            "missing required flag(s): {} (download SHA384SUMS and SHA384SUMS.mldsa87.sig from https://hyperground.net/hgy/v<x.y.z>/)",
            missing.join(", ")
        )));
    }
    let Some(version) = version else {
        return Err(bad_input("missing required --version <vX.Y.Z>"));
    };
    validate_release_version_tag(&version).map_err(|e| bad_input(e.to_string()))?;
    let Some(sums_path) = sums_path else {
        return Err(bad_input("missing required --sums <SHA384SUMS>"));
    };
    let Some(sig_path) = sig_path else {
        return Err(bad_input("missing required --sig <SHA384SUMS.mldsa87.sig>"));
    };

    let (pubkey_bytes, pubkey_source) = match &pubkey_path {
        Some(path) => {
            let raw = read_regular_bounded(
                path,
                MAX_RELEASE_PUBKEY_FILE_BYTES,
                "release signing public key",
            )?;
            let pk = parse_release_signing_pubkey(&raw).map_err(|e| invalid_sig(e.to_string()))?;
            (pk, "file")
        }
        None => {
            let pk = parse_release_signing_pubkey(EMBEDDED_RELEASE_SIGNING_PUBKEY)
                .map_err(|e| invalid_sig(e.to_string()))?;
            (pk, "embedded")
        }
    };

    let sums_bytes = read_regular_bounded(&sums_path, MAX_SHA384SUMS_BYTES, "SHA384SUMS")?;
    let sig_raw = read_regular_bounded(&sig_path, MAX_RELEASE_SIG_FILE_BYTES, "release signature")?;
    let sig_bytes =
        parse_release_signature_bytes(&sig_raw).map_err(|e| invalid_sig(e.to_string()))?;

    // Verify the ML-DSA-87 signature FIRST over (version_tag, exact SHA384SUMS bytes) before
    // parsing or opening any release artifact files on disk.
    verify_release_checksums_v1(&pubkey_bytes, &version, &sums_bytes, &sig_bytes)
        .map_err(|e| invalid_sig(e.to_string()))?;

    let entries = parse_sha384sums(&sums_bytes).map_err(|e| invalid_sig(e.to_string()))?;
    let by_name: BTreeMap<&str, &str> = entries
        .iter()
        .map(|e| (e.filename.as_str(), e.sha384_hex.as_str()))
        .collect();

    let mut verified_files: Vec<serde_json::Value> = Vec::new();
    if explicit_files.is_empty() {
        let base_dir = sums_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        for entry in &entries {
            let artifact_path = base_dir.join(&entry.filename);
            let actual = verify_file_sha384(&artifact_path, &entry.filename, &entry.sha384_hex)
                .map_err(|e| invalid_sig(e.to_string()))?;
            verified_files.push(json!({
                "filename": entry.filename,
                "sha384_hex": actual,
            }));
        }
    } else {
        for artifact_path in &explicit_files {
            let basename = artifact_path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| {
                    invalid_sig(format!(
                        "release artifact path {} has no valid UTF-8 filename",
                        artifact_path.display()
                    ))
                })?;
            let Some(&expected_hex) = by_name.get(basename) else {
                return Err(invalid_sig(format!(
                    "release artifact `{basename}` is not listed in signed SHA384SUMS"
                )));
            };
            let actual =
                verify_file_sha384(artifact_path, basename, expected_hex).map_err(|e| match e {
                    bba_crypto::ReleaseVerifyError::Io(ref msg)
                        if !msg.contains("changed concurrently during open") =>
                    {
                        bad_input(format!(
                            "cannot read --file {}: {msg}",
                            artifact_path.display()
                        ))
                    }
                    other => invalid_sig(other.to_string()),
                })?;
            verified_files.push(json!({
                "filename": basename,
                "sha384_hex": actual,
            }));
        }
    }

    let pubkey_sha384_hex = hex_lower(&sha384(&pubkey_bytes));
    let sums_sha384_hex = hex_lower(&sha384(&sums_bytes));

    if opts.json_output {
        println!(
            "{}",
            json!({
                "verified": true,
                "version": version,
                "pubkey_source": pubkey_source,
                "pubkey_sha384_hex": pubkey_sha384_hex,
                "sums_sha384_hex": sums_sha384_hex,
                "files_verified": verified_files,
            })
        );
    } else {
        println!(
            "OK verified ML-DSA-87 release signature for {version} (pubkey={pubkey_source}, key_sha384={}...)",
            &pubkey_sha384_hex[..16]
        );
        for item in &verified_files {
            let fname = item["filename"].as_str().unwrap_or("");
            let digest = item["sha384_hex"].as_str().unwrap_or("");
            let short = digest.get(..16).unwrap_or(digest);
            println!("OK {short}...  {fname}");
        }
    }

    Ok(())
}
