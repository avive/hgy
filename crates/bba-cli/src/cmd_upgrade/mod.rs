//! Self-upgrade command (`hgy upgrade`) with offline ML-DSA-87 manifest verification,
//! bounded pure-Rust archive extraction, trust/quiescence preflight, and atomic rollback.

mod archive;
mod fs_replace;

use crate::CmdArgRef::*;
use crate::client::{BbaHttpClient, CliError};
use crate::cmd_verify_release::EMBEDDED_RELEASE_SIGNING_PUBKEY;
use crate::{GlobalOpts, bad_input, next_str};
use archive::{MAX_ARCHIVE_DOWNLOAD_BYTES, verify_and_extract_release_archive};
use bba_crypto::{
    MAX_RELEASE_SIG_FILE_BYTES, MAX_SHA384SUMS_BYTES, ct_eq, parse_release_signature_bytes,
    parse_release_signing_pubkey, parse_sha384sums, sha384, validate_release_version_tag,
    verify_release_checksums_v1,
};
use bba_proto::ErrorCode;
use bba_proto::versions::{compare_semver, parse_semver};
use fs_replace::{
    QuiescenceLockPaths, execute_atomic_upgrade, preflight_upgrade_target,
    probe_quiescence_locks_read_only,
};
use serde_json::json;
use std::cmp::Ordering;
use std::time::Duration;

const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");
const MANIFEST_OVERALL_TIMEOUT: Duration = Duration::from_secs(15);
const ARCHIVE_OVERALL_TIMEOUT: Duration = Duration::from_secs(300);
const ARCHIVE_LOW_SPEED_STALL_TIMEOUT: Duration = Duration::from_secs(10);

fn invalid_sig(msg: impl Into<String>) -> CliError {
    CliError::local(ErrorCode::InvalidSignature, msg)
}

const fn compile_target_triple() -> Option<&'static str> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        Some("aarch64-apple-darwin")
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        Some("x86_64-apple-darwin")
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        Some("x86_64-unknown-linux-musl")
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        Some("aarch64-unknown-linux-musl")
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
    )))]
    {
        None
    }
}

fn normalize_release_version(raw: &str, source_label: &str) -> Result<(String, String), CliError> {
    if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(bad_input(format!(
            "{source_label} must be a non-empty version like v0.1.10 or 0.1.10"
        )));
    }
    let semver_raw = raw.strip_prefix('v').unwrap_or(raw);
    if semver_raw.contains('+') {
        return Err(bad_input(format!(
            "{source_label} `{raw}` must not contain `+build` metadata"
        )));
    }
    let parsed = parse_semver(semver_raw).ok_or_else(|| {
        bad_input(format!(
            "{source_label} `{raw}` is not valid SemVer 2.0 (expected vX.Y.Z or X.Y.Z)"
        ))
    })?;
    let tag = format!("v{semver_raw}");
    validate_release_version_tag(&tag).map_err(|e| bad_input(e.to_string()))?;
    let _ = parsed;
    Ok((tag, semver_raw.to_string()))
}

fn is_hgy_home_env_set() -> bool {
    std::env::var_os("HGY_HOME")
        .is_some_and(|v| !v.as_encoded_bytes().iter().all(|b| b.is_ascii_whitespace()))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn load_release_verify_pubkey() -> Result<Vec<u8>, CliError> {
    #[cfg(feature = "test-doubles")]
    if let Some(raw_path) = std::env::var_os("HGY_TEST_RELEASE_PUBKEY_FILE")
        && !raw_path
            .as_encoded_bytes()
            .iter()
            .all(|b| b.is_ascii_whitespace())
    {
        use std::io::Read as _;
        let path = crate::expand_user_path(raw_path);
        let lmeta = std::fs::symlink_metadata(&path).map_err(|e| {
            invalid_sig(format!(
                "stat HGY_TEST_RELEASE_PUBKEY_FILE {}: {e}",
                path.display()
            ))
        })?;
        if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
            return Err(invalid_sig(format!(
                "HGY_TEST_RELEASE_PUBKEY_FILE {} must be a regular non-symlink file",
                path.display()
            )));
        }
        if lmeta.len() > bba_crypto::MAX_RELEASE_PUBKEY_FILE_BYTES as u64 {
            return Err(invalid_sig(
                "HGY_TEST_RELEASE_PUBKEY_FILE exceeds 16 KiB limit",
            ));
        }
        let file = std::fs::File::open(&path).map_err(|e| {
            invalid_sig(format!(
                "open HGY_TEST_RELEASE_PUBKEY_FILE {}: {e}",
                path.display()
            ))
        })?;
        let mut raw = Vec::new();
        file.take(bba_crypto::MAX_RELEASE_PUBKEY_FILE_BYTES as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(|e| {
                invalid_sig(format!(
                    "read HGY_TEST_RELEASE_PUBKEY_FILE {}: {e}",
                    path.display()
                ))
            })?;
        if raw.len() > bba_crypto::MAX_RELEASE_PUBKEY_FILE_BYTES {
            return Err(invalid_sig(
                "HGY_TEST_RELEASE_PUBKEY_FILE exceeds 16 KiB limit",
            ));
        }
        return parse_release_signing_pubkey(&raw).map_err(|e| invalid_sig(e.to_string()));
    }

    parse_release_signing_pubkey(EMBEDDED_RELEASE_SIGNING_PUBKEY)
        .map_err(|e| invalid_sig(e.to_string()))
}

/// `hgy upgrade [--version <vX.Y.Z>] [--allow-downgrade] [--dry-run] [--json]`
pub(crate) async fn cmd_upgrade(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut explicit_version: Option<String> = None;
    let mut allow_downgrade = false;
    let mut dry_run = false;

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("version") => explicit_version = Some(next_str(parser)?),
            Long("allow-downgrade") => allow_downgrade = true,
            Long("dry-run") => dry_run = true,
            other => return Err(crate::unexpected_arg_err("upgrade", other)),
        }
    }

    let Some(target_triple) = compile_target_triple() else {
        return Err(bad_input(
            "no official `hgy` release binary is published for this OS/architecture target; build from source with `cargo install --locked --git https://github.com/avive/hgy hgy`",
        )
        .with_hint("no_release_for_target"));
    };

    let explicit_parsed = explicit_version
        .as_deref()
        .map(|raw| normalize_release_version(raw, "--version"))
        .transpose()?;

    let client = BbaHttpClient::from_opts(opts);
    let canonical_origin = client.validate_https_transport_policy()?;

    let quiescence = QuiescenceLockPaths::from_opts(opts);
    let install_target = preflight_upgrade_target()?;

    let (target_tag, target_semver, discovered_headers) = match explicit_parsed {
        Some((tag, semver)) => (tag, semver, None),
        None => {
            let discovery = client.get_release_version_latest().await?;
            let (tag, semver) =
                normalize_release_version(&discovery.hgy_latest, "server hgy_latest")?;
            (tag, semver, Some(discovery.version_headers))
        }
    };

    let cmp = compare_semver(&target_semver, CLI_VERSION).ok_or_else(|| {
        bad_input(format!(
            "cannot compare release version `{target_semver}` against running version `{CLI_VERSION}`"
        ))
    })?;

    match cmp {
        Ordering::Equal => {
            if !dry_run {
                crate::version_skew::refresh_or_drop_cache_after_upgrade(
                    &canonical_origin,
                    discovered_headers.as_ref(),
                    true,
                );
            }
            if opts.json_output {
                println!(
                    "{}",
                    json!({
                        "from_version": CLI_VERSION,
                        "to_version": target_semver,
                        "target": target_triple,
                        "path": install_target.live_exe.display().to_string(),
                        "upgraded": false,
                        "already_current": true,
                        "dry_run": dry_run,
                        "signature": "not_checked",
                        "restart_needed": false,
                    })
                );
            } else {
                println!(
                    "hgy {CLI_VERSION} at {} is already current ({target_tag})",
                    install_target.live_exe.display()
                );
            }
            return Ok(());
        }
        Ordering::Less => {
            if !allow_downgrade {
                return Err(bad_input(format!(
                    "refusing to downgrade `hgy` from `{CLI_VERSION}` to `{target_semver}` without `--allow-downgrade`"
                ))
                .with_hint("downgrade_needs_flag"));
            }
            if let Some(sv) = parse_semver(&target_semver)
                && (sv.major, sv.minor, sv.patch) < (0, 1, 11)
                && is_hgy_home_env_set()
            {
                return Err(bad_input(format!(
                    "cannot downgrade to `{target_semver}` while `HGY_HOME` is set (`0.1.10` has no `HGY_HOME` support); unset `HGY_HOME` and use explicit `--keystore` / `--mls-state` or `~/.hgy` paths before downgrading"
                ))
                .with_hint("downgrade_incompatible_state"));
            }
        }
        Ordering::Greater => {}
    }

    // Real binary replacement requires quiescence from running `hgy watch` and local state locks;
    // already-current and `--dry-run` invocations return above or never replace files.
    if !dry_run {
        let quiescence_for_probe = quiescence.clone();
        let euid = install_target.probe_euid();
        crate::blocking_io::run_blocking("probe upgrade quiescence locks", move || {
            probe_quiescence_locks_read_only(&quiescence_for_probe, euid)
        })
        .await?;
    }

    let sums_url_path = format!("/hgy/{target_tag}/SHA384SUMS");
    let sig_url_path = format!("/hgy/{target_tag}/SHA384SUMS.mldsa87.sig");
    let archive_name = format!("hgy-{target_tag}-{target_triple}.tar.gz");
    let archive_url_path = format!("/hgy/{target_tag}/{archive_name}");

    if !opts.json_output {
        println!("checking release {target_tag} for {target_triple}");
    }

    let sums_bytes = client
        .get_release_bytes_bounded(
            &sums_url_path,
            "text/plain; charset=utf-8, */*;q=0.8",
            MANIFEST_OVERALL_TIMEOUT,
            None,
            MAX_SHA384SUMS_BYTES,
        )
        .await?;
    let sig_raw = client
        .get_release_bytes_bounded(
            &sig_url_path,
            "application/octet-stream, text/plain;q=0.8",
            MANIFEST_OVERALL_TIMEOUT,
            None,
            MAX_RELEASE_SIG_FILE_BYTES,
        )
        .await?;

    let pubkey = load_release_verify_pubkey()?;
    let sig_bytes =
        parse_release_signature_bytes(&sig_raw).map_err(|e| invalid_sig(e.to_string()))?;
    verify_release_checksums_v1(&pubkey, &target_tag, &sums_bytes, &sig_bytes)
        .map_err(|e| invalid_sig(e.to_string()))?;

    let sums_sha384 = hex_lower(&sha384(&sums_bytes));
    if !opts.json_output {
        println!(
            "verified ML-DSA-87 signature on {target_tag}/SHA384SUMS (sha384={}...)",
            &sums_sha384[..16]
        );
    }

    let entries = parse_sha384sums(&sums_bytes).map_err(|e| invalid_sig(e.to_string()))?;
    let expected_archive_sha384 = entries
        .iter()
        .find(|e| e.filename == archive_name)
        .map(|e| e.sha384_hex.as_str())
        .ok_or_else(|| {
            invalid_sig(format!(
                "signed {target_tag}/SHA384SUMS does not contain `{archive_name}`"
            ))
        })?;

    let archive_bytes = client
        .get_release_bytes_bounded(
            &archive_url_path,
            "application/gzip, application/octet-stream",
            ARCHIVE_OVERALL_TIMEOUT,
            Some(ARCHIVE_LOW_SPEED_STALL_TIMEOUT),
            MAX_ARCHIVE_DOWNLOAD_BYTES,
        )
        .await?;

    let actual_archive_sha384 = hex_lower(&sha384(&archive_bytes));
    if !ct_eq(
        actual_archive_sha384.as_bytes(),
        expected_archive_sha384.as_bytes(),
    ) {
        return Err(invalid_sig(format!(
            "SHA-384 mismatch for `{archive_name}` (expected {expected_archive_sha384}, got {actual_archive_sha384})"
        )));
    }

    let extracted = verify_and_extract_release_archive(&archive_bytes, &target_tag, target_triple)?;
    if !opts.json_output {
        println!(
            "verified SHA-384 and archive layout for {archive_name} (sha384={}...)",
            &actual_archive_sha384[..16]
        );
    }

    if dry_run {
        if opts.json_output {
            println!(
                "{}",
                json!({
                    "from_version": CLI_VERSION,
                    "to_version": target_semver,
                    "target": target_triple,
                    "path": install_target.live_exe.display().to_string(),
                    "upgraded": false,
                    "already_current": false,
                    "dry_run": true,
                    "signature": "verified",
                    "sums_sha384": sums_sha384,
                    "archive_sha384": actual_archive_sha384,
                    "restart_needed": false,
                })
            );
        } else {
            println!(
                "dry-run: verified `{archive_name}`; would replace {} (zero files modified)",
                install_target.live_exe.display()
            );
        }
        return Ok(());
    }

    execute_atomic_upgrade(
        &install_target,
        &quiescence,
        extracted.binary_bytes,
        &target_semver,
    )
    .await?;

    crate::version_skew::refresh_or_drop_cache_after_upgrade(
        &canonical_origin,
        discovered_headers.as_ref(),
        false,
    );

    let prev_str = install_target.previous_path.display().to_string();
    if opts.json_output {
        println!(
            "{}",
            json!({
                "from_version": CLI_VERSION,
                "to_version": target_semver,
                "target": target_triple,
                "path": install_target.live_exe.display().to_string(),
                "upgraded": true,
                "already_current": false,
                "dry_run": false,
                "signature": "verified",
                "sums_sha384": sums_sha384,
                "archive_sha384": actual_archive_sha384,
                "previous_path": prev_str,
                "restart_needed": true,
            })
        );
    } else {
        println!("backed up previous binary to {prev_str}");
        println!(
            "upgraded hgy {CLI_VERSION} -> {target_semver} at {}; restart any running hgy process to use the new binary",
            install_target.live_exe.display()
        );
    }

    Ok(())
}
