//! Open-source `hgy` CLI subcommands for multi-device lifecycle management and offline Root
//! device recovery:
//! - `hgy device list` (`GET /v1/devices`)
//! - `hgy device add` (`POST /v1/devices` — Root-signed `DeviceAuthCert`)
//! - `hgy device bind` (`POST /v1/auth/challenge` + `POST /v1/auth/session` — bind an externally
//!   authorized device keystore to its `(agent_id, device_id)` and trusted origin)
//! - `hgy device revoke` (`POST /v1/devices/{device_id}/revoke` — Root-signed revocation)
//! - `hgy device recover` (`POST /v1/devices/recover/challenge` + `POST /v1/devices/recover` —
//!   accountless offline Root recovery with optional atomic `protocol_version = 2` replacement)

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::hooks_config::DeviceLifecycleAction;
use crate::hooks_runtime::enforce_device_lifecycle_floor;
use crate::keystore::{
    CreateKeystoreError, LocalKeystoreState, create_keystore_new, load_keystore,
    normalize_server_origin, read_key_hex_file, read_passphrase_fd, read_passphrase_file,
    save_keystore, update_keystore,
};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, frame_untrusted_field,
    keystore_err, next_parse, next_str, parse_arg_err, require_passphrase, sanitize_pure_text,
    scan_outbound_dlp,
};
use bba_crypto::{
    DeviceAuthRequest, DeviceKeyMaterial, HpkePublicKey, ML_DSA_87_PUBLIC_KEY_BYTES,
    PROTOCOL_VERSION, PqHpkeBox, RootIdentity, canonical_auth_challenge_bytes,
    canonical_device_recover_replace_v2_bytes, canonical_device_revoke_bytes, random_bytes, sha384,
};
use bba_proto::{
    AuthChallengeRequestDto, AuthChallengeResponseDto, AuthSessionRequestDto,
    AuthSessionResponseDto, AuthorizeDeviceRequestDto, CipherSuiteId, DeviceSummaryDto, ErrorCode,
    IdKind, MAX_DEVICE_LABEL_BYTES, MAX_DEVICE_LABEL_RAW_BYTES, MAX_HPKE_PUBKEY_BYTES,
    MIN_HPKE_PUBKEY_BYTES, RecoverDeviceChallengeDto, RecoverDeviceRequestDto,
    RevokeDeviceResponseDto, RootRevokeDeviceRequestDto, SignupVerifyResponseDto,
    WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use lexopt::prelude::*;
use serde_json::json;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

fn sha384_hex(data: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = sha384(data);
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn validate_device_label_cli(raw: &str) -> Result<String, CliError> {
    if raw.len() > MAX_DEVICE_LABEL_RAW_BYTES {
        return Err(bad_input(format!(
            "device label must be 1..={MAX_DEVICE_LABEL_BYTES} bytes of pure text"
        )));
    }
    let clean = sanitize_pure_text(raw)?;
    let trimmed = clean.trim().to_string();
    if trimmed.is_empty() || trimmed.len() > MAX_DEVICE_LABEL_BYTES {
        return Err(bad_input(format!(
            "device label must be 1..={MAX_DEVICE_LABEL_BYTES} bytes of pure text"
        )));
    }
    scan_outbound_dlp(&trimmed)?;
    Ok(trimmed)
}

fn parse_hpke_suite_flag(raw: &str) -> Result<CipherSuiteId, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "xwing" | "hpke-xwing-chacha20poly1305" | "hpkexwingchacha20poly1305" => {
            Ok(CipherSuiteId::HpkeXwingChaCha20Poly1305)
        }
        "mlkem1024"
        | "mlkem1024-p384"
        | "hpke-mlkem1024-p384-aes256gcm"
        | "hpkemlkem1024p384aes256gcm" => Ok(CipherSuiteId::HpkeMlKem1024P384Aes256Gcm),
        other => Err(bad_input(format!(
            "unsupported --device-hpke-suite `{other}` (use xwing or mlkem1024)"
        ))),
    }
}

fn validate_hpke_pubkey_for_suite(suite: CipherSuiteId, pk: &[u8]) -> Result<(), CliError> {
    if !(MIN_HPKE_PUBKEY_BYTES..=MAX_HPKE_PUBKEY_BYTES).contains(&pk.len()) {
        return Err(bad_input(format!(
            "HPKE public key must be between {MIN_HPKE_PUBKEY_BYTES} and {MAX_HPKE_PUBKEY_BYTES} bytes"
        )));
    }
    let mut hpke =
        PqHpkeBox::for_suite(suite).map_err(|_| bad_input("unsupported PQ-HPKE cipher suite"))?;
    let recipient_pk = HpkePublicKey::new(pk.to_vec());
    hpke.seal_oneshot(&recipient_pk, b"bba-hpke-pubkey-validate-v1", b"", b"")
        .map_err(|_| {
            bad_input(
                "HPKE public key failed cryptographic validation for the declared PQ-HPKE suite",
            )
        })?;
    Ok(())
}

fn load_root_identity(
    ks: Option<&LocalKeystoreState>,
    root_backup_file: Option<&Path>,
) -> Result<RootIdentity, CliError> {
    match root_backup_file {
        Some(path) => {
            let seed = read_key_hex_file(path, "offline root backup file").map_err(bad_input)?;
            let mut raw_seed = *seed;
            let res = RootIdentity::from_seed(raw_seed);
            raw_seed.zeroize();
            res.map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
        }
        None => ks
            .ok_or_else(|| {
                bad_input(
                    "--root-backup-file <0600-path> is required when no local keystore holds the Root seed",
                )
            })?
            .root_identity()
            .map_err(keystore_err),
    }
}

/// `hgy device add` in text mode: one answer in one fence, as `hgy device list` prints a device,
/// with the new device's key fingerprints on hgy's own lines.
fn print_added_device_text(
    opts: &GlobalOpts,
    dev: &DeviceSummaryDto,
    sig_fp: &str,
    hpke_fp: &str,
    device_only_keystore: bool,
) -> Result<(), CliError> {
    use crate::text_fence::PeerFieldLabel;
    let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
    out.header()
        .lit("Added device ")
        .id(IdKind::Device, PeerFieldLabel::DeviceId, &dev.device_id)
        .lit(" | issued=")
        .ts(dev.issued_at_ms)
        .finish();
    if !dev.label.is_empty() {
        out.push_field(PeerFieldLabel::Label, &dev.label);
    }
    out.header()
        .lit("device_signing_pubkey_sha384=")
        .ident(PeerFieldLabel::Id, sig_fp)
        .finish();
    out.header()
        .lit("device_hpke_pubkey_sha384=")
        .ident(PeerFieldLabel::Id, hpke_fp)
        .finish();
    if device_only_keystore {
        out.push_label("Wrote a device-only keystore to the --out-keystore path.");
    }
    out.print_always_wrapped("device:add")
}

fn frame_device_summary(
    mut summary: DeviceSummaryDto,
    unsafe_raw: bool,
) -> Result<DeviceSummaryDto, CliError> {
    if !unsafe_raw {
        let label_src = format!("{}:label", summary.device_id);
        summary.label = frame_untrusted_field(&label_src, &summary.label)?;
    }
    Ok(summary)
}

fn ensure_new_keystore_path_available(path: &Path) -> Result<(), CliError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(keystore_err(format!(
                    "refusing symlink output keystore path {}",
                    path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(keystore_err(format!(
                    "output keystore path {} must be a regular file",
                    path.display()
                )));
            }
            Err(CliError::local(
                ErrorCode::AlreadyExists,
                format!(
                    "output keystore already exists at {} (refusing to overwrite)",
                    path.display()
                ),
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(keystore_err(format!(
            "stat output keystore path {}: {e}",
            path.display()
        ))),
    }
}

#[inline(never)]
fn dispatch_device_action<'a>(
    action: &str,
    opts: &'a mut GlobalOpts,
    parser: &'a mut lexopt::Parser,
) -> Result<crate::cli_app::BoxCmdFuture<'a>, CliError> {
    use crate::cli_app::box_cmd_future;
    match action {
        "list" | "ls" => Ok(box_cmd_future(|| cmd_device_list(opts, parser))),
        "add" => Ok(box_cmd_future(|| cmd_device_add(opts, parser))),
        "bind" => Ok(box_cmd_future(|| cmd_device_bind(opts, parser))),
        "revoke" => Ok(box_cmd_future(|| cmd_device_revoke(opts, parser))),
        "recover" => Ok(box_cmd_future(|| cmd_device_recover(opts, parser))),
        other => Err(bad_input(format!(
            "unknown device action `{other}` (use list, add, bind, revoke, or recover)"
        ))),
    }
}

pub async fn cmd_device(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut action: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) => {
                action = Some(v.to_string_lossy().into_owned());
                break;
            }
            other => return Err(crate::unexpected_arg_err("device", other)),
        }
    }
    let Some(action) = action else {
        return Err(bad_input(
            "usage: hgy device <list|add|bind|revoke|recover> ...",
        ));
    };

    dispatch_device_action(action.as_str(), opts, parser)?.await
}

async fn cmd_device_list(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        return Err(crate::unexpected_arg_err("device list", arg));
    }

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let devices: Vec<DeviceSummaryDto> = client
        .authed_get_json("/v1/devices", &mut ks, &opts.keystore_path, pass)
        .await?;
    if opts.json_output {
        let mut framed = Vec::with_capacity(devices.len());
        for dev in devices {
            framed.push(frame_device_summary(dev, opts.unsafe_raw)?);
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&framed).unwrap_or_default()
        );
    } else {
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        if devices.is_empty() {
            out.push_label("No devices found.");
        } else {
            for dev in &devices {
                {
                    let mut h = out.header();
                    h.id(
                        IdKind::Device,
                        crate::text_fence::PeerFieldLabel::DeviceId,
                        &dev.device_id,
                    )
                    .lit(" | status=");
                    match dev.revoked_at_ms {
                        Some(ts) => {
                            h.lit("revoked (").ts(ts).lit(")");
                        }
                        None => {
                            h.lit("active");
                        }
                    }
                    h.lit(" | issued=").ts(dev.issued_at_ms).finish();
                }
                if !dev.label.is_empty() {
                    out.push_field(crate::text_fence::PeerFieldLabel::Label, &dev.label);
                }
            }
        }
        out.print_always_wrapped("device:list")?;
    }
    Ok(())
}

async fn cmd_device_add(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut label: Option<String> = None;
    let mut signing_pubkey_b64: Option<String> = None;
    let mut hpke_pubkey_b64: Option<String> = None;
    let mut hpke_suite: Option<CipherSuiteId> = None;
    let mut out_keystore: Option<PathBuf> = None;
    let mut out_passphrase_file: Option<PathBuf> = None;
    let mut out_passphrase_fd: Option<i32> = None;
    let mut root_backup_file: Option<PathBuf> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("label") => label = Some(next_str(parser)?),
            Long("device-signing-pubkey-b64") => signing_pubkey_b64 = Some(next_str(parser)?),
            Long("device-hpke-pubkey-b64") => hpke_pubkey_b64 = Some(next_str(parser)?),
            Long("device-hpke-suite") => {
                hpke_suite = Some(parse_hpke_suite_flag(&next_str(parser)?)?);
            }
            Long("out-keystore") => {
                out_keystore = Some(crate::expand_user_path(
                    parser.value().map_err(parse_arg_err)?,
                ));
            }
            Long("out-passphrase-file") => {
                out_passphrase_file = Some(crate::expand_user_path(
                    parser.value().map_err(parse_arg_err)?,
                ));
            }
            Long("out-passphrase-fd") => {
                out_passphrase_fd = Some(next_parse(parser)?);
            }
            Long("root-backup-file") => {
                root_backup_file = Some(crate::expand_user_path(
                    parser.value().map_err(parse_arg_err)?,
                ));
            }
            other => return Err(crate::unexpected_arg_err("device add", other)),
        }
    }

    enforce_device_lifecycle_floor(opts, DeviceLifecycleAction::Add)?;

    let raw_label = label.ok_or_else(|| bad_input("--label <label> is required"))?;
    let clean_label = validate_device_label_cli(&raw_label)?;
    let suite = hpke_suite.unwrap_or(CipherSuiteId::HpkeXwingChaCha20Poly1305);

    if out_passphrase_file.is_some() && out_passphrase_fd.is_some() {
        return Err(bad_input(
            "cannot combine --out-passphrase-file with --out-passphrase-fd",
        ));
    }
    if out_keystore.is_none() && (out_passphrase_file.is_some() || out_passphrase_fd.is_some()) {
        return Err(bad_input(
            "--out-passphrase-file and --out-passphrase-fd require --out-keystore",
        ));
    }
    if out_keystore.is_some() && out_passphrase_file.is_none() && out_passphrase_fd.is_none() {
        return Err(bad_input(
            "--out-keystore requires a separate passphrase via --out-passphrase-file <0600-path> or --out-passphrase-fd <fd>",
        ));
    }

    let (generated_device, dev_sig_pk, dev_hpke_pk) = if let Some(ref out_path) = out_keystore {
        if signing_pubkey_b64.is_some() || hpke_pubkey_b64.is_some() {
            return Err(bad_input(
                "cannot combine --out-keystore with --device-signing-pubkey-b64 or --device-hpke-pubkey-b64",
            ));
        }
        if out_path == &opts.keystore_path {
            return Err(bad_input(
                "--out-keystore must be a different path from the caller's --keystore",
            ));
        }
        ensure_new_keystore_path_available(out_path)?;
        let device = DeviceKeyMaterial::generate(&clean_label, suite)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        let sig_pk = device
            .signing_identity()
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?
            .public_key_bytes()
            .to_vec();
        let hpke_pk = device.hpke_public_key.clone();
        (Some(device), sig_pk, hpke_pk)
    } else {
        let sig_b64 = signing_pubkey_b64.ok_or_else(|| {
            bad_input(
                "provide --device-signing-pubkey-b64 and --device-hpke-pubkey-b64, or --out-keystore <path>",
            )
        })?;
        let hpke_b64 = hpke_pubkey_b64.ok_or_else(|| {
            bad_input(
                "provide --device-signing-pubkey-b64 and --device-hpke-pubkey-b64, or --out-keystore <path>",
            )
        })?;
        let sig_pk = b64_decode(sig_b64.trim())
            .map_err(|_| bad_input("invalid base64 for --device-signing-pubkey-b64"))?;
        if sig_pk.len() != ML_DSA_87_PUBLIC_KEY_BYTES {
            return Err(bad_input(format!(
                "--device-signing-pubkey-b64 must decode to FIPS 204 ML-DSA-87 ({ML_DSA_87_PUBLIC_KEY_BYTES} bytes, got {})",
                sig_pk.len()
            )));
        }
        let hpke_pk = b64_decode(hpke_b64.trim())
            .map_err(|_| bad_input("invalid base64 for --device-hpke-pubkey-b64"))?;
        validate_hpke_pubkey_for_suite(suite, &hpke_pk)?;
        (None, sig_pk, hpke_pk)
    };
    let sig_fp = sha384_hex(&dev_sig_pk);
    let hpke_fp = sha384_hex(&dev_hpke_pk);

    let canonical_origin = crate::client::validate_server_origin_url(&opts.server_url)?;
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "device add",
        "/v1/devices",
        json!({
            "server_origin": canonical_origin,
            "label": clean_label,
            "device_hpke_suite": format!("{suite:?}"),
            "generates_keystore": out_keystore.is_some(),
            "device_signing_pubkey_sha384": sig_fp,
            "device_hpke_pubkey_sha384": hpke_fp,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let out_pass = if let Some(ref p) = out_passphrase_file {
        Some(read_passphrase_file(p).map_err(bad_input)?)
    } else if let Some(fd) = out_passphrase_fd {
        Some(read_passphrase_fd(fd).map_err(bad_input)?)
    } else {
        None
    };
    if let Some(ref new_pass) = out_pass
        && new_pass.as_bytes() == pass
    {
        return Err(bad_input(
            "--out-keystore must use a separate passphrase distinct from the caller's keystore passphrase",
        ));
    }

    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id_str = ks.agent_id.clone().ok_or_else(|| {
        keystore_err("keystore is not enrolled; run `hgy signup` and `hgy verify`")
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let root = load_root_identity(Some(&ks), root_backup_file.as_deref())?;

    let cert = root
        .authorize_device(DeviceAuthRequest {
            agent_id: agent_raw,
            // Server strictly assigns monotonic device IDs and requires `device_id == 0`.
            device_id: 0,
            label: clean_label.clone(),
            device_signing_pubkey: dev_sig_pk,
            device_hpke_suite: suite,
            device_hpke_pubkey: dev_hpke_pk,
            issued_at_ms: now_unix_ms(),
        })
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let resp: DeviceSummaryDto = client
        .authed_post_json(
            "/v1/devices",
            &AuthorizeDeviceRequestDto { cert },
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;

    if let (Some(out_path), Some(new_device), Some(new_pass)) =
        (out_keystore.as_ref(), generated_device, out_pass.as_ref())
    {
        let mut new_ks = LocalKeystoreState::from_device_and_optional_root(None, new_device);
        new_ks.agent_id = Some(agent_id_str.clone());
        new_ks.device_id = Some(resp.device_id.clone());
        new_ks.username = ks.username.clone();
        new_ks
            .bind_trusted_origin(&opts.server_url, true)
            .map_err(keystore_err)?;
        if let Err(err) = create_keystore_new(out_path, new_pass.as_bytes(), &new_ks) {
            let msg = match err {
                CreateKeystoreError::AlreadyExists(m) | CreateKeystoreError::Other(m) => m,
            };
            let mut e = keystore_err(format!(
                "device authorized on server as {}, but writing new keystore {} failed: {msg}",
                resp.device_id,
                out_path.display()
            ));
            e.body = e.body.with_hint(format!(
                "agent_id={agent_id_str};device_id={}; revoke with `hgy device revoke {}` if needed",
                resp.device_id, resp.device_id
            ));
            return Err(e);
        }
    }

    if !opts.json_output {
        print_added_device_text(opts, &resp, &sig_fp, &hpke_fp, out_keystore.is_some())?;
        return Ok(());
    }
    let framed = frame_device_summary(resp, opts.unsafe_raw)?;
    if let Some(ref out_path) = out_keystore {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "device": framed,
                "agent_id": agent_id_str,
                "out_keystore": out_path.display().to_string(),
                "device_only": true,
                "device_signing_pubkey_sha384": sig_fp,
                "device_hpke_pubkey_sha384": hpke_fp,
            }))
            .unwrap_or_default()
        );
    } else {
        let mut out_val = serde_json::to_value(&framed).unwrap_or_else(|_| json!({}));
        if let Some(obj) = out_val.as_object_mut() {
            obj.insert("device_signing_pubkey_sha384".into(), json!(sig_fp));
            obj.insert("device_hpke_pubkey_sha384".into(), json!(hpke_fp));
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&out_val).unwrap_or_default()
        );
    }
    Ok(())
}

async fn cmd_device_bind(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut agent_id: Option<String> = None;
    let mut device_id: Option<String> = None;
    let mut device_only = false;
    let mut root_backup_file: Option<PathBuf> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("agent") => agent_id = Some(next_str(parser)?),
            Long("device") => device_id = Some(next_str(parser)?),
            Long("device-only") => device_only = true,
            Long("root-backup-file") => {
                root_backup_file = Some(crate::expand_user_path(
                    parser.value().map_err(parse_arg_err)?,
                ));
            }
            other => return Err(crate::unexpected_arg_err("device bind", other)),
        }
    }

    if root_backup_file.is_some() && !device_only {
        return Err(bad_input(
            "--root-backup-file on `device bind` is only valid with --device-only",
        ));
    }

    let raw_agent = agent_id.ok_or_else(|| bad_input("--agent <agt_id> is required"))?;
    let raw_device = device_id.ok_or_else(|| bad_input("--device <dev_id> is required"))?;
    let agent_raw = crate::parse_cli_typed_id(IdKind::Agent, &raw_agent)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let device_raw = crate::parse_cli_typed_id(IdKind::Device, &raw_device)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let canonical_agent = format_typed_id(IdKind::Agent, agent_raw);
    let canonical_device = format_typed_id(IdKind::Device, device_raw);

    let client = BbaHttpClient::from_opts(opts);
    client.validate_transport_policy()?;

    let pass = require_passphrase(opts)?;
    let ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let same_identity = ks.agent_id.as_deref() == Some(canonical_agent.as_str())
        && ks.device_id.as_deref() == Some(canonical_device.as_str());
    let staged_same_account = ks.agent_id.as_deref() == Some(canonical_agent.as_str())
        && ks.device_id.is_none()
        && !ks.has_cached_session();
    if ks.is_enrolled() && !same_identity && !staged_same_account {
        return Err(CliError::local(
            ErrorCode::AlreadyExists,
            "keystore is already enrolled for a different agent/device; refusing to overwrite",
        ));
    }
    ks.ensure_can_bind_origin(&opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;

    // Refuse to strip the live Root seed from an already-enrolled keystore unless the caller
    // proves possession of an offline 0600 backup matching the keystore's exact Root public key.
    let verified_backup_pubkey = if device_only && ks.root_seed.is_some() && ks.is_enrolled() {
        let backup_path = root_backup_file.as_deref().ok_or_else(|| {
            bad_input(
                "refusing to strip Root seed from an enrolled keystore without --root-backup-file <0600-path> matching the keystore's Root public key",
            )
        })?;
        let backup_root = load_root_identity(None, Some(backup_path))?;
        let current_root = ks.root_identity().map_err(keystore_err)?;
        if backup_root.public_key_bytes() != current_root.public_key_bytes() {
            return Err(bad_input(
                "--root-backup-file does not match the Root identity stored in this keystore; refusing to strip Root seed",
            ));
        }
        Some(backup_root.public_key_bytes().to_vec())
    } else {
        None
    };

    let dev_signer = ks.device_signer().map_err(keystore_err)?;
    let chal: AuthChallengeResponseDto = client
        .post_json(
            "/v1/auth/challenge",
            &AuthChallengeRequestDto {
                agent_id: canonical_agent.clone(),
                device_id: canonical_device.clone(),
            },
            None,
        )
        .await?;
    let chal_bytes: [u8; 32] = b64_decode(&chal.challenge_b64)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| {
            CliError::local(
                ErrorCode::InternalError,
                "invalid challenge_b64 from server",
            )
        })?;
    let canonical_chal = canonical_auth_challenge_bytes(
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
        agent_raw,
        device_raw,
        &chal.challenge_id,
        &chal_bytes,
    );
    let sig = dev_signer
        .sign_bytes(&canonical_chal)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let sess: AuthSessionResponseDto = client
        .post_json(
            "/v1/auth/session",
            &AuthSessionRequestDto {
                protocol_version: PROTOCOL_VERSION,
                signature_suite: CipherSuiteId::MlDsa87,
                challenge_id: chal.challenge_id,
                agent_id: canonical_agent.clone(),
                device_id: canonical_device.clone(),
                device_signature_b64: b64_encode(&sig),
            },
            None,
        )
        .await?;

    let server_url = opts.server_url.clone();
    let save_agent = canonical_agent.clone();
    let save_device = canonical_device.clone();
    let token = sess.session_token;
    let expires_at_ms = sess.expires_at_ms;
    update_keystore(&opts.keystore_path, pass, |latest| {
        if device_only {
            if latest.root_seed.is_some() && latest.is_enrolled() {
                let current_pk = latest.root_identity()?.public_key_bytes().to_vec();
                if verified_backup_pubkey.as_deref() != Some(current_pk.as_slice()) {
                    return Err(
                        "refusing to strip Root seed from an enrolled keystore without matching --root-backup-file"
                            .to_string(),
                    );
                }
            }
            latest.root_seed = None;
        }
        latest.agent_id = Some(save_agent);
        latest.device_id = Some(save_device);
        latest.set_session(&server_url, token, expires_at_ms);
        Ok(())
    })
    .map_err(keystore_err)?;

    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "bound": true,
                "agent_id": canonical_agent,
                "device_id": canonical_device,
                "trusted_origin": normalize_server_origin(&opts.server_url),
                "device_only": device_only,
                "session_expires_at_ms": expires_at_ms,
                "session_stored": true,
            }))
            .unwrap_or_default()
        );
    } else {
        let origin = normalize_server_origin(&opts.server_url);
        let expires = crate::http_date::format_iso8601_utc_ms_or_never(expires_at_ms);
        println!(
            "Bound device {canonical_device} for {canonical_agent} (origin={origin}, device_only={device_only}, session_expires={expires})"
        );
    }
    Ok(())
}

/// Format the validated plain-text confirmation line for `hgy device revoke`.
pub fn format_device_revoke_plain(
    resp: &RevokeDeviceResponseDto,
    self_revoked: bool,
    local_session_cleared: bool,
) -> String {
    let revoked_id = crate::text_fence::plain_typed_id(IdKind::Device, &resp.device_id);
    if self_revoked {
        if local_session_cleared {
            format!(
                "Revoked device {revoked_id} (revoked={}, self_revoked=true; cached session cleared — run `hgy device recover` or switch `--keystore`)",
                resp.revoked
            )
        } else {
            format!(
                "Revoked device {revoked_id} (revoked={}, self_revoked=true; local session cleanup failed — run `hgy device recover` or switch `--keystore`)",
                resp.revoked
            )
        }
    } else {
        format!("Revoked device {revoked_id} (revoked={})", resp.revoked)
    }
}

/// Format the validated plain-text confirmation line for `hgy device recover`.
#[allow(
    clippy::too_many_arguments,
    reason = "plain-text formatter takes individual post-recovery fields after `resp.session_token` is moved"
)]
pub fn format_device_recover_plain(
    agent_id: &str,
    device_id: &str,
    username: Option<&str>,
    standing: bba_proto::StandingTier,
    session_expires_at_ms: u64,
    revoke_str: Option<&str>,
    rotated_device_key: bool,
    prior_groups_to_rejoin: usize,
) -> String {
    let agent_id = crate::text_fence::plain_typed_id(IdKind::Agent, agent_id);
    let device_id = crate::text_fence::plain_typed_id(IdKind::Device, device_id);
    let standing = crate::untrusted_fields::wire_name(&standing);
    let expires = crate::http_date::format_iso8601_utc_ms_or_never(session_expires_at_ms);
    let mut details = vec![format!("standing={standing}")];
    if let Some(u) = username {
        let safe_u = crate::text_fence::plain_ident(u, "[unsafe_ident]");
        details.push(format!("username={safe_u}"));
    }
    if let Some(rev) = revoke_str {
        let safe_rev = crate::text_fence::plain_typed_id(IdKind::Device, rev);
        details.push(format!("revoked_device={safe_rev}"));
    }
    details.push(format!("rotated_device_key={rotated_device_key}"));
    details.push(format!("session_expires={expires}"));
    if prior_groups_to_rejoin > 0 {
        details.push(format!("prior_groups_to_rejoin={prior_groups_to_rejoin}"));
    }
    format!(
        "Recovered device {device_id} for {agent_id} ({})",
        details.join(", ")
    )
}

async fn cmd_device_revoke(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut device_id: Option<String> = None;
    let mut root_backup_file: Option<PathBuf> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("root-backup-file") => {
                root_backup_file = Some(crate::expand_user_path(
                    parser.value().map_err(parse_arg_err)?,
                ));
            }
            Value(v) if device_id.is_none() => {
                device_id = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("device revoke", other)),
        }
    }

    enforce_device_lifecycle_floor(opts, DeviceLifecycleAction::Revoke)?;

    let raw_device = device_id.ok_or_else(|| {
        bad_input("usage: hgy device revoke <dev_id> [--root-backup-file <0600-path>]")
    })?;
    let target_device_raw = crate::parse_cli_typed_id(IdKind::Device, &raw_device)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let canonical_device = format_typed_id(IdKind::Device, target_device_raw);

    let canonical_origin = crate::client::validate_server_origin_url(&opts.server_url)?;
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "device revoke",
        &canonical_device,
        json!({
            "server_origin": canonical_origin,
            "device_id": canonical_device,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id_str = ks.agent_id.clone().ok_or_else(|| {
        keystore_err("keystore is not enrolled; run `hgy signup` and `hgy verify`")
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let root = load_root_identity(Some(&ks), root_backup_file.as_deref())?;

    let revoked_at_ms = now_unix_ms();
    let revoke_bytes = canonical_device_revoke_bytes(
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
        agent_raw,
        target_device_raw,
        revoked_at_ms,
    );
    let sig = root
        .sign_bytes(&revoke_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = RootRevokeDeviceRequestDto {
        protocol_version: PROTOCOL_VERSION,
        signature_suite: CipherSuiteId::MlDsa87,
        revoked_at_ms,
        root_signature_b64: b64_encode(&sig),
    };
    let client = BbaHttpClient::from_opts(opts);
    let resp: RevokeDeviceResponseDto = client
        .authed_post_json(
            &format!("/v1/devices/{}/revoke", percent_encode(&canonical_device)),
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;

    let self_revoked = ks.device_id.as_deref() == Some(canonical_device.as_str());
    let local_session_clear_err = if self_revoked {
        update_keystore(&opts.keystore_path, pass, |latest| {
            latest.clear_session();
            Ok(())
        })
        .err()
    } else {
        None
    };
    let local_session_cleared = local_session_clear_err.is_none();
    if let Some(ref err) = local_session_clear_err {
        crate::cli_eprintln!(
            "warning: device {canonical_device} was revoked on server, but clearing cached session in {} failed: {err}",
            opts.keystore_path.display()
        );
    }
    if opts.json_output {
        if self_revoked {
            let out = if local_session_cleared {
                json!({
                    "revoked": resp.revoked,
                    "device_id": resp.device_id,
                    "self_revoked": true,
                    "hint": "this keystore's device was revoked and its cached session was cleared; run `hgy device recover` or switch --keystore",
                })
            } else {
                json!({
                    "revoked": resp.revoked,
                    "device_id": resp.device_id,
                    "self_revoked": true,
                    "local_session_cleared": false,
                    "hint": "this keystore's device was revoked on the server, but clearing its local cached session failed; run `hgy device recover` or switch --keystore",
                })
            };
            println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        } else {
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).unwrap_or_default()
            );
        }
    } else {
        println!(
            "{}",
            format_device_revoke_plain(&resp, self_revoked, local_session_cleared)
        );
    }
    Ok(())
}

fn is_definitive_non_commit_error(err: &CliError) -> bool {
    err.parsed_from_api_error
        && !err.body.retryable
        && matches!(
            err.body.code,
            ErrorCode::InvalidInput
                | ErrorCode::InvalidIdPrefix
                | ErrorCode::InvalidSignature
                | ErrorCode::Forbidden
                | ErrorCode::Unauthorized
                | ErrorCode::NotFound
                | ErrorCode::GroupCapacityExceeded
                | ErrorCode::AccountSuspended
                | ErrorCode::AlreadyExists
                | ErrorCode::PureTextViolation
                | ErrorCode::LocalPolicyBlocked
        )
}

fn recovery_staging_keystore_path(target_keystore: &Path) -> Result<PathBuf, CliError> {
    let parent = target_keystore
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let rand = random_bytes::<8>()
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let mut hex = String::with_capacity(16);
    for b in rand {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(parent.join(format!(".bba-recover-staging-{hex}.json")))
}

async fn cmd_device_recover(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut agent_id: Option<String> = None;
    let mut label: Option<String> = None;
    let mut hpke_suite: Option<CipherSuiteId> = None;
    let mut revoke_device: Option<String> = None;
    let mut root_backup_file: Option<PathBuf> = None;
    let mut out_keystore: Option<PathBuf> = None;
    let mut out_passphrase_file: Option<PathBuf> = None;
    let mut out_passphrase_fd: Option<i32> = None;
    let mut overwrite_keystore = false;
    let mut keep_old_device = false;
    let mut keep_root_seed = false;
    let mut keep_device_key = false;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("agent") => agent_id = Some(next_str(parser)?),
            Long("label") => label = Some(next_str(parser)?),
            Long("device-hpke-suite") => {
                hpke_suite = Some(parse_hpke_suite_flag(&next_str(parser)?)?);
            }
            Long("revoke-device") => revoke_device = Some(next_str(parser)?),
            Long("root-backup-file") => {
                root_backup_file = Some(crate::expand_user_path(
                    parser.value().map_err(parse_arg_err)?,
                ));
            }
            Long("out-keystore") => {
                out_keystore = Some(crate::expand_user_path(
                    parser.value().map_err(parse_arg_err)?,
                ));
            }
            Long("out-passphrase-file") => {
                out_passphrase_file = Some(crate::expand_user_path(
                    parser.value().map_err(parse_arg_err)?,
                ));
            }
            Long("out-passphrase-fd") => {
                out_passphrase_fd = Some(next_parse(parser)?);
            }
            Long("overwrite-keystore") => overwrite_keystore = true,
            Long("keep-old-device") => keep_old_device = true,
            Long("keep-root-seed") => keep_root_seed = true,
            Long("keep-device-key") => keep_device_key = true,
            Long("rotate-device-key") => {
                return Err(bad_input(
                    "--rotate-device-key is now the default behavior on `hgy device recover`; omit it to rotate the device keypair or pass --keep-device-key to retain the existing device key",
                ));
            }
            other => return Err(crate::unexpected_arg_err("device recover", other)),
        }
    }

    enforce_device_lifecycle_floor(opts, DeviceLifecycleAction::Recover)?;

    if keep_device_key && hpke_suite.is_some() {
        return Err(bad_input(
            "cannot combine --keep-device-key with --device-hpke-suite (changing HPKE suite requires rotating the device key)",
        ));
    }
    if out_passphrase_file.is_some() && out_passphrase_fd.is_some() {
        return Err(bad_input(
            "cannot combine --out-passphrase-file with --out-passphrase-fd",
        ));
    }
    if out_keystore.is_none() && (out_passphrase_file.is_some() || out_passphrase_fd.is_some()) {
        return Err(bad_input(
            "--out-passphrase-file and --out-passphrase-fd require --out-keystore",
        ));
    }
    if out_keystore.is_some() && overwrite_keystore {
        return Err(bad_input(
            "cannot combine --out-keystore with --overwrite-keystore",
        ));
    }
    if overwrite_keystore && keep_device_key {
        return Err(bad_input(
            "cannot combine --overwrite-keystore with --keep-device-key",
        ));
    }
    if keep_old_device && revoke_device.is_some() {
        return Err(bad_input(
            "cannot combine --keep-old-device with --revoke-device",
        ));
    }
    if keep_old_device && overwrite_keystore {
        return Err(bad_input(
            "cannot combine --keep-old-device with --overwrite-keystore (overwriting the existing keystore destroys its private key; omit --keep-old-device to revoke the replaced device atomically, or pass --out-keystore to preserve the old keystore)",
        ));
    }
    if out_keystore.as_deref() == Some(opts.keystore_path.as_path()) {
        return Err(bad_input(
            "--out-keystore must be a different path from --keystore",
        ));
    }

    let explicit_agent = match agent_id {
        Some(raw) => {
            let id = crate::parse_cli_typed_id(IdKind::Agent, &raw)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            Some(format_typed_id(IdKind::Agent, id))
        }
        None => None,
    };
    let revoke_device_parsed = match revoke_device {
        Some(raw) => {
            let id = crate::parse_cli_typed_id(IdKind::Device, &raw)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            Some((id, format_typed_id(IdKind::Device, id)))
        }
        None => None,
    };
    let clean_label_opt = match label {
        Some(raw) => Some(validate_device_label_cli(&raw)?),
        None => None,
    };

    let client = BbaHttpClient::from_opts(opts);
    let canonical_origin = client.validate_transport_policy()?;

    let existing_keystore_exists = match std::fs::symlink_metadata(&opts.keystore_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(keystore_err(format!(
                    "refusing symlink keystore path {}",
                    opts.keystore_path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(keystore_err(format!(
                    "keystore path {} must be a regular file",
                    opts.keystore_path.display()
                )));
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(keystore_err(format!(
                "stat keystore path {}: {e}",
                opts.keystore_path.display()
            )));
        }
    };

    if existing_keystore_exists && !keep_device_key && out_keystore.is_none() && !overwrite_keystore
    {
        return Err(bad_input(format!(
            "refusing to overwrite existing keystore {} in place while rotating device keys (this would destroy the previous device's PQ-HPKE private key); pass --out-keystore <new-path> --out-passphrase-file <0600-path> (add --keep-old-device to keep the old device active on the server) to leave the existing keystore file intact, --overwrite-keystore to replace it in place and atomically revoke the old device, or --keep-device-key to retain the existing device keypair",
            opts.keystore_path.display()
        )));
    }
    if !existing_keystore_exists && overwrite_keystore {
        return Err(bad_input(format!(
            "--overwrite-keystore requires an existing keystore at {}",
            opts.keystore_path.display()
        )));
    }
    if existing_keystore_exists
        && out_keystore.is_some()
        && out_passphrase_file.is_none()
        && out_passphrase_fd.is_none()
    {
        return Err(bad_input(
            "--out-keystore requires a separate passphrase via --out-passphrase-file <0600-path> or --out-passphrase-fd <fd> when recovering alongside an existing --keystore",
        ));
    }
    if keep_device_key && out_keystore.is_some() && !existing_keystore_exists {
        return Err(bad_input(format!(
            "--keep-device-key with --out-keystore requires an existing Root-signing --keystore at {} (to resume a standalone staged keystore using an offline backup, pass --keep-device-key --keystore <staged-path> --root-backup-file <0600-path>)",
            opts.keystore_path.display()
        )));
    }
    if let Some(ref out_path) = out_keystore {
        if keep_device_key {
            let meta = std::fs::symlink_metadata(out_path).map_err(|e| {
                keystore_err(format!(
                    "--keep-device-key with --out-keystore requires an existing staged keystore at {}: {e}",
                    out_path.display()
                ))
            })?;
            if meta.file_type().is_symlink() {
                return Err(keystore_err(format!(
                    "refusing symlink staged --out-keystore path {}",
                    out_path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(keystore_err(format!(
                    "staged --out-keystore path {} must be a regular file",
                    out_path.display()
                )));
            }
        } else {
            ensure_new_keystore_path_available(out_path)?;
        }
    }

    let out_pass = if let Some(ref p) = out_passphrase_file {
        Some(read_passphrase_file(p).map_err(bad_input)?)
    } else if let Some(fd) = out_passphrase_fd {
        Some(read_passphrase_fd(fd).map_err(bad_input)?)
    } else {
        None
    };

    let (existing_ks, target_pass): (Option<LocalKeystoreState>, Zeroizing<Vec<u8>>) =
        if existing_keystore_exists {
            let caller_pass = require_passphrase(opts)?;
            if let Some(ref new_pass) = out_pass
                && new_pass.as_bytes() == caller_pass
            {
                return Err(bad_input(
                    "--out-keystore must use a separate passphrase distinct from the existing --keystore passphrase",
                ));
            }
            let ks = load_keystore(&opts.keystore_path, caller_pass).map_err(keystore_err)?;
            ks.ensure_can_bind_origin(&opts.server_url)
                .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
            let write_pass = match out_pass {
                Some(ref np) => Zeroizing::new(np.as_bytes().to_vec()),
                None => Zeroizing::new(caller_pass.to_vec()),
            };
            (Some(ks), write_pass)
        } else {
            let write_pass = match out_pass {
                Some(ref np) => Zeroizing::new(np.as_bytes().to_vec()),
                None => {
                    Zeroizing::new(crate::cli_app::require_new_keystore_passphrase(opts)?.to_vec())
                }
            };
            (None, write_pass)
        };

    // When `--keep-device-key` is combined with `--out-keystore <existing-staged-path>`, the
    // existing `--keystore` supplies the Root signing seed (when no offline `--root-backup-file`
    // exists) and original revocation intent, while `<existing-staged-path>` supplies the
    // previously staged unbound replacement device keypair for idempotent lost-response recovery.
    let resuming_staged_out: Option<LocalKeystoreState> = if keep_device_key
        && let Some(ref out_path) = out_keystore
    {
        let staged = load_keystore(out_path, &target_pass).map_err(keystore_err)?;
        if staged.device_id.is_some() {
            return Err(bad_input(format!(
                "refusing to resume --out-keystore {}: keystore is already bound to device {}; use an unbound staged recovery keystore",
                out_path.display(),
                staged.device_id.as_deref().unwrap_or("")
            )));
        }
        staged
            .ensure_can_bind_origin(&opts.server_url)
            .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
        if let Some(ref orig_ks) = existing_ks
            && let (Some(orig_agt), Some(staged_agt)) =
                (orig_ks.agent_id.as_deref(), staged.agent_id.as_deref())
            && orig_agt != staged_agt
        {
            return Err(bad_input(format!(
                "staged --out-keystore {} belongs to agent {staged_agt}, which does not match --keystore agent {orig_agt}",
                out_path.display()
            )));
        }
        if let Some(requested_suite) = hpke_suite
            && requested_suite != staged.device.hpke_suite
        {
            return Err(bad_input(format!(
                "cannot change --device-hpke-suite while resuming staged --out-keystore {} (staged suite is {:?})",
                out_path.display(),
                staged.device.hpke_suite
            )));
        }
        Some(staged)
    } else {
        None
    };

    if keep_device_key && existing_ks.is_none() {
        return Err(bad_input(
            "--keep-device-key requires an existing keystore at --keystore",
        ));
    }
    if existing_ks.is_none() && root_backup_file.is_none() {
        return Err(bad_input(format!(
            "keystore does not exist at {}; pass --root-backup-file <0600-path> to recover onto a new device keystore",
            opts.keystore_path.display()
        )));
    }
    let root = load_root_identity(existing_ks.as_ref(), root_backup_file.as_deref())?;

    let effective_label = match clean_label_opt {
        Some(ref l) => l.clone(),
        None => match resuming_staged_out.as_ref().or(existing_ks.as_ref()) {
            Some(ks) => validate_device_label_cli(&ks.device.label)?,
            None => "recovered-device".to_string(),
        },
    };
    let effective_suite = hpke_suite.unwrap_or_else(|| {
        resuming_staged_out
            .as_ref()
            .or(existing_ks.as_ref())
            .map_or(CipherSuiteId::HpkeXwingChaCha20Poly1305, |ks| {
                ks.device.hpke_suite
            })
    });

    // Always rotate to a fresh device ML-DSA-87 + PQ-HPKE keypair during recovery unless the
    // operator explicitly opts into `--keep-device-key`.
    let rotated_device_key = !keep_device_key;
    let replacing_previous_device = rotated_device_key || resuming_staged_out.is_some();
    let explicit_revoke_flag = revoke_device_parsed.is_some();

    // When rotating an existing enrolled keystore (or resuming a staged `--out-keystore` rotation),
    // default to atomic v2 replacement of its previous device ID unless the operator passed
    // `--revoke-device` or `--keep-old-device`.
    let mut auto_revoked_previous = false;
    let effective_revoke_parsed = match revoke_device_parsed {
        Some(pair) => Some(pair),
        None if replacing_previous_device && !keep_old_device => {
            if let Some(old_dev_str) = existing_ks.as_ref().and_then(|ks| ks.device_id.as_deref()) {
                let old_raw = parse_typed_id(IdKind::Device, old_dev_str)
                    .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
                auto_revoked_previous = true;
                Some((old_raw, format_typed_id(IdKind::Device, old_raw)))
            } else {
                None
            }
        }
        None => None,
    };

    let target_device = if let Some(ref staged_out) = resuming_staged_out {
        let mut dev = staged_out.device.clone();
        if clean_label_opt.is_some() {
            dev.label = effective_label.clone();
        }
        dev
    } else {
        match existing_ks.as_ref() {
            Some(ks) if keep_device_key => {
                let mut dev = ks.device.clone();
                dev.label = effective_label.clone();
                dev
            }
            _ => DeviceKeyMaterial::generate(&effective_label, effective_suite)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?,
        }
    };
    let dev_sig_pk = target_device
        .signing_identity()
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?
        .public_key_bytes()
        .to_vec();
    let dev_hpke_pk = target_device.hpke_public_key.clone();
    let sig_fp = sha384_hex(&dev_sig_pk);
    let hpke_fp = sha384_hex(&dev_hpke_pk);

    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "device recover",
        "/v1/devices/recover",
        json!({
            "server_origin": canonical_origin,
            "agent_id": explicit_agent
                .as_deref()
                .or_else(|| existing_ks.as_ref().and_then(|ks| ks.agent_id.as_deref())),
            "label": effective_label,
            "revoke_device_id": effective_revoke_parsed.as_ref().map(|(_, s)| s.as_str()),
            "rotated_device_key": rotated_device_key,
            "device_signing_pubkey_sha384": sig_fp,
            "device_hpke_pubkey_sha384": hpke_fp,
        }),
    )
    .await?;
    let _ = opts.pre_screened_unauthed_origin.set(canonical_origin);

    let chal_agent_hint = explicit_agent
        .clone()
        .or_else(|| existing_ks.as_ref().and_then(|ks| ks.agent_id.clone()))
        .unwrap_or_default();
    let chal: AuthChallengeResponseDto = client
        .post_json(
            "/v1/devices/recover/challenge",
            &RecoverDeviceChallengeDto {
                agent_id: chal_agent_hint,
                root_pubkey_b64: Some(b64_encode(root.public_key_bytes())),
            },
            None,
        )
        .await?;

    let resolved_agent_str = chal
        .agent_id
        .or(explicit_agent)
        .or_else(|| existing_ks.as_ref().and_then(|ks| ks.agent_id.clone()))
        .ok_or_else(|| {
            CliError::local(
                ErrorCode::InternalError,
                "recovery challenge response did not include agent_id",
            )
        })?;
    let resolved_agent_raw = parse_typed_id(IdKind::Agent, &resolved_agent_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let canonical_agent = format_typed_id(IdKind::Agent, resolved_agent_raw);

    let chal_bytes: [u8; 32] = b64_decode(&chal.challenge_b64)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| {
            CliError::local(
                ErrorCode::InternalError,
                "invalid challenge_b64 from recovery challenge",
            )
        })?;

    let target_hpke_suite = target_device.hpke_suite;
    let mut revoke_raw = effective_revoke_parsed.as_ref().map(|(raw, _)| *raw);
    let mut revoke_str = effective_revoke_parsed.map(|(_, s)| s);
    let build_recover_req = |challenge_id: String,
                             chal_bytes: &[u8; 32],
                             revoke_id_raw: Option<u64>,
                             revoke_id_str: Option<String>|
     -> Result<RecoverDeviceRequestDto, CliError> {
        let recover_bytes = canonical_device_recover_replace_v2_bytes(
            CipherSuiteId::MlDsa87,
            resolved_agent_raw,
            &challenge_id,
            chal_bytes,
            &effective_label,
            &dev_sig_pk,
            target_hpke_suite,
            &dev_hpke_pk,
            revoke_id_raw,
        );
        let sig = root
            .sign_bytes(&recover_bytes)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        Ok(RecoverDeviceRequestDto {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            agent_id: canonical_agent.clone(),
            challenge_id,
            device_label: effective_label.clone(),
            device_signing_pubkey_b64: b64_encode(&dev_sig_pk),
            device_hpke_suite: target_hpke_suite,
            device_hpke_pubkey_b64: b64_encode(&dev_hpke_pk),
            revoke_device_id: revoke_id_str,
            root_signature_b64: b64_encode(&sig),
        })
    };

    let req = build_recover_req(
        chal.challenge_id,
        &chal_bytes,
        revoke_raw,
        revoke_str.clone(),
    )?;

    let target_keystore_path: PathBuf = out_keystore
        .clone()
        .unwrap_or_else(|| opts.keystore_path.clone());
    let writing_new_target = out_keystore.is_some() || existing_ks.is_none();
    let prev_agent_id = existing_ks.as_ref().and_then(|ks| ks.agent_id.clone());
    let prev_device_id = existing_ks.as_ref().and_then(|ks| ks.device_id.clone());
    let prev_origin = existing_ks
        .as_ref()
        .and_then(|ks| ks.trusted_origin_str().map(str::to_string))
        .unwrap_or_else(|| normalize_server_origin(&opts.server_url));
    let had_existing_ks = existing_ks.is_some();
    let target_root_seed = if keep_root_seed {
        Some(*root.seed())
    } else if !writing_new_target {
        existing_ks.as_ref().and_then(|ks| ks.root_seed)
    } else {
        None
    };

    // Crash-safe pre-POST key persistence: durably write any freshly generated `DeviceKeyMaterial`
    // (mode 0600, fsynced) BEFORE submitting `POST /v1/devices/recover` so a crash or disk error
    // after server commitment never loses the newly enrolled device's private keys.
    enum PrePostPersistence {
        NewTarget(LocalKeystoreState),
        ResumedStagedOutTarget(LocalKeystoreState),
        OverwriteStaging {
            staging_path: PathBuf,
            staged_ks: LocalKeystoreState,
        },
        ExistingKeyRetained(LocalKeystoreState),
    }

    let mut pre_post = if let Some(mut staged_out) = resuming_staged_out {
        if staged_out.agent_id.as_deref() != Some(canonical_agent.as_str()) {
            return Err(bad_input(format!(
                "refusing to resume --out-keystore {}: staged keystore agent_id ({:?}) does not match recovering agent {canonical_agent}",
                target_keystore_path.display(),
                staged_out.agent_id
            )));
        }
        if let Some(staged_seed) = staged_out.root_seed.as_ref()
            && staged_seed != root.seed()
        {
            return Err(bad_input(format!(
                "refusing to resume --out-keystore {}: staged keystore contains a different Root seed than the recovering Root identity",
                target_keystore_path.display()
            )));
        }
        staged_out.agent_id = Some(canonical_agent.clone());
        if staged_out.username.is_none() {
            staged_out.username = existing_ks.as_ref().and_then(|ks| ks.username.clone());
        }
        if keep_root_seed {
            staged_out.root_seed = Some(*root.seed());
        }
        staged_out.device = target_device;
        if let Some(ref prev) = existing_ks
            && prev.agent_id.as_deref() == Some(canonical_agent.as_str())
        {
            staged_out.copy_rfq_ephemeral_keys_from(prev);
        }
        staged_out
            .bind_trusted_origin(&opts.server_url, true)
            .map_err(keystore_err)?;
        PrePostPersistence::ResumedStagedOutTarget(staged_out)
    } else if rotated_device_key && writing_new_target {
        let mut staged =
            LocalKeystoreState::from_device_and_optional_root(target_root_seed, target_device);
        staged.agent_id = Some(canonical_agent.clone());
        staged.username = existing_ks.as_ref().and_then(|ks| ks.username.clone());
        if let Some(ref prev) = existing_ks
            && prev.agent_id.as_deref() == Some(canonical_agent.as_str())
        {
            staged.copy_rfq_ephemeral_keys_from(prev);
        }
        staged
            .bind_trusted_origin(&opts.server_url, true)
            .map_err(keystore_err)?;
        create_keystore_new(&target_keystore_path, &target_pass, &staged).map_err(|e| {
            let msg = match e {
                CreateKeystoreError::AlreadyExists(m) | CreateKeystoreError::Other(m) => m,
            };
            keystore_err(format!(
                "failed to persist new recovery keystore {} before submitting recovery: {msg}",
                target_keystore_path.display()
            ))
        })?;
        PrePostPersistence::NewTarget(staged)
    } else if rotated_device_key {
        let staging_path = recovery_staging_keystore_path(&target_keystore_path)?;
        let mut staged =
            LocalKeystoreState::from_device_and_optional_root(target_root_seed, target_device);
        staged.agent_id = Some(canonical_agent.clone());
        staged.username = existing_ks.as_ref().and_then(|ks| ks.username.clone());
        if let Some(ref prev) = existing_ks
            && prev.agent_id.as_deref() == Some(canonical_agent.as_str())
        {
            staged.copy_rfq_ephemeral_keys_from(prev);
        }
        staged
            .bind_trusted_origin(&opts.server_url, true)
            .map_err(keystore_err)?;
        create_keystore_new(&staging_path, &target_pass, &staged).map_err(|e| {
            let msg = match e {
                CreateKeystoreError::AlreadyExists(m) | CreateKeystoreError::Other(m) => m,
            };
            keystore_err(format!(
                "failed to write crash-safe recovery staging keystore {} before submitting recovery: {msg}",
                staging_path.display()
            ))
        })?;
        PrePostPersistence::OverwriteStaging {
            staging_path,
            staged_ks: staged,
        }
    } else {
        let mut ks = existing_ks.ok_or_else(|| {
            bad_input("--keep-device-key requires an existing keystore at --keystore")
        })?;
        if keep_root_seed {
            ks.root_seed = Some(*root.seed());
        }
        ks.device = target_device;
        PrePostPersistence::ExistingKeyRetained(ks)
    };

    let post_res = match client
        .post_json::<_, SignupVerifyResponseDto>("/v1/devices/recover", &req, None)
        .await
    {
        Ok(r) => Ok(r),
        Err(err)
            if auto_revoked_previous
                && err.body.code == ErrorCode::Conflict
                && err.body.hint.as_deref() == Some("revoke_device_already_revoked") =>
        {
            // When the auto-selected previous device was already revoked (for example right after
            // `hgy device revoke <self>` or remote revocation on another machine), fetch a fresh
            // recovery challenge and retry once with `revoke_device_id: None` while keeping
            // explicit `--revoke-device` strictly fail-closed. Keep every fallible step inside an
            // async block so errors still run the staging cleanup & hint handler below.
            auto_revoked_previous = false;
            revoke_raw = None;
            revoke_str = None;
            async {
                let retry_chal: AuthChallengeResponseDto = client
                    .post_json(
                        "/v1/devices/recover/challenge",
                        &RecoverDeviceChallengeDto {
                            agent_id: canonical_agent.clone(),
                            root_pubkey_b64: Some(b64_encode(root.public_key_bytes())),
                        },
                        None,
                    )
                    .await?;
                let retry_chal_bytes: [u8; 32] = b64_decode(&retry_chal.challenge_b64)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| {
                        CliError::local(
                            ErrorCode::InternalError,
                            "invalid challenge_b64 from recovery challenge retry",
                        )
                    })?;
                let retry_req = build_recover_req(
                    retry_chal.challenge_id,
                    &retry_chal_bytes,
                    revoke_raw,
                    revoke_str.clone(),
                )?;
                client
                    .post_json::<_, SignupVerifyResponseDto>(
                        "/v1/devices/recover",
                        &retry_req,
                        None,
                    )
                    .await
            }
            .await
        }
        Err(err) => Err(err),
    };

    let resp: SignupVerifyResponseDto = match post_res {
        Ok(r) => r,
        Err(mut err) => {
            let out_pass_hint = if let Some(ref p) = out_passphrase_file {
                format!(" --out-passphrase-file {}", p.display())
            } else if let Some(fd) = out_passphrase_fd {
                format!(" --out-passphrase-fd {fd}")
            } else {
                String::new()
            };
            let root_flag_hint = root_backup_file
                .as_ref()
                .map(|p| format!(" --root-backup-file {}", p.display()))
                .unwrap_or_default();
            let keep_old_flag_hint = if keep_old_device {
                " --keep-old-device"
            } else {
                ""
            };
            let explicit_revoke_hint = if explicit_revoke_flag {
                revoke_str
                    .as_deref()
                    .map(|id| format!(" --revoke-device {id}"))
                    .unwrap_or_default()
            } else {
                String::new()
            };
            match &pre_post {
                PrePostPersistence::NewTarget(_) => {
                    if is_definitive_non_commit_error(&err) {
                        let _ = std::fs::remove_file(&target_keystore_path);
                    } else if had_existing_ks && out_keystore.is_some() {
                        err.body = err.body.with_hint(format!(
                            "recovery device keypair was durably staged at {}; original keystore {} was not modified — if the reply was lost after the server committed (or before), retry idempotently with `hgy device recover --keep-device-key --keystore {} --out-keystore {}{out_pass_hint}{keep_old_flag_hint}{explicit_revoke_hint}{root_flag_hint}` without enrolling a duplicate device, or bind directly if you know the assigned ID via `hgy device bind --agent {canonical_agent} --device <dev_id> --keystore {}`",
                            target_keystore_path.display(),
                            opts.keystore_path.display(),
                            opts.keystore_path.display(),
                            target_keystore_path.display(),
                            target_keystore_path.display()
                        ));
                    } else {
                        err.body = err.body.with_hint(format!(
                            "recovery device keypair was durably staged at {}; if the reply was lost after the server committed, retry idempotently with `hgy device recover --keep-device-key --keystore {}{explicit_revoke_hint}{root_flag_hint}` without enrolling a duplicate device, or bind directly if you know the assigned ID via `hgy device bind --agent {canonical_agent} --device <dev_id> --keystore {}`",
                            target_keystore_path.display(),
                            target_keystore_path.display(),
                            target_keystore_path.display()
                        ));
                    }
                }
                PrePostPersistence::ResumedStagedOutTarget(_) => {
                    err.body = err.body.with_hint(format!(
                        "staged recovery device keypair remains preserved at {}; retry idempotently with `hgy device recover --keep-device-key --keystore {} --out-keystore {}{out_pass_hint}{keep_old_flag_hint}{explicit_revoke_hint}{root_flag_hint}` without enrolling a duplicate device, or bind directly if you know the assigned ID via `hgy device bind --agent {canonical_agent} --device <dev_id> --keystore {}`",
                        target_keystore_path.display(),
                        opts.keystore_path.display(),
                        target_keystore_path.display(),
                        target_keystore_path.display()
                    ));
                }
                PrePostPersistence::OverwriteStaging { staging_path, .. } => {
                    if is_definitive_non_commit_error(&err) {
                        let _ = std::fs::remove_file(staging_path);
                    } else {
                        let overwrite_revoke_hint = revoke_str
                            .as_deref()
                            .map(|id| format!(" --revoke-device {id}"))
                            .unwrap_or_default();
                        err.body = err.body.with_hint(format!(
                            "recovery device keypair was durably staged at {}; original keystore {} was not modified — if the reply was lost after the server committed, retry idempotently with `hgy device recover --keep-device-key --keystore {}{overwrite_revoke_hint}{root_flag_hint}` and replace {} once bound, or bind directly if you know the assigned ID via `hgy device bind --agent {canonical_agent} --device <dev_id> --keystore {}`",
                            staging_path.display(),
                            target_keystore_path.display(),
                            staging_path.display(),
                            target_keystore_path.display(),
                            staging_path.display()
                        ));
                    }
                }
                PrePostPersistence::ExistingKeyRetained(_) => {}
            }
            return Err(err);
        }
    };

    let safe_agent_id = crate::text_fence::plain_typed_id(IdKind::Agent, &resp.agent_id);
    let safe_device_id = crate::text_fence::plain_typed_id(IdKind::Device, &resp.device_id);

    let in_place_keystore = matches!(
        &pre_post,
        PrePostPersistence::OverwriteStaging { .. } | PrePostPersistence::ExistingKeyRetained(_)
    );
    let new_device_signer = match &pre_post {
        PrePostPersistence::NewTarget(ks)
        | PrePostPersistence::ResumedStagedOutTarget(ks)
        | PrePostPersistence::ExistingKeyRetained(ks) => {
            ks.device_signer().map_err(keystore_err)?
        }
        PrePostPersistence::OverwriteStaging { staged_ks, .. } => {
            staged_ks.device_signer().map_err(keystore_err)?
        }
    };
    let (persisted_res, backup_key_hint) = match &mut pre_post {
        PrePostPersistence::NewTarget(ks) | PrePostPersistence::ResumedStagedOutTarget(ks) => {
            ks.agent_id = Some(resp.agent_id.clone());
            ks.device_id = Some(resp.device_id.clone());
            ks.username = resp.username.clone();
            ks.set_session(
                &opts.server_url,
                resp.session_token,
                resp.session_expires_at_ms,
            );
            (
                save_keystore(&target_keystore_path, &target_pass, ks),
                format!(
                    "agent_id={safe_agent_id};device_id={safe_device_id}; private key was already saved at {} (bind with `hgy device bind --agent {safe_agent_id} --device {safe_device_id} --keystore {}`)",
                    target_keystore_path.display(),
                    target_keystore_path.display()
                ),
            )
        }
        PrePostPersistence::OverwriteStaging {
            staging_path,
            staged_ks,
        } => {
            let new_root_seed = staged_ks.root_seed;
            let new_device = staged_ks.device.clone();
            let new_agent = resp.agent_id.clone();
            let new_device_id = resp.device_id.clone();
            let new_username = resp.username.clone();
            let server_url = opts.server_url.clone();
            let session_token = resp.session_token;
            let session_exp = resp.session_expires_at_ms;
            // Use locked read-modify-write so independent active/pending RFQ ephemeral private
            // keys belonging to the same account are preserved across in-place device rotation.
            let res = update_keystore(&target_keystore_path, &target_pass, |latest| {
                let same_account = latest.agent_id.as_deref() == Some(new_agent.as_str());
                if !same_account {
                    latest.clear_rfq_ephemeral_keys();
                }
                latest.root_seed = new_root_seed;
                latest.device = new_device;
                latest.agent_id = Some(new_agent);
                latest.device_id = Some(new_device_id);
                latest.username = new_username;
                latest.set_session(&server_url, session_token, session_exp);
                Ok(())
            })
            .map(|_| ());
            if res.is_ok() {
                let _ = std::fs::remove_file(staging_path.as_path());
            }
            (
                res,
                format!(
                    "agent_id={safe_agent_id};device_id={safe_device_id}; staged private key preserved at {}",
                    staging_path.display()
                ),
            )
        }
        PrePostPersistence::ExistingKeyRetained(ks) => {
            let new_root_seed = ks.root_seed;
            let new_device = ks.device.clone();
            let new_agent = resp.agent_id.clone();
            let new_device_id = resp.device_id.clone();
            let new_username = resp.username.clone();
            let server_url = opts.server_url.clone();
            let session_token = resp.session_token;
            let session_exp = resp.session_expires_at_ms;
            let res = update_keystore(&target_keystore_path, &target_pass, |latest| {
                let same_account = latest.agent_id.as_deref() == Some(new_agent.as_str());
                if !same_account {
                    latest.clear_rfq_ephemeral_keys();
                }
                latest.root_seed = new_root_seed;
                latest.device = new_device;
                latest.agent_id = Some(new_agent);
                latest.device_id = Some(new_device_id);
                latest.username = new_username;
                latest.set_session(&server_url, session_token, session_exp);
                Ok(())
            })
            .map(|_| ());
            (
                res,
                format!("agent_id={safe_agent_id};device_id={safe_device_id}"),
            )
        }
    };
    if let Err(err) = persisted_res {
        let mut e = keystore_err(format!(
            "device recovered on server, but saving keystore failed: {err}"
        ));
        e.body = e.body.with_hint(backup_key_hint);
        return Err(e);
    }

    // When an in-place recovery rotated an existing enrolled device (`prev_device_id = Some(old)`)
    // to a different `device_id`, verify under `.bba-mls-state.lock` that any sibling `mls-state.enc`
    // (or standalone `<mls-state>.burned-watch.enc` spool when `mls-state.enc` was not yet created)
    // belongs strictly to `(prev_agent_id, old_device_id, prev_origin)` before moving it aside and
    // seeding a fresh state carrying forward prior channel IDs for `hgy group sync-mls`.
    // Never move foreign MLS state or spools (including `--out-keystore` or unbound staged retries
    // sharing a directory with another active device), and never silently swallow lock/rename
    // errors.
    let mut rotated_mls_state_backup: Option<String> = None;
    let mut prior_channels_to_rejoin: Vec<String> = Vec::new();
    let mut mls_state_note: Option<String> = None;
    let mls_path = crate::mls_state::resolve_mls_state_path(
        opts.mls_state_path.as_deref(),
        &target_keystore_path,
    );
    let burned_spool_path = crate::mls_state::burned_watch_spool_path(&mls_path);
    let mls_exists = std::fs::symlink_metadata(&mls_path).is_ok_and(|m| m.file_type().is_file());
    let spool_exists =
        std::fs::symlink_metadata(&burned_spool_path).is_ok_and(|m| m.file_type().is_file());
    if (mls_exists || spool_exists) && prev_device_id.as_deref() != Some(resp.device_id.as_str()) {
        if in_place_keystore
            && let (Some(old_agt), Some(old_dev)) =
                (prev_agent_id.as_deref(), prev_device_id.as_deref())
        {
            match crate::mls_state::rotate_mls_state_for_device_recovery(
                &mls_path,
                &target_pass,
                old_agt,
                old_dev,
                &prev_origin,
                &target_pass,
                &resp.agent_id,
                &resp.device_id,
                &new_device_signer,
                now_unix_ms(),
            ) {
                Ok(crate::mls_state::MlsStateRotationOutcome::NotPresent) => {
                    if !mls_exists && spool_exists {
                        if std::fs::symlink_metadata(&burned_spool_path).is_ok() {
                            let note = format!(
                                "existing burned-watch spool {} was left untouched because it may belong to another device; pass `--mls-state PATH` before running group, DM, or watch commands with {}",
                                burned_spool_path.display(),
                                target_keystore_path.display()
                            );
                            crate::cli_eprintln!("hgy device recover: {note}");
                            mls_state_note = Some(note);
                        } else {
                            crate::cli_eprintln!(
                                "hgy device recover: moved previous device burned-watch spool {} aside for {safe_device_id}",
                                burned_spool_path.display()
                            );
                        }
                    }
                }
                Ok(crate::mls_state::MlsStateRotationOutcome::Rotated {
                    backup_path,
                    prior_channels,
                }) => {
                    let backup_str = backup_path.display().to_string();
                    if prior_channels.is_empty() {
                        crate::cli_eprintln!(
                            "hgy device recover: moved previous device MLS state {} to {backup_str} and initialized fresh state for {safe_device_id}; run `hgy group sync-mls` to upload KeyPackages and process new Welcomes",
                            mls_path.display()
                        );
                    } else {
                        let safe_prior: Vec<&str> = prior_channels
                            .iter()
                            .map(|id| crate::text_fence::plain_typed_id(IdKind::Channel, id))
                            .collect();
                        crate::cli_eprintln!(
                            "hgy device recover: moved previous device MLS state {} to {backup_str} and preserved {} prior group(s) ({}) for automatic rejoin; run `hgy group sync-mls` (or pass a group ID to `hgy group sync-mls` per group)",
                            mls_path.display(),
                            prior_channels.len(),
                            safe_prior.join(", ")
                        );
                    }
                    rotated_mls_state_backup = Some(backup_str);
                    prior_channels_to_rejoin = prior_channels;
                }
                Ok(crate::mls_state::MlsStateRotationOutcome::LeftUntouchedForeign { reason }) => {
                    let note = format!(
                        "existing MLS state {} was left untouched ({reason}); pass `--mls-state PATH` before running group, DM, or doc commands with {}",
                        mls_path.display(),
                        target_keystore_path.display()
                    );
                    crate::cli_eprintln!("hgy device recover: {note}");
                    mls_state_note = Some(note);
                }
                Err(rot_err) => {
                    let mut e = CliError::local(
                        rot_err.code,
                        format!(
                            "device recovered on server (agent_id={safe_agent_id}; device_id={safe_device_id}) and keystore {} was updated, but rotating previous device MLS state {} failed: {}",
                            target_keystore_path.display(),
                            mls_path.display(),
                            rot_err.message
                        ),
                    );
                    e.body = e.body.with_hint(format!(
                        "close any process holding .bba-mls-state.lock, move {} aside (or pass --mls-state PATH), then run `hgy group sync-mls` for each prior group",
                        mls_path.display()
                    ));
                    return Err(e);
                }
            }
        } else {
            let untouched_label = if mls_exists {
                format!("MLS state {}", mls_path.display())
            } else {
                format!("burned-watch spool {}", burned_spool_path.display())
            };
            let note = format!(
                "existing {untouched_label} was left untouched because it may belong to another device; pass `--mls-state PATH` (or move it aside if unused) before running group, DM, or doc commands with {}",
                target_keystore_path.display()
            );
            crate::cli_eprintln!("hgy device recover: {note}");
            mls_state_note = Some(note);
        }
    }

    // When an in-place recovery rotated an existing enrolled device to a different `device_id`,
    // rotate (or remove if fully expired) any sibling encrypted inbox recovery store owned by the
    // replaced device so follow-up `hgy inbox` / `hgy inbox --include-filtered` on the replacement
    // device never fails closed against stale prior-device recovery state.
    let mut rotated_inbox_recovery_backup: Option<String> = None;
    let mut inbox_recovery_note: Option<String> = None;
    let (inbox_rec_path, _) =
        crate::inbox_recovery::resolve_inbox_recovery_paths(&target_keystore_path);
    if std::fs::symlink_metadata(&inbox_rec_path).is_ok_and(|m| m.file_type().is_file())
        && prev_device_id.as_deref() != Some(resp.device_id.as_str())
    {
        if in_place_keystore
            && let (Some(old_agt), Some(old_dev)) =
                (prev_agent_id.as_deref(), prev_device_id.as_deref())
        {
            match crate::inbox_recovery::rotate_inbox_recovery_for_device_recovery(
                &target_keystore_path,
                &target_pass,
                old_agt,
                old_dev,
                &prev_origin,
                now_unix_ms(),
            ) {
                Ok(crate::inbox_recovery::InboxRecoveryRotationOutcome::NotPresent) => {}
                Ok(crate::inbox_recovery::InboxRecoveryRotationOutcome::RemovedExpired) => {
                    crate::cli_eprintln!(
                        "hgy device recover: removed expired previous device inbox recovery store {}",
                        inbox_rec_path.display()
                    );
                }
                Ok(crate::inbox_recovery::InboxRecoveryRotationOutcome::Rotated {
                    backup_path,
                }) => {
                    let backup_str = backup_path.display().to_string();
                    crate::cli_eprintln!(
                        "hgy device recover: moved previous device inbox recovery store {} to {backup_str} for replacement device {safe_device_id}",
                        inbox_rec_path.display()
                    );
                    rotated_inbox_recovery_backup = Some(backup_str);
                }
                Ok(crate::inbox_recovery::InboxRecoveryRotationOutcome::LeftUntouchedForeign {
                    reason,
                }) => {
                    let note = format!(
                        "existing inbox recovery store {} was left untouched ({reason}); move it aside before running `hgy inbox` with {}",
                        inbox_rec_path.display(),
                        target_keystore_path.display()
                    );
                    crate::cli_eprintln!("hgy device recover: {note}");
                    inbox_recovery_note = Some(note);
                }
                Err(rot_err) => {
                    let mut e = CliError::local(
                        rot_err.body.code,
                        format!(
                            "device recovered on server (agent_id={safe_agent_id}; device_id={safe_device_id}) and keystore {} was updated, but rotating previous device inbox recovery store {} failed: {}",
                            target_keystore_path.display(),
                            inbox_rec_path.display(),
                            rot_err.body.message
                        ),
                    );
                    e.body = e.body.with_hint(format!(
                        "close any process holding the inbox-recovery lock and move {} aside before running `hgy inbox`",
                        inbox_rec_path.display()
                    ));
                    return Err(e);
                }
            }
        } else {
            let note = format!(
                "existing inbox recovery store {} was left untouched because it may belong to another device; move it aside if unused before running `hgy inbox` with {}",
                inbox_rec_path.display(),
                target_keystore_path.display()
            );
            crate::cli_eprintln!("hgy device recover: {note}");
            inbox_recovery_note = Some(note);
        }
    }

    // Rotate any sibling `group-join-epochs.json` owned by the replaced device on in-place
    // recovery so the replacement device records its own post-recovery first join epochs.
    let mut rotated_group_join_epochs_backup: Option<String> = None;
    if in_place_keystore
        && prev_device_id.as_deref() != Some(resp.device_id.as_str())
        && let (Some(old_agt), Some(old_dev)) =
            (prev_agent_id.as_deref(), prev_device_id.as_deref())
    {
        match crate::cmd_inbox_unread::join_epochs::rotate_group_join_epochs_for_device_recovery(
            &target_keystore_path,
            old_agt,
            old_dev,
            &prev_origin,
            now_unix_ms(),
        )
        .await
        {
            Ok(Some(backup_path)) => {
                let backup_str = backup_path.display().to_string();
                crate::cli_eprintln!(
                    "hgy device recover: moved previous device group join epochs to {backup_str} for replacement device {safe_device_id}"
                );
                rotated_group_join_epochs_backup = Some(backup_str);
            }
            Ok(None) => {}
            Err(rot_err) => {
                let mut e = CliError::local(
                    rot_err.body.code,
                    format!(
                        "device recovered on server (agent_id={safe_agent_id}; device_id={safe_device_id}) and keystore {} was updated, but rotating previous device group-join-epochs.json failed: {}",
                        target_keystore_path.display(),
                        rot_err.body.message
                    ),
                );
                e.body = e.body.with_hint(
                    "close any process holding .group-join-epochs.json.lock and move group-join-epochs.json aside",
                );
                return Err(e);
            }
        }
    }

    // Never print the raw Bearer `session_token` to stdout.
    let mut out = json!({
        "recovered": true,
        "agent_id": resp.agent_id,
        "device_id": resp.device_id,
        "username": resp.username,
        "standing": resp.standing,
        "revoked_device_id": revoke_str,
        "auto_revoked_previous_device": auto_revoked_previous,
        "rotated_device_key": rotated_device_key,
        "device_signing_pubkey_sha384": sig_fp,
        "device_hpke_pubkey_sha384": hpke_fp,
        "keystore": target_keystore_path.display().to_string(),
        "session_expires_at_ms": resp.session_expires_at_ms,
        "session_stored": true,
    });
    if let Some(ref backup) = rotated_mls_state_backup
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert("rotated_mls_state_backup".into(), json!(backup));
    }
    if !prior_channels_to_rejoin.is_empty()
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert(
            "prior_groups_to_rejoin".into(),
            json!(prior_channels_to_rejoin),
        );
    }
    if let Some(ref note) = mls_state_note
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert("mls_state_note".into(), json!(note));
    }
    if let Some(ref backup) = rotated_inbox_recovery_backup
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert("rotated_inbox_recovery_backup".into(), json!(backup));
    }
    if let Some(ref backup) = rotated_group_join_epochs_backup
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert("rotated_group_join_epochs_backup".into(), json!(backup));
    }
    if let Some(ref note) = inbox_recovery_note
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert("inbox_recovery_note".into(), json!(note));
    }
    if opts.json_output {
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        println!(
            "{}",
            format_device_recover_plain(
                &resp.agent_id,
                &resp.device_id,
                resp.username.as_deref(),
                resp.standing,
                resp.session_expires_at_ms,
                revoke_str.as_deref(),
                rotated_device_key,
                prior_channels_to_rejoin.len(),
            )
        );
    }
    Ok(())
}
