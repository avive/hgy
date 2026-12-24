//! Shared Living Markdown Docs (including separate admin-signed `edit_instructions` policies)
//! and private `Saved Messages` self-inbox writes.

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_doc_mls::{execute_doc_rollback, resolve_doc_key_and_session};
use crate::keystore::{LocalKeystoreState, load_keystore};
use crate::mls_state::{
    living_doc_envelope_b64_sha384, living_doc_envelope_sha384, resolve_mls_state_path,
};
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, frame_untrusted_field,
    keystore_err, next_parse, next_str, parse_arg_err, require_passphrase,
};
use bba_crypto::{
    HpkePublicKey, InboxSavedV2SignInput, LivingDocDeleteV2SignInput, PROTOCOL_VERSION, PqHpkeBox,
    SavedDeviceSealSignItem, aes256_gcm_open, aes256_gcm_seal, canonical_inbox_saved_v2_bytes,
    canonical_living_doc_delete_v2_bytes, canonical_living_doc_policy_bytes,
    canonical_living_doc_put_bytes, living_doc_aead_aad, living_doc_head_digest_sha384,
    living_doc_policy_aead_aad, random_bytes, saved_message_aead_aad, verify_ml_dsa_87,
};
use bba_proto::{
    AgentDeviceKeysDto, CipherSuiteId, DeleteLivingDocRequestDto, DeleteLivingDocResponseDto,
    DeviceInboxSealDto, ErrorCode, IdKind, LivingDocPolicyViewDto, LivingDocSummaryDto,
    LivingDocViewDto, MAX_LIVING_DOC_NAME_BYTES, PublicAgentDeviceKeyDto,
    PutLivingDocPolicyRequestDto, PutLivingDocRequestDto, SaveInboxMessageRequestDto,
    SavedInboxMessageResponseDto, WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode,
    format_typed_id, parse_typed_id,
};
use bba_safety::{
    MAX_TEXT_BYTES, sanitize_pure_text, sanitize_pure_text_for_read, scan_local_prompt_injection,
    scan_outbound_dlp,
};
use lexopt::prelude::*;
use serde_json::json;
use std::collections::HashSet;
use std::io::Read as _;
use std::path::{Path, PathBuf};

/// What `--unsafe-raw` prints for a document or edit instructions a `[post_decrypt]` hook
/// quarantined: hgy's fixed notice, with no fence around it.
const QUARANTINED_BY_POST_DECRYPT: &str = "[quarantined by post_decrypt hook]";

/// Read UTF-8 Living Document content from a regular, non-symlink file bounded to
/// [`MAX_TEXT_BYTES`] (64 KiB), defending against symlinks, directories, FIFOs, and TOCTOU swaps
/// before applying the exact same Stage-0 NFKC and DLP pipeline as `--body`.
fn read_regular_utf8_doc_file(path: &Path, flag_label: &str) -> Result<String, CliError> {
    let lmeta = std::fs::symlink_metadata(path).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("stat {flag_label} `{}`: {e}", path.display()),
        )
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(bad_input(format!(
            "{flag_label} `{}` must be a regular non-symlink file",
            path.display()
        )));
    }
    if lmeta.len() > MAX_TEXT_BYTES as u64 {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "{flag_label} `{}` size {} bytes exceeds maximum of {} bytes",
                path.display(),
                lmeta.len(),
                MAX_TEXT_BYTES
            ),
        ));
    }

    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = open_opts.open(path).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("open {flag_label} `{}`: {e}", path.display()),
        )
    })?;
    let fmeta = file.metadata().map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("fstat {flag_label} `{}`: {e}", path.display()),
        )
    })?;
    if !fmeta.is_file() {
        return Err(bad_input(format!(
            "{flag_label} `{}` must be a regular non-symlink file",
            path.display()
        )));
    }
    if fmeta.len() > MAX_TEXT_BYTES as u64 {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "{flag_label} `{}` size {} bytes exceeds maximum of {} bytes",
                path.display(),
                fmeta.len(),
                MAX_TEXT_BYTES
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (lmeta.dev(), lmeta.ino()) != (fmeta.dev(), fmeta.ino()) {
            return Err(bad_input(format!(
                "{flag_label} `{}` changed identity between stat and open",
                path.display()
            )));
        }
    }

    let mut bytes = Vec::with_capacity((fmeta.len() as usize).min(MAX_TEXT_BYTES));
    file.take(MAX_TEXT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            CliError::local(
                ErrorCode::InvalidInput,
                format!("read {flag_label} `{}`: {e}", path.display()),
            )
        })?;
    if bytes.len() > MAX_TEXT_BYTES {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "{flag_label} `{}` exceeds maximum of {} bytes",
                path.display(),
                MAX_TEXT_BYTES
            ),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        CliError::local(
            ErrorCode::PureTextViolation,
            format!(
                "{flag_label} `{}` must contain valid UTF-8 text",
                path.display()
            ),
        )
    })
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn fresh_v2_nonce() -> Result<[u8; 16], CliError> {
    random_bytes::<16>().map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
}

struct VerifiedPolicyEnvelope {
    text: String,
    warnings: Vec<String>,
    signer_device_revoked: bool,
    pure_text_valid: bool,
}

async fn verify_and_decrypt_policy_envelope(
    client: &BbaHttpClient,
    key: &[u8; 32],
    channel_raw: u64,
    doc_name: &str,
    pol: &LivingDocPolicyViewDto,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
) -> Result<VerifiedPolicyEnvelope, CliError> {
    if pol.policy_version == 0 {
        return Err(CliError::local(
            ErrorCode::InvalidSignature,
            "living doc policy has invalid policy_version 0",
        ));
    }
    if parse_typed_id(IdKind::Device, &pol.admin_device_id).ok() == Some(0) {
        return Err(CliError::local(
            ErrorCode::InvalidSignature,
            "living doc policy has invalid admin_device_id 0",
        ));
    }
    let pass = require_passphrase(opts)?;
    let keys: AgentDeviceKeysDto = client
        .authed_get_json(
            &format!("/v1/agents/{}/keys", percent_encode(&pol.admin_agent_id)),
            ks,
            &opts.keystore_path,
            pass,
        )
        .await
        .map_err(|mut e| {
            if e.parsed_from_api_error && e.body.code == ErrorCode::NotFound {
                CliError::local(
                    ErrorCode::InvalidSignature,
                    format!(
                        "admin device keys `{}` not found to verify living doc policy signature: {}",
                        pol.admin_agent_id, e.body.message
                    ),
                )
            } else {
                e.body.message = format!(
                    "failed to fetch admin device keys `{}` to verify living doc policy signature: {}",
                    pol.admin_agent_id, e.body.message
                );
                e
            }
        })?;
    let (signing_pk_b64, signer_device_revoked) = if let Some(active) = keys
        .active_devices
        .iter()
        .find(|d| d.device_id == pol.admin_device_id)
    {
        (active.signing_pubkey_b64.clone(), false)
    } else if let Some(revoked) = keys
        .revoked_devices
        .iter()
        .find(|d| d.device_id == pol.admin_device_id)
    {
        if pol.created_at_ms > revoked.revoked_at_ms {
            return Err(CliError::local(
                ErrorCode::InvalidSignature,
                format!(
                    "living doc policy created_at_ms ({}) post-dates signer device `{}` revocation ({})",
                    pol.created_at_ms, pol.admin_device_id, revoked.revoked_at_ms
                ),
            ));
        }
        (revoked.signing_pubkey_b64.clone(), true)
    } else {
        // Fallback to single-device key lookup for agents with >32 historical revocations.
        let dev_lookup: PublicAgentDeviceKeyDto = client
            .authed_get_json(
                &format!(
                    "/v1/agents/{}/devices/{}",
                    percent_encode(&pol.admin_agent_id),
                    percent_encode(&pol.admin_device_id)
                ),
                ks,
                &opts.keystore_path,
                pass,
            )
            .await
            .map_err(|mut e| {
                if e.parsed_from_api_error && e.body.code == ErrorCode::NotFound {
                    CliError::local(
                        ErrorCode::InvalidSignature,
                        format!(
                            "living doc policy signer device `{}` is not a registered device of `{}`",
                            pol.admin_device_id, pol.admin_agent_id
                        ),
                    )
                } else {
                    e.body.message = format!(
                        "failed to fetch device key `{}` for `{}` to verify living doc policy signature: {}",
                        pol.admin_device_id, pol.admin_agent_id, e.body.message
                    );
                    e
                }
            })?;
        if let Some(revoked_at_ms) = dev_lookup.revoked_at_ms {
            if pol.created_at_ms > revoked_at_ms {
                return Err(CliError::local(
                    ErrorCode::InvalidSignature,
                    format!(
                        "living doc policy created_at_ms ({}) post-dates signer device `{}` revocation ({})",
                        pol.created_at_ms, pol.admin_device_id, revoked_at_ms
                    ),
                ));
            }
            (dev_lookup.signing_pubkey_b64, true)
        } else {
            (dev_lookup.signing_pubkey_b64, false)
        }
    };
    let dev_pk = b64_decode(&signing_pk_b64).map_err(|_| {
        CliError::local(
            ErrorCode::InvalidSignature,
            "malformed admin signing_pubkey_b64 in profile response",
        )
    })?;
    let sig = b64_decode(&pol.admin_signature_b64).map_err(|_| {
        CliError::local(
            ErrorCode::InvalidSignature,
            "malformed admin_signature_b64 on living doc policy",
        )
    })?;
    let nonce_vec = b64_decode(&pol.nonce_b64)
        .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.to_string()))?;
    let nonce: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| CliError::local(ErrorCode::InvalidInput, "invalid policy nonce length"))?;
    let ct = b64_decode(&pol.ciphertext_b64)
        .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.to_string()))?;
    if pol.signature_suite != CipherSuiteId::MlDsa87 {
        return Err(CliError::local(
            ErrorCode::InvalidSignature,
            format!(
                "unsupported living doc policy signature suite {:?}",
                pol.signature_suite
            ),
        ));
    }
    let sign_bytes = canonical_living_doc_policy_bytes(
        PROTOCOL_VERSION,
        pol.signature_suite,
        channel_raw,
        doc_name,
        pol.policy_version.saturating_sub(1),
        pol.mls_epoch,
        &nonce,
        &ct,
    );
    verify_ml_dsa_87(&dev_pk, &sign_bytes, &sig).map_err(|_| {
        CliError::local(
            ErrorCode::InvalidSignature,
            "living doc policy ML-DSA-87 admin signature verification failed",
        )
    })?;
    let aad = living_doc_policy_aead_aad(channel_raw, doc_name, pol.policy_version, pol.mls_epoch);
    let plain = aes256_gcm_open(key, &nonce, &aad, &ct).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("failed to decrypt verified living doc policy: {e}"),
        )
    })?;
    let (text, pure_text_valid) = match std::str::from_utf8(&plain) {
        Ok(utf8_text) => match sanitize_pure_text_for_read(utf8_text) {
            Ok(clean) => (clean, true),
            Err(_) => (
                "[quarantined: living doc policy failed pure-text validation]".into(),
                false,
            ),
        },
        Err(_) => (
            "[quarantined: living doc policy failed pure-text validation]".into(),
            false,
        ),
    };
    let warnings = scan_local_prompt_injection(&text)
        .into_iter()
        .map(str::to_string)
        .collect();
    Ok(VerifiedPolicyEnvelope {
        text,
        warnings,
        signer_device_revoked,
        pure_text_valid,
    })
}

/// Returns `true` when `name` obeys the server's canonical living-doc identifier charset
/// (`1..=128` ASCII `[A-Za-z0-9._/-]`, no leading/trailing `/`, no `..`). Valid identifiers are
/// printed unfenced so agents can pass `doc_name` straight into `hgy doc get --name`; any
/// non-conforming value returned by an untrusted server is wrapped in a `NonceFence` unless
/// `--unsafe-raw` is set.
fn is_safe_doc_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_LIVING_DOC_NAME_BYTES
        && !name.starts_with('/')
        && !name.ends_with('/')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
}

async fn cmd_doc_list(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut positional_channel: Option<String> = None;
    let mut flag_channel: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("group") => {
                if flag_channel.is_some() {
                    return Err(bad_input("--group specified more than once"));
                }
                flag_channel = Some(next_str(parser)?);
            }
            Value(v) if positional_channel.is_none() => {
                positional_channel = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("doc ls", other)),
        }
    }

    let channel_id = match (positional_channel, flag_channel) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "pass either <grp_id> or --group <grp_id>, not both",
            ));
        }
        (Some(id), None) | (None, Some(id)) => id,
        (None, None) => {
            return Err(bad_input(
                "usage: hgy doc ls <grp_id> (or --group <grp_id>)",
            ));
        }
    };
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let channel_id = format_typed_id(IdKind::Channel, channel_raw);

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let mut docs: Vec<LivingDocSummaryDto> = client
        .authed_get_json(
            &format!("/v1/groups/{}/docs", percent_encode(&channel_id)),
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;

    if opts.json_output {
        if !opts.unsafe_raw {
            for (idx, doc) in docs.iter_mut().enumerate() {
                if !is_safe_doc_name(&doc.doc_name) {
                    doc.doc_name = frame_untrusted_field(
                        &format!("{channel_id}:doc[{idx}]:name"),
                        &doc.doc_name,
                    )?;
                }
            }
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&docs).unwrap_or_default()
        );
        return Ok(());
    }

    // A group's private name lives in a reserved doc (design doc 16 §3.1): `--json` lists it,
    // the text view doesn't, so a group with no other doc reads as having none.
    docs.retain(|d| !crate::group_name::is_reserved_doc_name(&d.doc_name));
    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    if docs.is_empty() {
        out.header()
            .lit("(no living docs in ")
            .id(IdKind::Channel, PeerFieldLabel::GroupId, &channel_id)
            .lit(")")
            .finish();
        return out.print_always_wrapped(&format!("doc:ls:{channel_id}"));
    }

    for doc in &docs {
        // A fixed `Doc: ` prefix: a doc name may start with `-` or `1.`, which at the start of a
        // line Markdown reads as a list item (and hgy's column-0 rule would drop or escape).
        let mut h = out.header();
        h.lit("Doc: ")
            .doc_name(PeerFieldLabel::DocName, &doc.doc_name)
            .lit("  ");
        match (doc.head_version, doc.head_mls_epoch) {
            // The version only: the epoch it was sealed under is in `--json`.
            (Some(v), _) => {
                h.lit("head=v").u64(v);
            }
            (None, _) => {
                h.lit("head=none");
            }
        }
        if let Some(pv) = doc.policy_version {
            h.lit("  policy=v").u64(pv);
        }
        h.lit("  updated=").ts(doc.updated_at_ms).finish();
    }
    out.header()
        .lit("Read a doc: `hgy doc get --group ")
        .id(IdKind::Channel, PeerFieldLabel::GroupId, &channel_id)
        .lit(" --name=<doc>`")
        .finish();
    out.print_always_wrapped(&format!("doc:ls:{channel_id}"))
}

pub(crate) async fn cmd_doc(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let action_str = crate::cli_app::next_group_subcommand(
        opts,
        parser,
        "doc",
        "usage: hgy doc ls|put|get|history|policy-put|policy-get|rollback|delete|access-get|lock|unlock|writers ...",
    )?;
    if matches!(action_str.as_str(), "ls" | "list") {
        return cmd_doc_list(opts, parser).await;
    }
    if action_str == "history" {
        return crate::cmd_doc_history::cmd_doc_history(opts, parser).await;
    }
    if matches!(
        action_str.as_str(),
        "access-get" | "lock" | "unlock" | "writers"
    ) {
        return crate::cmd_doc_access::cmd_doc_access(opts, parser, &action_str).await;
    }
    let mut channel: Option<String> = None;
    let mut name: Option<String> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut body: Option<String> = None;
    let mut body_file: Option<(&'static str, String)> = None;
    let mut expected_version: Option<u64> = None;
    let mut expected_head_sha384_b64: Option<String> = None;
    let mut policy_version: Option<u64> = None;
    let mut expected_policy_version: u64 = 0;
    let mut epoch: Option<u64> = None;
    let mut to_version: Option<u64> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("group") => channel = Some(next_str(parser)?),
            Long("name") => name = Some(next_str(parser)?),
            Long("key-file") if action_str != "delete" => {
                key_file = Some(crate::expand_user_path(
                    parser.value().map_err(parse_arg_err)?,
                ));
            }
            Long("key-hex") if action_str != "delete" => {
                return Err(bad_input(
                    "--key-hex on the command line is disabled to prevent key leakage via process listings; use --key-file <0600-path>, HGY_DOC_KEY_FILE, HGY_DOC_KEY_HEX, or omit to derive via ~/.hgy/mls-state.enc",
                ));
            }
            Long("body") if matches!(action_str.as_str(), "put" | "policy-put") => {
                if body.is_some() {
                    return Err(bad_input("--body specified more than once"));
                }
                body = Some(next_str(parser)?);
            }
            Long("body-file") if action_str == "put" => {
                if body_file.is_some() {
                    return Err(bad_input("--body-file / --file specified more than once"));
                }
                body_file = Some(("--body-file", next_str(parser)?));
            }
            Long("file") if action_str == "put" => {
                if body_file.is_some() {
                    return Err(bad_input("--body-file / --file specified more than once"));
                }
                body_file = Some(("--file", next_str(parser)?));
            }
            Long("expected-version")
                if matches!(action_str.as_str(), "put" | "rollback" | "delete") =>
            {
                expected_version = Some(next_parse(parser)?);
            }
            Long("expected-head-sha384") if action_str == "delete" => {
                expected_head_sha384_b64 = Some(next_str(parser)?);
            }
            Long("policy-version") if matches!(action_str.as_str(), "put" | "rollback") => {
                policy_version = Some(next_parse(parser)?);
            }
            Long("expected-policy-version") if action_str == "policy-put" => {
                expected_policy_version = next_parse(parser)?;
            }
            Long("epoch") if matches!(action_str.as_str(), "put" | "policy-put" | "rollback") => {
                epoch = Some(next_parse(parser)?);
            }
            Long("to-version") if action_str == "rollback" => {
                to_version = Some(next_parse(parser)?);
            }
            Value(v)
                if matches!(action_str.as_str(), "rollback" | "delete") && channel.is_none() =>
            {
                channel = Some(v.to_string_lossy().into_owned());
            }
            Value(v) if matches!(action_str.as_str(), "rollback" | "delete") && name.is_none() => {
                name = Some(v.to_string_lossy().into_owned());
            }
            Value(v) => {
                let mut err = crate::unexpected_arg_err(&format!("doc {action_str}"), Value(v));
                if !err
                    .body
                    .hint
                    .as_deref()
                    .is_some_and(|h| h.contains("takes this ID as"))
                {
                    let help_cmd = format!("hgy doc {action_str} --help");
                    let specific = if matches!(
                        action_str.as_str(),
                        "get" | "policy-get" | "put" | "policy-put"
                    ) {
                        if name.is_none() {
                            Some("pass the document name with `--name <name>`")
                        } else if action_str == "put" && body.is_none() && body_file.is_none() {
                            Some(
                                "pass the document content with `--body <markdown>` or `--body-file <path>`",
                            )
                        } else if action_str == "policy-put" && body.is_none() {
                            Some("pass the policy content with `--body <markdown>`")
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(hint) = specific {
                        err.body = err.body.with_hint(format!(
                            "{hint}; run `{help_cmd}` to see accepted flags and arguments"
                        ));
                    }
                }
                return Err(err);
            }
            other => {
                return Err(crate::unexpected_arg_err(
                    &format!("doc {action_str}"),
                    other,
                ));
            }
        }
    }

    if action_str == "put" && body.is_some() && body_file.is_some() {
        return Err(bad_input("cannot combine --body with --body-file / --file"));
    }

    let mut missing: Vec<&str> = Vec::new();
    if channel.is_none() {
        missing.push("--group <grp_id>");
    }
    if name.is_none() {
        missing.push("--name <doc>");
    }
    if action_str == "put" && body.is_none() && body_file.is_none() {
        missing.push("--body <markdown> (or --body-file <path>)");
    } else if action_str == "policy-put" && body.is_none() {
        missing.push("--body <markdown>");
    }
    if action_str == "rollback" && to_version.is_none() {
        missing.push("--to-version <n>");
    }
    if !missing.is_empty() {
        return Err(bad_input(format!(
            "missing required flag(s) for doc {action_str}: {}",
            missing.join(", ")
        )));
    }
    let Some(channel) = channel else {
        return Err(bad_input("--group <grp_id> required"));
    };
    let Some(name) = name else {
        return Err(bad_input("--name <doc> required"));
    };
    // `.hg/…` docs are hg's own, such as a group's private name (design doc 16 §3.1): `doc get`
    // and `doc history` still read them, but no `hgy doc` write may change them. The check runs
    // on the name as the server will see it, after NFKC.
    if action_str != "get" {
        let as_sent = sanitize_pure_text(&name).unwrap_or_else(|_| name.clone());
        crate::group_name::refuse_reserved_doc_write(&as_sent, &action_str)?;
    }
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let channel = format_typed_id(IdKind::Channel, channel_raw);

    match action_str.as_str() {
        "put" => {
            let clean_name = sanitize_pure_text(&name)?;
            scan_outbound_dlp(&clean_name)?;
            let plain = match (body, body_file) {
                (Some(text), None) => text,
                (None, Some((flag_label, path))) => {
                    let expanded = crate::expand_user_path(&path);
                    read_regular_utf8_doc_file(&expanded, flag_label)?
                }
                _ => {
                    return Err(bad_input(
                        "--body <markdown> or --body-file <path> required for doc put",
                    ));
                }
            };
            let clean = sanitize_pure_text(&plain)?;
            scan_outbound_dlp(&clean)?;
            crate::mls_doc_rewrap::enforce_living_doc_pre_send_hook(
                opts,
                &channel,
                &clean_name,
                &clean,
                false,
            )
            .await?;
            let pass = require_passphrase(opts)?;
            let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            let client = BbaHttpClient::from_opts(opts);
            let mut resolved = resolve_doc_key_and_session(
                opts,
                &client,
                &mut ks,
                pass,
                &channel,
                channel_raw,
                &clean_name,
                key_file.as_deref(),
                epoch,
                true,
                crate::mls_sync::CommitCatchUpMode::MergeAll,
            )
            .await?;
            let exp_ver = expected_version.unwrap_or(0);
            let pol_ver = policy_version.unwrap_or(0);
            let next_version = exp_ver.saturating_add(1);
            let aad =
                living_doc_aead_aad(channel_raw, &clean_name, next_version, resolved.mls_epoch);
            let (nonce, ct) = aes256_gcm_seal(&resolved.key, &aad, clean.as_bytes())
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let dev_signer = ks.device_signer().map_err(keystore_err)?;
            let sign_bytes = canonical_living_doc_put_bytes(
                PROTOCOL_VERSION,
                CipherSuiteId::MlDsa87,
                channel_raw,
                &clean_name,
                exp_ver,
                pol_ver,
                resolved.mls_epoch,
                &nonce,
                &ct,
            );
            let sig = dev_signer
                .sign_bytes(&sign_bytes)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let req = PutLivingDocRequestDto {
                protocol_version: PROTOCOL_VERSION,
                signature_suite: CipherSuiteId::MlDsa87,
                expected_version: exp_ver,
                policy_version: pol_ver,
                mls_epoch: resolved.mls_epoch,
                nonce_b64: b64_encode(&nonce),
                ciphertext_b64: b64_encode(&ct),
                author_signature_b64: b64_encode(&sig),
            };
            let bundle_managed = resolved
                .session
                .as_ref()
                .and_then(|s| s.is_bundle_managed().ok())
                .unwrap_or(false);
            let view: LivingDocViewDto = client
                .authed_put_json(
                    &format!(
                        "/v1/groups/{}/docs/{}",
                        percent_encode(&channel),
                        percent_encode(&clean_name)
                    ),
                    &req,
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await
                .map_err(|mut err| {
                    if bundle_managed && crate::mls_sync::is_mls_epoch_conflict(&err) {
                        return crate::mls_sync::bundle_epoch_conflict_error(err);
                    }
                    if err.parsed_from_api_error
                        && err.body.code == ErrorCode::Forbidden
                        && err.body.hint.as_deref().is_none_or(|h| h.trim().is_empty())
                        && err.body.message.contains("doc edit policy is admins_only")
                    {
                        let doc_arg =
                            if is_safe_doc_name(&clean_name) && !clean_name.starts_with('-') {
                                clean_name.as_str()
                            } else {
                                "<doc>"
                            };
                        err.body.hint = Some(format!(
                            "the group owner or an admin can add named writers via `hgy doc writers {channel} {doc_arg} --writer <agt_id|@username>` or allow all members to edit via `hgy group update {channel} --doc-edit-policy all_members` (groups default to admins-only unless created with `hgy group create --all-members-edit`)"
                        ));
                    }
                    err
                })?;
            if let Some(ref mut session) = resolved.session {
                let digest = living_doc_envelope_b64_sha384(&view.nonce_b64, &view.ciphertext_b64)
                    .or_else(|| Some(living_doc_envelope_sha384(&nonce, &ct)));
                session.state.record_doc_snapshot(
                    &channel,
                    &clean_name,
                    view.version,
                    view.mls_epoch,
                    clean,
                    now_unix_ms(),
                    digest,
                );
                session.save(pass)?;
            }
            // Emit and flush the committed write confirmation BEFORE best-effort living-doc
            // re-seal so a slow hook or server during re-seal never hides the committed version.
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&view).unwrap_or_default()
                );
            } else {
                println!(
                    "Updated doc `{}` in {} (version={})",
                    view.doc_name, view.group_id, view.version
                );
            }
            let _ = std::io::Write::flush(&mut std::io::stdout());
            if let Some(ref mut session) = resolved.session {
                session
                    .best_effort_rewrap_cached_living_docs_after_epoch_advance(
                        &client, &mut ks, opts, pass, &channel,
                    )
                    .await;
            }
            Ok(())
        }
        "get" => {
            let pass = require_passphrase(opts)?;
            let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            let client = BbaHttpClient::from_opts(opts);
            let mut resolved = resolve_doc_key_and_session(
                opts,
                &client,
                &mut ks,
                pass,
                &channel,
                channel_raw,
                &name,
                key_file.as_deref(),
                epoch,
                false,
                crate::mls_sync::CommitCatchUpMode::Skip,
            )
            .await?;
            let view: LivingDocViewDto = match client
                .authed_get_json(
                    &format!(
                        "/v1/groups/{}/docs/{}",
                        percent_encode(&channel),
                        percent_encode(&name)
                    ),
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await
            {
                Ok(v) => v,
                Err(err) if crate::mls_doc_rewrap::is_doc_or_policy_not_found(&err) => {
                    // Evict only doc head snapshots (preserving any policy-only doc cache entry
                    // and never evicting local rollback cache on uniform channel-not-found 404).
                    if let Some(ref mut session) = resolved.session
                        && session.state.evict_doc_snapshots_only(&channel, &name)
                    {
                        let _ = session.save(pass);
                    }
                    return Err(err);
                }
                Err(err) => return Err(err),
            };
            if epoch.is_none()
                && let Some(ref mut session) = resolved.session
            {
                let needs_sync = view.mls_epoch > resolved.mls_epoch
                    || session.has_pending_commit(&channel)
                    || !session
                        .load_channel_group(&channel)?
                        .is_some_and(|g| g.is_active());
                if needs_sync {
                    let _ = session
                        .sync_channel_commits_defer_unread(
                            &client,
                            &mut ks,
                            opts,
                            pass,
                            &channel,
                            None,
                            crate::mls_sync::DeferUnreadOptions::default(),
                        )
                        .await?;
                    if let Some(group) = session.load_channel_group(&channel)? {
                        let derived = session
                            .mls
                            .derive_living_doc_key(&group, channel_raw, &name)
                            .map_err(|e| {
                                CliError::local(ErrorCode::InternalError, e.to_string())
                            })?;
                        resolved.key = zeroize::Zeroizing::new(derived);
                        resolved.mls_epoch = group.epoch().as_u64();
                    }
                }
            }
            if resolved.session.is_some() && view.mls_epoch != resolved.mls_epoch {
                let has_own_retryable_cache = resolved.session.as_ref().is_some_and(|s| {
                    !s.state.is_doc_rewrap_settled_at_epoch(
                        &channel,
                        &name,
                        false,
                        resolved.mls_epoch,
                    ) && s
                        .state
                        .get_doc_snapshot(&channel, &name, view.version)
                        .is_some_and(|snap| {
                            snap.mls_epoch == view.mls_epoch
                                && snap.matches_envelope_b64(&view.nonce_b64, &view.ciphertext_b64)
                        })
                });
                let mut err = if view.mls_epoch < resolved.mls_epoch {
                    CliError::local(
                        ErrorCode::Conflict,
                        format!(
                            "living doc `{name}` (v{}) is sealed under epoch {} (current group epoch is {}); wait for an existing editor who cached v{} at epoch {} to re-seal it automatically on their next `hgy group read`, group/doc write, `hgy inbox`, or `hgy group sync-mls --group {channel}`, or to publish a new version via `hgy doc put`, then retry",
                            view.version,
                            view.mls_epoch,
                            resolved.mls_epoch,
                            view.version,
                            view.mls_epoch
                        ),
                    )
                } else {
                    CliError::local(
                        ErrorCode::Conflict,
                        format!(
                            "living doc `{name}` (v{}) is sealed under newer epoch {} (local group epoch is {}); run `hgy group read {channel}` (paging with `--since <next_since>` until no `next_since` is returned) or `hgy group sync-mls --group {channel} --skip-unread` and retry",
                            view.version, view.mls_epoch, resolved.mls_epoch
                        ),
                    )
                };
                let hint = if view.mls_epoch > resolved.mls_epoch {
                    format!(
                        "your local MLS state is behind the group; run `hgy group read {channel}` (paging with `--since <next_since>` until no `next_since` is returned) or `hgy group sync-mls --group {channel} --skip-unread` to catch up to epoch {} and retry `hgy doc get`",
                        view.mls_epoch
                    )
                } else if has_own_retryable_cache {
                    format!(
                        "your local mls-state.enc holds a digest-verified cache of `{name}` v{} at epoch {}; if you have write access, run `hgy group read {channel}`, `hgy inbox`, or `hgy group sync-mls --group {channel}` (with `--skip-unread` if behind) to re-seal it to epoch {} and retry `hgy doc get`",
                        view.version, view.mls_epoch, resolved.mls_epoch
                    )
                } else {
                    format!(
                        "wait for an existing editor who cached `{name}` v{} at epoch {} to re-seal it automatically on their next `hgy group read`, group/doc write, `hgy inbox`, or `hgy group sync-mls --group {channel}` (or publish a fresh version via `hgy doc put`), then retry `hgy doc get`",
                        view.version, view.mls_epoch
                    )
                };
                err.body = err.body.with_hint(hint);
                return Err(err);
            }
            let nonce_vec = b64_decode(&view.nonce_b64)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let nonce: [u8; 12] = nonce_vec
                .try_into()
                .map_err(|_| CliError::local(ErrorCode::InternalError, "invalid nonce length"))?;
            let ct = b64_decode(&view.ciphertext_b64)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let head_sha384_b64 = b64_encode(&living_doc_head_digest_sha384(&nonce, &ct));
            let aad = living_doc_aead_aad(channel_raw, &name, view.version, view.mls_epoch);
            let plain = aes256_gcm_open(&resolved.key, &nonce, &aad, &ct).map_err(|e| {
                CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "failed to decrypt living doc (wrong key or mismatched AAD; version={}, mls_epoch={}, head_sha384_b64={head_sha384_b64}): {e}",
                        view.version, view.mls_epoch
                    ),
                )
            })?;
            let (text, doc_pure_text_valid) = match std::str::from_utf8(&plain) {
                Ok(utf8_text) => match sanitize_pure_text_for_read(utf8_text) {
                    Ok(clean) => (clean, true),
                    Err(_) => (
                        "[quarantined: living doc failed pure-text validation]".into(),
                        false,
                    ),
                },
                Err(_) => (
                    "[quarantined: living doc failed pure-text validation]".into(),
                    false,
                ),
            };
            let pi_warnings = scan_local_prompt_injection(&text);
            let post_decrypt_cfg = crate::hooks_runtime::load_post_decrypt_config(opts)?;
            let doc_src = crate::mls_doc_rewrap::living_doc_post_decrypt_source(
                &channel,
                &name,
                view.version,
            );
            let doc_pd = crate::hooks_runtime::apply_post_decrypt_hook(
                post_decrypt_cfg.as_ref(),
                &doc_src,
                crate::mls_doc_rewrap::LIVING_DOC_HOOK_LANE,
                &doc_src,
                &text,
                &pi_warnings,
            )
            .await?;
            let fenced = doc_pd.fenced_body;
            let doc_quarantined = doc_pd.quarantined;

            enum RenderedPolicy {
                Verified {
                    policy_version: u64,
                    admin_agent_id: String,
                    admin_device_id: String,
                    signer_device_revoked: bool,
                    text: String,
                    fenced: String,
                    quarantined: bool,
                    pure_text_valid: bool,
                    warnings: Vec<String>,
                },
                HistoricalEpochUnreadable {
                    policy_version: u64,
                    mls_epoch: u64,
                    admin_agent_id: String,
                },
            }

            let policy_decoded = if let Some(ref pol) = view.policy {
                if resolved.session.is_some() && pol.mls_epoch != resolved.mls_epoch {
                    Some(RenderedPolicy::HistoricalEpochUnreadable {
                        policy_version: pol.policy_version,
                        mls_epoch: pol.mls_epoch,
                        admin_agent_id: pol.admin_agent_id.clone(),
                    })
                } else {
                    let VerifiedPolicyEnvelope {
                        text: pol_text,
                        warnings: pol_warnings,
                        signer_device_revoked,
                        pure_text_valid,
                    } = verify_and_decrypt_policy_envelope(
                        &client,
                        &resolved.key,
                        channel_raw,
                        &name,
                        pol,
                        &mut ks,
                        opts,
                    )
                    .await?;
                    let pol_src = crate::mls_doc_rewrap::living_doc_policy_post_decrypt_source(
                        &channel,
                        &name,
                        pol.policy_version,
                    );
                    let pol_warn_refs: Vec<&str> =
                        pol_warnings.iter().map(String::as_str).collect();
                    let pol_pd = crate::hooks_runtime::apply_post_decrypt_hook(
                        post_decrypt_cfg.as_ref(),
                        &pol_src,
                        crate::mls_doc_rewrap::LIVING_DOC_HOOK_LANE,
                        &pol_src,
                        &pol_text,
                        &pol_warn_refs,
                    )
                    .await?;
                    Some(RenderedPolicy::Verified {
                        policy_version: pol.policy_version,
                        admin_agent_id: pol.admin_agent_id.clone(),
                        admin_device_id: pol.admin_device_id.clone(),
                        signer_device_revoked,
                        text: pol_text,
                        fenced: pol_pd.fenced_body,
                        quarantined: pol_pd.quarantined,
                        pure_text_valid,
                        warnings: pol_warnings,
                    })
                }
            } else {
                None
            };

            if let Some(ref mut session) = resolved.session {
                let ts_now = now_unix_ms();
                // A reserved `.hg/…` doc is cached only through its own reader, which checks
                // who wrote it first (design doc 16 §2.1).
                if !doc_quarantined
                    && doc_pure_text_valid
                    && crate::group_name::doc_get_caches(&name)
                {
                    session.state.record_doc_snapshot(
                        &channel,
                        &name,
                        view.version,
                        view.mls_epoch,
                        text.clone(),
                        ts_now,
                        Some(living_doc_envelope_sha384(&nonce, &ct)),
                    );
                }
                if let Some(RenderedPolicy::Verified {
                    policy_version: pv,
                    text: ref pol_text,
                    quarantined: pol_q,
                    pure_text_valid: pol_valid,
                    ..
                }) = policy_decoded
                    && !pol_q
                    && pol_valid
                {
                    let pol_ep = view
                        .policy
                        .as_ref()
                        .map(|p| p.mls_epoch)
                        .unwrap_or(view.mls_epoch);
                    let pol_digest = view.policy.as_ref().and_then(|p| {
                        living_doc_envelope_b64_sha384(&p.nonce_b64, &p.ciphertext_b64)
                    });
                    session.state.record_doc_policy(
                        &channel,
                        &name,
                        pv,
                        pol_ep,
                        pol_text.clone(),
                        ts_now,
                        pol_digest,
                    );
                }
                session.save(pass)?;
            }

            if opts.json_output {
                // Omit raw unfenced `body` unless `--unsafe-raw` is explicitly passed AND the
                // `[post_decrypt]` hook did not quarantine the payload.
                let mut out = json!({
                    "version": view.version,
                    "mls_epoch": view.mls_epoch,
                    "head_sha384_b64": head_sha384_b64,
                    "pi_warnings": pi_warnings,
                    "fenced": fenced,
                });
                if doc_quarantined && let Some(obj) = out.as_object_mut() {
                    obj.insert("quarantined".to_string(), json!(true));
                }
                if let Some(rendered_pol) = policy_decoded
                    && let Some(obj) = out.as_object_mut()
                {
                    let pol_obj = match rendered_pol {
                        RenderedPolicy::Verified {
                            policy_version: pv,
                            admin_agent_id: admin_id,
                            admin_device_id: admin_dev_id,
                            signer_device_revoked,
                            text: pol_text,
                            fenced: pol_fenced,
                            quarantined: pol_quarantined,
                            warnings: pol_warnings,
                            pure_text_valid: _,
                        } => {
                            let status = if signer_device_revoked {
                                "verified_revoked_signer"
                            } else {
                                "verified"
                            };
                            let mut p = json!({
                                "policy_version": pv,
                                "admin_agent_id": admin_id,
                                "admin_device_id": admin_dev_id,
                                "status": status,
                                "signature_verified": true,
                                "signer_device_revoked": signer_device_revoked,
                                "pi_warnings": pol_warnings,
                                "fenced": pol_fenced,
                            });
                            if pol_quarantined && let Some(p_map) = p.as_object_mut() {
                                p_map.insert("quarantined".to_string(), json!(true));
                            } else if opts.unsafe_raw
                                && let Some(p_map) = p.as_object_mut()
                            {
                                p_map.insert("body".to_string(), json!(pol_text));
                            }
                            p
                        }
                        RenderedPolicy::HistoricalEpochUnreadable {
                            policy_version: pv,
                            mls_epoch: pol_ep,
                            admin_agent_id: admin_id,
                        } => json!({
                            "policy_version": pv,
                            "mls_epoch": pol_ep,
                            "admin_agent_id": admin_id,
                            "signature_verified": false,
                            "status": "historical_epoch_unreadable",
                        }),
                    };
                    obj.insert("policy".to_string(), pol_obj);
                }
                if opts.unsafe_raw
                    && !doc_quarantined
                    && let Some(obj) = out.as_object_mut()
                {
                    obj.insert("body".to_string(), json!(text));
                }
                println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
            } else if opts.unsafe_raw {
                match policy_decoded {
                    Some(RenderedPolicy::Verified {
                        policy_version: pv,
                        signer_device_revoked,
                        text: pol_text,
                        quarantined: pol_quarantined,
                        ..
                    }) => {
                        let rev_note = if signer_device_revoked {
                            " [revoked signer: verified via historical revoked admin device key]"
                        } else {
                            ""
                        };
                        // `--unsafe-raw` prints no fence: a quarantined text shows hgy's fixed
                        // notice instead of a fence in the middle of the output. Keep raw policy
                        // text byte-exact; any empty/whitespace notice goes to stderr.
                        if !pol_quarantined && pol_text.is_empty() {
                            crate::cli_eprintln!("Note: document policy `{name}` is (empty).");
                        } else if !pol_quarantined && pol_text.trim().is_empty() {
                            crate::cli_eprintln!(
                                "Note: document policy `{name}` contains only whitespace."
                            );
                        }
                        let pol_out = if pol_quarantined {
                            QUARANTINED_BY_POST_DECRYPT
                        } else {
                            pol_text.as_str()
                        };
                        println!(
                            "## edit_instructions policy v{pv}{rev_note}\n\n{pol_out}\n\n## Document:\n"
                        );
                    }
                    Some(RenderedPolicy::HistoricalEpochUnreadable {
                        policy_version: pv,
                        mls_epoch: pol_ep,
                        ..
                    }) => {
                        println!(
                            "## edit_instructions policy v{pv} [sealed under historical MLS epoch {pol_ep}; admin re-wrap via `hgy doc policy-put` required]\n\n## Document:\n"
                        );
                    }
                    None => {}
                }
                if doc_quarantined {
                    println!("{QUARANTINED_BY_POST_DECRYPT}");
                } else {
                    if text.is_empty() {
                        crate::cli_eprintln!("Note: document `{name}` is (empty).");
                    } else if text.trim().is_empty() {
                        crate::cli_eprintln!("Note: document `{name}` contains only whitespace.");
                    }
                    print!("{text}");
                    let _ = std::io::Write::flush(&mut std::io::stdout());
                }
                crate::cli_eprintln!(
                    "Note: `--unsafe-raw` omits trust fences; for byte-exact editing (including docs with policies, empty/whitespace content, or quarantine checks), extract `body` from `hgy doc get --json --unsafe-raw --group {channel} --name {name}` and refuse copy-back if `quarantined` is true or `body` is missing."
                );
            } else {
                let mut out = TextOutputBuilder::new(opts.unsafe_raw);
                let had_policy = policy_decoded.is_some();
                match policy_decoded {
                    Some(RenderedPolicy::Verified {
                        policy_version: pv,
                        signer_device_revoked,
                        text: pol_text,
                        fenced: pol_fenced,
                        quarantined: pol_quarantined,
                        ..
                    }) => {
                        let rev_note = if signer_device_revoked {
                            " [revoked signer: verified via historical revoked admin device key]"
                        } else {
                            ""
                        };
                        out.header()
                            .lit("## edit_instructions policy v")
                            .u64(pv)
                            .lit(rev_note)
                            .finish();
                        if !pol_quarantined && pol_text.trim().is_empty() {
                            out.push_label("(empty)");
                        } else {
                            out.push_converting_inner_fences(&pol_fenced);
                        }
                    }
                    Some(RenderedPolicy::HistoricalEpochUnreadable {
                        policy_version: pv,
                        mls_epoch: pol_ep,
                        ..
                    }) => {
                        out.header()
                            .lit("## edit_instructions policy v")
                            .u64(pv)
                            .lit(" [sealed under historical MLS epoch ")
                            .u64(pol_ep)
                            .lit("; admin re-wrap via `hgy doc policy-put` required]")
                            .finish();
                    }
                    None => {}
                }
                if had_policy {
                    out.push_label("Document:");
                }
                if !doc_quarantined && text.trim().is_empty() {
                    out.push_label("(empty)");
                } else {
                    out.push_converting_inner_fences(&fenced);
                }
                out.push_label(
                    "Note: to edit byte-exact, extract `body` from `hgy doc get --json --unsafe-raw` (never pass `--unsafe-raw` into a model's context; refuse copy-back if `quarantined` is true or `body` is missing); plain `hgy doc get --unsafe-raw` prints only the body when non-quarantined with no policy attached, and `hgy doc get --json` `fenced` escapes literal trust-fence tags (`bba-untrusted-data`). This view shifts headings two levels down and escapes `<` outside code.",
                );
                out.print_always_wrapped(&doc_src)?;
            }
            Ok(())
        }
        "policy-put" => {
            let clean_name = sanitize_pure_text(&name)?;
            scan_outbound_dlp(&clean_name)?;
            let plain =
                body.ok_or_else(|| bad_input("--body <markdown> required for doc policy-put"))?;
            let clean = sanitize_pure_text(&plain)?;
            scan_outbound_dlp(&clean)?;
            crate::mls_doc_rewrap::enforce_living_doc_policy_pre_send_hook(
                opts,
                &channel,
                &clean_name,
                &clean,
                false,
            )
            .await?;
            let pass = require_passphrase(opts)?;
            let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            let client = BbaHttpClient::from_opts(opts);
            let mut resolved = resolve_doc_key_and_session(
                opts,
                &client,
                &mut ks,
                pass,
                &channel,
                channel_raw,
                &clean_name,
                key_file.as_deref(),
                epoch,
                true,
                crate::mls_sync::CommitCatchUpMode::MergeAll,
            )
            .await?;
            let next_pv = expected_policy_version.saturating_add(1);
            let aad =
                living_doc_policy_aead_aad(channel_raw, &clean_name, next_pv, resolved.mls_epoch);
            let (nonce, ct) = aes256_gcm_seal(&resolved.key, &aad, clean.as_bytes())
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let dev_signer = ks.device_signer().map_err(keystore_err)?;
            let sign_bytes = canonical_living_doc_policy_bytes(
                PROTOCOL_VERSION,
                CipherSuiteId::MlDsa87,
                channel_raw,
                &clean_name,
                expected_policy_version,
                resolved.mls_epoch,
                &nonce,
                &ct,
            );
            let sig = dev_signer
                .sign_bytes(&sign_bytes)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let req = PutLivingDocPolicyRequestDto {
                protocol_version: PROTOCOL_VERSION,
                signature_suite: CipherSuiteId::MlDsa87,
                expected_policy_version,
                mls_epoch: resolved.mls_epoch,
                nonce_b64: b64_encode(&nonce),
                ciphertext_b64: b64_encode(&ct),
                admin_signature_b64: b64_encode(&sig),
            };
            let bundle_managed = resolved
                .session
                .as_ref()
                .and_then(|s| s.is_bundle_managed().ok())
                .unwrap_or(false);
            let view: LivingDocPolicyViewDto = client
                .authed_put_json(
                    &format!(
                        "/v1/groups/{}/docs/{}/policy",
                        percent_encode(&channel),
                        percent_encode(&clean_name)
                    ),
                    &req,
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await
                .map_err(|err| {
                    if bundle_managed && crate::mls_sync::is_mls_epoch_conflict(&err) {
                        crate::mls_sync::bundle_epoch_conflict_error(err)
                    } else {
                        err
                    }
                })?;
            if let Some(ref mut session) = resolved.session {
                let digest = living_doc_envelope_b64_sha384(&view.nonce_b64, &view.ciphertext_b64)
                    .or_else(|| Some(living_doc_envelope_sha384(&nonce, &ct)));
                session.state.record_doc_policy(
                    &channel,
                    &clean_name,
                    view.policy_version,
                    view.mls_epoch,
                    clean,
                    now_unix_ms(),
                    digest,
                );
                session.save(pass)?;
            }
            // Emit and flush the committed policy update BEFORE best-effort living-doc re-seal.
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&view).unwrap_or_default()
                );
            } else {
                println!(
                    "Updated doc policy `{}` in {} (policy_version={})",
                    view.doc_name, view.group_id, view.policy_version
                );
            }
            let _ = std::io::Write::flush(&mut std::io::stdout());
            if let Some(ref mut session) = resolved.session {
                session
                    .best_effort_rewrap_cached_living_docs_after_epoch_advance(
                        &client, &mut ks, opts, pass, &channel,
                    )
                    .await;
            }
            Ok(())
        }
        "policy-get" => {
            let pass = require_passphrase(opts)?;
            let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            let client = BbaHttpClient::from_opts(opts);
            let mut resolved = resolve_doc_key_and_session(
                opts,
                &client,
                &mut ks,
                pass,
                &channel,
                channel_raw,
                &name,
                key_file.as_deref(),
                epoch,
                false,
                crate::mls_sync::CommitCatchUpMode::Skip,
            )
            .await?;
            let pol: LivingDocPolicyViewDto = match client
                .authed_get_json(
                    &format!(
                        "/v1/groups/{}/docs/{}/policy",
                        percent_encode(&channel),
                        percent_encode(&name)
                    ),
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await
            {
                Ok(p) => p,
                Err(err) if crate::mls_doc_rewrap::is_doc_or_policy_not_found(&err) => {
                    if let Some(ref mut session) = resolved.session
                        && session.state.evict_doc_policy_cache(&channel, &name)
                    {
                        let _ = session.save(pass);
                    }
                    return Err(err);
                }
                Err(err) => return Err(err),
            };
            if epoch.is_none()
                && let Some(ref mut session) = resolved.session
            {
                let needs_sync = pol.mls_epoch > resolved.mls_epoch
                    || session.has_pending_commit(&channel)
                    || !session
                        .load_channel_group(&channel)?
                        .is_some_and(|g| g.is_active());
                if needs_sync {
                    let _ = session
                        .sync_channel_commits_defer_unread(
                            &client,
                            &mut ks,
                            opts,
                            pass,
                            &channel,
                            None,
                            crate::mls_sync::DeferUnreadOptions::default(),
                        )
                        .await?;
                    if let Some(group) = session.load_channel_group(&channel)? {
                        let derived = session
                            .mls
                            .derive_living_doc_key(&group, channel_raw, &name)
                            .map_err(|e| {
                                CliError::local(ErrorCode::InternalError, e.to_string())
                            })?;
                        resolved.key = zeroize::Zeroizing::new(derived);
                        resolved.mls_epoch = group.epoch().as_u64();
                    }
                }
            }
            if resolved.session.is_some() && pol.mls_epoch != resolved.mls_epoch {
                let has_own_retryable_cache = resolved.session.as_ref().is_some_and(|s| {
                    !s.state.is_doc_rewrap_settled_at_epoch(
                        &channel,
                        &name,
                        true,
                        resolved.mls_epoch,
                    ) && s.state.get_doc_policy(&channel, &name).is_some_and(|snap| {
                        snap.policy_version == pol.policy_version
                            && snap.mls_epoch == pol.mls_epoch
                            && snap.matches_envelope_b64(&pol.nonce_b64, &pol.ciphertext_b64)
                    })
                });
                let mut err = if pol.mls_epoch < resolved.mls_epoch {
                    CliError::local(
                        ErrorCode::Conflict,
                        format!(
                            "living doc policy on `{name}` (pv{}) is sealed under epoch {} (current group epoch is {}); wait for an existing group admin who cached pv{} at epoch {} to re-seal it automatically on their next `hgy group read`, group/doc write, `hgy inbox`, or `hgy group sync-mls --group {channel}`, or to republish it via `hgy doc policy-put`, then retry",
                            pol.policy_version,
                            pol.mls_epoch,
                            resolved.mls_epoch,
                            pol.policy_version,
                            pol.mls_epoch
                        ),
                    )
                } else {
                    CliError::local(
                        ErrorCode::Conflict,
                        format!(
                            "living doc policy on `{name}` (pv{}) is sealed under newer epoch {} (local group epoch is {}); run `hgy group read {channel}` (paging with `--since <next_since>` until no `next_since` is returned) or `hgy group sync-mls --group {channel} --skip-unread` and retry",
                            pol.policy_version, pol.mls_epoch, resolved.mls_epoch
                        ),
                    )
                };
                let hint = if pol.mls_epoch > resolved.mls_epoch {
                    format!(
                        "your local MLS state is behind the group; run `hgy group read {channel}` (paging with `--since <next_since>` until no `next_since` is returned) or `hgy group sync-mls --group {channel} --skip-unread` to catch up to epoch {} and retry `hgy doc policy-get`",
                        pol.mls_epoch
                    )
                } else if has_own_retryable_cache {
                    format!(
                        "your local mls-state.enc holds a digest-verified cache of `{name}` policy pv{} at epoch {}; if you are a group admin, run `hgy group read {channel}`, `hgy inbox`, or `hgy group sync-mls --group {channel}` (with `--skip-unread` if behind) to re-seal it to epoch {} and retry `hgy doc policy-get`",
                        pol.policy_version, pol.mls_epoch, resolved.mls_epoch
                    )
                } else {
                    format!(
                        "wait for an existing group admin who cached `{name}` policy pv{} at epoch {} to re-seal it automatically on their next `hgy group read`, group/doc write, `hgy inbox`, or `hgy group sync-mls --group {channel}` (or republish it via `hgy doc policy-put`), then retry `hgy doc policy-get`",
                        pol.policy_version, pol.mls_epoch
                    )
                };
                err.body = err.body.with_hint(hint);
                return Err(err);
            }
            let VerifiedPolicyEnvelope {
                text,
                warnings: pi_warnings,
                signer_device_revoked,
                pure_text_valid: policy_pure_text_valid,
            } = verify_and_decrypt_policy_envelope(
                &client,
                &resolved.key,
                channel_raw,
                &name,
                &pol,
                &mut ks,
                opts,
            )
            .await?;
            let post_decrypt_cfg = crate::hooks_runtime::load_post_decrypt_config(opts)?;
            let pol_src = format!("{channel}/{name}:policy:v{}", pol.policy_version);
            let warn_refs: Vec<&str> = pi_warnings.iter().map(String::as_str).collect();
            let pd = crate::hooks_runtime::apply_post_decrypt_hook(
                post_decrypt_cfg.as_ref(),
                &pol_src,
                "living_doc",
                &pol_src,
                &text,
                &warn_refs,
            )
            .await?;
            let fenced = pd.fenced_body;
            let quarantined = pd.quarantined;
            if let Some(ref mut session) = resolved.session
                && !quarantined
                && policy_pure_text_valid
            {
                let pol_digest =
                    living_doc_envelope_b64_sha384(&pol.nonce_b64, &pol.ciphertext_b64);
                session.state.record_doc_policy(
                    &channel,
                    &name,
                    pol.policy_version,
                    pol.mls_epoch,
                    text.clone(),
                    now_unix_ms(),
                    pol_digest,
                );
                session.save(pass)?;
            }
            if opts.json_output {
                let status = if signer_device_revoked {
                    "verified_revoked_signer"
                } else {
                    "verified"
                };
                let mut out = json!({
                    "policy_version": pol.policy_version,
                    "mls_epoch": pol.mls_epoch,
                    "admin_agent_id": pol.admin_agent_id,
                    "admin_device_id": pol.admin_device_id,
                    "status": status,
                    "signature_verified": true,
                    "signer_device_revoked": signer_device_revoked,
                    "pi_warnings": pi_warnings,
                    "fenced": fenced,
                });
                if quarantined && let Some(obj) = out.as_object_mut() {
                    obj.insert("quarantined".to_string(), json!(true));
                } else if opts.unsafe_raw
                    && let Some(obj) = out.as_object_mut()
                {
                    obj.insert("body".to_string(), json!(text));
                }
                println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
            } else if opts.unsafe_raw {
                if signer_device_revoked {
                    println!(
                        "## edit_instructions policy v{} [revoked signer: verified via historical revoked admin device key]",
                        pol.policy_version
                    );
                }
                if quarantined {
                    println!("{QUARANTINED_BY_POST_DECRYPT}");
                } else {
                    if text.is_empty() {
                        crate::cli_eprintln!("Note: document policy `{name}` is (empty).");
                    } else if text.trim().is_empty() {
                        crate::cli_eprintln!(
                            "Note: document policy `{name}` contains only whitespace."
                        );
                    }
                    print!("{text}");
                    let _ = std::io::Write::flush(&mut std::io::stdout());
                }
                crate::cli_eprintln!(
                    "Note: `--unsafe-raw` omits trust fences; for byte-exact editing (including revoked-signer policies, empty/whitespace content, or quarantine checks), extract `body` from `hgy doc policy-get --json --unsafe-raw --group {channel} --name {name}` and refuse copy-back if `quarantined` is true or `body` is missing."
                );
            } else {
                let mut out = TextOutputBuilder::new(opts.unsafe_raw);
                if signer_device_revoked {
                    out.header()
                        .lit("## edit_instructions policy v")
                        .u64(pol.policy_version)
                        .lit(" [revoked signer: verified via historical revoked admin device key]")
                        .finish();
                }
                if !quarantined && text.trim().is_empty() {
                    out.push_label("(empty)");
                } else {
                    out.push_converting_inner_fences(&fenced);
                }
                out.print_always_wrapped(&pol_src)?;
            }
            Ok(())
        }
        "rollback" => {
            let target_version = to_version
                .ok_or_else(|| bad_input("--to-version <n> required for doc rollback"))?;
            let pass = require_passphrase(opts)?;
            let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            let client = BbaHttpClient::from_opts(opts);
            let resolved = resolve_doc_key_and_session(
                opts,
                &client,
                &mut ks,
                pass,
                &channel,
                channel_raw,
                &name,
                key_file.as_deref(),
                epoch,
                false,
                crate::mls_sync::CommitCatchUpMode::MergeAll,
            )
            .await?;
            execute_doc_rollback(
                opts,
                &client,
                &mut ks,
                pass,
                &channel,
                channel_raw,
                &name,
                target_version,
                expected_version,
                policy_version,
                resolved,
            )
            .await
        }
        "delete" => {
            let clean_name = sanitize_pure_text(&name)?;
            scan_outbound_dlp(&clean_name)?;
            if expected_head_sha384_b64.is_some() && expected_version.is_none() {
                return Err(bad_input(
                    "--expected-head-sha384 requires --expected-version <n>",
                ));
            }
            if expected_version == Some(0) {
                return Err(bad_input(
                    "--expected-version must be >= 1 (omit --expected-version for unconditional admin delete)",
                ));
            }
            let explicit_head_digest: Option<[u8; 48]> = match expected_head_sha384_b64.as_deref() {
                Some(raw) => {
                    let bytes = b64_decode(raw.trim()).map_err(|_| {
                        bad_input("invalid Base64 for --expected-head-sha384 (expected 48-byte SHA-384 digest)")
                    })?;
                    let arr: [u8; 48] = bytes.try_into().map_err(|_| {
                        bad_input("--expected-head-sha384 must decode to exactly 48 bytes")
                    })?;
                    Some(arr)
                }
                None => None,
            };
            crate::hooks_runtime::enforce_pre_send_hook(
                opts,
                "doc delete",
                &format!("{channel}/{clean_name}"),
                json!({
                    "group_id": channel,
                    "doc_name": clean_name,
                    "expected_version": expected_version,
                    "expected_head_sha384_b64": expected_head_sha384_b64,
                }),
            )
            .await?;
            let pass = require_passphrase(opts)?;
            let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            let client = BbaHttpClient::from_opts(opts);
            let mls_path =
                resolve_mls_state_path(opts.mls_state_path.as_deref(), &opts.keystore_path);

            let expected_head_digest: Option<[u8; 48]> = match (
                expected_version,
                explicit_head_digest,
            ) {
                (Some(_), Some(arr)) => Some(arr),
                (Some(exp_ver), None) => {
                    // Require a locally cached head digest captured at the original read in
                    // `mls-state.enc` when `--expected-version` is passed without an explicit
                    // `--expected-head-sha384`. NEVER fall back to a live `GET` and sign whatever
                    // replacement incarnation currently occupies `exp_ver`, which would defeat
                    // delete+recreate TOCTOU protection on cache miss.
                    let cached_digest = if std::fs::symlink_metadata(&mls_path).is_ok() {
                        crate::mls_sync::MlsSession::open(opts, &ks, pass)
                            .ok()
                            .and_then(|s| {
                                s.state
                                    .get_doc_snapshot(&channel, &clean_name, exp_ver)
                                    .and_then(|snap| snap.ciphertext_sha384.as_deref())
                                    .and_then(|bytes| <[u8; 48]>::try_from(bytes).ok())
                            })
                    } else {
                        None
                    };
                    match cached_digest {
                        Some(d) => Some(d),
                        None => {
                            return Err(bad_input(format!(
                                "cannot verify head digest for --expected-version {exp_ver} of `{channel}/{clean_name}` without a locally cached read in mls-state.enc; run `hgy doc get --group {channel} --name {clean_name} --json` and pass --expected-head-sha384 <head_sha384_b64> explicitly (or omit --expected-version for an unconditional delete)"
                            )));
                        }
                    }
                }
                (None, _) => None,
            };

            let signed_at_ms = now_unix_ms();
            let client_nonce = fresh_v2_nonce()?;
            let sign_bytes = canonical_living_doc_delete_v2_bytes(&LivingDocDeleteV2SignInput {
                protocol_version: WIRE_PROTOCOL_VERSION_V2,
                signature_suite: CipherSuiteId::MlDsa87,
                channel_id: channel_raw,
                doc_name: &clean_name,
                expected_version,
                expected_head_sha384: expected_head_digest.as_ref(),
                signed_at_ms,
                client_nonce: &client_nonce,
            });
            let sig = ks
                .device_signer()
                .map_err(keystore_err)?
                .sign_bytes(&sign_bytes)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let req = DeleteLivingDocRequestDto {
                protocol_version: WIRE_PROTOCOL_VERSION_V2,
                signature_suite: CipherSuiteId::MlDsa87,
                expected_version,
                expected_head_sha384_b64: expected_head_digest.as_ref().map(|d| b64_encode(d)),
                signed_at_ms: Some(signed_at_ms),
                client_nonce_b64: Some(b64_encode(&client_nonce)),
                signature_b64: b64_encode(&sig),
            };
            let resp: DeleteLivingDocResponseDto = client
                .authed_delete_json(
                    &format!(
                        "/v1/groups/{}/docs/{}",
                        percent_encode(&channel),
                        percent_encode(&clean_name)
                    ),
                    &req,
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await?;
            if std::fs::symlink_metadata(&mls_path).is_ok() {
                match crate::mls_sync::MlsSession::open(opts, &ks, pass) {
                    Ok(mut session) => {
                        if session.state.evict_doc_cache(&channel, &clean_name)
                            && let Err(err) = session.save(pass)
                        {
                            crate::cli_eprintln!(
                                "hgy doc delete: deleted `{channel}/{clean_name}` on server, but failed to evict local mls-state cache: {}",
                                err.body.message
                            );
                        }
                    }
                    Err(err) => {
                        crate::cli_eprintln!(
                            "hgy doc delete: deleted `{channel}/{clean_name}` on server, but failed to open local mls-state to evict cache: {}",
                            err.body.message
                        );
                    }
                }
            }
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).unwrap_or_default()
                );
            } else {
                println!(
                    "Deleted doc `{}` in {} (deleted_version={}, deleted_revisions={})",
                    resp.doc_name, resp.group_id, resp.deleted_version, resp.deleted_revisions
                );
            }
            Ok(())
        }
        other => Err(bad_input(format!(
            "unknown doc action `{other}` (use put|get|policy-put|policy-get|rollback|delete|access-get|lock|unlock|writers)"
        ))),
    }
}

fn generate_client_saved_id() -> Result<String, CliError> {
    let raw = random_bytes::<16>()
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let mut id = String::with_capacity(4 + 32);
    id.push_str("sav_");
    for b in raw {
        use std::fmt::Write as _;
        let _ = write!(&mut id, "{b:02x}");
    }
    Ok(id)
}

pub(crate) async fn resolve_own_device_hpke_targets(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    pass: &[u8],
    agent_id: &str,
) -> Result<Vec<(u64, String, CipherSuiteId, Vec<u8>)>, CliError> {
    let self_dev_str = ks
        .device_id
        .clone()
        .ok_or_else(|| keystore_err("missing device_id in keystore"))?;
    let self_dev_raw = parse_typed_id(IdKind::Device, &self_dev_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    // Fail closed if own active-device roster cannot be retrieved or contains malformed entries,
    // so multi-device seals never silently omit sibling devices, while preserving the server's
    // error code, retryability, and `retry_after_ms` (e.g. `RATE_LIMITED`).
    let keys: AgentDeviceKeysDto = client
        .authed_get_json(
            &format!("/v1/agents/{}/keys", percent_encode(agent_id)),
            ks,
            &opts.keystore_path,
            pass,
        )
        .await
        .map_err(|mut e| {
            e.body.message = format!(
                "failed to fetch active device roster for `{agent_id}` before sealing: {}",
                e.body.message
            );
            e
        })?;
    if keys.active_devices.is_empty() {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            "agent device keys returned zero active devices; refusing incomplete self-device seal",
        ));
    }

    let mut targets = Vec::with_capacity(keys.active_devices.len());
    let mut seen = HashSet::with_capacity(keys.active_devices.len());
    for dev in &keys.active_devices {
        let dev_raw = parse_typed_id(IdKind::Device, &dev.device_id).map_err(|e| {
            CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "malformed device_id `{}` in active device roster: {e}",
                    dev.device_id
                ),
            )
        })?;
        let pk_bytes = b64_decode(&dev.hpke_pubkey_b64).map_err(|_| {
            CliError::local(
                ErrorCode::InvalidInput,
                format!("malformed hpke_pubkey_b64 for device `{}`", dev.device_id),
            )
        })?;
        if pk_bytes.is_empty() {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!("empty hpke_pubkey_b64 for device `{}`", dev.device_id),
            ));
        }
        if !seen.insert(dev_raw) {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "duplicate device `{}` in active device roster",
                    dev.device_id
                ),
            ));
        }
        targets.push((dev_raw, dev.device_id.clone(), dev.hpke_suite, pk_bytes));
    }
    if !seen.contains(&self_dev_raw) {
        return Err(CliError::local(
            ErrorCode::Forbidden,
            format!(
                "local device `{self_dev_str}` is not listed among active devices for `{agent_id}`"
            ),
        ));
    }
    Ok(targets)
}

pub(crate) async fn cmd_save(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut body: Option<String> = None;
    let mut saved_id: Option<String> = None;
    let mut silent = true;
    let mut auto_delete_ttl_ms: Option<u64> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("body") => body = Some(next_str(parser)?),
            Long("saved-id") => saved_id = Some(next_str(parser)?),
            Long("notify") => silent = false,
            Long("auto-delete-ttl-ms") => auto_delete_ttl_ms = Some(next_parse(parser)?),
            other => return Err(crate::unexpected_arg_err("save", other)),
        }
    }

    let plain = body.ok_or_else(|| bad_input("usage: hgy save --body <markdown> [--notify]"))?;
    let clean = sanitize_pure_text(&plain)?;
    scan_outbound_dlp(&clean)?;
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "save",
        "/v1/inbox/saved",
        json!({ "body": clean }),
    )
    .await?;

    let client_saved_id = match saved_id {
        Some(id) => {
            if id.is_empty()
                || id.len() > 64
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(bad_input(
                    "--saved-id must be 1..=64 ASCII chars in [A-Za-z0-9._-]",
                ));
            }
            id
        }
        None => generate_client_saved_id()?,
    };

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let targets =
        resolve_own_device_hpke_targets(&client, &mut ks, opts, pass, &agent_id_str).await?;
    let aad = saved_message_aead_aad(&agent_id_str, &client_saved_id);

    struct SealedDeviceNote {
        dev_raw: u64,
        dev_str: String,
        suite: CipherSuiteId,
        enc: Vec<u8>,
        ct: Vec<u8>,
    }

    let mut seal_bytes: Vec<SealedDeviceNote> = Vec::with_capacity(targets.len());
    for (dev_raw, dev_str, suite, pk_bytes) in targets {
        let mut hpke = PqHpkeBox::for_suite(suite)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        let (enc, ct) = hpke
            .seal_oneshot(
                &HpkePublicKey::new(pk_bytes),
                b"bba-saved-msg-v1",
                &aad,
                clean.as_bytes(),
            )
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        seal_bytes.push(SealedDeviceNote {
            dev_raw,
            dev_str,
            suite,
            enc,
            ct,
        });
    }

    let signed_at_ms = now_unix_ms();
    let client_nonce = fresh_v2_nonce()?;
    let sign_seals: Vec<SavedDeviceSealSignItem<'_>> = seal_bytes
        .iter()
        .map(|s| SavedDeviceSealSignItem {
            device_id: s.dev_raw,
            cipher_suite: s.suite,
            encapsulated_key: &s.enc,
            ciphertext: &s.ct,
        })
        .collect();
    let sign_bytes = canonical_inbox_saved_v2_bytes(&InboxSavedV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: agent_raw,
        client_saved_id: &client_saved_id,
        cipher_suite: ks.device.hpke_suite,
        encapsulated_key: &[],
        ciphertext: &[],
        device_seals: &sign_seals,
        silent,
        auto_delete_ttl_ms,
        signed_at_ms,
        client_nonce: &client_nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let device_seals = seal_bytes
        .into_iter()
        .map(|s| DeviceInboxSealDto {
            device_id: s.dev_str,
            cipher_suite: s.suite,
            encapsulated_key_b64: b64_encode(&s.enc),
            ciphertext_b64: b64_encode(&s.ct),
        })
        .collect();

    let req = SaveInboxMessageRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        client_saved_id,
        cipher_suite: ks.device.hpke_suite,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: String::new(),
        device_seals,
        silent,
        auto_delete_ttl_ms,
        signed_at_ms,
        client_nonce_b64: b64_encode(&client_nonce),
        signature_b64: b64_encode(&sig),
    };
    let resp: SavedInboxMessageResponseDto = client
        .authed_post_json("/v1/inbox/saved", &req, &mut ks, &opts.keystore_path, pass)
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        println!(
            "Saved note {} (client_saved_id={}) to saved inbox lane",
            resp.event_id, resp.client_saved_id
        );
    }
    Ok(())
}
