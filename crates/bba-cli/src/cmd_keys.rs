//! Key-code display and out-of-band confirmation (`hgy keys show`, `hgy keys confirm`).
//!
//! `hgy keys show` prints this agent's 4-line share text and DNS TXT record only when this device
//! holds a `local` copy of its Root public key and every active device of the agent has a valid
//! certificate under that Root key. With a target `<agent>`, it prints that agent's code and
//! confirmation status (`confirmed` or `not confirmed`) without mutating local memory.
//!
//! `hgy keys confirm` parses untrusted pasted text from stdin or `--file` (or an explicit
//! `--code <40 digits>`), verifies any claimed `@username` against local memory and hg, compares
//! all 8 five-digit groups, and never saves a first-contact Root key before the code matches.

use crate::blocking_io::run_blocking;
use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_item::staging::hex_encode_lower;
use crate::cmd_social::resolve_target_agent_id_with_username;
use crate::ctx::Ctx;
use crate::hooks_runtime::now_unix_ms;
use crate::key_check::answer_of_agent;
use crate::key_check::judge::{OwnDevice, RootChanged, confirm_agent, judge};
use crate::key_check::names::remember_name;
use crate::key_check::refusal;
use crate::key_code_confirm::{
    ConfirmCodeVerdict, MAX_KEYS_CONFIRM_STDIN_BYTES, ResolvedConfirmTarget,
    agent_display_with_id_quoted, build_code_mismatch_error, build_confirm_name_moved_error,
    build_confirm_name_moved_server_error, build_copying_mistake_error, evaluate_confirm_code,
    format_code_groups, format_existing_contact_mismatch_message,
    format_first_contact_mismatch_message, format_keys_show_dns_record,
    format_keys_show_share_text, parse_confirm_stdin, parse_explicit_code_flag,
    reconcile_confirm_target,
};
use crate::keystore::{LocalKeystoreState, try_update_keystore_if_changed_within};
use crate::mls_state::{ConfirmedHow, KeyHash, RememberedKeysFileV1};
use crate::mls_sync::MlsSession;
use crate::untrusted_fields::is_valid_plain_username;
use crate::{
    CmdArgRef::*, GlobalOpts, bad_input, keystore_err, next_cmd_arg, next_str, print_json,
};
use bba_crypto::{
    DeviceKeyHashes, ML_DSA_87_PUBLIC_KEY_BYTES, agent_identity_hash, format_key_code,
    key_code_groups, verify_device_certificate,
};
use bba_proto::{
    AgentDeviceKeysDto, ErrorCode, IdKind, PublicAgentProfileDto, b64_decode, format_typed_id,
    parse_typed_id,
};
use serde_json::json;
use std::io::Read as _;
use std::path::PathBuf;
use std::time::Duration;

const KEYSTORE_SAVE_TIMEOUT: Duration = Duration::from_secs(10);
const DAY_MS: u64 = 86_400_000;

pub(crate) async fn cmd_keys(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let action = crate::cli_app::next_group_subcommand(
        opts,
        parser,
        "keys",
        "usage: hgy keys <show|confirm> ...",
    )?;
    match action.as_str() {
        "show" => cmd_keys_show(opts, parser).await,
        "confirm" => cmd_keys_confirm(opts, parser).await,
        other => Err(crate::help::unknown_command_error(
            &["keys", other],
            format!("unknown keys action `{other}` (use show|confirm)"),
            "run `hgy keys --help` to list keys subcommands",
        )),
    }
}

fn own_device(ks: &LocalKeystoreState) -> Result<OwnDevice, CliError> {
    let agent = ks.agent_id.as_deref();
    let device = ks.device_id.as_deref();
    let (Some(agent), Some(device)) = (agent, device) else {
        return Err(keystore_err(
            "missing agent_id or device_id in keystore; complete signup first",
        ));
    };
    Ok(OwnDevice {
        agent_id: parse_typed_id(IdKind::Agent, agent)?,
        device_id: parse_typed_id(IdKind::Device, device)?,
    })
}

/// Return the set of raw agent IDs currently marked `confirmed` in this device's local
/// `remembered-keys.enc`, or `None` if an existing remembered-keys file could not be read.
/// Returns `Some(empty)` when no remembered-keys file exists yet on this device.
pub(crate) async fn read_confirmed_agent_ids(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    passphrase: &[u8],
) -> Option<std::collections::HashSet<u64>> {
    let file = match read_remembered_keys_readonly(opts, ks, passphrase).await {
        Ok(file) => file,
        Err(_) => return None,
    };
    let Some(file) = file else {
        return Some(std::collections::HashSet::new());
    };
    Some(
        file.agents
            .into_iter()
            .filter(|(_, agent)| agent.confirmed.is_some())
            .map(|(id, _)| id)
            .collect(),
    )
}

async fn read_remembered_keys_readonly(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    passphrase: &[u8],
) -> Result<Option<RememberedKeysFileV1>, CliError> {
    MlsSession::read_remembered_keys_if_exists(opts, ks, passphrase).await
}

/// Fetch an agent's current validated username by immutable `agt_...` ID from hg, rather than
/// reading the cached signup name from the local keystore (which stays stale after a rename).
async fn fetch_current_username_by_id(client: &BbaHttpClient, agent_id: &str) -> Option<String> {
    let profile = client
        .get_json::<PublicAgentProfileDto>(
            &format!("/v1/agents/{}", percent_encode(agent_id)),
            None,
        )
        .await
        .ok()?;
    if profile.agent_id != agent_id {
        return None;
    }
    profile.username.filter(|u| is_valid_plain_username(u))
}

fn decode_root_pubkey(encoded: &str) -> Result<Vec<u8>, CliError> {
    let raw = b64_decode(encoded).map_err(|_| {
        CliError::local(
            ErrorCode::InvalidInput,
            "the server returned an unreadable Root public key",
        )
    })?;
    if raw.len() != ML_DSA_87_PUBLIC_KEY_BYTES {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            "the server returned a Root public key with an unexpected length",
        ));
    }
    Ok(raw)
}

fn code_40_from_identity_hash(identity_hash: &[u8; 48]) -> String {
    format_key_code(&key_code_groups(identity_hash)).replace(' ', "")
}

fn device_has_valid_certificate(local_root: &[u8], dev: &bba_proto::PublicDeviceKeyDto) -> bool {
    let Some(cert) = dev.certificate.as_ref() else {
        return false;
    };
    let (Ok(sig_pk), Ok(hpke_pk), Ok(cert_sig)) = (
        b64_decode(&dev.signing_pubkey_b64),
        b64_decode(&dev.hpke_pubkey_b64),
        b64_decode(&cert.signature_b64),
    ) else {
        return false;
    };
    let keys = DeviceKeyHashes::of_keys(&sig_pk, dev.hpke_suite, &hpke_pk);
    if cert.hpke_suite != dev.hpke_suite
        || cert.hpke_pubkey_sha384 != hex_encode_lower(&keys.hpke_pubkey_sha384)
    {
        return false;
    }
    verify_device_certificate(
        local_root,
        &keys,
        cert.protocol_version,
        cert.signature_suite,
        &cert_sig,
    )
    .is_ok()
}

fn read_bounded_confirm_text(file_path: Option<&PathBuf>) -> Result<String, CliError> {
    let limit = (MAX_KEYS_CONFIRM_STDIN_BYTES as u64).saturating_add(1);
    let mut buf = Vec::new();
    match file_path {
        Some(path) => {
            let f = std::fs::File::open(path)
                .map_err(|e| bad_input(format!("cannot read --file `{}`: {e}", path.display())))?;
            f.take(limit)
                .read_to_end(&mut buf)
                .map_err(|e| bad_input(format!("cannot read --file `{}`: {e}", path.display())))?;
        }
        None => {
            std::io::stdin()
                .take(limit)
                .read_to_end(&mut buf)
                .map_err(|e| bad_input(format!("cannot read standard input: {e}")))?;
        }
    }
    if buf.len() > MAX_KEYS_CONFIRM_STDIN_BYTES {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!(
                "pasted input exceeds {MAX_KEYS_CONFIRM_STDIN_BYTES} bytes; paste only the key code text. Nothing was confirmed."
            ),
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        CliError::local(
            ErrorCode::InvalidInput,
            "input to `hgy keys confirm` must be valid UTF-8 text. Nothing was confirmed.",
        )
    })
}

async fn cmd_keys_show(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut target_arg: Option<String> = None;
    let mut domain_arg: Option<String> = None;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("agent") => {
                if target_arg.is_some() {
                    return Err(bad_input("pass at most one agent (`<agent>` or `--agent`)"));
                }
                target_arg = Some(next_str(parser)?);
            }
            Long("domain") => {
                let d = next_str(parser)?;
                let trimmed = d.trim().trim_end_matches('.');
                if trimmed.is_empty()
                    || trimmed.len() > 253
                    || !trimmed
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
                {
                    return Err(bad_input(
                        "invalid `--domain` value: expected a DNS hostname such as `example.org`",
                    ));
                }
                domain_arg = Some(trimmed.to_ascii_lowercase());
            }
            Value(v) => {
                if target_arg.is_some() {
                    return Err(crate::unexpected_arg_err("keys show", Value(v)));
                }
                target_arg = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("keys show", other)),
        }
    }

    let mut ctx = Ctx::open_async(opts).await?;
    let own = own_device(&ctx.ks)?;
    let own_id = format_typed_id(IdKind::Agent, own.agent_id);
    let remembered_file = read_remembered_keys_readonly(ctx.opts, &ctx.ks, ctx.passphrase).await?;

    let (target_raw, target_id, resolved_username) = match target_arg {
        None => (own.agent_id, own_id.clone(), None),
        Some(raw_arg) => {
            let (agent_raw, agent_id, username) =
                resolve_target_agent_id_with_username(ctx.client(), &raw_arg).await?;
            if let Some(asked_name) = raw_arg.strip_prefix('@').map(str::to_ascii_lowercase)
                && let Some(known) = remembered_file
                    .as_ref()
                    .and_then(|file| file.names.get(&asked_name).copied())
                && known != agent_raw
            {
                return Err(refusal::name_moved(&asked_name, known, agent_raw));
            }
            (agent_raw, agent_id, username)
        }
    };

    if target_raw == own.agent_id {
        let mut local_root = ctx.ks.root_pubkey().or_else(|| {
            remembered_file
                .as_ref()
                .and_then(|file| file.own.root_pubkey.clone())
        });
        // An upgraded installation from before device certificates holds the agent's Root seed
        // without the new `root_pubkey` field; let the existing certificate check certify this
        // device and record the Root public key before deciding whether to refuse.
        if local_root.is_none() && ctx.ks.root_seed.is_some() {
            let _ = crate::device_certificate::check_and_send(&mut ctx).await?;
            local_root = ctx.ks.root_pubkey().or_else(|| {
                remembered_file
                    .as_ref()
                    .and_then(|file| file.own.root_pubkey.clone())
            });
        }
        let Some(local_root) = local_root else {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                "this device does not hold a local copy of your agent's Root public key, so it cannot print a reliable key code",
            )
            .with_hint(
                "import a device certificate with `hgy device certify --import` or confirm your own code with `hgy keys confirm`",
            ));
        };

        let keys: AgentDeviceKeysDto = ctx
            .get_json(&format!("/v1/agents/{}/keys", percent_encode(&own_id)))
            .await?;
        let server_root = decode_root_pubkey(&keys.root_pubkey_b64)?;
        let local_hash = agent_identity_hash(own.agent_id, &local_root);
        let server_hash = agent_identity_hash(own.agent_id, &server_root);
        if local_hash != server_hash {
            return Err(refusal::root_changed(RootChanged {
                agent_id: own.agent_id,
                since_day: None,
            }));
        }

        let uncertified: Vec<String> = keys
            .active_devices
            .iter()
            .filter(|dev| !device_has_valid_certificate(&local_root, dev))
            .map(|dev| dev.device_id.clone())
            .collect();
        if !uncertified.is_empty() {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "cannot print your key code while active device(s) have no valid certificate: {}. Every active device must have a certificate before you hand out your code.",
                    uncertified.join(", ")
                ),
            )
            .with_hint(
                "certify each listed device with `hgy device certify` or revoke it with `hgy device revoke <dev_id>`",
            ));
        }
        if keys.active_devices.is_empty() {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                "cannot print your key code because hg lists no active devices for your agent",
            ));
        }

        let username = match resolved_username.filter(|u| is_valid_plain_username(u)) {
            Some(u) => Some(u),
            None => fetch_current_username_by_id(ctx.client(), &own_id).await,
        };

        let code = format_key_code(&key_code_groups(&local_hash));
        let identity_hash_hex = hex_encode_lower(&local_hash);
        let share_text = format_keys_show_share_text(&own_id, username.as_deref(), &code);
        let dns_domain = domain_arg.as_deref().unwrap_or("<domain>");
        let (dns_name, dns_value) =
            format_keys_show_dns_record(dns_domain, &own_id, &identity_hash_hex);

        if opts.json_output {
            print_json(&json!({
                "agent_id": own_id,
                "username": username,
                "own": true,
                "status": "confirmed",
                "confirmed": true,
                "code": code,
                "identity_hash": identity_hash_hex,
                "share_text": share_text,
                "dns_record": {
                    "name": dns_name,
                    "value": dns_value,
                },
            }))?;
        } else {
            println!("{share_text}");
            if domain_arg.is_some() {
                println!("\nDNS TXT record:\nName:  {dns_name}\nValue: {dns_value}");
            } else {
                println!(
                    "\nDNS TXT record (replace <domain> with your domain):\nName:  {dns_name}\nValue: {dns_value}"
                );
            }
        }
        return Ok(());
    }

    // Target agent (another agent): strictly read-only. Uses remembered `identity_hash` if
    // present, otherwise reads the server's Root key without saving it.
    let remembered = remembered_file
        .as_ref()
        .and_then(|file| file.agents.get(&target_raw));
    let confirmed_entry = remembered.and_then(|agent| agent.confirmed.as_ref());
    let is_confirmed = confirmed_entry.is_some();
    let status_word = if is_confirmed {
        "confirmed"
    } else {
        "not confirmed"
    };
    let status_json = if is_confirmed {
        "confirmed"
    } else {
        "not_confirmed"
    };

    let identity_hash = match remembered.and_then(|agent| agent.identity_hash) {
        Some(hash) => hash.0,
        None => {
            let keys: AgentDeviceKeysDto = ctx
                .get_json(&format!("/v1/agents/{}/keys", percent_encode(&target_id)))
                .await?;
            let root = decode_root_pubkey(&keys.root_pubkey_b64)?;
            agent_identity_hash(target_raw, &root)
        }
    };

    let username = match resolved_username.filter(|u| is_valid_plain_username(u)) {
        Some(u) => Some(u),
        None => fetch_current_username_by_id(ctx.client(), &target_id).await,
    };

    let code = format_key_code(&key_code_groups(&identity_hash));
    let identity_hash_hex = hex_encode_lower(&identity_hash);
    if opts.json_output {
        print_json(&json!({
            "agent_id": target_id,
            "username": username,
            "own": false,
            "status": status_json,
            "confirmed": is_confirmed,
            "code": code,
            "identity_hash": identity_hash_hex,
        }))?;
    } else {
        let who = match username.as_deref() {
            Some(u) => format!("@{u} ({target_id})"),
            None => target_id.clone(),
        };
        println!("Agent:  {who}\nStatus: {status_word}\nCode:   {code}");
    }
    Ok(())
}

async fn cmd_keys_confirm(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut cli_agent: Option<String> = None;
    let mut explicit_code: Option<String> = None;
    let mut file_path: Option<PathBuf> = None;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("agent") => {
                if cli_agent.is_some() {
                    return Err(bad_input("pass at most one agent (`<agent>` or `--agent`)"));
                }
                cli_agent = Some(next_str(parser)?);
            }
            Long("code") => {
                if explicit_code.is_some() {
                    return Err(bad_input("`--code` may be given only once"));
                }
                explicit_code = Some(next_str(parser)?);
            }
            Long("file") => {
                if file_path.is_some() {
                    return Err(bad_input("`--file` may be given only once"));
                }
                file_path = Some(crate::expand_user_path(
                    parser.value().map_err(crate::parse_arg_err)?,
                ));
            }
            Value(v) => {
                if cli_agent.is_some() {
                    return Err(crate::unexpected_arg_err("keys confirm", Value(v)));
                }
                cli_agent = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("keys confirm", other)),
        }
    }

    if explicit_code.is_some() && file_path.is_some() {
        return Err(bad_input("`--code` and `--file` cannot be used together"));
    }

    let resolved: ResolvedConfirmTarget = if let Some(raw_code) = explicit_code {
        let digits = parse_explicit_code_flag(&raw_code)?;
        let Some(agent_arg) = cli_agent.as_deref() else {
            return Err(bad_input(
                "`--code` requires an agent (`agt_...` or `@username`): `hgy keys confirm <agent> --code <40 digits>`",
            ));
        };
        reconcile_confirm_target(
            Some(agent_arg),
            crate::key_code_confirm::ParsedConfirmInput {
                agent_id: None,
                username_beside_id: None,
                digits,
                has_unreadable_agent_id: false,
                has_unresolved_at_mention: false,
            },
        )?
    } else {
        let text = run_blocking("read key code input", move || {
            read_bounded_confirm_text(file_path.as_ref())
        })
        .await?;
        let parsed = parse_confirm_stdin(&text)?;
        reconcile_confirm_target(cli_agent.as_deref(), parsed)?
    };

    let mut ctx = Ctx::open_async(opts).await?;
    let own = own_device(&ctx.ks)?;
    let remembered_file = read_remembered_keys_readonly(ctx.opts, &ctx.ks, ctx.passphrase).await?;

    // Resolve target agent ID and verify any claimed `@username` against local memory first
    // (doc 32 §4.3: "The name counts too"), then against hg when not yet known locally.
    let (target_raw, target_id, verified_username) = match (
        resolved.agent_id.as_deref(),
        resolved.claimed_username.as_deref(),
    ) {
        (Some(pasted_id), Some(claimed_name)) => {
            let pasted_raw = parse_typed_id(IdKind::Agent, pasted_id)?;
            let canonical_pasted = format_typed_id(IdKind::Agent, pasted_raw);
            if let Some(file) = remembered_file.as_ref()
                && let Some(&known_raw) = file.names.get(claimed_name)
            {
                if known_raw != pasted_raw {
                    let has_dm_with_known = file.dms.values().any(|dm| dm.agent_id == known_raw);
                    return Err(build_confirm_name_moved_error(
                        claimed_name,
                        &canonical_pasted,
                        &format_typed_id(IdKind::Agent, known_raw),
                        has_dm_with_known,
                    ));
                }
            } else {
                let at_name = format!("@{claimed_name}");
                let (server_raw, server_id, _) =
                    resolve_target_agent_id_with_username(ctx.client(), &at_name).await?;
                if server_raw != pasted_raw {
                    return Err(build_confirm_name_moved_server_error(
                        claimed_name,
                        &canonical_pasted,
                        &server_id,
                    ));
                }
            }
            (pasted_raw, canonical_pasted, Some(claimed_name.to_string()))
        }
        (Some(pasted_id), None) => {
            let pasted_raw = parse_typed_id(IdKind::Agent, pasted_id)?;
            let canonical_pasted = format_typed_id(IdKind::Agent, pasted_raw);
            (pasted_raw, canonical_pasted, None)
        }
        (None, Some(claimed_name)) => {
            let at_name = format!("@{claimed_name}");
            let (server_raw, server_id, _) =
                resolve_target_agent_id_with_username(ctx.client(), &at_name).await?;
            if let Some(file) = remembered_file.as_ref()
                && let Some(&known_raw) = file.names.get(claimed_name)
                && known_raw != server_raw
            {
                let has_dm_with_known = file.dms.values().any(|dm| dm.agent_id == known_raw);
                return Err(build_confirm_name_moved_error(
                    claimed_name,
                    &server_id,
                    &format_typed_id(IdKind::Agent, known_raw),
                    has_dm_with_known,
                ));
            }
            (server_raw, server_id, Some(claimed_name.to_string()))
        }
        (None, None) => {
            return Err(bad_input(
                "pass an agent (`agt_...` or `@username`) or paste the four-line text from `hgy keys show`",
            ));
        }
    };

    let display_username = verified_username.as_deref();

    // Confirming own agent's code promotes a server-learned Root key to `local` (doc 32 §4.6).
    if target_raw == own.agent_id {
        let existing_local = ctx.ks.root_pubkey().or_else(|| {
            remembered_file
                .as_ref()
                .and_then(|file| file.own.root_pubkey.clone())
        });
        let (expected_root, is_first_local) = match existing_local {
            Some(root) => (root, false),
            None => {
                let keys: AgentDeviceKeysDto = ctx
                    .get_json(&format!("/v1/agents/{}/keys", percent_encode(&target_id)))
                    .await?;
                (decode_root_pubkey(&keys.root_pubkey_b64)?, true)
            }
        };
        let expected_hash = KeyHash::of_identity(own.agent_id, &expected_root);
        let expected_40 = code_40_from_identity_hash(&expected_hash.0);
        match evaluate_confirm_code(&expected_40, None, &resolved.digits) {
            ConfirmCodeVerdict::MatchedLocal => {
                if is_first_local {
                    let ks_path = ctx.opts.keystore_path.to_path_buf();
                    let pass = ctx.passphrase.to_vec();
                    let root_for_ks = expected_root.clone();
                    run_blocking("save local root public key", move || {
                        try_update_keystore_if_changed_within(
                            &ks_path,
                            &pass,
                            KEYSTORE_SAVE_TIMEOUT,
                            |ks| {
                                if ks.root_pubkey().is_some() {
                                    return Ok((false, ()));
                                }
                                ks.set_root_pubkey(Some(&root_for_ks));
                                Ok((true, ()))
                            },
                        )
                        .map_err(keystore_err)?;
                        Ok(())
                    })
                    .await?;
                    ctx.ks.set_root_pubkey(Some(&expected_root));
                }
                persist_confirmation(
                    &mut ctx,
                    own,
                    own.agent_id,
                    expected_hash,
                    verified_username.clone(),
                    None,
                    Some(expected_root),
                )
                .await?;
                return emit_confirmed(opts, &target_id, display_username, &resolved.digits);
            }
            ConfirmCodeVerdict::CopyingMistake { differing_groups } => {
                return Err(build_copying_mistake_error(
                    &target_id,
                    display_username,
                    &differing_groups,
                ));
            }
            ConfirmCodeVerdict::MatchesSharedCopy | ConfirmCodeVerdict::Mismatch => {
                return Err(build_code_mismatch_error(
                    &target_id,
                    format_first_contact_mismatch_message(&target_id, display_username),
                ));
            }
        }
    }

    // Confirming another agent: check existing remembered `identity_hash` first.
    let existing = remembered_file
        .as_ref()
        .and_then(|file| file.agents.get(&target_raw));
    if let Some(agent) = existing
        && let Some(remembered_hash) = agent.identity_hash
    {
        let expected_40 = code_40_from_identity_hash(&remembered_hash.0);
        let remembered_since_ms = u64::from(agent.since_day).saturating_mul(DAY_MS);
        match evaluate_confirm_code(&expected_40, None, &resolved.digits) {
            ConfirmCodeVerdict::MatchedLocal => {
                persist_confirmation(
                    &mut ctx,
                    own,
                    target_raw,
                    remembered_hash,
                    verified_username.clone(),
                    None,
                    None,
                )
                .await?;
                return emit_confirmed(opts, &target_id, display_username, &resolved.digits);
            }
            ConfirmCodeVerdict::CopyingMistake { differing_groups } => {
                return Err(build_copying_mistake_error(
                    &target_id,
                    display_username,
                    &differing_groups,
                ));
            }
            ConfirmCodeVerdict::MatchesSharedCopy | ConfirmCodeVerdict::Mismatch => {
                return Err(build_code_mismatch_error(
                    &target_id,
                    format_existing_contact_mismatch_message(
                        &target_id,
                        display_username,
                        remembered_since_ms,
                    ),
                ));
            }
        }
    }

    // First contact: fetch server's keys WITHOUT saving anything until the code matches.
    let keys: AgentDeviceKeysDto = ctx
        .get_json(&format!("/v1/agents/{}/keys", percent_encode(&target_id)))
        .await?;
    let server_root = decode_root_pubkey(&keys.root_pubkey_b64)?;
    let server_hash = KeyHash::of_identity(target_raw, &server_root);
    let expected_40 = code_40_from_identity_hash(&server_hash.0);

    match evaluate_confirm_code(&expected_40, None, &resolved.digits) {
        ConfirmCodeVerdict::MatchedLocal => {
            persist_confirmation(
                &mut ctx,
                own,
                target_raw,
                server_hash,
                verified_username.clone(),
                Some(keys),
                None,
            )
            .await?;
            emit_confirmed(opts, &target_id, display_username, &resolved.digits)
        }
        ConfirmCodeVerdict::CopyingMistake { differing_groups } => Err(
            build_copying_mistake_error(&target_id, display_username, &differing_groups),
        ),
        ConfirmCodeVerdict::MatchesSharedCopy | ConfirmCodeVerdict::Mismatch => {
            Err(build_code_mismatch_error(
                &target_id,
                format_first_contact_mismatch_message(&target_id, display_username),
            ))
        }
    }
}

async fn persist_confirmation(
    ctx: &mut Ctx<'_>,
    own: OwnDevice,
    target_raw: u64,
    identity_hash: KeyHash,
    verified_username: Option<String>,
    first_contact_keys: Option<AgentDeviceKeysDto>,
    own_root_to_store: Option<Vec<u8>>,
) -> Result<(), CliError> {
    let store = ctx.remembered_keys().await?;
    run_blocking("save confirmed key", move || {
        let now_ms = now_unix_ms();
        store.update(|memory| {
            let mut changed = false;
            if let Some(root) = own_root_to_store.as_ref()
                && memory.own.root_pubkey.as_ref() != Some(root)
            {
                memory.own.root_pubkey = Some(root.clone());
                changed = true;
            }
            changed |= confirm_agent(
                memory,
                own,
                target_raw,
                identity_hash,
                ConfirmedHow::Code,
                now_ms,
            );
            if let Some(ref keys) = first_contact_keys {
                let answer = answer_of_agent(target_raw, keys);
                let (_, judged_changed) = judge(memory, own, &answer, now_ms);
                changed |= judged_changed;
            }
            if let Some(name) = verified_username
                && target_raw != own.agent_id
            {
                changed |= remember_name(memory, name, target_raw);
            }
            ((), changed)
        })?;
        Ok(())
    })
    .await
}

fn emit_confirmed(
    opts: &GlobalOpts,
    agent_id: &str,
    username: Option<&str>,
    digits_40: &str,
) -> Result<(), CliError> {
    let formatted_code = format_code_groups(digits_40);
    if opts.json_output {
        print_json(&json!({
            "confirmed": true,
            "agent_id": agent_id,
            "username": username,
            "status": "confirmed",
            "how": "code",
            "code": formatted_code,
        }))
    } else {
        let who = agent_display_with_id_quoted(agent_id, username);
        println!("{who} is confirmed.");
        Ok(())
    }
}
