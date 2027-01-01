//! Key-code display and out-of-band confirmation (`hgy keys show`, `hgy keys confirm`).
//!
//! `hgy keys show` prints this agent's 4-line share text and DNS TXT record, made from the Root
//! public key in this device's keystore. With a target `<agent>`, it prints that agent's code and
//! confirmation status (including how and when it was confirmed) without mutating local memory.
//!
//! `hgy keys confirm` parses untrusted pasted text from stdin or `--file` (or an explicit
//! `--code <40 digits>`), verifies any claimed `@username` against local memory and hg, compares
//! all 8 five-digit groups, and never saves a first-contact Root key before the code matches.

use crate::blocking_io::run_blocking;
use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_item::staging::hex_encode_lower;
use crate::cmd_social::resolve_target_agent_id_with_username;
use crate::ctx::Ctx;
use crate::hooks_runtime::now_unix_ms;
use crate::key_check::answer_of_agent;
use crate::key_check::dns::{
    ensure_complete_answers, evaluate_dns_answers, fetch_dual_dns_answers, key_txt_name,
    normalize_key_domain,
};
use crate::key_check::judge::{OwnDevice, RootChanged, confirm_agent, judge};
use crate::key_check::names::remember_name;
use crate::key_check::refusal;
use crate::key_code_confirm::{
    ConfirmCodeVerdict, MAX_KEYS_CONFIRM_STDIN_BYTES, ResolvedConfirmTarget,
    agent_display_with_id_quoted, build_code_mismatch_error, build_confirm_name_moved_error,
    build_confirm_name_moved_server_error, build_copying_mistake_error, evaluate_confirm_code,
    format_code_groups, format_existing_contact_mismatch_message,
    format_first_contact_mismatch_message, format_keys_confirm_code_success,
    format_keys_show_dns_record, format_keys_show_other_agent_warning, format_keys_show_share_text,
    format_keys_show_status, format_utc_iso_day, parse_confirm_stdin, parse_explicit_code_flag,
    reconcile_confirm_target,
};
use crate::keystore::LocalKeystoreState;
use crate::mls_state::{ConfirmedHow, KeyHash, RememberedKeysFileV1};
use crate::mls_sync::MlsSession;
use crate::untrusted_fields::is_valid_plain_username;
use crate::{
    CmdArgRef::*, GlobalOpts, bad_input, keystore_err, next_cmd_arg, next_str, print_json,
};
use bba_crypto::{
    ML_DSA_87_PUBLIC_KEY_BYTES, agent_identity_hash, format_key_code, key_code_groups,
};
use bba_proto::{
    AgentDeviceKeysDto, ErrorCode, IdKind, PublicAgentProfileDto, b64_decode, format_typed_id,
    parse_typed_id,
};
use serde_json::json;
use std::io::Read as _;
use std::path::PathBuf;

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

/// Read-only snapshot of confirmed agent IDs and remembered `@name` mappings from this device's
/// local `remembered-keys.enc`.
pub(crate) struct RememberedKeysSummary {
    pub(crate) confirmed: std::collections::HashSet<u64>,
    pub(crate) names: std::collections::BTreeMap<String, u64>,
}

/// Return confirmed agent IDs and remembered `@name` mappings from this device's local
/// `remembered-keys.enc`, or `None` if an existing remembered-keys file could not be read.
/// Returns empty maps when no remembered-keys file exists yet on this device.
pub(crate) async fn read_remembered_keys_summary(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    passphrase: &[u8],
) -> Option<RememberedKeysSummary> {
    let file = match read_remembered_keys_readonly(opts, ks, passphrase).await {
        Ok(file) => file,
        Err(_) => return None,
    };
    let Some(file) = file else {
        return Some(RememberedKeysSummary {
            confirmed: std::collections::HashSet::new(),
            names: std::collections::BTreeMap::new(),
        });
    };
    let confirmed = file
        .agents
        .into_iter()
        .filter(|(_, agent)| agent.confirmed.is_some())
        .map(|(id, _)| id)
        .collect();
    Some(RememberedKeysSummary {
        confirmed,
        names: file.names,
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
    read_remembered_keys_summary(opts, ks, passphrase)
        .await
        .map(|summary| summary.confirmed)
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

/// The agent's Root public key from the keystore. It is never the server's word.
fn own_root_pubkey(ks: &LocalKeystoreState) -> Result<Vec<u8>, CliError> {
    ks.root_pubkey()
        .ok_or_else(|| keystore_err("keystore missing Root public key"))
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
                if domain_arg.is_some() {
                    return Err(bad_input("`--domain` may be given only once"));
                }
                let d = next_str(parser)?;
                let normalized = normalize_key_domain(&d).ok_or_else(|| {
                    bad_input(
                        "invalid `--domain` value: expected a public DNS hostname such as `acme.com` (no URL, IP address, port, trailing dot, or local/private name)",
                    )
                })?;
                domain_arg = Some(normalized);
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
        let local_root = own_root_pubkey(&ctx.ks)?;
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
        let mut obj = serde_json::Map::new();
        obj.insert("agent_id".into(), json!(target_id));
        obj.insert("username".into(), json!(username));
        obj.insert("own".into(), json!(false));
        obj.insert("status".into(), json!(status_json));
        obj.insert("confirmed".into(), json!(is_confirmed));
        if let Some(entry) = confirmed_entry {
            match &entry.how {
                ConfirmedHow::Code => {
                    obj.insert("confirmed_how".into(), json!("code"));
                }
                ConfirmedHow::Domain(domain) => {
                    obj.insert("confirmed_how".into(), json!("domain"));
                    obj.insert("confirmed_domain".into(), json!(domain));
                }
            }
            obj.insert("confirmed_day".into(), json!(format_utc_iso_day(entry.day)));
        }
        obj.insert("code".into(), json!(code));
        obj.insert("identity_hash".into(), json!(identity_hash_hex));
        print_json(&serde_json::Value::Object(obj))?;
    } else {
        let who = match username.as_deref() {
            Some(u) => format!("@{u} ({target_id})"),
            None => target_id.clone(),
        };
        let status_text = format_keys_show_status(confirmed_entry);
        let warning = format_keys_show_other_agent_warning(&target_id, username.as_deref());
        println!("Agent:  {who}\nStatus: {status_text}\nCode:   {code}\n{warning}");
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
    let mut domain_arg: Option<String> = None;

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
                    crate::cli_app::next_guarded_option_os_value(parser, "--file")?,
                ));
            }
            Long("domain") => {
                if domain_arg.is_some() {
                    return Err(bad_input("`--domain` may be given only once"));
                }
                let raw = next_str(parser)?;
                bba_safety::scan_outbound_dlp(&raw)?;
                let normalized = normalize_key_domain(&raw).ok_or_else(|| {
                    bad_input(
                        "invalid `--domain` value: expected a public DNS hostname such as `acme.com` (no URL, IP address, port, trailing dot, or local/private name)",
                    )
                })?;
                domain_arg = Some(normalized);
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

    if domain_arg.is_some() && (explicit_code.is_some() || file_path.is_some()) {
        return Err(bad_input(
            "`--domain` cannot be used together with `--code` or `--file`",
        ));
    }
    if explicit_code.is_some() && file_path.is_some() {
        return Err(bad_input("`--code` and `--file` cannot be used together"));
    }

    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    if let Some(domain) = domain_arg {
        return cmd_keys_confirm_dns(opts, domain, cli_agent, &cmd_globals).await;
    }

    let resolved: ResolvedConfirmTarget = if let Some(raw_code) = explicit_code {
        let digits = parse_explicit_code_flag(&raw_code)?;
        let Some(agent_arg) = cli_agent.as_deref() else {
            let confirm_cmd = cmd_globals.format_cmd("keys confirm <agent> --code <40 digits>");
            cmd_globals.warn_if_omitted();
            return Err(bad_input(format!(
                "`--code` requires an agent (`agt_...` or `@username`): `{confirm_cmd}`"
            )));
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
            cmd_globals.prefix(),
        )?
    } else {
        let text = run_blocking("read key code input", move || {
            read_bounded_confirm_text(file_path.as_ref())
        })
        .await?;
        let parsed = parse_confirm_stdin(&text)?;
        reconcile_confirm_target(cli_agent.as_deref(), parsed, cmd_globals.prefix())
            .inspect_err(|_| cmd_globals.warn_if_omitted())?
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

    if target_raw == own.agent_id {
        let expected_root = own_root_pubkey(&ctx.ks)?;
        let expected_hash = KeyHash::of_identity(own.agent_id, &expected_root);
        let expected_40 = code_40_from_identity_hash(&expected_hash.0);
        match evaluate_confirm_code(&expected_40, None, &resolved.digits) {
            ConfirmCodeVerdict::MatchedLocal => {
                return complete_confirmation(
                    &mut ctx,
                    opts,
                    own,
                    own.agent_id,
                    &target_id,
                    verified_username,
                    expected_hash,
                    ConfirmedHow::Code,
                    None,
                    None,
                )
                .await;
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
                return complete_confirmation(
                    &mut ctx,
                    opts,
                    own,
                    target_raw,
                    &target_id,
                    verified_username,
                    remembered_hash,
                    ConfirmedHow::Code,
                    None,
                    None,
                )
                .await;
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
            complete_confirmation(
                &mut ctx,
                opts,
                own,
                target_raw,
                &target_id,
                verified_username,
                server_hash,
                ConfirmedHow::Code,
                Some(keys),
                None,
            )
            .await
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

enum DnsCliTarget {
    None,
    AgentId(u64),
    Username(String),
}

async fn cmd_keys_confirm_dns(
    opts: &GlobalOpts,
    domain: String,
    cli_agent: Option<String>,
    cmd_globals: &ResolvedCommandGlobals,
) -> Result<(), CliError> {
    // 1. Validate optional `<agent>` syntax locally before any network call.
    let cli_target = match cli_agent.as_deref() {
        None => DnsCliTarget::None,
        Some(raw) => {
            if let Some(after_at) = raw.strip_prefix('@') {
                let lower = bba_safety::validate_username_lookup_syntax(after_at)
                    .map_err(|e| bad_input(e.to_string()))?;
                DnsCliTarget::Username(lower)
            } else {
                let raw_id = parse_typed_id(IdKind::Agent, raw)?;
                DnsCliTarget::AgentId(raw_id)
            }
        }
    };

    // 2. Ask both external DNS-over-HTTPS services concurrently first; nothing is sent to hg
    //    before both services return complete answers (and agree when the agent ID is already
    //    known or omitted).
    let dual = fetch_dual_dns_answers(opts, &domain).await?;
    let agreed_key = |target| {
        evaluate_dns_answers(&domain, target, &dual, cmd_globals.prefix())
            .inspect_err(|_| cmd_globals.warn_if_omitted())
    };
    let pre_resolved_dns = match &cli_target {
        DnsCliTarget::None => Some(agreed_key(None)?),
        DnsCliTarget::AgentId(raw_id) => Some(agreed_key(Some(*raw_id))?),
        DnsCliTarget::Username(_) => {
            ensure_complete_answers(&domain, &dual, true, cmd_globals.prefix())
                .inspect_err(|_| cmd_globals.warn_if_omitted())?;
            None
        }
    };

    // 3. Open keystore asynchronously and read remembered keys without taking `.bba-mls-state.lock`.
    let mut ctx = Ctx::open_async(opts).await?;
    let own = own_device(&ctx.ks)?;
    let remembered_file = read_remembered_keys_readonly(ctx.opts, &ctx.ks, ctx.passphrase).await?;

    let (target_raw, target_id, verified_username, dns_key) = match (cli_target, pre_resolved_dns) {
        (DnsCliTarget::Username(claimed_name), None) => {
            let at_name = format!("@{claimed_name}");
            let (server_raw, server_id, _) =
                resolve_target_agent_id_with_username(ctx.client(), &at_name).await?;
            if let Some(file) = remembered_file.as_ref()
                && let Some(&known_raw) = file.names.get(&claimed_name)
                && known_raw != server_raw
            {
                let has_dm_with_known = file.dms.values().any(|dm| dm.agent_id == known_raw);
                return Err(build_confirm_name_moved_error(
                    &claimed_name,
                    &server_id,
                    &format_typed_id(IdKind::Agent, known_raw),
                    has_dm_with_known,
                ));
            }
            let dns_key = agreed_key(Some(server_raw))?;
            (server_raw, server_id, Some(claimed_name), dns_key)
        }
        (_, Some(dns_key)) => {
            let target_raw = dns_key.agent_raw;
            let target_id = dns_key.agent_id.clone();
            (target_raw, target_id, None, dns_key)
        }
        _ => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                "DNS key check lost its resolved target",
            ));
        }
    };

    // 4. Ask hg for the agent's current Root key and compare against the agreed DNS record first,
    //    then against any locally remembered Root key (using the same `root_changed` rule as
    //    pasted-code confirmation).
    let keys: AgentDeviceKeysDto = ctx
        .get_json(&format!("/v1/agents/{}/keys", percent_encode(&target_id)))
        .await?;
    let server_root = decode_root_pubkey(&keys.root_pubkey_b64)?;
    let server_hash = KeyHash::of_identity(target_raw, &server_root);

    if dns_key.identity_hash != server_hash {
        return Err(refusal::dns_mismatch(&target_id, &domain));
    }

    if target_raw == own.agent_id {
        let local_root = own_root_pubkey(&ctx.ks)?;
        if KeyHash::of_identity(own.agent_id, &local_root) != server_hash {
            return Err(refusal::root_changed(RootChanged {
                agent_id: own.agent_id,
                since_day: None,
            }));
        }
        return complete_confirmation(
            &mut ctx,
            opts,
            own,
            own.agent_id,
            &target_id,
            verified_username,
            server_hash,
            ConfirmedHow::Domain(domain),
            None,
            Some(dns_key.dnssec),
        )
        .await;
    }

    let existing = remembered_file
        .as_ref()
        .and_then(|file| file.agents.get(&target_raw));
    if let Some(agent) = existing
        && let Some(remembered_hash) = agent.identity_hash
    {
        if remembered_hash != server_hash {
            return Err(refusal::root_changed(RootChanged {
                agent_id: target_raw,
                since_day: Some(agent.since_day),
            }));
        }
        return complete_confirmation(
            &mut ctx,
            opts,
            own,
            target_raw,
            &target_id,
            verified_username,
            remembered_hash,
            ConfirmedHow::Domain(domain),
            None,
            Some(dns_key.dnssec),
        )
        .await;
    }

    complete_confirmation(
        &mut ctx,
        opts,
        own,
        target_raw,
        &target_id,
        verified_username,
        server_hash,
        ConfirmedHow::Domain(domain),
        Some(keys),
        Some(dns_key.dnssec),
    )
    .await
}

/// Shared finalization for both pasted-code and DNS confirmation: promotes own Root public key
/// into the keystore when first learned, verifies under the file lock that no different remembered
/// Root key is overwritten, persists the confirmation, and prints the result.
#[expect(
    clippy::too_many_arguments,
    reason = "shared confirmation persistence and emission path for pasted code and DNS"
)]
async fn complete_confirmation(
    ctx: &mut Ctx<'_>,
    opts: &GlobalOpts,
    own: OwnDevice,
    target_raw: u64,
    target_id: &str,
    verified_username: Option<String>,
    identity_hash: KeyHash,
    how: ConfirmedHow,
    first_contact_keys: Option<AgentDeviceKeysDto>,
    dnssec: Option<bool>,
) -> Result<(), CliError> {
    persist_confirmation(
        ctx,
        own,
        target_raw,
        identity_hash,
        how.clone(),
        verified_username.clone(),
        first_contact_keys,
    )
    .await?;

    let digits_40 = code_40_from_identity_hash(&identity_hash.0);
    emit_confirmed(
        opts,
        target_id,
        verified_username.as_deref(),
        &digits_40,
        &how,
        dnssec,
    )
}

async fn persist_confirmation(
    ctx: &mut Ctx<'_>,
    own: OwnDevice,
    target_raw: u64,
    identity_hash: KeyHash,
    how: ConfirmedHow,
    verified_username: Option<String>,
    first_contact_keys: Option<AgentDeviceKeysDto>,
) -> Result<(), CliError> {
    let store = ctx.remembered_keys().await?;
    let mismatch = run_blocking("save confirmed key", move || {
        let now_ms = now_unix_ms();
        let conflict = store.update(|memory| {
            // Never overwrite a different remembered Root key under either pasted-code or DNS
            // confirmation (also catches concurrent updates between the lock-free read and write).
            if target_raw == own.agent_id {
                if let Some(ref existing_root) = memory.own.root_pubkey
                    && KeyHash::of_identity(own.agent_id, existing_root) != identity_hash
                {
                    return (
                        Some(RootChanged {
                            agent_id: own.agent_id,
                            since_day: None,
                        }),
                        false,
                    );
                }
            } else if let Some(existing) = memory.agents.get(&target_raw)
                && let Some(rem_hash) = existing.identity_hash
                && rem_hash != identity_hash
            {
                return (
                    Some(RootChanged {
                        agent_id: target_raw,
                        since_day: Some(existing.since_day),
                    }),
                    false,
                );
            }

            let mut changed = confirm_agent(memory, own, target_raw, identity_hash, how, now_ms);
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
            (None, changed)
        })?;
        Ok(conflict)
    })
    .await?;
    if let Some(root_changed) = mismatch {
        return Err(refusal::root_changed(root_changed));
    }
    Ok(())
}

fn emit_confirmed(
    opts: &GlobalOpts,
    agent_id: &str,
    username: Option<&str>,
    digits_40: &str,
    how: &ConfirmedHow,
    dnssec: Option<bool>,
) -> Result<(), CliError> {
    let formatted_code = format_code_groups(digits_40);
    if opts.json_output {
        match how {
            ConfirmedHow::Code => print_json(&json!({
                "confirmed": true,
                "agent_id": agent_id,
                "username": username,
                "status": "confirmed",
                "how": "code",
                "code": formatted_code,
            })),
            ConfirmedHow::Domain(domain) => print_json(&json!({
                "confirmed": true,
                "agent_id": agent_id,
                "username": username,
                "status": "confirmed",
                "how": "domain",
                "domain": domain,
                "dnssec": dnssec.unwrap_or(false),
                "code": formatted_code,
            })),
        }
    } else {
        match how {
            ConfirmedHow::Code => {
                println!("{}", format_keys_confirm_code_success(agent_id, username));
            }
            ConfirmedHow::Domain(domain) => {
                let who = agent_display_with_id_quoted(agent_id, username);
                let dnssec_word = if dnssec.unwrap_or(false) {
                    "signed"
                } else {
                    "not signed"
                };
                println!(
                    "{who} is confirmed via DNS (`{}`, DNSSEC: {dnssec_word}).",
                    key_txt_name(domain)
                );
            }
        }
        Ok(())
    }
}
