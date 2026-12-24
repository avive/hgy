//! Open-source `hgy` CLI subcommands for Named Lists (`hgy social list
//! create|ls|show|update|delete`) and Public Shareable Folder Links (`hgy folder
//! create|ls|show|update|delete`).
//!
//! Security & privacy invariants:
//! - Screens every outbound text input locally with Stage-0 pure-text validation and outbound DLP
//!   before any network call.
//! - Private Named Lists encrypt `{ title, description }` client-side via RFC 9180 PQ-HPKE
//!   (`info = "bba-private-list-v1"`, `aad = "list:{owner_agt_id}:{client_meta_id}"`) using the
//!   local device HPKE keypair, never sending private titles or descriptions in plaintext.
//! - Signs mandatory `protocol_version = 2` ML-DSA-87 envelopes (`bba-list-*-v2`,
//!   `bba-folder-*-v2`) over raw wire bytes and immutable resolved `agt_...` IDs.
//! - Enforces fail-closed `--mode facts_only` verification before output and wraps peer/untrusted
//!   text in fresh 128-bit `NonceFence` boundaries alongside prompt-injection scanning unless
//!   `--unsafe-raw` is passed.

mod folders;

pub(crate) use folders::cmd_folder;

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_social::{
    resolve_target_agent_id, screen_outbound_arg, validate_agent_target_syntax,
};
use crate::keystore::{LocalKeystoreState, OptionalSessionState, load_keystore};
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, frame_untrusted_field,
    keystore_err, next_str, parse_arg_err, parse_read_mode, require_passphrase,
};
use bba_crypto::{
    EncryptedListMetaSignInput, ListCreateV2SignInput, ListUpdateV2SignInput,
    canonical_list_create_v2_bytes, canonical_list_delete_v2_bytes, canonical_list_update_v2_bytes,
    open_private_list_meta, random_bytes, seal_private_list_meta,
};
use bba_proto::{
    CipherSuiteId, CreateNamedListRequestDto, DeleteNamedListRequestDto,
    DeleteNamedListResponseDto, EncryptedListMetaDto, ErrorCode, IdKind, ListVisibility,
    NamedListDirectoryResponseDto, NamedListViewDto, UpdateNamedListRequestDto,
    WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use bba_safety::{sanitize_pure_text_for_read, scan_local_prompt_injection};
use lexopt::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PrivateListMetaPlaintext {
    title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
}

pub(super) fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(super) fn fresh_v2_nonce() -> Result<[u8; 16], CliError> {
    random_bytes::<16>().map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
}

fn fresh_client_meta_id() -> Result<String, CliError> {
    let raw = random_bytes::<16>()
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let mut hex = String::with_capacity(32);
    for b in raw {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

pub(super) fn parse_strict_typed_id(kind: IdKind, raw: &str) -> Result<(u64, String), CliError> {
    screen_outbound_arg(raw)?;
    let id = crate::parse_cli_typed_id(kind, raw)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    Ok((id, format_typed_id(kind, id)))
}

fn parse_visibility(raw: &str) -> Result<ListVisibility, CliError> {
    match raw {
        "public" => Ok(ListVisibility::Public),
        "private" => Ok(ListVisibility::Private),
        other => Err(bad_input(format!(
            "invalid --visibility `{other}` (use public or private)"
        ))),
    }
}

fn seal_private_meta_for_device(
    owner_agent_id: &str,
    ks: &LocalKeystoreState,
    title: String,
    description: Option<String>,
) -> Result<(EncryptedListMetaDto, Vec<u8>, Vec<u8>), CliError> {
    let client_meta_id = fresh_client_meta_id()?;
    let payload = PrivateListMetaPlaintext { title, description };
    let plain = serde_json::to_vec(&payload)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let (encap, ct) = seal_private_list_meta(
        owner_agent_id,
        &client_meta_id,
        ks.device.hpke_suite,
        &ks.device.hpke_public_key,
        &plain,
    )
    .map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("seal private list meta: {e}"),
        )
    })?;
    let dto = EncryptedListMetaDto {
        client_meta_id,
        cipher_suite: ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&encap),
        ciphertext_b64: b64_encode(&ct),
    };
    Ok((dto, encap, ct))
}

fn try_decrypt_private_meta(
    view: &NamedListViewDto,
    ks: &LocalKeystoreState,
) -> Result<PrivateListMetaPlaintext, String> {
    let meta = view
        .encrypted_meta
        .as_ref()
        .ok_or_else(|| "missing encrypted_meta on private list".to_string())?;
    let encap = b64_decode(&meta.encapsulated_key_b64)
        .map_err(|e| format!("invalid encapsulated_key_b64: {e}"))?;
    let ct =
        b64_decode(&meta.ciphertext_b64).map_err(|e| format!("invalid ciphertext_b64: {e}"))?;
    let plain = open_private_list_meta(
        &view.owner_agent_id,
        &meta.client_meta_id,
        meta.cipher_suite,
        &ks.device.hpke_private_key,
        &encap,
        &ct,
    )
    .map_err(|e| format!("decrypt private list meta: {e}"))?;
    serde_json::from_slice(&plain).map_err(|e| format!("parse decrypted private list meta: {e}"))
}

pub(super) fn collect_text_pi_warnings(
    prefix: &str,
    text: &str,
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
) {
    let clean = sanitize_pure_text_for_read(text)
        .unwrap_or_else(|_| "[quarantined: failed pure-text validation]".into());
    for hit in scan_local_prompt_injection(&clean) {
        let entry = format!("{prefix}:{hit}");
        if seen.insert(entry.clone()) {
            out.push(entry);
        }
    }
}

fn render_named_list_value(
    mut view: NamedListViewDto,
    ks: Option<&LocalKeystoreState>,
    unsafe_raw: bool,
    pi_seen: &mut HashSet<String>,
    pi_warnings: &mut Vec<String>,
) -> Result<Value, CliError> {
    let id = view.list_id.clone();
    if view.visibility == ListVisibility::Public {
        if let Some(t) = view.title.as_deref() {
            collect_text_pi_warnings(&format!("{id}:title"), t, pi_seen, pi_warnings);
            if !unsafe_raw {
                view.title = Some(frame_untrusted_field(&format!("{id}:title"), t)?);
            }
        }
        if let Some(d) = view.description.as_deref() {
            collect_text_pi_warnings(&format!("{id}:description"), d, pi_seen, pi_warnings);
            if !unsafe_raw {
                view.description = Some(frame_untrusted_field(&format!("{id}:description"), d)?);
            }
        }
        return serde_json::to_value(&view)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()));
    }

    let mut val = serde_json::to_value(&view)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    if let (Some(ks), Some(obj)) = (ks, val.as_object_mut()) {
        match try_decrypt_private_meta(&view, ks) {
            Ok(plain) => {
                collect_text_pi_warnings(
                    &format!("{id}:title"),
                    &plain.title,
                    pi_seen,
                    pi_warnings,
                );
                let title = if unsafe_raw {
                    plain.title
                } else {
                    frame_untrusted_field(&format!("{id}:title"), &plain.title)?
                };
                let description = match plain.description.as_deref() {
                    Some(d) => {
                        collect_text_pi_warnings(
                            &format!("{id}:description"),
                            d,
                            pi_seen,
                            pi_warnings,
                        );
                        Some(if unsafe_raw {
                            d.to_string()
                        } else {
                            frame_untrusted_field(&format!("{id}:description"), d)?
                        })
                    }
                    None => None,
                };
                let mut dec = serde_json::Map::new();
                dec.insert("title".into(), Value::String(title));
                if let Some(d) = description {
                    dec.insert("description".into(), Value::String(d));
                }
                obj.insert("decrypted_meta".into(), Value::Object(dec));
            }
            Err(err) => {
                obj.insert("decrypt_error".into(), Value::String(err));
            }
        }
    }
    Ok(val)
}

fn validate_list_facts_only(view: &NamedListViewDto) -> Result<(), CliError> {
    let fail = || {
        CliError::local(
            ErrorCode::InternalError,
            "server response violated requested --mode facts_only zero-prose contract; refusing to display untrusted text",
        )
    };
    if parse_typed_id(IdKind::List, &view.list_id).is_err()
        || parse_typed_id(IdKind::Agent, &view.owner_agent_id).is_err()
        || view.title.is_some()
        || view.description.is_some()
        || view
            .member_agent_ids
            .iter()
            .any(|m| parse_typed_id(IdKind::Agent, m).is_err())
    {
        return Err(fail());
    }
    Ok(())
}

/// Optional-auth GET helper for `GET /v1/lists/{lst_id}`: uses Bearer auth (auto-refreshing
/// an enrolled keystore bound to this origin) when credentials & keystore are present, and falls back
/// cleanly to accountless GET when no credentials/keystore are present.
async fn optional_authed_get_json<T: serde::de::DeserializeOwned>(
    client: &BbaHttpClient,
    opts: &GlobalOpts,
    path: &str,
) -> Result<(T, Option<LocalKeystoreState>), CliError> {
    if let Some(pass) = crate::optional_passphrase(opts)? {
        match std::fs::symlink_metadata(&opts.keystore_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) | Err(_) => {
                let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
                match ks.optional_session_for_origin(&opts.server_url, now_unix_ms()) {
                    OptionalSessionState::OriginMismatch(msg) => {
                        return Err(CliError::local(ErrorCode::Unauthorized, msg));
                    }
                    OptionalSessionState::Absent => {}
                    OptionalSessionState::Usable(_) | OptionalSessionState::LocallyExpired => {
                        let resp = client
                            .authed_get_json(path, &mut ks, &opts.keystore_path, pass)
                            .await?;
                        return Ok((resp, Some(ks)));
                    }
                }
            }
        }
    }
    crate::hooks_runtime::enforce_accountless_read_pre_send(opts, "social list", path, json!({}))
        .await?;
    let resp = client.get_json(path, None).await?;
    Ok((resp, None))
}

pub(crate) async fn cmd_social_list(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let action = crate::cli_app::next_group_subcommand(
        opts,
        parser,
        "social list",
        "usage: hgy social list <create|ls|show|update|delete> ...",
    )?;
    match action.as_str() {
        "create" => cmd_list_create(opts, parser).await,
        "ls" | "list" => cmd_list_ls(opts, parser).await,
        "show" => cmd_list_show(opts, parser).await,
        "update" => cmd_list_update(opts, parser).await,
        "delete" => cmd_list_delete(opts, parser).await,
        "feed" => {
            let mut err = bad_input(
                "`hgy social list feed` was removed; use `hgy posts --list <lst_id>` instead",
            );
            err.body = err
                .body
                .with_hint("run `hgy posts --list <lst_id>` to read a named list's posts");
            Err(err)
        }
        other => Err(bad_input(format!(
            "unknown social list action `{other}` (use create|ls|show|update|delete; to read a list's posts use `hgy posts --list <lst_id>`)"
        ))),
    }
}

async fn cmd_list_create(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut visibility: Option<ListVisibility> = None;
    let mut title: Option<String> = None;
    let mut description: Option<String> = None;
    let mut raw_members: Vec<String> = Vec::new();

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("visibility") => visibility = Some(parse_visibility(&next_str(parser)?)?),
            Long("title") => title = Some(next_str(parser)?),
            Long("description") => description = Some(next_str(parser)?),
            Long("member") => raw_members.push(next_str(parser)?),
            other => return Err(crate::unexpected_arg_err("social list create", other)),
        }
    }
    let visibility = visibility.ok_or_else(|| {
        bad_input("usage: hgy social list create --visibility public|private --title <text> [--description <text>] [--member <agt_id|@username>]...")
    })?;
    let title = title.ok_or_else(|| bad_input("--title <text> is required"))?;
    screen_outbound_arg(&title)?;
    if let Some(ref d) = description {
        screen_outbound_arg(d)?;
    }
    for m in &raw_members {
        validate_agent_target_syntax(m)?;
    }
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "list create",
        "social:list",
        serde_json::json!({
            "visibility": visibility,
            "title": title,
            "description": description,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let caller_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let caller_raw = parse_typed_id(IdKind::Agent, &caller_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let mut member_raw_ids = Vec::with_capacity(raw_members.len());
    let mut member_wire_ids = Vec::with_capacity(raw_members.len());
    for m in &raw_members {
        let (raw_id, canonical) = resolve_target_agent_id(&client, m).await?;
        member_raw_ids.push(raw_id);
        member_wire_ids.push(canonical);
    }

    let (wire_title, wire_desc, encrypted_meta, enc_bytes) = match visibility {
        ListVisibility::Public => (Some(title), description, None, None),
        ListVisibility::Private => {
            let (dto, encap, ct) =
                seal_private_meta_for_device(&caller_id_str, &ks, title, description)?;
            (None, None, Some(dto), Some((encap, ct)))
        }
    };
    let enc_sign = encrypted_meta
        .as_ref()
        .zip(enc_bytes.as_ref())
        .map(|(dto, (encap, ct))| EncryptedListMetaSignInput {
            client_meta_id: &dto.client_meta_id,
            cipher_suite: dto.cipher_suite,
            encapsulated_key: encap,
            ciphertext: ct,
        });

    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_list_create_v2_bytes(&ListCreateV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: caller_raw,
        visibility,
        title: wire_title.as_deref(),
        description: wire_desc.as_deref(),
        encrypted_meta: enc_sign.as_ref(),
        member_agent_ids: &member_raw_ids,
        signed_at_ms,
        client_nonce: &nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = CreateNamedListRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        visibility,
        title: wire_title,
        description: wire_desc,
        encrypted_meta,
        member_agent_ids: member_wire_ids,
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let resp: NamedListViewDto = client
        .authed_post_json("/v1/social/lists", &req, &mut ks, &opts.keystore_path, pass)
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        let list_id = crate::text_fence::plain_typed_id(IdKind::List, &resp.list_id);
        let vis = crate::untrusted_fields::wire_name(&resp.visibility);
        println!(
            "Created list {list_id} (visibility={vis}, members={}, v{})",
            resp.member_count, resp.version
        );
    }
    Ok(())
}

fn push_named_list_plain(
    out: &mut TextOutputBuilder,
    view: &NamedListViewDto,
    ks: Option<&LocalKeystoreState>,
    facts_only: bool,
    show_members: bool,
) {
    let vis = match view.visibility {
        ListVisibility::Public => "public",
        ListVisibility::Private => "private",
    };
    out.header()
        .id(IdKind::List, PeerFieldLabel::ListId, &view.list_id)
        .lit(" | owner=")
        .id(IdKind::Agent, PeerFieldLabel::Owner, &view.owner_agent_id)
        .lit(" | visibility=")
        .lit(vis)
        .lit(" | v")
        .u64(view.version)
        .lit(" | members=")
        .usize(view.member_count)
        .lit(" | updated=")
        .ts_or_never(view.updated_at_ms)
        .finish();
    if show_members && !view.member_agent_ids.is_empty() {
        out.push_id_list(
            "members: ",
            IdKind::Agent,
            PeerFieldLabel::AgentId,
            &view.member_agent_ids,
        );
    }
    if facts_only {
        return;
    }
    let (title, description) = match view.visibility {
        ListVisibility::Public => (view.title.clone(), view.description.clone()),
        ListVisibility::Private => match ks.map(|k| try_decrypt_private_meta(view, k)) {
            Some(Ok(plain)) => (Some(plain.title), plain.description),
            Some(Err(_)) => {
                out.push_label(
                    "(encrypted private metadata could not be decrypted on this device)",
                );
                (None, None)
            }
            None => {
                out.push_label("(encrypted private metadata)");
                (None, None)
            }
        },
    };
    if let Some(t) = title.as_deref()
        && !t.is_empty()
    {
        out.push_field(PeerFieldLabel::Title, t);
    }
    if let Some(d) = description.as_deref()
        && !d.is_empty()
    {
        out.push_field(PeerFieldLabel::Description, d);
    }
}

async fn cmd_list_ls(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        return Err(crate::unexpected_arg_err("social list ls", arg));
    }
    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let resp: NamedListDirectoryResponseDto = client
        .authed_get_json("/v1/social/lists", &mut ks, &opts.keystore_path, pass)
        .await?;

    if opts.json_output {
        let mut pi_seen = HashSet::new();
        let mut pi_warnings = Vec::new();
        let mut rendered = Vec::with_capacity(resp.items.len());
        for item in resp.items {
            rendered.push(render_named_list_value(
                item,
                Some(&ks),
                opts.unsafe_raw,
                &mut pi_seen,
                &mut pi_warnings,
            )?);
        }
        let mut out = json!({ "items": rendered });
        if !pi_warnings.is_empty()
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("pi_warnings".into(), json!(pi_warnings));
        }
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if resp.items.is_empty() {
            out.push_label("No lists found.");
        } else {
            for item in &resp.items {
                push_named_list_plain(&mut out, item, Some(&ks), false, false);
            }
        }
        out.print_always_wrapped("social:list:ls")?;
    }
    Ok(())
}

async fn cmd_list_show(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut positional_id: Option<String> = None;
    let mut flag_id: Option<String> = None;
    let mut mode: Option<&'static str> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("id") => {
                if flag_id.is_some() {
                    return Err(bad_input("--id specified more than once"));
                }
                flag_id = Some(next_str(parser)?);
            }
            Long("mode") => mode = Some(parse_read_mode(&next_str(parser)?)?),
            Value(v) if positional_id.is_none() => {
                positional_id = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("social list show", other)),
        }
    }
    let target = match (positional_id, flag_id) {
        (Some(_), Some(_)) => {
            return Err(bad_input("pass either <lst_id> or --id <lst_id>, not both"));
        }
        (Some(id), None) | (None, Some(id)) => id,
        (None, None) => {
            return Err(bad_input(
                "usage: hgy social list show <lst_id> (or --id <lst_id>) [--mode raw|facts_only]",
            ));
        }
    };
    let (_, canonical) = parse_strict_typed_id(IdKind::List, &target)?;
    let mut path = format!("/v1/lists/{}", percent_encode(&canonical));
    if let Some(m) = mode {
        path.push_str(&format!("?mode={m}"));
    }

    let client = BbaHttpClient::from_opts(opts);
    let (resp, ks): (NamedListViewDto, Option<LocalKeystoreState>) =
        optional_authed_get_json(&client, opts, &path).await?;
    if mode == Some("facts_only") {
        validate_list_facts_only(&resp)?;
        if opts.json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).unwrap_or_default()
            );
        } else {
            let mut out = TextOutputBuilder::new(opts.unsafe_raw);
            push_named_list_plain(&mut out, &resp, ks.as_ref(), true, true);
            out.print_always_wrapped(&format!("social:list:show:{}", resp.list_id))?;
        }
        return Ok(());
    }

    if opts.json_output {
        let mut pi_seen = HashSet::new();
        let mut pi_warnings = Vec::new();
        let mut out = render_named_list_value(
            resp,
            ks.as_ref(),
            opts.unsafe_raw,
            &mut pi_seen,
            &mut pi_warnings,
        )?;
        if !pi_warnings.is_empty()
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("pi_warnings".into(), json!(pi_warnings));
        }
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        push_named_list_plain(&mut out, &resp, ks.as_ref(), false, true);
        out.print_always_wrapped(&format!("social:list:show:{}", resp.list_id))?;
    }
    Ok(())
}

async fn cmd_list_update(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    let mut title: Option<String> = None;
    let mut description: Option<String> = None;
    let mut clear_description = false;
    let mut raw_add: Vec<String> = Vec::new();
    let mut raw_remove: Vec<String> = Vec::new();

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("title") => title = Some(next_str(parser)?),
            Long("description") => description = Some(next_str(parser)?),
            Long("clear-description") => clear_description = true,
            Long("add") => raw_add.push(next_str(parser)?),
            Long("remove") => raw_remove.push(next_str(parser)?),
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("social list update", other)),
        }
    }
    let target = target.ok_or_else(|| {
        bad_input("usage: hgy social list update <lst_id> [--title <text>] [--description <text>|--clear-description] [--add <agt_id|@user>]... [--remove <agt_id|@user>]...")
    })?;
    if description.is_some() && clear_description {
        return Err(bad_input(
            "--description and --clear-description cannot be combined",
        ));
    }
    if title.is_none()
        && description.is_none()
        && !clear_description
        && raw_add.is_empty()
        && raw_remove.is_empty()
    {
        return Err(bad_input(
            "provide at least one update flag (--title, --description, --clear-description, --add, or --remove)",
        ));
    }
    if let Some(ref t) = title {
        screen_outbound_arg(t)?;
    }
    if let Some(ref d) = description {
        screen_outbound_arg(d)?;
    }
    for m in &raw_add {
        validate_agent_target_syntax(m)?;
    }
    for m in &raw_remove {
        validate_agent_target_syntax(m)?;
    }
    let (list_raw, list_canonical) = parse_strict_typed_id(IdKind::List, &target)?;
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "list update",
        &list_canonical,
        serde_json::json!({
            "title": title,
            "description": description,
            "clear_description": clear_description,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let caller_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let caller_raw = parse_typed_id(IdKind::Agent, &caller_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let mut add_raw = Vec::with_capacity(raw_add.len());
    let mut add_wire = Vec::with_capacity(raw_add.len());
    for m in &raw_add {
        let (id, canon) = resolve_target_agent_id(&client, m).await?;
        add_raw.push(id);
        add_wire.push(canon);
    }
    let mut remove_raw = Vec::with_capacity(raw_remove.len());
    let mut remove_wire = Vec::with_capacity(raw_remove.len());
    for m in &raw_remove {
        let (id, canon) = resolve_target_agent_id(&client, m).await?;
        remove_raw.push(id);
        remove_wire.push(canon);
    }

    // When mutating title or description, inspect visibility first so private list metadata stays
    // strictly client-side PQ-HPKE encrypted (zero plaintext sent to the server).
    let (wire_title, wire_desc, wire_clear_desc, encrypted_meta, enc_bytes) = if title.is_some()
        || description.is_some()
        || clear_description
    {
        let current: NamedListViewDto = client
            .authed_get_json(
                &format!("/v1/lists/{}", percent_encode(&list_canonical)),
                &mut ks,
                &opts.keystore_path,
                pass,
            )
            .await?;
        match current.visibility {
            ListVisibility::Public => (title, description, clear_description, None, None),
            ListVisibility::Private => {
                let needs_existing_title = title.is_none();
                let needs_existing_desc = description.is_none() && !clear_description;
                let (next_title, next_desc) = if needs_existing_title || needs_existing_desc {
                    let prev = try_decrypt_private_meta(&current, &ks).map_err(|_| {
                            if needs_existing_title {
                                bad_input(
                                    "cannot preserve existing private list title (decrypt failed); pass --title explicitly",
                                )
                            } else {
                                bad_input(
                                    "cannot preserve existing private list description (decrypt failed); pass --description or --clear-description explicitly",
                                )
                            }
                        })?;
                    let next_title = title.unwrap_or(prev.title);
                    let next_desc = if clear_description {
                        None
                    } else if description.is_some() {
                        description
                    } else {
                        prev.description
                    };
                    (next_title, next_desc)
                } else {
                    // Caller explicitly supplied both title and description (or --clear-description),
                    // so no existing private metadata field needs to be preserved.
                    let next_title = title.ok_or_else(|| {
                            bad_input(
                                "cannot preserve existing private list title (decrypt failed); pass --title explicitly",
                            )
                        })?;
                    let next_desc = if clear_description { None } else { description };
                    (next_title, next_desc)
                };
                let (dto, encap, ct) =
                    seal_private_meta_for_device(&caller_id_str, &ks, next_title, next_desc)?;
                (None, None, false, Some(dto), Some((encap, ct)))
            }
        }
    } else {
        (None, None, false, None, None)
    };

    let enc_sign = encrypted_meta
        .as_ref()
        .zip(enc_bytes.as_ref())
        .map(|(dto, (encap, ct))| EncryptedListMetaSignInput {
            client_meta_id: &dto.client_meta_id,
            cipher_suite: dto.cipher_suite,
            encapsulated_key: encap,
            ciphertext: ct,
        });

    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_list_update_v2_bytes(&ListUpdateV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: caller_raw,
        list_id: list_raw,
        title: wire_title.as_deref(),
        description: wire_desc.as_deref(),
        clear_description: wire_clear_desc,
        encrypted_meta: enc_sign.as_ref(),
        add_member_agent_ids: &add_raw,
        remove_member_agent_ids: &remove_raw,
        signed_at_ms,
        client_nonce: &nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = UpdateNamedListRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        title: wire_title,
        description: wire_desc,
        clear_description: wire_clear_desc,
        encrypted_meta,
        add_member_agent_ids: add_wire,
        remove_member_agent_ids: remove_wire,
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let resp: NamedListViewDto = client
        .authed_patch_json(
            &format!("/v1/lists/{}", percent_encode(&list_canonical)),
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        let list_id = crate::text_fence::plain_typed_id(IdKind::List, &resp.list_id);
        let vis = crate::untrusted_fields::wire_name(&resp.visibility);
        println!(
            "Updated list {list_id} (visibility={vis}, members={}, v{})",
            resp.member_count, resp.version
        );
    }
    Ok(())
}

async fn cmd_list_delete(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("social list delete", other)),
        }
    }
    let target = target.ok_or_else(|| bad_input("usage: hgy social list delete <lst_id>"))?;
    let (list_raw, list_canonical) = parse_strict_typed_id(IdKind::List, &target)?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let caller_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let caller_raw = parse_typed_id(IdKind::Agent, &caller_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_list_delete_v2_bytes(
        CipherSuiteId::MlDsa87,
        caller_raw,
        list_raw,
        signed_at_ms,
        &nonce,
    );
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = DeleteNamedListRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let client = BbaHttpClient::from_opts(opts);
    let resp: DeleteNamedListResponseDto = client
        .authed_post_json(
            &format!("/v1/lists/{}/delete", percent_encode(&list_canonical)),
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        let list_id = crate::text_fence::plain_typed_id(IdKind::List, &resp.list_id);
        println!("Deleted list {list_id} (deleted={})", resp.deleted);
    }
    Ok(())
}
