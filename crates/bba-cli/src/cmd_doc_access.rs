//! Open-source `hgy` CLI subcommands for per-document Shared Living Markdown Doc write locks
//! and named writers (`hgy doc access-get|lock|unlock|writers`, `PUT/GET
//! /v1/groups/{id}/docs/{name}/access`, `bba-living-doc-access-v2`).

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_social::resolve_target_agent_id;
use crate::keystore::load_keystore;
use crate::mls_sync::{fresh_v2_nonce, now_unix_ms};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_parse,
    next_str, parse_arg_err, require_passphrase,
};
use bba_crypto::{LivingDocAccessV2SignInput, canonical_living_doc_access_v2_bytes};
use bba_proto::{
    CipherSuiteId, ErrorCode, IdKind, LivingDocAccessMode, LivingDocAccessViewDto,
    MAX_LIVING_DOC_NAMED_WRITERS, PutLivingDocAccessRequestDto, WIRE_PROTOCOL_VERSION_V2,
    b64_encode, format_typed_id, parse_typed_id,
};
use bba_safety::{sanitize_pure_text, scan_outbound_dlp};
use lexopt::prelude::*;
use serde_json::json;

/// Execute `hgy doc access-get|lock|unlock|writers`.
pub(crate) async fn cmd_doc_access(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    action: &str,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    let mut name: Option<String> = None;
    let mut expected_access_version: Option<u64> = None;
    let mut raw_writers: Vec<String> = Vec::new();

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("group") => channel = Some(next_str(parser)?),
            Long("name") => name = Some(next_str(parser)?),
            Long("expected-access-version") if action != "access-get" => {
                expected_access_version = Some(next_parse(parser)?);
            }
            Long("writer") if action == "writers" => {
                raw_writers.push(next_str(parser)?);
            }
            Value(v) if channel.is_none() => channel = Some(v.to_string_lossy().into_owned()),
            Value(v) if name.is_none() => name = Some(v.to_string_lossy().into_owned()),
            other => {
                let is_add_or_remove = action == "writers"
                    && matches!(
                        &other,
                        Long("add" | "remove" | "add-writer" | "remove-writer")
                    );
                let mut err = crate::unexpected_arg_err(&format!("doc {action}"), other);
                if is_add_or_remove {
                    err.body = err.body.with_hint(
                        "use `--writer <agt_id|@username>` instead (repeat to pass the full list of writers: include everyone who should keep access, yourself too; or use `hgy doc lock` to clear named writers); run `hgy doc writers --help` to see accepted flags and arguments",
                    );
                }
                return Err(err);
            }
        }
    }

    let channel_id = channel.ok_or_else(|| {
        bad_input(format!(
            "usage: hgy doc {action} <grp_id> <doc> (or --group <grp_id> --name <doc>)"
        ))
    })?;
    let doc_name_raw = name.ok_or_else(|| {
        bad_input(format!(
            "usage: hgy doc {action} <grp_id> <doc> (or --group <grp_id> --name <doc>)"
        ))
    })?;
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let channel_id = format_typed_id(IdKind::Channel, channel_raw);

    // Screen `doc_name` (and any `--writer` arguments) through pure-text sanitization and local
    // outbound DLP STRICTLY BEFORE ANY HTTP request (including `access-get`, `@username` lookup,
    // and version prefetch).
    let doc_name = sanitize_pure_text(&doc_name_raw)?;
    if action != "access-get" {
        crate::group_name::refuse_reserved_doc_write(&doc_name, action)?;
    }
    scan_outbound_dlp(&doc_name)?;
    let mut clean_writers: Vec<String> = Vec::with_capacity(raw_writers.len());
    for w in &raw_writers {
        let cw = sanitize_pure_text(w)?;
        scan_outbound_dlp(&cw)?;
        crate::cmd_social::validate_agent_target_syntax(&cw)?;
        clean_writers.push(cw);
    }

    let access_path = format!(
        "/v1/groups/{}/docs/{}/access",
        percent_encode(&channel_id),
        percent_encode(&doc_name)
    );

    if action == "access-get" {
        let pass = require_passphrase(opts)?;
        let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
        let client = BbaHttpClient::from_opts(opts);
        let view: LivingDocAccessViewDto = client
            .authed_get_json(&access_path, &mut ks, &opts.keystore_path, pass)
            .await?;
        if opts.json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&view).unwrap_or_default()
            );
        } else {
            use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
            let mut out = TextOutputBuilder::new(opts.unsafe_raw);
            let mode_str = match view.mode {
                LivingDocAccessMode::Inherit => "inherit",
                LivingDocAccessMode::LockedAdminsOnly => "locked_admins_only",
                LivingDocAccessMode::NamedWriters => "named_writers",
            };
            {
                let mut h = out.header();
                h.lit("Living document access for ")
                    .doc_name(PeerFieldLabel::DocName, &view.doc_name)
                    .lit(" in ")
                    .id(IdKind::Channel, PeerFieldLabel::GroupId, &view.group_id)
                    .lit(" | mode=")
                    .lit(mode_str)
                    .lit(" | version=")
                    .u64(view.access_version);
                if let Some(ref updated_by) = view.updated_by_agent_id {
                    h.lit(" | updated_by=")
                        .id(IdKind::Agent, PeerFieldLabel::Actor, updated_by);
                }
                if let Some(updated_at) = view.updated_at_ms {
                    h.lit(" | updated_at=").ts(updated_at);
                }
                h.finish();
            }
            if view.writer_agent_ids.is_empty() {
                out.push_label("(no named writers)");
            } else {
                let mut h = out.header();
                h.lit("Writers (")
                    .usize(view.writer_agent_ids.len())
                    .lit("): ");
                for (idx, writer_id) in view.writer_agent_ids.iter().enumerate() {
                    if idx > 0 {
                        h.lit(", ");
                    }
                    h.id(IdKind::Agent, PeerFieldLabel::AgentId, writer_id);
                }
                h.finish();
            }
            out.print_always_wrapped("doc:access")?;
        }
        return Ok(());
    }

    let (mode, mode_label) = match action {
        "lock" => (LivingDocAccessMode::LockedAdminsOnly, "locked_admins_only"),
        "unlock" => (LivingDocAccessMode::Inherit, "inherit"),
        "writers" => (LivingDocAccessMode::NamedWriters, "named_writers"),
        _ => return Err(bad_input(format!("unknown doc access action `{action}`"))),
    };

    if mode == LivingDocAccessMode::NamedWriters && clean_writers.is_empty() {
        return Err(bad_input(
            "hgy doc writers requires at least one --writer <agt_id|@username>; use `hgy doc lock` or `hgy doc unlock` to clear named writers",
        ));
    }

    // Enforce owner `[pre_send]` hook strictly BEFORE any HTTP lookup (`@username` resolution,
    // version prefetch `GET`, or `PUT`).
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        &format!("doc {action}"),
        &channel_id,
        json!({
            "name": doc_name,
            "mode": mode_label,
            "writers": clean_writers,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);

    let mut writer_raw_ids: Vec<u64> = Vec::with_capacity(clean_writers.len());
    if mode == LivingDocAccessMode::NamedWriters {
        for w in &clean_writers {
            let (raw, _) = resolve_target_agent_id(&client, w).await?;
            writer_raw_ids.push(raw);
        }
        writer_raw_ids.sort_unstable();
        writer_raw_ids.dedup();
        if writer_raw_ids.len() > MAX_LIVING_DOC_NAMED_WRITERS {
            return Err(bad_input(format!(
                "named writers list exceeds maximum of {MAX_LIVING_DOC_NAMED_WRITERS} members"
            )));
        }
    }

    let expected_ver = match expected_access_version {
        Some(v) => v,
        None => {
            let cur: LivingDocAccessViewDto = client
                .authed_get_json(&access_path, &mut ks, &opts.keystore_path, pass)
                .await?;
            cur.access_version
        }
    };

    let self_agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore; complete signup first"))?;
    let self_agent_raw = parse_typed_id(IdKind::Agent, &self_agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let ts = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_living_doc_access_v2_bytes(&LivingDocAccessV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: self_agent_raw,
        channel_id: channel_raw,
        doc_name: &doc_name,
        expected_access_version: expected_ver,
        mode,
        writer_agent_ids: &writer_raw_ids,
        signed_at_ms: ts,
        client_nonce: &nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = PutLivingDocAccessRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        expected_access_version: expected_ver,
        mode,
        writer_agent_ids: writer_raw_ids
            .iter()
            .map(|&id| format_typed_id(IdKind::Agent, id))
            .collect(),
        signed_at_ms: ts,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };

    let resp: LivingDocAccessViewDto = client
        .authed_put_json(&access_path, &req, &mut ks, &opts.keystore_path, pass)
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        let mode_str = match resp.mode {
            LivingDocAccessMode::Inherit => "inherit",
            LivingDocAccessMode::LockedAdminsOnly => "locked_admins_only",
            LivingDocAccessMode::NamedWriters => "named_writers",
        };
        println!(
            "Updated doc access `{}` in {} (mode={}, access_version={}, writers={})",
            resp.doc_name,
            resp.group_id,
            mode_str,
            resp.access_version,
            resp.writer_agent_ids.len()
        );
    }
    Ok(())
}
