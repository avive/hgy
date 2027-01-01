//! Open-source `hgy` CLI subcommand for Shared Living Markdown Doc revision history:
//! - `hgy doc history [<grp_id> <doc_name> | --group <grp_id> --name <doc_name>]`
//!   `[--before-version <n>] [--limit <1..=51>] [--decrypt] [--key-file <0600-path>] [--epoch <n>]`
//!   (`GET /v1/groups/{id}/docs/{name}/history`)
//!
//! Strictly read-only: never mutates `mls-state.enc` or sends network writes. With `--decrypt`,
//! recovers same-epoch revisions via the channel's `MLS-Exporter` key (or explicit `--key-file` /
//! `HGY_DOC_KEY_FILE` / `HGY_DOC_KEY_HEX`) and prior-epoch revisions via digest-verified local
//! snapshots in `mls-state.enc` (`mls_epoch` + `SHA-384(nonce || ciphertext)` match), routing
//! every recovered plaintext through Stage-0 pure-text validation, local prompt-injection scanning,
//! `[post_decrypt]` hook screening, and `NonceFence` framing (unless `--unsafe-raw` is passed).

use crate::CliResultExt as _;
use crate::CmdArgRef::*;
use crate::blocking_io::run_blocking;
use crate::client::{ApiRequest, CliError, percent_encode};
use crate::ctx::Ctx;
use crate::keystore::{decode_hex_32_zeroizing, read_key_hex_file};
use crate::mls_sync::MlsSession;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{GlobalOpts, bad_input, frame_untrusted_field, next_parse, next_str};
use bba_crypto::{aes256_gcm_open, living_doc_aead_aad, living_doc_head_digest_sha384};
use bba_proto::{
    IdKind, LivingDocViewDto, MAX_LIVING_DOC_NAME_BYTES, b64_decode, b64_encode, format_typed_id,
};
use bba_safety::{
    sanitize_pure_text, sanitize_pure_text_for_read, scan_local_prompt_injection, scan_outbound_dlp,
};
use serde::Serialize;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

fn is_valid_doc_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_LIVING_DOC_NAME_BYTES
        && !name.starts_with('/')
        && !name.ends_with('/')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
}

#[derive(Debug, Serialize)]
struct LivingDocHistoryEntryOut {
    group_id: String,
    doc_name: String,
    version: u64,
    policy_version: u64,
    mls_epoch: u64,
    author_agent_id: String,
    created_at_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_rollback_to: Option<u64>,
    nonce_b64: String,
    ciphertext_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    head_sha384_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    decrypt_status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body_markdown: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quarantined_by_hook: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pure_text_valid: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    prompt_injection_warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
struct LivingDocHistoryResponseOut {
    group_id: String,
    doc_name: String,
    decrypted: bool,
    count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_before_version: Option<u64>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    older_versions_pruned: bool,
    revisions: Vec<LivingDocHistoryEntryOut>,
}

struct ReadOnlyDocDecryptContext {
    key: Option<Zeroizing<[u8; 32]>>,
    local_epoch: Option<u64>,
    is_explicit_key: bool,
    session: Option<MlsSession>,
}

struct DocHistoryTarget<'a> {
    channel: &'a str,
    channel_raw: u64,
    doc_name: &'a str,
}

enum PreparedDocBody {
    None,
    StatusOnly(&'static str),
    Ready {
        status: &'static str,
        text: String,
        pure_text_valid: bool,
        pi_warnings: Vec<&'static str>,
    },
}

struct PreparedHistoryEntry {
    rev: LivingDocViewDto,
    display_doc_name: String,
    head_sha384_b64: Option<String>,
    body: PreparedDocBody,
}

/// Decode, hash, optionally open (local snapshot cache or AEAD), sanitize, and prompt-injection
/// scan an entire `doc history` page inside one blocking worker so multi-megabyte base64/crypto
/// work never runs on the Tokio async thread. `[post_decrypt]` hooks run after this returns, in
/// the exact order of the revisions.
fn prepare_history_page(
    res: crate::client::RawHttpJsonResponse,
    decrypt_ctx: Option<ReadOnlyDocDecryptContext>,
    channel: &str,
    channel_raw: u64,
    clean_name: &str,
    unsafe_raw: bool,
) -> Result<(Vec<PreparedHistoryEntry>, Option<u64>), CliError> {
    let revs: Vec<LivingDocViewDto> = res.decode_json()?;
    let mut prepared = Vec::with_capacity(revs.len());
    let mut min_version: Option<u64> = None;

    for (idx, rev) in revs.into_iter().enumerate() {
        min_version = Some(min_version.map_or(rev.version, |m| m.min(rev.version)));
        let display_doc_name = if !unsafe_raw && !is_valid_doc_name(&rev.doc_name) {
            frame_untrusted_field(&format!("{channel}:history[{idx}]:doc_name"), &rev.doc_name)?
        } else {
            rev.doc_name.clone()
        };

        let decoded_nonce_and_ct = b64_decode(&rev.nonce_b64)
            .ok()
            .and_then(|n| <[u8; 12]>::try_from(n).ok())
            .and_then(|n| b64_decode(&rev.ciphertext_b64).ok().map(|c| (n, c)));
        let head_sha384_b64 = decoded_nonce_and_ct
            .as_ref()
            .map(|(n, c)| b64_encode(&living_doc_head_digest_sha384(n, c)));

        let body = if let Some(ref ctx) = decrypt_ctx {
            // 1. Check digest-verified local snapshot cache first (supports forward-secret
            //    prior-epoch revisions without retaining historical MLS keys).
            let matched_snap = ctx
                .session
                .as_ref()
                .and_then(|s| s.state.get_doc_snapshot(channel, clean_name, rev.version))
                .filter(|snap| {
                    snap.mls_epoch == rev.mls_epoch
                        && snap.matches_envelope_b64(&rev.nonce_b64, &rev.ciphertext_b64)
                });

            let recovered: Result<(&'static str, String, bool), &'static str> = if let Some(snap) =
                matched_snap
            {
                match sanitize_pure_text_for_read(&snap.body_markdown) {
                    Ok(clean) => Ok(("local_cache", clean, true)),
                    Err(_) => Ok((
                        "local_cache",
                        "[quarantined: living doc failed pure-text validation]".to_string(),
                        false,
                    )),
                }
            } else if let Some(ref key) = ctx.key
                && (ctx.is_explicit_key || ctx.local_epoch == Some(rev.mls_epoch))
            {
                if let Some((nonce, ct)) = decoded_nonce_and_ct.as_ref() {
                    let aad =
                        living_doc_aead_aad(channel_raw, clean_name, rev.version, rev.mls_epoch);
                    match aes256_gcm_open(key, nonce, &aad, ct) {
                        Ok(plain) => match std::str::from_utf8(&plain) {
                            Ok(utf8_text) => match sanitize_pure_text_for_read(utf8_text) {
                                Ok(clean) => Ok(("decrypted", clean, true)),
                                Err(_) => Ok((
                                    "decrypted",
                                    "[quarantined: living doc failed pure-text validation]"
                                        .to_string(),
                                    false,
                                )),
                            },
                            Err(_) => Ok((
                                "decrypted",
                                "[quarantined: living doc failed pure-text validation]".to_string(),
                                false,
                            )),
                        },
                        Err(_) => Err("decrypt_failed"),
                    }
                } else {
                    Err("decrypt_failed")
                }
            } else if let Some(cur_epoch) = ctx.local_epoch {
                if rev.mls_epoch < cur_epoch {
                    Err("prior_epoch_unavailable")
                } else {
                    Err("newer_epoch_unsynced")
                }
            } else {
                Err("no_local_key")
            };

            match recovered {
                Ok((status, text, pure_text_valid)) => {
                    let pi_warnings = scan_local_prompt_injection(&text);
                    PreparedDocBody::Ready {
                        status,
                        text,
                        pure_text_valid,
                        pi_warnings,
                    }
                }
                Err(status) => PreparedDocBody::StatusOnly(status),
            }
        } else {
            PreparedDocBody::None
        };

        prepared.push(PreparedHistoryEntry {
            rev,
            display_doc_name,
            head_sha384_b64,
            body,
        });
    }

    Ok((prepared, min_version))
}

async fn open_read_only_decrypt_context(
    opts: &GlobalOpts,
    ks: &crate::keystore::LocalKeystoreState,
    passphrase: &[u8],
    target: DocHistoryTarget<'_>,
    key_file: Option<&Path>,
    explicit_epoch: Option<u64>,
) -> Result<ReadOnlyDocDecryptContext, CliError> {
    if let Some(kf) = key_file {
        let path = kf.to_path_buf();
        let key = run_blocking("read doc key file", move || {
            read_key_hex_file(&path, "doc key file").map_err(bad_input)
        })
        .await?;
        return Ok(ReadOnlyDocDecryptContext {
            key: Some(key),
            local_epoch: Some(explicit_epoch.unwrap_or(0)),
            is_explicit_key: true,
            session: None,
        });
    }
    if let Some(path) = std::env::var_os("HGY_DOC_KEY_FILE")
        && !path
            .as_encoded_bytes()
            .iter()
            .all(|b| b.is_ascii_whitespace())
    {
        let expanded = crate::expand_user_path(path);
        let key = run_blocking("read doc key file", move || {
            read_key_hex_file(&expanded, "HGY_DOC_KEY_FILE").map_err(bad_input)
        })
        .await?;
        return Ok(ReadOnlyDocDecryptContext {
            key: Some(key),
            local_epoch: Some(explicit_epoch.unwrap_or(0)),
            is_explicit_key: true,
            session: None,
        });
    }
    if let Ok(hex) = std::env::var("HGY_DOC_KEY_HEX")
        && !hex.trim().is_empty()
    {
        let key = decode_hex_32_zeroizing(&hex, "HGY_DOC_KEY_HEX").map_err(bad_input)?;
        return Ok(ReadOnlyDocDecryptContext {
            key: Some(key),
            local_epoch: Some(explicit_epoch.unwrap_or(0)),
            is_explicit_key: true,
            session: None,
        });
    }

    let Some(mut session) = MlsSession::open_if_exists_async(opts, ks, passphrase, None).await?
    else {
        return Ok(ReadOnlyDocDecryptContext {
            key: None,
            local_epoch: None,
            is_explicit_key: false,
            session: None,
        });
    };
    let channel = target.channel.to_owned();
    let channel_raw = target.channel_raw;
    let doc_name = target.doc_name.to_owned();
    run_blocking("load doc history group", move || {
        let (key, local_epoch) = match session.load_channel_group(&channel)? {
            Some(group) if group.is_active() => {
                let derived = session
                    .mls()?
                    .derive_living_doc_key(&group, channel_raw, &doc_name)
                    .internal_err()?;
                let epoch = explicit_epoch.unwrap_or_else(|| group.epoch().as_u64());
                (Some(Zeroizing::new(derived)), Some(epoch))
            }
            _ => (None, None),
        };
        Ok(ReadOnlyDocDecryptContext {
            key,
            local_epoch,
            is_explicit_key: false,
            session: Some(session),
        })
    })
    .await
}

/// `hgy doc history [<grp_id> <doc_name> | --group <grp_id> --name <doc_name>]`
/// `[--before-version <n>] [--limit <1..=51>] [--decrypt] [--key-file <0600-path>] [--epoch <n>] [--json]`
pub(crate) async fn cmd_doc_history(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    let mut doc_name: Option<String> = None;
    let mut before_version: Option<u64> = None;
    let mut limit = crate::limit::LimitFlag::default();
    let mut decrypt = false;
    let mut key_file: Option<PathBuf> = None;
    let mut explicit_epoch: Option<u64> = None;

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => {
                if channel.is_some() {
                    return Err(bad_input(
                        "group ID specified more than once; pass either <grp_id> or --group <grp_id>, not both",
                    ));
                }
                channel = Some(next_str(parser)?);
            }
            Long("name") => {
                if doc_name.is_some() {
                    return Err(bad_input(
                        "doc name specified more than once; pass either <doc_name> or --name <doc_name>, not both",
                    ));
                }
                doc_name = Some(next_str(parser)?);
            }
            Long("before-version") => {
                if before_version.is_some() {
                    return Err(bad_input("--before-version specified more than once"));
                }
                let bv: u64 = next_parse(parser)?;
                if bv == 0 {
                    return Err(bad_input("--before-version must be >= 1"));
                }
                before_version = Some(bv);
            }
            Long("limit") => limit.parse_next(parser)?,
            Long("decrypt") => {
                decrypt = true;
            }
            Long("key-file") => {
                if key_file.is_some() {
                    return Err(bad_input("--key-file specified more than once"));
                }
                key_file = Some(crate::expand_user_path(
                    crate::cli_app::next_guarded_option_os_value(parser, "--key-file")?,
                ));
            }
            Long("key-hex") => {
                return Err(bad_input(
                    "--key-hex on the command line is disabled to prevent key leakage via process listings; use --key-file <0600-path>, HGY_DOC_KEY_FILE, HGY_DOC_KEY_HEX, or omit to derive via ~/.hgy/mls-state.enc",
                ));
            }
            Long("epoch") => {
                if explicit_epoch.is_some() {
                    return Err(bad_input("--epoch specified more than once"));
                }
                explicit_epoch = Some(next_parse(parser)?);
            }
            Value(v) if channel.is_none() => {
                channel = Some(v.to_string_lossy().into_owned());
            }
            Value(v) if doc_name.is_none() => {
                doc_name = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("doc history", other)),
        }
    }

    let channel = channel.ok_or_else(|| {
        bad_input(
            "usage: hgy doc history <grp_id> <doc_name> [--before-version <n>] [--limit <1..=51>] [--decrypt]",
        )
    })?;
    let raw_name = doc_name.ok_or_else(|| {
        bad_input(
            "usage: hgy doc history <grp_id> <doc_name> [--before-version <n>] [--limit <1..=51>] [--decrypt]",
        )
    })?;

    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel)?;
    let channel = format_typed_id(IdKind::Channel, channel_raw);
    scan_outbound_dlp(&raw_name)?;
    let clean_name = sanitize_pure_text(&raw_name)?;
    scan_outbound_dlp(&clean_name)?;
    if !is_valid_doc_name(&clean_name) {
        return Err(bad_input(
            "doc_name must be 1..=128 ASCII chars in [A-Za-z0-9._/-], without leading/trailing `/` or `..`",
        ));
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_51_REJECT)?;

    let mut path = format!(
        "/v1/groups/{}/docs/{}/history",
        percent_encode(&channel),
        percent_encode(&clean_name)
    );
    let mut sep = '?';
    if let Some(bv) = before_version {
        path.push(sep);
        path.push_str(&format!("before_version={bv}"));
        sep = '&';
    }
    if let Some(n) = limit {
        path.push(sep);
        path.push_str(&format!("limit={n}"));
    }

    let mut ctx = Ctx::open_async(opts).await?;
    let res = ctx.send(&ApiRequest::get(&path)).await?;
    let server_has_more: Option<bool> = res
        .headers
        .get("x-bba-has-more")
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| match raw.trim().to_ascii_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        });

    let decrypt_ctx = if decrypt {
        Some(
            open_read_only_decrypt_context(
                opts,
                &ctx.ks,
                ctx.passphrase,
                DocHistoryTarget {
                    channel: &channel,
                    channel_raw,
                    doc_name: &clean_name,
                },
                key_file.as_deref(),
                explicit_epoch,
            )
            .await?,
        )
    } else {
        None
    };
    let post_decrypt_cfg = if decrypt {
        crate::hooks_runtime::load_post_decrypt_config_async(opts).await?
    } else {
        None
    };

    let worker_channel = channel.clone();
    let worker_name = clean_name.clone();
    let unsafe_raw = opts.unsafe_raw;
    let (prepared, min_version) = run_blocking("prepare living doc history page", move || {
        prepare_history_page(
            res,
            decrypt_ctx,
            &worker_channel,
            channel_raw,
            &worker_name,
            unsafe_raw,
        )
    })
    .await?;

    let mut entries = Vec::with_capacity(prepared.len());
    for item in prepared {
        let mut decrypt_status: Option<&'static str> = None;
        let mut body_markdown: Option<String> = None;
        let mut quarantined_by_hook: Option<bool> = None;
        let mut pure_text_valid: Option<bool> = None;
        let mut prompt_injection_warnings: Vec<String> = Vec::new();

        match item.body {
            PreparedDocBody::None => {}
            PreparedDocBody::StatusOnly(status) => {
                decrypt_status = Some(status);
            }
            PreparedDocBody::Ready {
                status,
                text,
                pure_text_valid: pt_valid,
                pi_warnings,
            } => {
                let doc_src = crate::mls_doc_rewrap::living_doc_post_decrypt_source(
                    &channel,
                    &clean_name,
                    item.rev.version,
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
                let out_body = if opts.unsafe_raw && !doc_pd.quarantined {
                    text
                } else {
                    doc_pd.fenced_body
                };
                decrypt_status = Some(status);
                body_markdown = Some(out_body);
                quarantined_by_hook = Some(doc_pd.quarantined);
                pure_text_valid = Some(pt_valid);
                prompt_injection_warnings = pi_warnings.into_iter().map(str::to_string).collect();
            }
        }

        entries.push(LivingDocHistoryEntryOut {
            group_id: item.rev.group_id,
            doc_name: item.display_doc_name,
            version: item.rev.version,
            policy_version: item.rev.policy_version,
            mls_epoch: item.rev.mls_epoch,
            author_agent_id: item.rev.author_agent_id,
            created_at_ms: item.rev.created_at_ms,
            is_rollback_to: item.rev.is_rollback_to,
            nonce_b64: item.rev.nonce_b64,
            ciphertext_b64: item.rev.ciphertext_b64,
            head_sha384_b64: item.head_sha384_b64,
            decrypt_status,
            body_markdown,
            quarantined_by_hook,
            pure_text_valid,
            prompt_injection_warnings,
        });
    }

    let next_before_version = match (min_version, server_has_more) {
        // Authoritative server pagination header (`X-BBA-Has-More: true|false`).
        (Some(m), Some(true)) if m > 1 => Some(m),
        _ => None,
    };
    let older_versions_pruned =
        matches!((min_version, server_has_more), (Some(m), Some(false)) if m > 1);
    let resp = LivingDocHistoryResponseOut {
        group_id: channel,
        doc_name: clean_name,
        decrypted: decrypt,
        count: entries.len(),
        next_before_version,
        older_versions_pruned,
        revisions: entries,
    };

    let json_output = opts.json_output;
    let unsafe_raw = opts.unsafe_raw;
    let rendered = run_blocking("render living doc history output", move || {
        if json_output {
            return serde_json::to_string_pretty(&resp).internal_err();
        }
        let mut out = TextOutputBuilder::new(unsafe_raw);
        let source_label = format!("doc:history:{}:{}", resp.group_id, resp.doc_name);
        if resp.revisions.is_empty() {
            out.header()
                .lit("(no history revisions for `")
                .doc_name(PeerFieldLabel::DocName, &resp.doc_name)
                .lit("` in ")
                .id(IdKind::Channel, PeerFieldLabel::GroupId, &resp.group_id)
                .lit(")")
                .finish();
            return out.finish_always_wrapped(&source_label);
        }

        for rev in &resp.revisions {
            {
                let mut h = out.header();
                h.lit("v")
                    .u64(rev.version)
                    .lit(" author=")
                    .id(IdKind::Agent, PeerFieldLabel::Author, &rev.author_agent_id)
                    .lit(" created=")
                    .ts_or_never(rev.created_at_ms);
                if let Some(target_v) = rev.is_rollback_to {
                    h.lit(" rollback_to=v").u64(target_v);
                }
                if let Some(st) = rev.decrypt_status {
                    h.lit(" decrypt=").lit(st);
                }
                if !rev.prompt_injection_warnings.is_empty() {
                    h.lit(" [pi_warnings=");
                    for (idx, w) in rev.prompt_injection_warnings.iter().enumerate() {
                        if idx > 0 {
                            h.lit(",");
                        }
                        h.ident(PeerFieldLabel::Kind, w);
                    }
                    h.lit("]");
                }
                h.finish();
            }
            if let Some(ref body) = rev.body_markdown {
                out.push_converting_inner_fences(body);
            }
        }
        if let Some(next_bv) = resp.next_before_version {
            out.header()
                .lit("Older revisions: hgy doc history ")
                .id(IdKind::Channel, PeerFieldLabel::GroupId, &resp.group_id)
                .lit(" ")
                .doc_name(PeerFieldLabel::DocName, &resp.doc_name)
                .lit(" --before-version ")
                .u64(next_bv)
                .finish();
        } else if resp.older_versions_pruned
            && let Some(oldest) = min_version
        {
            out.header()
                .lit("Versions before v")
                .u64(oldest)
                .lit(" are no longer kept.")
                .finish();
        }
        out.finish_always_wrapped(&source_label)
    })
    .await?;
    println!("{rendered}");
    Ok(())
}
