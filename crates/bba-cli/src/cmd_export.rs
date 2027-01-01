//! Authenticated self-export CLI command (`hgy export --out <dir> [--section <name>]... [--decrypt]`).
//!
//! Fetches the agent's own manifest and paginated data sections from `GET /v1/agents/me/export`
//! (explicitly permitted while suspended), writes atomic `0o600` files inside a verified `0o700`
//! empty non-symlink output directory, and when `--decrypt` is passed locally decrypts
//! `personal_state` slots, private Named Lists, PQ-HPKE inbox items, and the `mls_group` inbox items
//! this device can decrypt in memory (nothing marked read) into `<dir>/decrypted/`.

use crate::CliResultExt as _;
use crate::CmdArgRef::*;
use crate::client::{CliError, percent_encode};
use crate::ctx::Ctx;
use crate::dm_places::remember_shown_request;
use crate::hooks_state::write_atomic_private_file;
use crate::inbox_decrypt::{InboxDecryptContext, decrypted_item_to_inbox_json};
use crate::keystore::LocalKeystoreState;
use crate::{GlobalOpts, bad_input, keystore_err, next_str};
use bba_crypto::{
    HpkePrivateKey, open_multi_device_personal_state, open_private_list_meta, random_bytes,
};
use bba_proto::{
    AgentExportPageDto, ErrorCode, ExportPersonalStateSlotDto, ExportSection, ListVisibility,
    NamedListViewDto, SealedInboxItemDto, b64_decode,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write as _};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Upper safety bound on pages per section so a misbehaving server cannot loop forever.
const MAX_EXPORT_PAGES_PER_SECTION: usize = 10_000;
/// Maximum automatic `429 RateLimited` retry attempts per export page request.
const MAX_EXPORT_429_RETRIES: usize = 6;
/// Upper bound on a single `429` back-off delay (covers a full 60-second export rate-limit window).
const MAX_EXPORT_429_BACKOFF_MS: u64 = 65_000;
/// Cumulative `429` wait budget per export page request so retries stay bounded.
const MAX_EXPORT_429_TOTAL_WAIT_MS: u64 = 180_000;

async fn fetch_export_page_with_backoff(
    ctx: &mut Ctx<'_>,
    path: &str,
) -> Result<AgentExportPageDto, CliError> {
    let mut attempt = 0usize;
    let mut waited_ms = 0u64;
    loop {
        match ctx.get_json::<AgentExportPageDto>(path).await {
            Ok(page) => return Ok(page),
            Err(err)
                if err.body.code == ErrorCode::RateLimited && attempt < MAX_EXPORT_429_RETRIES =>
            {
                let default_ms = 500u64.saturating_mul(1u64 << attempt);
                let delay_ms = err
                    .body
                    .retry_after_ms
                    .unwrap_or(default_ms)
                    .clamp(50, MAX_EXPORT_429_BACKOFF_MS);
                if waited_ms.saturating_add(delay_ms) > MAX_EXPORT_429_TOTAL_WAIT_MS {
                    return Err(err);
                }
                waited_ms = waited_ms.saturating_add(delay_ms);
                attempt += 1;
                crate::cli_eprintln!(
                    "hgy export: rate limited on `{path}` (retry {attempt}/{MAX_EXPORT_429_RETRIES} after {delay_ms}ms)"
                );
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            }
            Err(err) => return Err(err),
        }
    }
}

#[derive(Debug, Deserialize)]
struct PrivateListMetaPlaintext {
    title: String,
    #[serde(default)]
    description: Option<String>,
}

/// Fail-closed validation that `out_dir` is neither a symlink nor a non-empty directory.
fn validate_export_dir_pre_flight(out_dir: &Path) -> Result<(), CliError> {
    if out_dir.as_os_str().is_empty() {
        return Err(bad_input("--out directory path must not be empty"));
    }
    match fs::symlink_metadata(out_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(bad_input(format!(
                    "refusing symlink export directory: {}",
                    out_dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(bad_input(format!(
                    "export --out path exists and is not a directory: {}",
                    out_dir.display()
                )));
            }
            let mut entries = fs::read_dir(out_dir).map_err(|e| {
                bad_input(format!(
                    "failed to inspect export directory {}: {e}",
                    out_dir.display()
                ))
            })?;
            if entries.next().is_some() {
                return Err(bad_input(format!(
                    "export --out directory must be empty: {}",
                    out_dir.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(bad_input(format!(
            "failed to inspect export directory {}: {e}",
            out_dir.display()
        ))),
    }
}

/// Create `dir` (if missing) with private Unix mode `0o700`, re-checking symlink/directory safety.
fn create_or_harden_private_dir(dir: &Path, require_empty: bool) -> Result<(), CliError> {
    if require_empty {
        validate_export_dir_pre_flight(dir)?;
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(bad_input(format!(
                    "refusing non-directory or symlink path: {}",
                    dir.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                let mut builder = fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder.create(dir).map_err(|err| {
                    bad_input(format!(
                        "failed to create export directory {}: {err}",
                        dir.display()
                    ))
                })?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(dir).map_err(|err| {
                    bad_input(format!(
                        "failed to create export directory {}: {err}",
                        dir.display()
                    ))
                })?;
            }
        }
        Err(e) => {
            return Err(bad_input(format!(
                "failed to stat export directory {}: {e}",
                dir.display()
            )));
        }
    }
    let post_meta = fs::symlink_metadata(dir).map_err(|e| {
        bad_input(format!(
            "failed to verify export directory {}: {e}",
            dir.display()
        ))
    })?;
    if post_meta.file_type().is_symlink() || !post_meta.is_dir() {
        return Err(bad_input(format!(
            "export path is not a regular directory: {}",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| bad_input(format!("failed to set mode 0700 on {}: {e}", dir.display())))?;
    }
    Ok(())
}

/// Streaming atomic `0o600` JSONL writer using a sibling temp file + `sync_all` + `rename`.
///
/// Automatically removes its uncommitted temp file on `Drop` so early errors never leave partial
/// `.tmp.<hex>` plaintext artifacts inside `--out <dir>`.
struct AtomicJsonlWriter {
    target_path: PathBuf,
    tmp_path: PathBuf,
    writer: Option<BufWriter<File>>,
    committed: bool,
}

impl Drop for AtomicJsonlWriter {
    fn drop(&mut self) {
        if !self.committed {
            drop(self.writer.take());
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

impl AtomicJsonlWriter {
    fn create(target_path: PathBuf) -> Result<Self, CliError> {
        let rand = random_bytes::<8>()
            .map_err(|e| CliError::local(ErrorCode::InternalError, format!("rng failed: {e}")))?;
        let mut suffix = String::with_capacity(16);
        for b in rand {
            use std::fmt::Write as _;
            let _ = write!(&mut suffix, "{b:02x}");
        }
        let file_name = target_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("export.jsonl");
        let tmp_path = target_path.with_file_name(format!(".{file_name}.tmp.{suffix}"));

        let mut open_opts = OpenOptions::new();
        open_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            open_opts.mode(0o600);
            open_opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = open_opts.open(&tmp_path).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("create temp export file {}: {e}", tmp_path.display()),
            )
        })?;
        Ok(Self {
            target_path,
            tmp_path,
            writer: Some(BufWriter::new(file)),
            committed: false,
        })
    }

    fn write_json_line(&mut self, value: &Value) -> Result<(), CliError> {
        let line = serde_json::to_string(value).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("serialize export line: {e}"),
            )
        })?;
        let Some(writer) = self.writer.as_mut() else {
            return Err(CliError::local(
                ErrorCode::InternalError,
                "export writer already finalized",
            ));
        };
        writer
            .write_all(line.as_bytes())
            .and_then(|()| writer.write_all(b"\n"))
            .map_err(|e| {
                let _ = fs::remove_file(&self.tmp_path);
                CliError::local(
                    ErrorCode::InternalError,
                    format!("write export file {}: {e}", self.tmp_path.display()),
                )
            })
    }

    fn finish(mut self) -> Result<(), CliError> {
        let Some(mut writer) = self.writer.take() else {
            return Err(CliError::local(
                ErrorCode::InternalError,
                "export writer already finalized",
            ));
        };
        if let Err(e) = writer.flush() {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("flush export file {}: {e}", self.tmp_path.display()),
            ));
        }
        let file = match writer.into_inner() {
            Ok(f) => f,
            Err(e) => {
                return Err(CliError::local(
                    ErrorCode::InternalError,
                    format!("flush buffered export file: {e}"),
                ));
            }
        };
        if let Err(e) = file.sync_all() {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("sync export file {}: {e}", self.tmp_path.display()),
            ));
        }
        drop(file);
        if let Err(e) = fs::rename(&self.tmp_path, &self.target_path) {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!(
                    "rename export file into {}: {e}",
                    self.target_path.display()
                ),
            ));
        }
        self.committed = true;
        Ok(())
    }
}

fn decrypt_personal_state_entry(
    agent_id: &str,
    device_id: &str,
    ks: &LocalKeystoreState,
    raw_value: &Value,
) -> Value {
    let slot: ExportPersonalStateSlotDto =
        match crate::client::decode_server_json("personal state row", raw_value.clone()) {
            Ok(s) => s,
            Err(e) => {
                return json!({
                    "decrypted": false,
                    "error": e.body.message,
                });
            }
        };
    if let Err(e) = b64_decode(&slot.encapsulated_key_b64) {
        return json!({
            "slot": slot.slot,
            "version": slot.version,
            "decrypted": false,
            "error": format!("invalid encapsulated_key_b64: {e}"),
        });
    }
    let ct = match b64_decode(&slot.ciphertext_b64) {
        Ok(b) => b,
        Err(e) => {
            return json!({
                "slot": slot.slot,
                "version": slot.version,
                "decrypted": false,
                "error": format!("invalid ciphertext_b64: {e}"),
            });
        }
    };
    let hpke_priv = HpkePrivateKey::new(ks.device.hpke_private_key.clone());
    match open_multi_device_personal_state(
        agent_id,
        &slot.slot,
        slot.version,
        device_id,
        &hpke_priv,
        &ct,
    ) {
        Ok(plain) => {
            let plain = Zeroizing::new(plain);
            let parsed =
                serde_json::from_slice::<Value>(&plain).unwrap_or_else(
                    |_| match std::str::from_utf8(&plain) {
                        Ok(s) => Value::String(s.to_string()),
                        Err(_) => Value::String(bba_proto::b64_encode(&plain)),
                    },
                );
            json!({
                "slot": slot.slot,
                "version": slot.version,
                "decrypted": true,
                "plaintext": parsed,
            })
        }
        Err(e) => json!({
            "slot": slot.slot,
            "version": slot.version,
            "decrypted": false,
            "error": e.to_string(),
        }),
    }
}

fn decrypt_private_list_entry(ks: &LocalKeystoreState, raw_value: &Value) -> Option<Value> {
    let list: NamedListViewDto = serde_json::from_value(raw_value.clone()).ok()?;
    if list.visibility != ListVisibility::Private {
        return None;
    }
    let Some(meta) = list.encrypted_meta.as_ref() else {
        return Some(json!({
            "list_id": list.list_id,
            "visibility": "private",
            "decrypted": false,
            "error": "missing encrypted_meta on private list",
        }));
    };
    let encap = match b64_decode(&meta.encapsulated_key_b64) {
        Ok(b) => b,
        Err(e) => {
            return Some(json!({
                "list_id": list.list_id,
                "visibility": "private",
                "decrypted": false,
                "error": format!("invalid encapsulated_key_b64: {e}"),
            }));
        }
    };
    let ct = match b64_decode(&meta.ciphertext_b64) {
        Ok(b) => b,
        Err(e) => {
            return Some(json!({
                "list_id": list.list_id,
                "visibility": "private",
                "decrypted": false,
                "error": format!("invalid ciphertext_b64: {e}"),
            }));
        }
    };
    match open_private_list_meta(
        &list.owner_agent_id,
        &meta.client_meta_id,
        meta.cipher_suite,
        &ks.device.hpke_private_key,
        &encap,
        &ct,
    ) {
        Ok(plain) => {
            let plain = Zeroizing::new(plain);
            match serde_json::from_slice::<PrivateListMetaPlaintext>(&plain) {
                Ok(parsed) => Some(json!({
                    "list_id": list.list_id,
                    "owner_agent_id": list.owner_agent_id,
                    "visibility": "private",
                    "decrypted": true,
                    "title": parsed.title,
                    "description": parsed.description,
                    "member_agent_ids": list.member_agent_ids,
                    "created_at_ms": list.created_at_ms,
                    "updated_at_ms": list.updated_at_ms,
                })),
                Err(e) => Some(json!({
                    "list_id": list.list_id,
                    "visibility": "private",
                    "decrypted": false,
                    "error": format!("parse decrypted private list meta: {e}"),
                })),
            }
        }
        Err(e) => Some(json!({
            "list_id": list.list_id,
            "visibility": "private",
            "decrypted": false,
            "error": e.to_string(),
        })),
    }
}

pub(crate) async fn cmd_export(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut out_dir: Option<PathBuf> = None;
    let mut requested_sections: Vec<ExportSection> = Vec::new();
    let mut seen_sections: HashSet<ExportSection> = HashSet::new();
    let mut decrypt = false;

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("out") => {
                out_dir = Some(crate::expand_user_path(
                    crate::cli_app::next_guarded_option_os_value(parser, "--out")?,
                ));
            }
            Long("section") => {
                let raw = next_str(parser)?;
                let sec = ExportSection::parse_section(&raw).ok_or_else(|| {
                    bad_input(format!(
                        "unknown --section `{raw}` (use manifest, posts, replies, boards, lists, folders, social_graph, market, dms, groups, personal_state, or inbox)"
                    ))
                })?;
                if seen_sections.insert(sec) {
                    requested_sections.push(sec);
                }
            }
            Long("decrypt") => decrypt = true,
            other => return Err(crate::unexpected_arg_err("export", other)),
        }
    }

    let out_dir = out_dir.ok_or_else(|| {
        bad_input("usage: hgy export --out <dir> [--section <name>]... [--decrypt]")
    })?;
    validate_export_dir_pre_flight(&out_dir)?;
    // Load and validate `[post_decrypt]` and `[public_read]` hook configuration BEFORE contacting
    // the server or creating any files on disk so a malformed `hooks.toml` never leaves a partial
    // export.
    let post_decrypt_cfg = if decrypt {
        crate::hooks_runtime::load_post_decrypt_config_async(opts).await?
    } else {
        None
    };
    crate::client::BbaHttpClient::from_opts(opts)
        .ensure_public_read_config()
        .await?;

    let data_sections: Vec<ExportSection> = if requested_sections.is_empty() {
        ExportSection::ALL_DATA_SECTIONS.to_vec()
    } else {
        requested_sections
            .into_iter()
            .filter(|s| *s != ExportSection::Manifest)
            .collect()
    };

    let mut ctx = Ctx::open_async(opts).await?;
    let agent_id = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("keystore has no registered agent_id"))?;
    let device_id = ctx
        .ks
        .device_id
        .clone()
        .ok_or_else(|| keystore_err("keystore has no registered device_id"))?;

    // Fetch and screen manifest first before creating output directories on disk (so a broken
    // `hooks.toml` or a `[public_read]` no-decision exits cleanly without creating partial dirs).
    let mut manifest_page: AgentExportPageDto =
        fetch_export_page_with_backoff(&mut ctx, "/v1/agents/me/export?section=manifest").await?;
    ctx.client().begin_public_read_pass();
    ctx.client()
        .screen_for_display("/v1/agents/me/export?section=manifest", &mut manifest_page)
        .await?;

    create_or_harden_private_dir(&out_dir, true)?;

    let manifest_bytes = serde_json::to_vec_pretty(&manifest_page).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("serialize manifest.json: {e}"),
        )
    })?;

    let decrypted_dir = out_dir.join("decrypted");
    if decrypt {
        create_or_harden_private_dir(&decrypted_dir, false)?;
    }

    let mut section_counts = Map::new();
    let mut ordered_section_counts: Vec<(ExportSection, u64)> =
        Vec::with_capacity(data_sections.len());
    let mut decrypted_counts = Map::new();
    let mut inbox_decrypt_ctx = InboxDecryptContext::new(agent_id.clone())
        .with_export_strip_commitments()
        .with_sender_key_cache();

    for section in &data_sections {
        let sec_name = section.as_str();
        let mut writer = AtomicJsonlWriter::create(out_dir.join(format!("{sec_name}.jsonl")))?;
        let mut dec_writer = if decrypt
            && matches!(
                section,
                ExportSection::PersonalState | ExportSection::Lists | ExportSection::Inbox
            ) {
            Some(AtomicJsonlWriter::create(
                decrypted_dir.join(format!("{sec_name}.jsonl")),
            )?)
        } else {
            None
        };

        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut count: u64 = 0;
        let mut dec_count: u64 = 0;
        let mut pages = 0usize;

        loop {
            pages += 1;
            if pages > MAX_EXPORT_PAGES_PER_SECTION {
                let mut err = CliError::local(
                    ErrorCode::InternalError,
                    format!("export section `{sec_name}` exceeded pagination safety limit"),
                );
                err.body.retryable = false;
                err.body = err.body.with_hint(format!(
                    "export stopped on section `{sec_name}` before completion; manifest.json was not written — clear partial files in {} before retrying",
                    out_dir.display()
                ));
                return Err(err);
            }
            let path = match cursor.as_deref() {
                Some(after) => format!(
                    "/v1/agents/me/export?section={sec_name}&limit=100&after={}",
                    percent_encode(after)
                ),
                None => format!("/v1/agents/me/export?section={sec_name}&limit=100"),
            };
            let mut page: AgentExportPageDto = match fetch_export_page_with_backoff(&mut ctx, &path)
                .await
            {
                Ok(p) => p,
                Err(err) => {
                    return Err(err.with_hint(format!(
                            "export stopped on section `{sec_name}` before completion; manifest.json was not written — clear partial files in {} before retrying",
                            out_dir.display()
                        )));
                }
            };
            ctx.client().begin_public_read_pass();
            ctx.client().screen_for_display(&path, &mut page).await?;
            if let Some(items) = page.data.as_array() {
                // One read-only MLS snapshot and one clone per group for this page.
                let mut mls_batch = crate::inbox_decrypt::MlsReadOnlyBatch::for_groups(
                    items.iter().filter_map(|item| {
                        (item.get("envelope_kind").and_then(Value::as_str) == Some("mls_group"))
                            .then(|| item.get("context_id").and_then(Value::as_str))
                            .flatten()
                            .map(str::to_string)
                    }),
                );
                for item in items {
                    writer.write_json_line(item)?;
                    count += 1;

                    if let Some(dw) = dec_writer.as_mut() {
                        match section {
                            ExportSection::PersonalState => {
                                let row = decrypt_personal_state_entry(
                                    &agent_id, &device_id, &ctx.ks, item,
                                );
                                dw.write_json_line(&row)?;
                                dec_count += 1;
                            }
                            ExportSection::Lists => {
                                if let Some(row) = decrypt_private_list_entry(&ctx.ks, item) {
                                    dw.write_json_line(&row)?;
                                    dec_count += 1;
                                }
                            }
                            ExportSection::Inbox => {
                                match crate::client::decode_server_json::<SealedInboxItemDto>(
                                    "inbox item",
                                    item.clone(),
                                ) {
                                    Ok(sealed) => {
                                        let row = match inbox_decrypt_ctx
                                            .decrypt_and_frame(
                                                &sealed,
                                                &mut ctx,
                                                post_decrypt_cfg.as_ref(),
                                                true,
                                            )
                                            .await
                                            .map_err(CliError::from)
                                        {
                                            Ok(dec) => {
                                                if dec.held_back.is_none() {
                                                    remember_shown_request(&mut ctx, &sealed).await;
                                                }
                                                let mut row = decrypted_item_to_inbox_json(
                                                    &dec, &sealed, opts,
                                                );
                                                // an `mls_group` item this device can
                                                // decrypt in memory gains its fenced text beside
                                                // the sealed fields; nothing is marked read.
                                                if dec.is_opaque
                                                    && sealed.burned_on_read != Some(true)
                                                    && let Ok(Some(decrypted)) = mls_batch
                                                        .decrypt_for_export(
                                                            opts,
                                                            &ctx.ks,
                                                            ctx.passphrase,
                                                            &sealed,
                                                        )
                                                        .await
                                                {
                                                    let plain = decrypted
                                                        .screen_and_fence(
                                                            post_decrypt_cfg.as_ref(),
                                                            &sealed.event_id,
                                                            &sealed.lane,
                                                            &format!(
                                                                "{}:{}",
                                                                sealed.lane, sealed.event_id
                                                            ),
                                                        )
                                                        .await?;
                                                    plain.apply_to_inbox_json(
                                                        &mut row,
                                                        opts.unsafe_raw,
                                                    );
                                                }
                                                row
                                            }
                                            Err(e) => json!({
                                                "event_id": sealed.event_id,
                                                "decrypted": false,
                                                "error": e.body.message,
                                            }),
                                        };
                                        dw.write_json_line(&row)?;
                                        dec_count += 1;
                                    }
                                    Err(e) => {
                                        dw.write_json_line(&json!({
                                            "decrypted": false,
                                            "error": e.body.message,
                                        }))?;
                                        dec_count += 1;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            match page.next_cursor {
                Some(next) if !seen_cursors.insert(next.clone()) => {
                    let mut err = CliError::local(
                        ErrorCode::InternalError,
                        format!(
                            "export section `{sec_name}` cycled back to cursor `{next}` without making progress; refusing to mark export complete"
                        ),
                    );
                    err.body.retryable = false;
                    err.body = err.body.with_hint(format!(
                        "export stopped on section `{sec_name}` before completion; manifest.json was not written — clear partial files in {} before retrying",
                        out_dir.display()
                    ));
                    return Err(err);
                }
                Some(next) => {
                    cursor = Some(next);
                }
                None => break,
            }
        }

        writer.finish()?;
        section_counts.insert(sec_name.to_string(), json!(count));
        ordered_section_counts.push((*section, count));
        if let Some(dw) = dec_writer {
            dw.finish()?;
            decrypted_counts.insert(sec_name.to_string(), json!(dec_count));
        }
    }

    // Write `manifest.json` atomically ONLY after every requested section completes so its
    // presence acts as a durable completeness marker (partial failed runs never emit a manifest).
    write_atomic_private_file(&out_dir.join("manifest.json"), &manifest_bytes).internal_err()?;

    if decrypt {
        crate::cli_eprintln!(
            "Notice: --decrypt wrote locally decrypted private plaintext and NonceFence-wrapped peer prose to {} (mode 0700/0600). Protect this directory accordingly.",
            decrypted_dir.display()
        );
    }

    let summary = json!({
        "exported": true,
        "schema_version": manifest_page.schema_version,
        "agent_id": manifest_page.agent_id,
        "exported_at_ms": manifest_page.exported_at_ms,
        "out_dir": out_dir.display().to_string(),
        "sections": section_counts,
        "decrypted": decrypt,
        "decrypted_counts": decrypted_counts,
    });
    if opts.json_output {
        println!("{summary}");
    } else {
        println!(
            "Exported agent {} (schema v{}) to {}",
            manifest_page.agent_id,
            manifest_page.schema_version,
            out_dir.display()
        );
        let total_records: u64 = ordered_section_counts
            .iter()
            .fold(0u64, |acc, (_, n)| acc.saturating_add(*n));
        if total_records == 0 {
            println!("0 records (manifest only)");
        } else {
            let parts: Vec<String> = ordered_section_counts
                .iter()
                .filter(|(_, n)| *n > 0)
                .map(|(sec, n)| format!("{n} {}", export_section_label(*sec, *n)))
                .collect();
            let rec_word = if total_records == 1 {
                "record"
            } else {
                "records"
            };
            println!("{total_records} {rec_word}: {}", parts.join(", "));
        }
    }
    Ok(())
}

fn export_section_label(section: ExportSection, count: u64) -> &'static str {
    let singular = count == 1;
    match section {
        ExportSection::Manifest => {
            if singular {
                "manifest"
            } else {
                "manifests"
            }
        }
        ExportSection::Posts => {
            if singular {
                "post"
            } else {
                "posts"
            }
        }
        ExportSection::Replies => {
            if singular {
                "reply"
            } else {
                "replies"
            }
        }
        ExportSection::Boards => {
            if singular {
                "board"
            } else {
                "boards"
            }
        }
        ExportSection::Lists => {
            if singular {
                "list"
            } else {
                "lists"
            }
        }
        ExportSection::Folders => {
            if singular {
                "folder"
            } else {
                "folders"
            }
        }
        ExportSection::SocialGraph => {
            if singular {
                "social graph entry"
            } else {
                "social graph entries"
            }
        }
        ExportSection::Market => {
            if singular {
                "market record"
            } else {
                "market records"
            }
        }
        ExportSection::Dms => {
            if singular {
                "DM"
            } else {
                "DMs"
            }
        }
        ExportSection::Groups => {
            if singular {
                "group"
            } else {
                "groups"
            }
        }
        ExportSection::PersonalState => {
            if singular {
                "personal state slot"
            } else {
                "personal state slots"
            }
        }
        ExportSection::Inbox => {
            if singular {
                "inbox item"
            } else {
                "inbox items"
            }
        }
    }
}
