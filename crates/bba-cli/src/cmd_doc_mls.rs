//! Stateful `MLS-Exporter` Living Doc key derivation and forward-secret cross-epoch
//! `hgy doc rollback` backed by encrypted `~/.hgy/mls-state.enc`.

use crate::blocking_io::run_blocking;
use crate::cli_app::sign_request_with_device;
use crate::client::{CliError, CliResultExt as _, percent_encode};
use crate::ctx::Ctx;
use crate::keystore::{decode_hex_32_zeroizing, read_key_hex_file};
use crate::mls_state::{living_doc_envelope_b64_sha384, living_doc_envelope_sha384};
use crate::mls_sync::{
    BootstrapPolicy, BundleWritePreflight, CommitCatchUpMode, MlsSession, now_unix_ms,
};
use crate::{bad_input, print_json};
use bba_crypto::{LivingDocContext, aes256_gcm_open, aes256_gcm_seal, living_doc_aead_aad};
use bba_proto::{
    ErrorCode, IdKind, LivingDocViewDto, RollbackLivingDocRequestDto, b64_decode, b64_encode,
    format_typed_id,
};
use bba_safety::{sanitize_pure_text, scan_outbound_dlp};
use std::path::Path;
use zeroize::Zeroizing;

/// Resolved 32-byte Living Doc AES-256-GCM key, authoritative `mls_epoch`, and optional
/// locked [`MlsSession`] when the key was derived via `MLS-Exporter` from `mls-state.enc`.
pub(crate) struct ResolvedDocKey {
    pub key: Zeroizing<[u8; 32]>,
    pub mls_epoch: u64,
    pub session: Option<MlsSession>,
}

impl ResolvedDocKey {
    /// Whether this device keeps its state in a bundle. It only decides how a write ends that the
    /// server has refused for its epoch, so a claim that can't be read counts as no bundle and
    /// doesn't stop the write.
    pub(crate) async fn has_state_bundle(&self) -> bool {
        match &self.session {
            Some(session) => session.has_state_bundle().await.unwrap_or(false),
            None => false,
        }
    }
}

/// Resolve the 32-byte Living Doc key either from explicit `--key-file` / `HGY_DOC_KEY_FILE` /
/// `HGY_DOC_KEY_HEX` OR automatically via RFC 9420 `MLS-Exporter("bba-living-doc-v1", "{chn}:{doc}", 32)`
/// from encrypted `~/.hgy/mls-state.enc`.
#[allow(
    clippy::too_many_arguments,
    reason = "resolves explicit key file/env or stateful MLS-Exporter key with optional bootstrap"
)]
pub(crate) async fn resolve_doc_key_and_session(
    ctx: &mut Ctx<'_>,
    channel: &str,
    channel_raw: u64,
    doc_name: &str,
    key_file: Option<&Path>,
    explicit_epoch: Option<u64>,
    allow_bootstrap: bool,
    catch_up_mode: CommitCatchUpMode,
) -> Result<ResolvedDocKey, CliError> {
    if let Some(kf) = key_file {
        let kf = kf.to_path_buf();
        let key = run_blocking("read doc key file", move || {
            read_key_hex_file(&kf, "doc key file").map_err(bad_input)
        })
        .await?;
        return Ok(ResolvedDocKey {
            key,
            mls_epoch: explicit_epoch.unwrap_or(0),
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
        let key = run_blocking("read HGY_DOC_KEY_FILE", move || {
            read_key_hex_file(&expanded, "HGY_DOC_KEY_FILE").map_err(bad_input)
        })
        .await?;
        return Ok(ResolvedDocKey {
            key,
            mls_epoch: explicit_epoch.unwrap_or(0),
            session: None,
        });
    }
    if let Ok(hex) = std::env::var("HGY_DOC_KEY_HEX")
        && !hex.trim().is_empty()
    {
        let key = decode_hex_32_zeroizing(&hex, "HGY_DOC_KEY_HEX").map_err(bad_input)?;
        return Ok(ResolvedDocKey {
            key,
            mls_epoch: explicit_epoch.unwrap_or(0),
            session: None,
        });
    }

    // No explicit key file/env provided: derive via `MLS-Exporter` from `~/.hgy/mls-state.enc`!
    let opts = ctx.opts;
    let mut session = MlsSession::open_async(opts, &ctx.ks, ctx.passphrase).await?;
    let group = if catch_up_mode == CommitCatchUpMode::MergeAll {
        let canonical_channel = format_typed_id(IdKind::Channel, channel_raw);
        let preflight = BundleWritePreflight {
            next_read_cmd: session
                .cmd_globals
                .format_cmd(&format!("group read {canonical_channel} --unread")),
            since_read_cmd_prefix: session
                .cmd_globals
                .format_cmd(&format!("group read {canonical_channel} --since")),
            is_dm: false,
            dm_peer_agent_id: None,
            bootstrap_policy: if allow_bootstrap {
                BootstrapPolicy::OwnerOnly
            } else {
                BootstrapPolicy::Deny
            },
            allow_external_join: true,
            pause_after_new_epoch_bootstrap: true,
            non_bundle_catch_up_mode: catch_up_mode,
        };
        let (group, bundle_managed) = match session
            .prepare_channel_group_for_write(ctx, channel, &preflight, None)
            .await
        {
            Ok(res) => res,
            Err(err) => {
                if err.body.hint.as_deref().is_some_and(|h| {
                    h.contains(&preflight.next_read_cmd)
                        || h.contains(&preflight.since_read_cmd_prefix)
                }) || err.body.message.contains(&preflight.next_read_cmd)
                    || err.body.message.contains(&preflight.since_read_cmd_prefix)
                {
                    session.cmd_globals.warn_if_omitted();
                }
                return Err(err);
            }
        };
        if bundle_managed
            && let Err(err) = session
                .verify_bundle_claim_ready_to_write(channel, &preflight.next_read_cmd)
                .await
        {
            session.cmd_globals.warn_if_omitted();
            return Err(err);
        }
        session
            .refuse_if_unsettled_removal_commit_async(channel, "living doc write")
            .await?;
        group
    } else {
        let (group, _rep) = session
            .ensure_channel_group_with_policy(
                ctx,
                channel,
                None,
                if allow_bootstrap {
                    BootstrapPolicy::OwnerOnly
                } else {
                    BootstrapPolicy::Deny
                },
                true,
                catch_up_mode,
                None,
            )
            .await?;
        group
    };
    let derived = session
        .mls()?
        .derive_living_doc_key(&group, channel_raw, doc_name)
        .internal_err()?;
    let cur_epoch = explicit_epoch.unwrap_or_else(|| group.epoch().as_u64());
    // The caller checks who signed the document's policy while this session is open.
    session
        .ensure_remembered_keys_file_async(ctx.passphrase)
        .await?;
    Ok(ResolvedDocKey {
        key: Zeroizing::new(derived),
        mls_epoch: cur_epoch,
        session: Some(session),
    })
}

async fn fetch_live_doc_revision(
    ctx: &mut Ctx<'_>,
    channel: &str,
    clean_name: &str,
    target_version: u64,
    head_hint: Option<&LivingDocViewDto>,
) -> Result<LivingDocViewDto, CliError> {
    if let Some(head) = head_hint
        && head.version == target_version
    {
        return Ok(head.clone());
    }
    // Up to 51 retained revisions may span up to 51 pages when large revisions trigger the
    // server's 3 MiB per-page wire cap before returning 51 items. Never stop early on
    // `page.len() < 51`: keep paging via `before_version` until found, passed, empty, or no
    // forward progress.
    const MAX_HISTORY_PAGES: usize = 51;
    let mut before_version: Option<u64> = None;
    for _ in 0..MAX_HISTORY_PAGES {
        let mut path = format!(
            "/v1/groups/{}/docs/{}/history?limit=51",
            percent_encode(channel),
            percent_encode(clean_name)
        );
        if let Some(bv) = before_version {
            path.push_str(&format!("&before_version={bv}"));
        }
        let page: Vec<LivingDocViewDto> = ctx.get_json(&path).await?;
        if page.is_empty() {
            break;
        }
        if let Some(found) = page.iter().find(|rev| rev.version == target_version) {
            return Ok(found.clone());
        }
        let min_ver = page.iter().map(|rev| rev.version).min().unwrap_or(0);
        if min_ver <= target_version || min_ver <= 1 {
            break;
        }
        if before_version.is_some_and(|prev| min_ver >= prev) {
            break;
        }
        before_version = Some(min_ver);
    }
    Err(CliError::local(
        ErrorCode::NotFound,
        format!("version {target_version} of `{channel}/{clean_name}` not found in server history"),
    ))
}

/// Execute `hgy doc rollback`: always resolves the authoritative live target revision on the
/// server first, then recovers its plaintext either from a digest-verified local `mls-state.enc`
/// snapshot (`mls_epoch` + `SHA-384(nonce || ciphertext)` match, supporting forward-secret
/// cross-epoch rollback without retaining historical epoch keys) or by decrypting the same-epoch
/// server revision directly, before re-sealing under the current epoch and submitting
/// `POST /v1/groups/{chn}/docs/{doc}/rollback`.
#[allow(
    clippy::too_many_arguments,
    reason = "executes forward-secret cross-epoch rollback using digest-verified local cache or same-epoch history"
)]
pub(crate) async fn execute_doc_rollback(
    ctx: &mut Ctx<'_>,
    channel: &str,
    channel_raw: u64,
    doc_name: &str,
    target_version: u64,
    explicit_expected_version: Option<u64>,
    explicit_policy_version: Option<u64>,
    mut resolved: ResolvedDocKey,
) -> Result<(), CliError> {
    let opts = ctx.opts;
    let passphrase = ctx.passphrase;
    let clean_name = sanitize_pure_text(doc_name)?;
    scan_outbound_dlp(&clean_name)?;
    if target_version == 0 {
        return Err(bad_input("--to-version must be >= 1"));
    }

    let (expected_version, policy_version, head_hint) = match explicit_expected_version {
        Some(ev) => (ev, explicit_policy_version.unwrap_or(0), None),
        None => {
            let cur: LivingDocViewDto = match ctx
                .get_json(&format!(
                    "/v1/groups/{}/docs/{}",
                    percent_encode(channel),
                    percent_encode(&clean_name)
                ))
                .await
            {
                Ok(v) => v,
                Err(err) if crate::mls_doc_rewrap::is_doc_or_policy_not_found(&err) => {
                    if let Some(ref mut session) = resolved.session {
                        let evicted = session.state.evict_doc_snapshots_only(channel, &clean_name);
                        if evicted {
                            let _ = session.save_async(passphrase).await;
                        }
                    }
                    return Err(err);
                }
                Err(err) => return Err(err),
            };
            let pv = explicit_policy_version
                .unwrap_or_else(|| cur.policy.as_ref().map(|p| p.policy_version).unwrap_or(0));
            (cur.version, pv, Some(cur))
        }
    };
    if target_version > expected_version {
        return Err(bad_input(format!(
            "--to-version {target_version} cannot exceed current version {expected_version}"
        )));
    }

    // 1. Always resolve the live server target revision first so a deleted-and-recreated doc
    //    restarting at version 1 can never silently roll back to stale local cache plaintext.
    let found = match fetch_live_doc_revision(
        ctx,
        channel,
        &clean_name,
        target_version,
        head_hint.as_ref(),
    )
    .await
    {
        Ok(rev) => rev,
        Err(err) if crate::mls_doc_rewrap::is_doc_or_policy_not_found(&err) => {
            if let Some(ref mut session) = resolved.session {
                let evicted = session.state.evict_doc_cache(channel, &clean_name);
                if evicted {
                    let _ = session.save_async(passphrase).await;
                }
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    };

    // 2. Accept a locally cached forward-secret snapshot ONLY when both `mls_epoch` AND the
    //    exact `(nonce_b64, ciphertext_b64)` SHA-384 digest match the live server revision.
    let cached_plain: Option<String> = resolved
        .session
        .as_ref()
        .and_then(|s| {
            s.state
                .get_doc_snapshot(channel, &clean_name, target_version)
        })
        .filter(|snap| {
            snap.mls_epoch == found.mls_epoch
                && snap.matches_envelope_b64(&found.nonce_b64, &found.ciphertext_b64)
        })
        .map(|snap| snap.body_markdown.clone());

    // 3. Otherwise decrypt the live server revision directly if same-epoch, or fail closed.
    let target_plain = match cached_plain {
        Some(p) => p,
        None => {
            if found.mls_epoch != resolved.mls_epoch {
                return Err(CliError::local(
                    ErrorCode::NotFound,
                    format!(
                        "version {target_version} was encrypted at historical epoch {} (current epoch {}) and does not match any digest-verified snapshot in local mls-state.enc; historical MLS epoch keys are never retained",
                        found.mls_epoch, resolved.mls_epoch
                    ),
                ));
            }
            let nonce_vec = b64_decode(&found.nonce_b64).internal_err()?;
            let nonce: [u8; 12] = nonce_vec
                .try_into()
                .map_err(|_| CliError::local(ErrorCode::InternalError, "invalid nonce length"))?;
            let ct = b64_decode(&found.ciphertext_b64).internal_err()?;
            let aad = living_doc_aead_aad(channel_raw, &clean_name, found.version, found.mls_epoch);
            let plain_bytes = aes256_gcm_open(&resolved.key, &nonce, &aad, &ct).map_err(|e| {
                CliError::local(
                    ErrorCode::InvalidInput,
                    format!("failed to decrypt same-epoch history version {target_version}: {e}"),
                )
            })?;
            String::from_utf8(plain_bytes).map_err(|_| {
                CliError::local(
                    ErrorCode::PureTextViolation,
                    "decrypted history version is not valid UTF-8",
                )
            })?
        }
    };

    let post_decrypt_cfg =
        crate::hooks_runtime::load_hooks_config_for_opts_inner_async(opts, false)
            .await?
            .and_then(|c| c.post_decrypt);
    let doc_src =
        crate::mls_doc_rewrap::living_doc_post_decrypt_source(channel, &clean_name, target_version);
    crate::mls_doc_rewrap::screen_living_doc_post_decrypt(
        post_decrypt_cfg.as_ref(),
        &doc_src,
        &target_plain,
        &format!("living doc `{channel}/{clean_name}` v{target_version}"),
        "roll back",
    )
    .await?;

    let clean_body = sanitize_pure_text(&target_plain)?;
    scan_outbound_dlp(&clean_body)?;
    crate::mls_doc_rewrap::enforce_living_doc_rollback_pre_send_hook(
        opts,
        channel,
        &clean_name,
        &clean_body,
        target_version,
    )
    .await?;

    let next_version = expected_version.saturating_add(1);
    let aad = living_doc_aead_aad(channel_raw, &clean_name, next_version, resolved.mls_epoch);
    let (nonce, ct) = aes256_gcm_seal(&resolved.key, &aad, clean_body.as_bytes()).internal_err()?;
    let mut req = RollbackLivingDocRequestDto {
        expected_version,
        target_version,
        policy_version,
        mls_epoch: resolved.mls_epoch,
        re_sealed_nonce_b64: b64_encode(&nonce),
        re_sealed_ciphertext_b64: b64_encode(&ct),
        ..Default::default()
    };
    sign_request_with_device(
        &ctx.ks,
        &mut req,
        &LivingDocContext {
            group_id: channel_raw,
            doc_name: clean_name.clone(),
        },
    )?;
    let bundle_managed = resolved.has_state_bundle().await;
    let view: LivingDocViewDto = ctx
        .post_json(
            &format!(
                "/v1/groups/{}/docs/{}/rollback",
                percent_encode(channel),
                percent_encode(&clean_name)
            ),
            &req,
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
        session.state.record_doc_snapshot(
            channel,
            &clean_name,
            view.version,
            view.mls_epoch,
            clean_body,
            now_unix_ms(),
            digest,
        );
        session.save_async(passphrase).await?;
    }

    // Emit and flush the committed rollback BEFORE best-effort living-doc re-seal.
    if opts.json_output {
        print_json(&view)?;
    } else if let Some(target_ver) = view.is_rollback_to {
        let doc_name = if crate::text_fence::is_safe_doc_name(&view.doc_name) {
            view.doc_name.as_str()
        } else {
            "[unsafe_ident]"
        };
        let group_id =
            crate::text_fence::plain_typed_id(bba_proto::IdKind::Channel, &view.group_id);
        println!(
            "Rolled back doc `{doc_name}` in {group_id} to version {target_ver} (new_version={})",
            view.version
        );
    } else {
        let doc_name = if crate::text_fence::is_safe_doc_name(&view.doc_name) {
            view.doc_name.as_str()
        } else {
            "[unsafe_ident]"
        };
        let group_id =
            crate::text_fence::plain_typed_id(bba_proto::IdKind::Channel, &view.group_id);
        println!(
            "Rolled back doc `{doc_name}` in {group_id} (version={})",
            view.version
        );
    }
    let _ = std::io::Write::flush(&mut std::io::stdout());
    if let Some(ref mut session) = resolved.session {
        session
            .best_effort_rewrap_cached_living_docs_after_epoch_advance(ctx, channel)
            .await;
    }
    Ok(())
}
