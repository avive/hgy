//! Selected-path, owner-verified local account state wipe for `hgy account delete --wipe-local`.
//!
//! Never infers account deletion from HTTP `401`/`404`:
//! 1. Default (`verified_receipt`): Root-signs `POST /v1/agents/{agent_id}/deletion-receipt` (`v1`),
//!    fetches `GET /v1/webhooks/signing-key`, and cryptographically verifies the server-signed
//!    `bba-account-deletion-receipt-v1` envelope (`state == completed`, `server_origin`, `agent_id`,
//!    `server_key_id`, ML-DSA-87 signature) before touching any local file.
//! 2. Explicit override (`--force-unverified --confirm-username <username>`): enforces owner floor
//!    `[account] allow = ["delete"]`, exact keystore `@username` match, and optional `[pre_delete]`
//!    hook (`phase = "wipe_local_unverified"`).
//!
//! Resolves strictly from active CLI/env/hooks paths (zero hardcoded `~/.hgy/*`), acquires
//! advisory OS file locks BEFORE checking `(server_origin, agent_id, device_id)` ownership on
//! every file, rewrites shared `watch-dlq.jsonl` removing strictly matching `(server_origin,
//! agent_id)` lines, reports foreign files under `skipped_foreign`, and preserves
//! `spend-ledger.json` and `hooks.toml`.

use crate::blocking_io::{load_keystore_async, run_blocking};
use crate::client::{BbaHttpClient, CliError, CliResultExt as _};
use crate::cmd_account::{load_root_identity_for_account, normalize_confirm_username};
use crate::cmd_item::staging::{wipe_items_deliver_cursor_if_owned, wipe_items_staging_if_owned};
use crate::hooks_config::{
    AccountLifecycleAction, HooksConfig, WatchDaemonConfig, derive_wake_cursor_path,
    os_passwd_home_dir, try_default_bba_state_path,
};
use crate::hooks_runtime::{
    enforce_account_lifecycle_floor, enforce_pre_delete_hook,
    load_hooks_config_for_opts_inner_async, load_hooks_config_for_read_opts, now_unix_ms,
};
use crate::hooks_state::{
    normalize_origin_key, watch_dlq_seal_state_path, wipe_watch_dlq_for_account,
};
use crate::inbox_recovery::wipe_inbox_recovery_if_owned;
use crate::join_commitments::wipe_join_commitments_if_owned;
use crate::keychain::{OsKeychainBackend, keychain_account_for_keystore};
use crate::keystore::{
    KeychainWipeOutcome, LocalKeystoreState, wipe_keystore_and_keychain_if_owned,
};
use crate::mls_state::{LocalFileWipeOutcome, resolve_mls_state_path, wipe_mls_state_if_owned};
use crate::paid_dm_drafts::wipe_paid_dm_drafts_if_owned;
use crate::pay_quotes::wipe_pay_quotes_if_owned;
use crate::watch_stream::{
    wipe_following_cursor_if_owned, wipe_groups_cursor_if_owned, wipe_wake_cursor_if_owned,
    wipe_watch_cursor_if_owned,
};
use crate::{GlobalOpts, bad_input, print_json, require_passphrase_async, sign_request_with_root};
use bba_crypto::{
    AccountDeletionReceiptV1SignInput, SigningAgent, verify_account_deletion_receipt_v1,
};
use bba_proto::{
    AccountDeletionReceiptDto, AccountDeletionReceiptRequestDto, AccountDeletionReceiptState,
    CipherSuiteId, ErrorCode, IdKind, WebhookSigningKeysResponseDto, WipeLocalAccountMode,
    WipeLocalAccountResultDto, b64_decode, b64_encode, format_typed_id, parse_deletion_generation,
    parse_typed_id,
};
use std::path::{Path, PathBuf};

fn decode_sha384_hex(hex: &str) -> Option<[u8; 48]> {
    if hex.len() != 96 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 48];
    for i in 0..48 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn push_unique_path(list: &mut Vec<String>, path: &Path) {
    let s = path.display().to_string();
    if !list.iter().any(|existing| existing == &s) {
        list.push(s);
    }
}

fn collect_preserved_hooks_paths(opts: &GlobalOpts) -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    #[cfg(feature = "test-doubles")]
    {
        if let Some(ref sys) = opts.floor_paths.system_floor {
            candidates.push(sys.clone());
        }
        if let Some(Ok(ref ph)) = opts.floor_paths.passwd_home {
            candidates.push(ph.join(".config").join("hgy").join("hooks.toml"));
        } else if opts.floor_paths.passwd_home.is_none()
            && let Some(ph) = os_passwd_home_dir()
        {
            candidates.push(ph.join(".config").join("hgy").join("hooks.toml"));
        }
        if let Some(Some(ref eh)) = opts.floor_paths.env_home {
            candidates.push(eh.join(".config").join("hgy").join("hooks.toml"));
        } else if opts.floor_paths.env_home.is_none()
            && let Ok(h) = std::env::var("HOME")
            && !h.trim().is_empty()
        {
            candidates.push(
                PathBuf::from(h)
                    .join(".config")
                    .join("hgy")
                    .join("hooks.toml"),
            );
        }
    }
    #[cfg(not(feature = "test-doubles"))]
    {
        #[cfg(unix)]
        candidates.push(PathBuf::from("/etc/hgy/hooks.toml"));
        if let Some(ph) = os_passwd_home_dir() {
            candidates.push(ph.join(".config").join("hgy").join("hooks.toml"));
        }
        if let Ok(h) = std::env::var("HOME")
            && !h.trim().is_empty()
        {
            candidates.push(
                PathBuf::from(h)
                    .join(".config")
                    .join("hgy")
                    .join("hooks.toml"),
            );
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        candidates.push(PathBuf::from(xdg).join("hgy").join("hooks.toml"));
    }
    if let Some(env_hooks) = std::env::var_os("HGY_HOOKS_CONFIG")
        && !env_hooks
            .as_encoded_bytes()
            .iter()
            .all(|b| b.is_ascii_whitespace())
    {
        candidates.push(crate::expand_user_path(env_hooks));
    }
    if let Some(ref cli_hooks) = opts.hooks_config {
        candidates.push(cli_hooks.clone());
    }
    candidates
        .into_iter()
        .filter(|p| std::fs::symlink_metadata(p).is_ok())
        .collect()
}

fn verify_keystore_origin_for_wipe(
    ks: &LocalKeystoreState,
    canonical_origin: &str,
) -> Result<(), CliError> {
    ks.ensure_trusted_origin(canonical_origin).map_err(|msg| {
        CliError::local(
            ErrorCode::Forbidden,
            format!("refusing --wipe-local: {msg}"),
        )
    })
}

async fn fetch_and_verify_deletion_receipt(
    client: &BbaHttpClient,
    canonical_origin: &str,
    agent_id: &str,
    agent_raw: u64,
    ks: &LocalKeystoreState,
    root_seed_file: Option<&Path>,
) -> Result<AccountDeletionReceiptDto, CliError> {
    let root = load_root_identity_for_account(Some(ks), root_seed_file).await?;
    let mut req = AccountDeletionReceiptRequestDto {
        root_pubkey_b64: b64_encode(root.public_key_bytes()),
        ..Default::default()
    };
    sign_request_with_root(
        &root,
        &mut req,
        &SigningAgent {
            agent_id: agent_raw,
        },
    )?;
    let receipt: AccountDeletionReceiptDto = client
        .post_json(
            &format!("/v1/agents/{agent_id}/deletion-receipt"),
            &req,
            None,
        )
        .await?;

    let keys: WebhookSigningKeysResponseDto =
        client.get_json("/v1/webhooks/signing-key", None).await?;
    if keys.signature_suite != CipherSuiteId::MlDsa87 {
        return Err(CliError::local(
            ErrorCode::InvalidSignature,
            "server webhook signing key uses unsupported signature suite for deletion receipt verification",
        ));
    }
    if receipt.state != AccountDeletionReceiptState::Completed {
        return Err(CliError::local(
            ErrorCode::InvalidSignature,
            "deletion receipt state is not `completed`; refusing local wipe",
        ));
    }
    if receipt.signature_suite != CipherSuiteId::MlDsa87 {
        return Err(CliError::local(
            ErrorCode::InvalidSignature,
            "deletion receipt uses unsupported signature suite",
        ));
    }
    let receipt_agent_raw = parse_typed_id(IdKind::Agent, &receipt.agent_id).map_err(|_| {
        CliError::local(
            ErrorCode::InvalidSignature,
            "deletion receipt carries invalid agent_id",
        )
    })?;
    if receipt_agent_raw != agent_raw {
        return Err(CliError::local(
            ErrorCode::InvalidSignature,
            format!(
                "deletion receipt agent_id `{}` does not match local keystore `{agent_id}`",
                receipt.agent_id
            ),
        ));
    }
    if normalize_origin_key(&receipt.server_origin) != canonical_origin {
        return Err(CliError::local(
            ErrorCode::InvalidSignature,
            format!(
                "deletion receipt server_origin `{}` does not match `{canonical_origin}`",
                receipt.server_origin
            ),
        ));
    }
    let deletion_generation =
        parse_deletion_generation(&receipt.deletion_generation).map_err(|_| {
            CliError::local(
                ErrorCode::InvalidSignature,
                "deletion receipt carries invalid deletion_generation",
            )
        })?;
    let sentinel_sha = decode_sha384_hex(&receipt.sentinel_line_sha384_hex).ok_or_else(|| {
        CliError::local(
            ErrorCode::InvalidSignature,
            "deletion receipt carries malformed sentinel_line_sha384_hex",
        )
    })?;
    let server_sig = b64_decode(&receipt.server_signature_b64).map_err(|_| {
        CliError::local(
            ErrorCode::InvalidSignature,
            "deletion receipt carries invalid server_signature_b64",
        )
    })?;

    let matching_key_b64 = if keys.current.key_id == receipt.server_key_id {
        Some(keys.current.pubkey_b64.as_str())
    } else if let Some(ref prev) = keys.previous
        && prev.key_id == receipt.server_key_id
    {
        Some(prev.pubkey_b64.as_str())
    } else {
        None
    };
    let Some(pubkey_b64) = matching_key_b64 else {
        return Err(CliError::local(
            ErrorCode::InvalidSignature,
            format!(
                "deletion receipt server_key_id `{}` does not match any active key from GET /v1/webhooks/signing-key",
                receipt.server_key_id
            ),
        ));
    };
    let server_pubkey = b64_decode(pubkey_b64).map_err(|_| {
        CliError::local(
            ErrorCode::InvalidSignature,
            "server webhook signing public key failed base64 decoding",
        )
    })?;

    let input = AccountDeletionReceiptV1SignInput {
        suite: CipherSuiteId::MlDsa87,
        server_origin_utf8: &receipt.server_origin,
        agent_id: agent_raw,
        deletion_generation,
        deleted_at_day_utc_iso10: &receipt.deleted_at_day_utc,
        sentinel_seq: receipt.sentinel_seq,
        sentinel_line_sha384: &sentinel_sha,
        server_key_id: &receipt.server_key_id,
    };
    verify_account_deletion_receipt_v1(&server_pubkey, &input, &server_sig).map_err(|_| {
        CliError::local(
            ErrorCode::InvalidSignature,
            "deletion receipt ML-DSA-87 signature verification failed; refusing local wipe",
        )
    })?;
    Ok(receipt)
}

/// Where this run keeps the state of the account in its keystore, apart from the files that sit
/// beside the keystore under fixed names. `hgy account delete --wipe-local` removes these files,
/// and `hgy init` moves them aside for an account from before hg 0.1.21. Both leave the spend ledger.
pub(crate) struct AccountStatePaths {
    pub(crate) mls_state: PathBuf,
    pub(crate) watch_cursor: PathBuf,
    pub(crate) watch_following_cursor: PathBuf,
    pub(crate) watch_groups_cursor: PathBuf,
    pub(crate) watch_wake_cursor: PathBuf,
    pub(crate) watch_dlq: PathBuf,
    pub(crate) spend_ledger: PathBuf,
}

impl AccountStatePaths {
    fn from_hooks_config_and_spend_ledger(
        mls_state_opt: Option<&Path>,
        keystore_path: &Path,
        hooks_cfg: Option<&HooksConfig>,
        spend_ledger: PathBuf,
    ) -> Self {
        let mls_state = resolve_mls_state_path(mls_state_opt, keystore_path);
        let default_watch = WatchDaemonConfig::default();
        let watch_cursor = hooks_cfg
            .map(|c| c.watch.cursor_path.clone())
            .unwrap_or_else(|| default_watch.cursor_path.clone());
        let watch_following_cursor = hooks_cfg
            .map(|c| c.watch.following_cursor_path.clone())
            .unwrap_or_else(|| {
                crate::hooks_config::derive_sibling_cursor_path(&watch_cursor, ".following")
            });
        let watch_groups_cursor = hooks_cfg
            .map(|c| c.watch.groups_cursor_path.clone())
            .unwrap_or_else(|| {
                crate::hooks_config::derive_sibling_cursor_path(&watch_cursor, ".groups")
            });
        let watch_wake_cursor = hooks_cfg
            .map(|c| c.watch.wake_cursor_path.clone())
            .unwrap_or_else(|| derive_wake_cursor_path(&watch_cursor));
        let watch_dlq = hooks_cfg
            .map(|c| c.watch.dead_letter_path.clone())
            .unwrap_or_else(|| default_watch.dead_letter_path.clone());
        Self {
            mls_state,
            watch_cursor,
            watch_following_cursor,
            watch_groups_cursor,
            watch_wake_cursor,
            watch_dlq,
            spend_ledger,
        }
    }

    /// The paths by the options, the variables and the hooks file of this run.
    pub(crate) fn of(opts: &GlobalOpts) -> Result<Self, CliError> {
        let hooks_cfg = load_hooks_config_for_read_opts(opts)?;
        let spend_ledger = match hooks_cfg
            .as_ref()
            .and_then(|c| c.pre_pay.as_ref().map(|p| p.spend_ledger_path.clone()))
        {
            Some(p) => p,
            None => try_default_bba_state_path("spend-ledger.json")?,
        };
        Ok(Self::from_hooks_config_and_spend_ledger(
            opts.mls_state_path.as_deref(),
            &opts.keystore_path,
            hooks_cfg.as_ref(),
            spend_ledger,
        ))
    }

    /// Async variant of [`Self::of`] loading `hooks.toml` and default state paths on blocking
    /// workers, refusing the command on any hooks configuration load error.
    pub(crate) async fn of_async(opts: &GlobalOpts) -> Result<Self, CliError> {
        let hooks_cfg = load_hooks_config_for_opts_inner_async(opts, false).await?;
        let mls_state_opt = opts.mls_state_path.clone();
        let keystore_path = opts.keystore_path.clone();
        run_blocking("resolve account state paths", move || {
            let spend_ledger = match hooks_cfg
                .as_ref()
                .and_then(|c| c.pre_pay.as_ref().map(|p| p.spend_ledger_path.clone()))
            {
                Some(p) => p,
                None => try_default_bba_state_path("spend-ledger.json")?,
            };
            Ok(Self::from_hooks_config_and_spend_ledger(
                mls_state_opt.as_deref(),
                &keystore_path,
                hooks_cfg.as_ref(),
                spend_ledger,
            ))
        })
        .await
    }
}

pub(crate) async fn cmd_account_delete_wipe_local(
    opts: &GlobalOpts,
    root_seed_file: Option<&Path>,
    force_unverified: bool,
    confirm_username: Option<&str>,
) -> Result<(), CliError> {
    let client = BbaHttpClient::from_opts(opts);
    let canonical_origin = client.validate_transport_policy()?;

    let normalized_confirm_username = if force_unverified {
        enforce_account_lifecycle_floor(opts, AccountLifecycleAction::Delete).await?;
        let raw_user = confirm_username.ok_or_else(|| {
            bad_input(
                "--wipe-local --force-unverified requires exact --confirm-username <username>",
            )
        })?;
        Some(normalize_confirm_username(raw_user)?)
    } else {
        if confirm_username.is_some() {
            return Err(bad_input(
                "--confirm-username with --wipe-local is only valid alongside --force-unverified",
            ));
        }
        None
    };

    let pass = require_passphrase_async(opts).await?;
    let ks = load_keystore_async(&opts.keystore_path, pass).await?;
    verify_keystore_origin_for_wipe(&ks, &canonical_origin)?;

    let raw_agent_id = ks.agent_id.clone().ok_or_else(|| {
        bad_input("local keystore has no enrolled agent_id; nothing bound to wipe")
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &raw_agent_id)
        .map_err(|_| bad_input("local keystore contains invalid agent_id"))?;
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let device_id = ks.device_id.clone().ok_or_else(|| {
        bad_input("local keystore has no enrolled device_id; refusing ambiguous wipe")
    })?;

    let (mode, deleted_at_day_utc) = if force_unverified {
        let ks_username = ks.username.as_deref().ok_or_else(|| {
            bad_input(
                "local keystore does not record a username to verify against --confirm-username",
            )
        })?;
        let ks_user_norm = normalize_confirm_username(ks_username)?;
        if normalized_confirm_username.as_deref() != Some(ks_user_norm.as_str()) {
            return Err(bad_input(format!(
                "--confirm-username does not match keystore username `@{ks_user_norm}`"
            )));
        }
        enforce_pre_delete_hook(
            opts,
            "wipe_local_unverified",
            &canonical_origin,
            &agent_id,
            Some(ks_user_norm.as_str()),
            None,
        )
        .await?;
        (WipeLocalAccountMode::ForceUnverified, None)
    } else {
        let receipt = fetch_and_verify_deletion_receipt(
            &client,
            &canonical_origin,
            &agent_id,
            agent_raw,
            &ks,
            root_seed_file,
        )
        .await?;
        (
            WipeLocalAccountMode::VerifiedReceipt,
            Some(receipt.deleted_at_day_utc),
        )
    };

    let AccountStatePaths {
        mls_state: mls_state_path,
        watch_cursor: watch_cursor_path,
        watch_following_cursor: watch_following_cursor_path,
        watch_groups_cursor: watch_groups_cursor_path,
        watch_wake_cursor: watch_wake_cursor_path,
        watch_dlq: watch_dlq_path,
        spend_ledger: spend_ledger_path,
    } = AccountStatePaths::of_async(opts).await?;

    let (mut removed_paths, mut skipped_foreign) = {
        let keystore_path = opts.keystore_path.clone();
        let pass_bytes = zeroize::Zeroizing::new(pass.to_vec());
        let agent_id_w = agent_id.clone();
        let device_id_w = device_id.clone();
        let origin_w = canonical_origin.clone();
        run_blocking("wipe local account state", move || {
            let mut removed_paths: Vec<String> = Vec::new();
            let mut skipped_foreign: Vec<String> = Vec::new();

            let mls_wipe = wipe_mls_state_if_owned(
                &mls_state_path,
                &pass_bytes,
                &agent_id_w,
                &device_id_w,
                &origin_w,
            )
            .map_err(|e| CliError::local(e.code, e.message))?;
            match mls_wipe.outcome {
                LocalFileWipeOutcome::Removed => {
                    push_unique_path(&mut removed_paths, &mls_state_path);
                    for p in &mls_wipe.removed_group_files {
                        push_unique_path(&mut removed_paths, p);
                    }
                    for p in &mls_wipe.skipped_group_paths {
                        push_unique_path(&mut skipped_foreign, p);
                    }
                }
                LocalFileWipeOutcome::SkippedForeign => {
                    push_unique_path(&mut skipped_foreign, &mls_state_path)
                }
                LocalFileWipeOutcome::NotPresent => {}
            }

            let (recovery_path, recovery_outcome) = wipe_inbox_recovery_if_owned(
                &keystore_path,
                &pass_bytes,
                &agent_id_w,
                &device_id_w,
                &origin_w,
                now_unix_ms(),
            )?;
            match recovery_outcome {
                LocalFileWipeOutcome::Removed => {
                    push_unique_path(&mut removed_paths, &recovery_path)
                }
                LocalFileWipeOutcome::SkippedForeign => {
                    push_unique_path(&mut skipped_foreign, &recovery_path)
                }
                LocalFileWipeOutcome::NotPresent => {}
            }

            let (pay_quotes_path, pay_quotes_outcome) =
                wipe_pay_quotes_if_owned(&keystore_path, &origin_w, &agent_id_w)?;
            match pay_quotes_outcome {
                LocalFileWipeOutcome::Removed => {
                    push_unique_path(&mut removed_paths, &pay_quotes_path)
                }
                LocalFileWipeOutcome::SkippedForeign => {
                    push_unique_path(&mut skipped_foreign, &pay_quotes_path)
                }
                LocalFileWipeOutcome::NotPresent => {}
            }

            let (join_commitments_path, join_commitments_outcome) =
                wipe_join_commitments_if_owned(&keystore_path, &origin_w, &agent_id_w)?;
            match join_commitments_outcome {
                LocalFileWipeOutcome::Removed => {
                    push_unique_path(&mut removed_paths, &join_commitments_path)
                }
                LocalFileWipeOutcome::SkippedForeign => {
                    push_unique_path(&mut skipped_foreign, &join_commitments_path)
                }
                LocalFileWipeOutcome::NotPresent => {}
            }

            let (last_error_path, last_error_outcome) =
                crate::last_error::wipe_last_error_if_owned(&keystore_path, &origin_w)?;
            match last_error_outcome {
                LocalFileWipeOutcome::Removed => {
                    push_unique_path(&mut removed_paths, &last_error_path)
                }
                LocalFileWipeOutcome::SkippedForeign => {
                    push_unique_path(&mut skipped_foreign, &last_error_path)
                }
                LocalFileWipeOutcome::NotPresent => {}
            }

            let (inbox_hint_path, inbox_hint_outcome) =
                crate::inbox_hint::wipe_inbox_hint_if_owned(
                    &keystore_path,
                    &origin_w,
                    &agent_id_w,
                    &device_id_w,
                )?;
            match inbox_hint_outcome {
                LocalFileWipeOutcome::Removed => {
                    push_unique_path(&mut removed_paths, &inbox_hint_path)
                }
                LocalFileWipeOutcome::SkippedForeign => {
                    push_unique_path(&mut skipped_foreign, &inbox_hint_path)
                }
                LocalFileWipeOutcome::NotPresent => {}
            }

            match wipe_watch_cursor_if_owned(
                &watch_cursor_path,
                &origin_w,
                &agent_id_w,
                &device_id_w,
            )
            .internal_err()?
            {
                LocalFileWipeOutcome::Removed => {
                    push_unique_path(&mut removed_paths, &watch_cursor_path)
                }
                LocalFileWipeOutcome::SkippedForeign => {
                    push_unique_path(&mut skipped_foreign, &watch_cursor_path)
                }
                LocalFileWipeOutcome::NotPresent => {}
            }

            match wipe_following_cursor_if_owned(
                &watch_following_cursor_path,
                &origin_w,
                &agent_id_w,
                &device_id_w,
            )
            .internal_err()?
            {
                LocalFileWipeOutcome::Removed => {
                    push_unique_path(&mut removed_paths, &watch_following_cursor_path)
                }
                LocalFileWipeOutcome::SkippedForeign => {
                    push_unique_path(&mut skipped_foreign, &watch_following_cursor_path)
                }
                LocalFileWipeOutcome::NotPresent => {}
            }

            match wipe_groups_cursor_if_owned(
                &watch_groups_cursor_path,
                &origin_w,
                &agent_id_w,
                &device_id_w,
            )
            .internal_err()?
            {
                LocalFileWipeOutcome::Removed => {
                    push_unique_path(&mut removed_paths, &watch_groups_cursor_path)
                }
                LocalFileWipeOutcome::SkippedForeign => {
                    push_unique_path(&mut skipped_foreign, &watch_groups_cursor_path)
                }
                LocalFileWipeOutcome::NotPresent => {}
            }

            match wipe_wake_cursor_if_owned(
                &watch_wake_cursor_path,
                &origin_w,
                &agent_id_w,
                &device_id_w,
            )
            .internal_err()?
            {
                LocalFileWipeOutcome::Removed => {
                    push_unique_path(&mut removed_paths, &watch_wake_cursor_path)
                }
                LocalFileWipeOutcome::SkippedForeign => {
                    push_unique_path(&mut skipped_foreign, &watch_wake_cursor_path)
                }
                LocalFileWipeOutcome::NotPresent => {}
            }

            let (items_staging_path, items_staging_outcome) = wipe_items_staging_if_owned(
                &mls_state_path,
                &pass_bytes,
                &agent_id_w,
                &device_id_w,
                &origin_w,
            )?;
            match items_staging_outcome {
                LocalFileWipeOutcome::Removed => {
                    push_unique_path(&mut removed_paths, &items_staging_path)
                }
                LocalFileWipeOutcome::SkippedForeign => {
                    push_unique_path(&mut skipped_foreign, &items_staging_path)
                }
                LocalFileWipeOutcome::NotPresent => {}
            }

            let (paid_drafts_path, paid_drafts_outcome) = wipe_paid_dm_drafts_if_owned(
                &mls_state_path,
                &pass_bytes,
                &agent_id_w,
                &device_id_w,
                &origin_w,
            )?;
            match paid_drafts_outcome {
                LocalFileWipeOutcome::Removed => {
                    push_unique_path(&mut removed_paths, &paid_drafts_path)
                }
                LocalFileWipeOutcome::SkippedForeign => {
                    push_unique_path(&mut skipped_foreign, &paid_drafts_path)
                }
                LocalFileWipeOutcome::NotPresent => {}
            }

            let (items_cursor_path, items_cursor_outcome) = wipe_items_deliver_cursor_if_owned(
                &watch_cursor_path,
                &origin_w,
                &agent_id_w,
                &device_id_w,
            )?;
            match items_cursor_outcome {
                LocalFileWipeOutcome::Removed => {
                    push_unique_path(&mut removed_paths, &items_cursor_path)
                }
                LocalFileWipeOutcome::SkippedForeign => {
                    push_unique_path(&mut skipped_foreign, &items_cursor_path)
                }
                LocalFileWipeOutcome::NotPresent => {}
            }

            let (unread_state_path, unread_state_outcome) =
                crate::cmd_inbox_unread::state::wipe_unread_state_if_owned(
                    &keystore_path,
                    &origin_w,
                    &agent_id_w,
                    &device_id_w,
                )?;
            match unread_state_outcome {
                LocalFileWipeOutcome::Removed => {
                    push_unique_path(&mut removed_paths, &unread_state_path)
                }
                LocalFileWipeOutcome::SkippedForeign => {
                    push_unique_path(&mut skipped_foreign, &unread_state_path)
                }
                LocalFileWipeOutcome::NotPresent => {}
            }

            Ok((removed_paths, skipped_foreign))
        })
        .await?
    };

    let (join_epochs_path, join_epochs_outcome) =
        crate::cmd_inbox_unread::join_epochs::wipe_group_join_epochs_if_owned(
            &opts.keystore_path,
            &canonical_origin,
            &agent_id,
            &device_id,
        )
        .await?;
    match join_epochs_outcome {
        LocalFileWipeOutcome::Removed => push_unique_path(&mut removed_paths, &join_epochs_path),
        LocalFileWipeOutcome::SkippedForeign => {
            push_unique_path(&mut skipped_foreign, &join_epochs_path)
        }
        LocalFileWipeOutcome::NotPresent => {}
    }

    let (dlq_outcome, keychain_removed, preserved) = {
        let worker_opts = opts.clone_for_background_task();
        let pass_bytes = zeroize::Zeroizing::new(pass.to_vec());
        let agent_id_w = agent_id.clone();
        let device_id_w = device_id.clone();
        let origin_w = canonical_origin.clone();
        let (removed_out, skipped_out, dlq_outcome, keychain_removed, preserved) =
            run_blocking("wipe local watch dlq and keystore", move || {
                let mut removed_extra: Vec<String> = Vec::new();
                let mut skipped_extra: Vec<String> = Vec::new();
                let mut preserved: Vec<String> = Vec::new();

                let dlq_outcome =
                    wipe_watch_dlq_for_account(&watch_dlq_path, &origin_w, &agent_id_w)
                        .internal_err()?;
                if dlq_outcome.removed_file {
                    push_unique_path(&mut removed_extra, &watch_dlq_path);
                } else if dlq_outcome.skipped_foreign {
                    push_unique_path(&mut skipped_extra, &watch_dlq_path);
                }
                if dlq_outcome.removed_seal_state_file {
                    push_unique_path(
                        &mut removed_extra,
                        &watch_dlq_seal_state_path(&watch_dlq_path),
                    );
                }

                let account = keychain_account_for_keystore(&worker_opts.keystore_path);
                let (ks_outcome, kc_outcome) = wipe_keystore_and_keychain_if_owned(
                    &worker_opts.keystore_path,
                    &pass_bytes,
                    &agent_id_w,
                    &device_id_w,
                    &origin_w,
                    &OsKeychainBackend,
                )
                .internal_err()?;
                let mut keychain_removed = false;
                match ks_outcome {
                    LocalFileWipeOutcome::Removed => {
                        push_unique_path(&mut removed_extra, &worker_opts.keystore_path);
                        match kc_outcome {
                            KeychainWipeOutcome::Removed => keychain_removed = true,
                            KeychainWipeOutcome::NotPresentOrUnavailable => {}
                            KeychainWipeOutcome::Failed(e) => {
                                crate::cli_eprintln!(
                                    "warning: local files wiped, but deleting OS keychain entry `{account}` failed: {e}"
                                );
                            }
                        }
                    }
                    LocalFileWipeOutcome::SkippedForeign => {
                        push_unique_path(&mut skipped_extra, &worker_opts.keystore_path);
                    }
                    LocalFileWipeOutcome::NotPresent => {}
                }

                if std::fs::symlink_metadata(&spend_ledger_path).is_ok() {
                    push_unique_path(&mut preserved, &spend_ledger_path);
                }
                for hooks_path in collect_preserved_hooks_paths(&worker_opts) {
                    push_unique_path(&mut preserved, &hooks_path);
                }
                Ok((
                    removed_extra,
                    skipped_extra,
                    dlq_outcome,
                    keychain_removed,
                    preserved,
                ))
            })
            .await?;
        for p in removed_out {
            if !removed_paths.iter().any(|existing| existing == &p) {
                removed_paths.push(p);
            }
        }
        for p in skipped_out {
            if !skipped_foreign.iter().any(|existing| existing == &p) {
                skipped_foreign.push(p);
            }
        }
        (dlq_outcome, keychain_removed, preserved)
    };
    let dlq_lines_removed = dlq_outcome.lines_removed;

    let result = WipeLocalAccountResultDto {
        wiped: !removed_paths.is_empty()
            || keychain_removed
            || dlq_lines_removed > 0
            || dlq_outcome.seal_state_entries_removed > 0,
        mode,
        server_origin: canonical_origin,
        agent_id,
        device_id,
        deleted_at_day_utc,
        removed_paths,
        keychain_removed,
        dlq_lines_removed,
        skipped_foreign,
        preserved,
    };

    if opts.json_output {
        print_json(&result)?;
    } else {
        println!(
            "Local wipe complete (mode={}, agent={}, device={}, removed={}, dlq_lines_removed={}, keychain_removed={}, skipped_foreign={}, preserved={})",
            crate::untrusted_fields::wire_name(&result.mode),
            result.agent_id,
            result.device_id,
            result.removed_paths.len(),
            result.dlq_lines_removed,
            result.keychain_removed,
            result.skipped_foreign.len(),
            result.preserved.len(),
        );
    }
    Ok(())
}
