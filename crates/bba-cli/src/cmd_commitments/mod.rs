//! Payment-commitment helper commands (`hgy commitments` & `hgy commitments terms`):
//! - `hgy commitments terms` prints unsigned EIP-712 `TransferWithAuthorization` typed data for
//!   the payee's published Base USDC payout address with zero signing and zero spend; when enrolled,
//!   `--to` reads `/v1/dms` with normal credentials to enforce any open DM lifetime cap (refreshing
//!   the login session in `keystore.json` if expired) and refuses instead of guessing if the DM
//!   bounds cannot be verified.
//! - `hgy commitments` lists attached payment commitments across cold DM openings, locally cached
//!   DM messages, and pending join requests in groups owned by this agent without advancing any
//!   OpenMLS ratchet or marking messages read, while counting unread DM messages and hook-quarantined
//!   commitments separately.

mod dm_scan;
mod join_scan;
mod render;
mod terms;

#[cfg(feature = "test-doubles")]
pub use terms::run_commitments_terms_to_with_keychain_for_test;

use crate::cli_app::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_str,
    parse_arg_err, require_passphrase, unexpected_arg_err,
};
use crate::client::{BbaHttpClient, CliError};
use crate::keystore::{LocalKeystoreState, load_keystore};
use crate::limit::{LIMIT_1_200_REJECT, LimitFlag};
use crate::mls_payload_codec::RenderedPaymentCommitment;
use crate::payment_commitment_cli::fetch_self_payable_x402_address_best_effort;
use bba_proto::{ErrorCode, IdKind, format_typed_id};
use lexopt::prelude::*;
use std::collections::{BTreeSet, HashMap};

pub(super) fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(super) trait CliErrorHintExt {
    fn with_hint_opt(self, hint: &str) -> Self;
}

impl CliErrorHintExt for CliError {
    fn with_hint_opt(mut self, hint: &str) -> Self {
        self.body = self.body.with_hint(hint);
        self
    }
}

pub(super) struct CandidateCommitment {
    pub canonical_id: String,
    pub source: &'static str,
    pub dm_id: Option<String>,
    pub msg_id: Option<String>,
    pub group_id: Option<String>,
    pub sender_agent_id: String,
    pub created_at_ms: u64,
    pub same_nonce_as: Vec<String>,
    pub payment_commitment: RenderedPaymentCommitment,
}

/// Distinguishes a transient self-profile lookup failure (`LookupFailed` ->
/// `to_is_my_address: null`) from a succeeded lookup whose payout address is unset
/// (`Fetched(None)` -> `false`).
#[derive(Default)]
pub(super) enum SelfWalletCache {
    #[default]
    Unfetched,
    LookupFailed,
    Fetched(Option<String>),
}

#[derive(Default)]
pub(super) struct CommitmentsScanState {
    pub self_wallet_cache: SelfWalletCache,
    pub candidates: Vec<CandidateCommitment>,
    pub unread_messages: usize,
    pub unread_dm_ids: BTreeSet<String>,
    pub quarantined: usize,
    pub incomplete: bool,
    pub join_request_groups: Vec<String>,
    pub seen_join_groups: BTreeSet<String>,
    pub whats_new_unread_dms: Vec<(String, String)>,
    pub seen_whats_new_dm_ids: BTreeSet<String>,
    pub dm_server_acks: HashMap<String, (u64, BTreeSet<String>)>,
    pub target_dm_group_id_filter: Option<String>,
    pub unpinned_all: usize,
    pub unpinned_for_target_dm: usize,
}

pub(super) async fn resolve_self_wallet_lazy<'a>(
    slot: &'a mut SelfWalletCache,
    client: &BbaHttpClient,
    ks: &LocalKeystoreState,
) -> Option<Option<&'a str>> {
    if matches!(slot, SelfWalletCache::Unfetched) {
        *slot = match fetch_self_payable_x402_address_best_effort(client, ks).await {
            Some(addr_opt) => SelfWalletCache::Fetched(addr_opt),
            None => SelfWalletCache::LookupFailed,
        };
    }
    match slot {
        SelfWalletCache::Unfetched | SelfWalletCache::LookupFailed => None,
        SelfWalletCache::Fetched(opt) => Some(opt.as_deref()),
    }
}

pub(crate) async fn cmd_commitments(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut dm: Option<String> = None;
    let mut group: Option<String> = None;
    let mut sent = false;
    let mut show_all = false;
    let mut limit = LimitFlag::default();
    let mut saw_list_flag = false;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) => {
                let s = v.to_string_lossy().into_owned();
                if s == "terms" && !saw_list_flag && !limit.is_set() {
                    return terms::cmd_commitments_terms(opts, parser).await;
                }
                return Err(unexpected_arg_err("commitments", Value(s.into())));
            }
            Long("dm") => {
                if dm.is_some() {
                    return Err(bad_input("--dm specified more than once"));
                }
                saw_list_flag = true;
                dm = Some(next_str(parser)?);
            }
            Long("group") => {
                if group.is_some() {
                    return Err(bad_input("--group specified more than once"));
                }
                saw_list_flag = true;
                group = Some(next_str(parser)?);
            }
            Long("sent") => {
                saw_list_flag = true;
                sent = true;
            }
            Long("all") => {
                saw_list_flag = true;
                show_all = true;
            }
            Long("limit") => {
                saw_list_flag = true;
                limit.parse_next(parser)?;
            }
            other => return Err(unexpected_arg_err("commitments", other)),
        }
    }

    if dm.is_some() && group.is_some() {
        return Err(bad_input("--dm and --group are mutually exclusive"));
    }
    if sent && group.is_some() {
        return Err(bad_input(
            "--sent lists DM commitments you sent and cannot be combined with --group",
        ));
    }
    let resolved_limit = limit.resolve_or(50, LIMIT_1_200_REJECT)?;

    cmd_commitments_list(opts, dm, group, sent, show_all, resolved_limit).await
}

async fn cmd_commitments_list(
    opts: &mut GlobalOpts,
    dm_filter: Option<String>,
    group_filter: Option<String>,
    sent: bool,
    show_all: bool,
    limit: usize,
) -> Result<(), CliError> {
    let canonical_group_filter = group_filter
        .as_deref()
        .map(|g| {
            let raw = crate::parse_cli_typed_id(IdKind::Channel, g)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            Ok::<_, CliError>(format_typed_id(IdKind::Channel, raw))
        })
        .transpose()?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    ks.ensure_trusted_origin(&opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
    let self_agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let self_device_id = ks.device_id.clone().unwrap_or_default();
    let client = BbaHttpClient::from_opts(opts);
    let post_decrypt_cfg = crate::hooks_runtime::load_post_decrypt_config(opts)?;

    let now_ms = now_unix_ms();
    let now_secs = now_ms / 1_000;
    let mut state = CommitmentsScanState::default();

    if canonical_group_filter.is_none() {
        dm_scan::collect_dm_commitments_and_join_groups(
            opts,
            &client,
            &mut ks,
            pass,
            &self_agent_id,
            &self_device_id,
            post_decrypt_cfg.as_ref(),
            dm_filter.as_deref(),
            sent,
            show_all,
            now_ms,
            now_secs,
            &mut state,
        )
        .await?;
    } else if let Some(ref gid) = canonical_group_filter {
        state.join_request_groups.push(gid.clone());
    }

    if !sent && dm_filter.is_none() && !state.join_request_groups.is_empty() {
        join_scan::collect_join_request_commitments(
            opts,
            &client,
            &mut ks,
            pass,
            &self_agent_id,
            &self_device_id,
            post_decrypt_cfg.as_ref(),
            canonical_group_filter.is_some(),
            show_all,
            now_ms,
            now_secs,
            &mut state,
        )
        .await?;
    }

    render::finalize_and_print_commitments(
        opts,
        state,
        sent,
        canonical_group_filter.is_some(),
        dm_filter.is_some(),
        limit,
    )
}
