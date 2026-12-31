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
pub(crate) mod terms;

#[cfg(feature = "test-doubles")]
pub use terms::run_commitments_terms_to_with_keychain_for_test;

use crate::CmdArgRef::*;
use crate::cli_app::{GlobalOpts, bad_input, keystore_err, next_str, unexpected_arg_err};
use crate::client::CliError;
use crate::ctx::Ctx;
use crate::dm_places::remember_shown_dms;
use crate::key_check::places::ShownDm;
use crate::limit::{LIMIT_1_200_REJECT, LimitFlag};
use crate::message_sender::MessageSender;
use crate::mls_payload_codec::RenderedPaymentCommitment;
use crate::payment_commitment_cli::fetch_self_payable_x402_address_best_effort;
use crate::sender_statement::SenderCheck;
use bba_proto::{ErrorCode, IdKind, format_typed_id};
use std::collections::{BTreeSet, HashMap};

pub(super) fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(super) struct CandidateCommitment {
    pub canonical_id: String,
    pub source: &'static str,
    pub dm_id: Option<String>,
    pub msg_id: Option<String>,
    pub group_id: Option<String>,
    pub sender: MessageSender,
    pub created_at_ms: u64,
    pub same_nonce_as: Vec<String>,
    pub payment_commitment: RenderedPaymentCommitment,
    /// The DM whose request this is, to remember when the item is shown.
    pub request_of: Option<ShownDm>,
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

impl CommitmentsScanState {
    /// Whether a commitment is left out because its text isn't one that `sender` signed, as far as
    /// this device can check now. A line on stderr says so.
    fn leaves_out(&mut self, check: &SenderCheck, sender: u64) -> bool {
        self.incomplete |= check.stays_unread();
        let line = check.line(sender);
        if let Some(line) = &line {
            crate::cli_eprintln!("warning: {line}");
        }
        line.is_some()
    }
}

pub(super) async fn resolve_self_wallet_lazy<'a>(
    slot: &'a mut SelfWalletCache,
    ctx: &mut Ctx<'_>,
) -> Option<Option<&'a str>> {
    if matches!(slot, SelfWalletCache::Unfetched) {
        let (client, ks, _, _) = ctx.parts();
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

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) => {
                if v.to_string_lossy() == "terms" && !saw_list_flag && !limit.is_set() {
                    return terms::cmd_commitments_terms(opts, parser).await;
                }
                return Err(unexpected_arg_err("commitments", Value(v)));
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
            let raw = crate::parse_cli_typed_id(IdKind::Channel, g)?;
            Ok::<_, CliError>(format_typed_id(IdKind::Channel, raw))
        })
        .transpose()?;

    let mut ctx = Ctx::open_async(opts).await?;
    ctx.ks
        .ensure_trusted_origin(&ctx.opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
    let self_agent_id = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let self_device_id = ctx.ks.device_id.clone().unwrap_or_default();
    let post_decrypt_cfg = crate::hooks_runtime::load_post_decrypt_config_async(ctx.opts).await?;

    let now_ms = now_unix_ms();
    let now_secs = now_ms / 1_000;
    let mut state = CommitmentsScanState::default();

    if canonical_group_filter.is_none() {
        dm_scan::collect_dm_commitments_and_join_groups(
            &mut ctx,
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
            &mut ctx,
            &self_agent_id,
            post_decrypt_cfg.as_ref(),
            canonical_group_filter.is_some(),
            show_all,
            now_ms,
            now_secs,
            &mut state,
        )
        .await?;
    }

    render::select_commitments(&mut state, limit);
    let shown = state
        .candidates
        .iter()
        .filter_map(|c| c.request_of)
        .collect();
    remember_shown_dms(&mut ctx, shown).await;
    drop(ctx);
    let cmd_globals = crate::cmd_doctor::ResolvedCommandGlobals::resolve_async(opts).await?;
    render::print_commitments(
        opts,
        &state,
        sent,
        canonical_group_filter.is_some(),
        dm_filter.is_some(),
        &cmd_globals,
    )
}
