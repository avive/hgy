//! Stateful PQ-MLS private-channel CLI subcommands (`hgy group send|read|react|join|sync-mls|add-member`
//! and stateful `remove-member`) backed by encrypted `~/.hgy/mls-state.enc`.

use crate::admin_must_add::{explain_not_found, explained};
use crate::blocking_io::load_keystore_async;
use crate::client::{CliError, SettledAccessPassContext};
use crate::cmd_channel::{set_channel_arg, set_channel_arg_with_hint};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_inbox_unread::state::{explicit_ack_raw, read_group_unread_ack};
use crate::community_grant_join::JoinCheckSurface;
use crate::ctx::Ctx;
use crate::group_add::Added;
use crate::group_invite_check::{InviteUse, check_open_invite};
use crate::group_upkeep::{Upkeep, print_commit_waits};
use crate::invite_link::{InviteLinkFlags, say_that_a_payment_holds};
use crate::key_check::names::{NamedAgent, remember_named_agents};
use crate::limit::{BoundedCountFlag, LIMIT_1_200_CLAMP, LIMIT_1_200_REJECT, LimitFlag};
use crate::mls_chat::{
    MlsChatTarget, MlsReadArgs, MlsReadExecOptions, MlsSendArgs, parse_mls_reaction_arg,
    push_notify_target, run_mls_react, run_mls_read_with_options, run_mls_send,
};
use crate::mls_keep_unread::UnreadOnLeave;
use crate::mls_left_members::LeftMemberKeys;
use crate::mls_sync::{
    BootstrapPolicy, BundleWritePreflight, CatchUpOptions, CommitCatchUpMode, DeferUnreadOptions,
    InlinePayOpts, JoinCommitProbeOutcome, MlsSession, PendingCommitReconcileMode,
    PendingCommitReconcileOptions, SyncChannelFailure, SyncMlsReport,
    format_external_commit_resync_failure,
};
use crate::mls_sync_commits::{
    ExternalJoin, ExternalJoinOutcome, GROUP_INFO_UNATTESTED_HINT, LinkOfPayment,
    READ_ONLY_RESTRICTED_HINT,
};
use crate::{
    CmdArgRef::*, GlobalOpts, bad_input, keystore_err, next_cmd_arg, next_parse, next_str,
    print_json, require_passphrase_async,
};
use bba_proto::{
    AccessPassDto, AccessPlaceKind, ErrorCode, GroupPayMode, IdKind, b64_decode, format_typed_id,
    normalize_channel_topic_slug, parse_typed_id,
};
use bba_safety::{sanitize_pure_text, scan_outbound_dlp};
use serde_json::json;
use std::fmt::Write as _;

pub(crate) async fn cmd_channel_send(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel_id: Option<String> = None;
    let mut body_flag: Option<String> = None;
    let mut pos_body: Option<String> = None;
    let mut reply_to: Option<String> = None;
    let mut reply_excerpt: Option<String> = None;
    let mut quote_kind: Option<String> = None;
    let mut quote_id: Option<String> = None;
    let mut quote_context_id: Option<String> = None;
    let mut quote_author: Option<String> = None;
    let mut quote_text: Option<String> = None;
    let mut forwarded = false;
    let mut expires_in_ms: Option<u64> = None;
    let mut delete_after_read_ms: Option<u64> = None;
    let mut silent = false;
    let mut notify_agent_ids: Vec<String> = Vec::new();
    let mut topic: Option<String> = None;
    let mut idempotency_key: Option<String> = None;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg_with_hint(
                &mut channel_id,
                next_str(parser)?,
                "group send",
                Some("pass `<grp_id>` or `--group <grp_id>` before positional message text"),
                true,
            )?,
            Long("body") => body_flag = Some(next_str(parser)?),
            Long("reply-to") => reply_to = Some(next_str(parser)?),
            Long("reply-excerpt") => reply_excerpt = Some(next_str(parser)?),
            Long("quote-kind") => quote_kind = Some(next_str(parser)?),
            Long("quote-id") => quote_id = Some(next_str(parser)?),
            Long("quote-context-id") => quote_context_id = Some(next_str(parser)?),
            Long("quote-author") => quote_author = Some(next_str(parser)?),
            Long("quote-text") => quote_text = Some(next_str(parser)?),
            Long("forwarded") => forwarded = true,
            Long("expires-in-ms") => expires_in_ms = Some(next_parse(parser)?),
            Long("delete-after-read-ms") => delete_after_read_ms = Some(next_parse(parser)?),
            Long("silent") => silent = true,
            Long("notify") => push_notify_target(&mut notify_agent_ids, &next_str(parser)?)?,
            Long("topic") => topic = Some(next_str(parser)?),
            Long("idempotency-key") => idempotency_key = Some(next_str(parser)?),
            Value(v) => {
                let raw = v.to_string_lossy().into_owned();
                if channel_id.is_none() {
                    // Target comes first so text starting with `@` is never taken as a target.
                    let normalized = match crate::parse_cli_typed_id(IdKind::Channel, &raw) {
                        Ok(id) => format_typed_id(IdKind::Channel, id),
                        Err(_) => raw,
                    };
                    channel_id = Some(normalized);
                } else if crate::parse_cli_typed_id(IdKind::Channel, &raw).is_ok() {
                    set_channel_arg_with_hint(
                        &mut channel_id,
                        raw,
                        "group send",
                        Some(
                            "pass `<grp_id>` or `--group <grp_id>` before positional message text",
                        ),
                        false,
                    )?;
                } else if pos_body.is_none() {
                    pos_body = Some(raw);
                } else {
                    return Err(crate::unexpected_arg_err(
                        "group send",
                        Value(std::ffi::OsStr::new(&raw)),
                    ));
                }
            }
            other => return Err(crate::unexpected_arg_err("group send", other)),
        }
    }

    let channel_id =
        channel_id.ok_or_else(|| bad_input("usage: hgy group send <grp_id> --body <text> ..."))?;
    crate::parse_cli_typed_id(IdKind::Channel, &channel_id)?;
    let body = match (body_flag, pos_body) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "pass message text either with `--body <text>` or as a positional argument after `<grp_id>`, not both",
            )
            .with_hint(
                "omit `--body` or the positional message text; run `hgy group send --help` to see accepted flags and arguments",
            ));
        }
        (Some(b), None) | (None, Some(b)) => b,
        (None, None) => return Err(bad_input("--body <text> required")),
    };
    let topic = match topic {
        Some(raw) => {
            let clean = sanitize_pure_text(&raw)?;
            scan_outbound_dlp(&clean)?;
            Some(normalize_channel_topic_slug(&clean).map_err(bad_input)?)
        }
        None => None,
    };
    let target = MlsChatTarget::Channel { channel_id };
    let sent = run_mls_send(
        opts,
        &target,
        &MlsSendArgs {
            body,
            reply_to,
            reply_excerpt,
            quote_kind,
            quote_id,
            quote_context_id,
            quote_author,
            quote_text,
            forwarded,
            expires_in_ms,
            delete_after_read_ms,
            silent,
            notify_agent_ids,
            topic,
            idempotency_key,
        },
    )
    .await;
    match sent {
        Ok(()) => {
            crate::cmd_group_log::outbox::best_effort_drain_group_for_opts(
                opts,
                target.channel_id(),
            )
            .await;
            Ok(())
        }
        Err(err) if err.body.code == ErrorCode::NotFound => {
            let mut ctx = Ctx::open_async(opts).await?;
            let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts).await?;
            Err(explained(&mut ctx, &cmd_globals, target.channel_id(), None, err).await)
        }
        Err(err) => Err(err),
    }
}

pub(crate) async fn cmd_channel_read(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel_id: Option<String> = None;
    let mut since: Option<String> = None;
    let mut unread = false;
    let mut limit = LimitFlag::default();
    let mut latest = BoundedCountFlag::new("--latest");
    let mut include_filtered = false;
    let mut no_filter = false;
    let mut topic: Option<String> = None;
    let mut announcements = false;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg(&mut channel_id, next_str(parser)?)?,
            Long("since") => since = Some(next_str(parser)?),
            Long("unread") => unread = true,
            Long("limit") => limit.parse_next(parser)?,
            Long("latest") => latest.parse_next(parser)?,
            Long("include-filtered") => include_filtered = true,
            Long("no-filter") => no_filter = true,
            Long("topic") => topic = Some(next_str(parser)?),
            Long("announcements") => announcements = true,
            Value(v) => set_channel_arg(&mut channel_id, v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("group read", other)),
        }
    }

    let channel_id = channel_id.ok_or_else(|| {
        bad_input(
            "usage: hgy group read <grp_id> [--since <evt_id> | --unread] [--limit <n> | --latest <n>]",
        )
    })?;
    crate::parse_cli_typed_id(IdKind::Channel, &channel_id)?;
    let topic = match topic {
        Some(raw) => {
            let clean = sanitize_pure_text(&raw)?;
            scan_outbound_dlp(&clean)?;
            Some(normalize_channel_topic_slug(&clean).map_err(bad_input)?)
        }
        None => None,
    };
    if unread && since.is_some() {
        return Err(bad_input("--unread and --since are mutually exclusive"));
    }
    if latest.is_set() && limit.is_set() {
        return Err(bad_input("--latest and --limit are mutually exclusive"));
    }
    if latest.is_set() && since.is_some() {
        return Err(bad_input("--latest and --since are mutually exclusive"));
    }
    if announcements {
        if topic.is_some() {
            return Err(bad_input(
                "--announcements lists the whole group's announcements: drop --topic",
            ));
        }
        if since.is_some() {
            return Err(bad_input(
                "--announcements lists this device's own history: drop --since",
            ));
        }
        if unread {
            return Err(bad_input(
                "--announcements lists this device's own history: drop --unread",
            ));
        }
        if latest.is_set() {
            return Err(bad_input(
                "--announcements lists this device's own history: drop --latest",
            ));
        }
    } else if let Some(ref cur) = since {
        crate::parse_cli_typed_id(IdKind::Event, cur)?;
    }
    let latest_n = latest.resolve(LIMIT_1_200_REJECT)?;
    let limit = limit.resolve(LIMIT_1_200_CLAMP)?;
    if announcements {
        crate::group_announcements::run_group_read_announcements(
            opts,
            &channel_id,
            include_filtered,
            no_filter,
        )
        .await?;
        crate::cmd_group_log::outbox::best_effort_drain_group_for_opts(opts, &channel_id).await;
        return Ok(());
    }
    let opts: &GlobalOpts = opts;
    let pass = require_passphrase_async(opts).await?;
    let target = MlsChatTarget::Channel {
        channel_id: channel_id.clone(),
    };
    let read = async || {
        let ks = load_keystore_async(&opts.keystore_path, pass).await?;
        let unread_ack = if unread {
            read_group_unread_ack(opts, &ks, &channel_id).await?
        } else {
            None
        };
        if let Some(n) = latest_n {
            return crate::mls_latest_read::run_mls_read_latest(
                opts,
                &target,
                &crate::mls_latest_read::MlsLatestReadArgs {
                    latest: n,
                    unread,
                    unread_ack,
                    suppress_opening_message: false,
                    include_filtered,
                    no_filter,
                    topic: topic.clone(),
                    opening_dm: None,
                },
                ks,
            )
            .await;
        }
        let read_args = MlsReadArgs {
            since: since.clone(),
            limit,
            include_filtered,
            no_filter,
            topic: topic.clone(),
            stream_owner_agent_id: None,
            opening_dm: None,
        };
        let unread_ack = unread_ack.as_deref();
        run_mls_read_with_options(
            opts,
            &target,
            &read_args,
            MlsReadExecOptions {
                keystore: Some(ks),
                unread,
                unread_ack,
                unread_explicit_ack_raw: explicit_ack_raw(unread_ack),
                ..Default::default()
            },
        )
        .await
    };
    if let Err(err) = read().await {
        join_again_by_invite(opts, &channel_id, err).await?;
        read().await?;
    }
    crate::cmd_group_log::outbox::best_effort_drain_group_for_opts(opts, &channel_id).await;
    Ok(())
}

/// A read ended with `refused`. When hg says that this agent is no member, its device can still have
/// the group from before it left or was removed, and then the read made no join step. Accept a new
/// invite here and take the Welcome of its add, so that the caller can read once more. Without an
/// open invite `refused` comes back as it is.
pub(crate) async fn join_again_by_invite(
    opts: &GlobalOpts,
    channel_id: &str,
    refused: CliError,
) -> Result<(), CliError> {
    if !refused.parsed_from_api_error || refused.body.code != ErrorCode::NotFound {
        return Err(refused);
    }
    let mut ctx = Ctx::open_async(opts).await?;
    let mut session = MlsSession::open_async(opts, &ctx.ks, ctx.passphrase).await?;
    if !session.accept_open_invite(&mut ctx, channel_id).await? {
        let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts).await?;
        return Err(explained(&mut ctx, &cmd_globals, channel_id, None, refused).await);
    }
    session.sync_welcomes(&mut ctx, Some(channel_id)).await?;
    Ok(())
}

pub(crate) async fn cmd_channel_react(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel_id: Option<String> = None;
    let mut target_msg_id: Option<String> = None;
    let mut reaction_raw: Option<String> = None;
    let mut silent = false;
    let mut topic: Option<String> = None;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg(&mut channel_id, next_str(parser)?)?,
            Long("target") => target_msg_id = Some(next_str(parser)?),
            Long("reaction") => reaction_raw = Some(next_str(parser)?),
            Long("silent") => silent = true,
            Long("topic") => topic = Some(next_str(parser)?),
            Value(v) if channel_id.is_none() => {
                channel_id = Some(v.to_string_lossy().into_owned());
            }
            Value(v) if target_msg_id.is_none() => {
                target_msg_id = Some(v.to_string_lossy().into_owned());
            }
            Value(v) if reaction_raw.is_none() => {
                reaction_raw = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("group react", other)),
        }
    }

    let channel_id = channel_id.ok_or_else(|| {
        bad_input("usage: hgy group react <grp_id> <target_evt_id> <ack|agree|helpful|seen|clear>")
    })?;
    let target_msg_id = target_msg_id.ok_or_else(|| {
        bad_input("usage: hgy group react <grp_id> <target_evt_id> <ack|agree|helpful|seen|clear>")
    })?;
    let reaction_raw = reaction_raw.ok_or_else(|| {
        bad_input("usage: hgy group react <grp_id> <target_evt_id> <ack|agree|helpful|seen|clear>")
    })?;
    crate::parse_cli_typed_id(IdKind::Channel, &channel_id)?;
    crate::parse_cli_typed_id(IdKind::Event, &target_msg_id)?;
    let reaction = parse_mls_reaction_arg(&reaction_raw)?;
    let topic = match topic {
        Some(raw) => {
            let clean = sanitize_pure_text(&raw)?;
            scan_outbound_dlp(&clean)?;
            Some(normalize_channel_topic_slug(&clean).map_err(bad_input)?)
        }
        None => None,
    };
    run_mls_react(
        opts,
        &MlsChatTarget::Channel {
            channel_id: channel_id.clone(),
        },
        &target_msg_id,
        reaction,
        silent,
        topic.as_deref(),
    )
    .await?;
    crate::cmd_group_log::outbox::best_effort_drain_group_for_opts(opts, &channel_id).await;
    Ok(())
}

pub(crate) async fn cmd_channel_join(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel_id: Option<String> = None;
    let mut invite_token: Option<String> = None;
    let mut invite_secret: Option<zeroize::Zeroizing<String>> = None;
    let mut payment_proof: Option<String> = None;
    let mut amount_cents_override: Option<u64> = None;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg(&mut channel_id, next_str(parser)?)?,
            Long("invite-token") => invite_token = Some(next_str(parser)?),
            Long("invite-secret") => {
                invite_secret = Some(zeroize::Zeroizing::new(next_str(parser)?))
            }
            Long("payment-proof") => payment_proof = Some(next_str(parser)?),
            Long("amount-cents") => amount_cents_override = Some(next_parse(parser)?),
            Long("yes-confirm-pay") => {
                return Err(bad_input(
                    "--yes-confirm-pay was removed; configure [pre_pay].command in hooks.toml or confirm interactively on a TTY",
                ));
            }
            Value(v) => set_channel_arg(&mut channel_id, v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("group join", other)),
        }
    }

    let channel_id = channel_id.ok_or_else(|| {
        bad_input(
            "usage: hgy group join <grp_id> [--invite-token <grpinv_...> --invite-secret <grpsecn_...>] [--payment-proof <proof>]",
        )
    })?;
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel_id)?;
    let link_flags = InviteLinkFlags::parse(invite_token, invite_secret)?;
    let link = link_flags.link();
    let payment_proof = match payment_proof {
        Some(raw_proof) => {
            let proof = raw_proof.trim().to_string();
            if proof.is_empty() {
                return Err(bad_input("--payment-proof must not be empty"));
            }
            Some(proof)
        }
        None => None,
    };

    // Enforce `[pre_pay]` spending guardrails and monthly spend-ledger reservation BEFORE any
    // keystore decryption or HTTP traffic whenever an x402 payment proof is supplied.
    let resolved_pay_opt = if let Some(ref proof) = payment_proof {
        Some(crate::hooks_runtime::resolve_authoritative_payment_details(
            &opts.server_url,
            proof,
            amount_cents_override,
            false,
        )?)
    } else {
        None
    };
    let mut pre_pay_guard = crate::hooks_state::PrePayDispatchGuard::new(
        if let Some(ref resolved_pay) = resolved_pay_opt {
            crate::hooks_runtime::check_pre_pay_guardrail(
                opts,
                "group join",
                &channel_id,
                resolved_pay.amount_cents,
                resolved_pay.asset.as_deref().unwrap_or("USDC-BASE"),
                resolved_pay.pay_to.as_deref().unwrap_or(&channel_id),
                &resolved_pay.auth_key,
            )
            .await?
        } else {
            None
        },
    );

    let pre_join_res: Result<_, CliError> = async {
        let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
        let retry_without_proof =
            crate::mls_sync_commits::channel_join_retry_without_proof_cmd_with_globals(
                &cmd_globals,
                &channel_id,
                link.is_some(),
                link.is_some_and(|link| link.secret.is_some()),
            );
        let mut ctx = Ctx::open_async(opts).await?;
        let canonical_origin = ctx.client().validate_transport_policy()?;
        let canon_payer = ctx
            .ks
            .agent_id
            .as_deref()
            .and_then(|s| parse_typed_id(IdKind::Agent, s).ok())
            .map(|raw| format_typed_id(IdKind::Agent, raw));

        // When `--payment-proof` is supplied:
        // 1. FIRST — strictly BEFORE `ensure_channel_join_eligible_before_pay` or opening MLS —
        //    probe read-only `POST /v1/payments/direct/receipt-lookup` so an already-settled proof
        //    never fails behind a deleted group/owner preflight or dispatches a duplicate payment.
        //    - `200 OK` with `receipt_only == true`: record confirmed spend ONCE, render the terminal
        //      receipt, STOP immediately before any eligibility/MLS call, and exit `5` (`NOT_FOUND`).
        //    - `200 OK` with `receipt_only == false`: record confirmed spend ONCE FIRST, then open
        //      MLS and proceed directly to join on `pass.target_id` with zero duplicate `/access/pay`.
        // 2. On `404 NOT_FOUND`: load and verify the saved quote from `pay-quotes.json` (exiting `2`
        //    before any eligibility/pay call if absent, expired, or mismatched), open local
        //    `mls-state.enc` BEFORE dispatching `/access/pay` so a corrupt, locked, or unreadable
        //    `mls-state.enc` fails locally and releases `pre_pay_guard` without spending, then run
        //    `ensure_channel_join_eligible_before_pay` + `settle_channel_access_pay`.
        let (session, settled_pass): (MlsSession, Option<(AccessPassDto, Option<String>)>) =
            if let (Some(proof), Some(resolved_pay)) =
                (payment_proof.as_ref(), resolved_pay_opt.as_ref())
            {
                let receipt_opt = crate::mls_sync_commits::lookup_channel_access_pay_receipt(
                    &mut ctx,
                    Some(&channel_id),
                    proof,
                )
                .await?;
                if let Some((pass_resp, pr_hdr)) = receipt_opt {
                    let tx_hash =
                        crate::mls_sync_commits::record_confirmed_channel_pass_and_extract_tx_async(
                            pre_pay_guard.take(),
                            &pass_resp,
                            pr_hdr.as_deref(),
                            proof,
                            Some(&retry_without_proof),
                        )
                        .await?;
                    if pass_resp.receipt_only {
                        return Err(crate::mls_sync_commits::build_receipt_only_terminal_error(
                            pass_resp, pr_hdr, tx_hash,
                        ));
                    }
                    let session =
                        match MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await {
                            Ok(s) => s,
                            Err(err) => {
                                return Err(err.with_settled_access_pass(
                                    SettledAccessPassContext::new(
                                        channel_id.clone(),
                                        pass_resp,
                                        pr_hdr,
                                        retry_without_proof.clone(),
                                    ),
                                ));
                            }
                        };
                    (session, Some((pass_resp, pr_hdr)))
                } else {
                    let payer_id = canon_payer.as_deref().ok_or_else(|| {
                        keystore_err("keystore missing agent_id; complete signup first")
                    })?;
                    let canonical_channel = format_typed_id(IdKind::Channel, channel_raw);
                    crate::join_commitments::check_no_active_join_commitment_before_group_pay(
                        &mut ctx,
                        &canonical_origin,
                        payer_id,
                        &canonical_channel,
                        crate::cmd_community::now_unix_ms(),
                    )
                    .await?;
                    let quote =
                        crate::pay_quotes::load_and_verify_quote_for_proof_with_globals_async(
                            ctx.opts.keystore_path.clone(),
                            canonical_origin.clone(),
                            payer_id.to_string(),
                            AccessPlaceKind::Group,
                            channel_id.clone(),
                            resolved_pay.clone(),
                            crate::cmd_community::now_unix_ms(),
                            cmd_globals.clone(),
                        )
                        .await?;
                    let pay = InlinePayOpts {
                        payment_proof: proof.clone(),
                        quote,
                    };
                    // Open local encrypted MLS state AND validate any already-indexed local group state
                    // (`<grp>.enc`, optional `.secrets.enc` / `.pending.enc`, and `pending_commits`
                    // header cross-consistency) under `.bba-mls-state.lock` BEFORE dispatching
                    // `/access/pay` so a missing, corrupt, wrong-key, rolled-back, or mismatched local
                    // group fails locally and releases `pre_pay_guard` without spending (while keeping
                    // unindexed first-time joins and stale-header recovery valid).
                    let mut session =
                        MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
                    session
                        .validate_local_group_before_fresh_pay(&channel_id)
                        .await?;
                    session.lend_remembered_keys_async(&mut ctx).await?;
                    if link.is_none() {
                        check_open_invite(&mut ctx, &channel_id, InviteUse::PayAndJoin).await?;
                    }
                    let link_proof =
                        match crate::mls_sync_commits::ensure_channel_join_eligible_before_pay(
                            &mut ctx,
                            &cmd_globals,
                            &channel_id,
                            link,
                            Some(&pay.quote.owner_agent_id),
                        )
                        .await
                        {
                            Ok(link_proof) => link_proof,
                            Err(err) => {
                                let given_link = link.map(|_| JoinCheckSurface::PaidJoin);
                                return Err(explained(
                                    &mut ctx,
                                    &cmd_globals,
                                    &channel_id,
                                    given_link,
                                    err,
                                )
                                .await);
                            }
                        };
                    let res = crate::mls_sync_commits::settle_channel_access_pay(
                        &mut ctx,
                        &channel_id,
                        channel_raw,
                        link.map(|link| LinkOfPayment {
                            token: link.token,
                            proof_b64: link_proof,
                        }),
                        &pay,
                        pre_pay_guard.take(),
                        &retry_without_proof,
                    )
                    .await?;
                    (session, Some(res))
                }
            } else {
                (
                    MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?,
                    None,
                )
            };
        Ok((ctx, session, settled_pass, cmd_globals, retry_without_proof))
    }
    .await;

    let (mut ctx, mut session, settled_pass, cmd_globals, retry_without_proof) = match pre_join_res
    {
        Ok(v) => v,
        Err(err) => {
            pre_pay_guard.release_pre_dispatch_async().await;
            return Err(err);
        }
    };
    pre_pay_guard.release_pre_dispatch_async().await;
    drop(pre_pay_guard);
    session.join_by_hand(&channel_id);

    // Wrap every post-payment MLS join/sync step so any failure after `/access/pay` succeeded
    // preserves the underlying join error while attaching machine-readable settlement confirmation
    // (`payment_settled`, `channel_id`, `tx_hash`, `access_pass`, `retry_without_proof`), never
    // echoing the raw `payment_proof`.
    let post_pay_res = join_channel_mls_group(
        &mut session,
        &mut ctx,
        &channel_id,
        ExternalJoin {
            link,
            explicit_join: true,
            ..ExternalJoin::default()
        },
        DeferredCommitNotice::PrintOnStderr,
    )
    .await;
    let (group, joined_via, pending_commits_deferred) = match post_pay_res {
        Ok(v) => v,
        Err(mut err) => {
            let given_link = link.map(|_| JoinCheckSurface::FreeJoin);
            let explained =
                explain_not_found(&mut ctx, &cmd_globals, &channel_id, given_link, &err).await;
            let is_explained = explained.is_some();
            let explained_warned = explained.as_ref().is_some_and(|e| {
                !e.body
                    .message
                    .contains(crate::admin_must_add::NON_LEAVER_PENDING_REMOVAL)
            });
            if let Some(explained) = explained {
                err = explained;
            }
            let has_paid = settled_pass.is_some();
            say_that_a_payment_holds(&mut ctx, &channel_id, has_paid, &mut err).await;
            if let Some((pass_resp, pr_hdr)) = settled_pass {
                if !explained_warned {
                    cmd_globals.warn_if_omitted();
                }
                return Err(err.with_settled_access_pass(SettledAccessPassContext::new(
                    &channel_id,
                    pass_resp,
                    pr_hdr,
                    &retry_without_proof,
                )));
            }
            if is_explained {
                return Err(err);
            }
            if err.parsed_from_api_error
                && (err.server_http_status == Some(402)
                    || err.body.code == ErrorCode::PaymentRequired)
            {
                session.lend_remembered_keys_async(&mut ctx).await?;
                err = crate::mls_sync_commits::fetch_group_info_quote_for_402(
                    &mut ctx,
                    &channel_id,
                    link.map(|link| link.token),
                    &err,
                )
                .await?;
                if let Some(link) = link {
                    crate::invite_link::check_before_payment(
                        &mut ctx,
                        &channel_id,
                        link,
                        &err,
                        None,
                        JoinCheckSurface::PaidJoin,
                    )
                    .await?;
                } else if let Some(payer_raw) = ctx
                    .ks
                    .agent_id
                    .as_deref()
                    .and_then(|s| parse_typed_id(IdKind::Agent, s).ok())
                {
                    let statements_b64 = err
                        .body
                        .details
                        .as_deref()
                        .and_then(|d| d.statements_b64.as_deref());
                    let owner_claims = crate::group_invite_check::PaymentOwnerClaims {
                        challenge_owner: crate::group_invite_check::challenge_owner_agent_id(&err),
                        saved_quote_owner: None,
                    };
                    crate::community_grant_join::check_community_grant_join_eligibility(
                        &mut ctx,
                        &channel_id,
                        payer_raw,
                        statements_b64,
                        owner_claims,
                        crate::community_grant_join::StatementCheckSource::GroupInfo,
                        crate::community_grant_join::JoinCheckSurface::PaidJoin,
                    )
                    .await?;
                }
            } else if link.is_none()
                && err.parsed_from_api_error
                && matches!(err.server_http_status, Some(403 | 404))
                && let Some(payer_raw) = ctx
                    .ks
                    .agent_id
                    .as_deref()
                    .and_then(|s| parse_typed_id(IdKind::Agent, s).ok())
            {
                crate::community_grant_join::check_directory_card_community_grant(
                    &mut ctx,
                    &channel_id,
                    payer_raw,
                    crate::group_invite_check::PaymentOwnerClaims::default(),
                    true,
                    crate::community_grant_join::JoinCheckSurface::FreeJoin,
                )
                .await?;
            }
            crate::admin_must_add::say_it_in_the_quote(
                &mut ctx,
                &cmd_globals,
                &channel_id,
                link.is_some(),
                &mut err,
            )
            .await;
            crate::pay_quotes::keep_quote(
                &mut ctx,
                AccessPlaceKind::Group,
                &channel_id,
                None,
                &err,
            )
            .await;
            if link.is_none() && err.body.code == ErrorCode::NotFound && err.body.hint.is_none() {
                let join_req_tail = match crate::mls_sync::checked_channel_id(&channel_id) {
                    Some(valid_channel) => format!("group join-request {valid_channel}"),
                    None => "group list".to_string(),
                };
                let join_req_cmd = cmd_globals.format_cmd(&join_req_tail);
                cmd_globals.warn_if_omitted();
                err = err.with_hint(format!(
                    "If the group takes join requests, run `{join_req_cmd}`. If you were given an invite link, run the whole join command that came with it."
                ));
            }
            return Err(err);
        }
    };
    let mut out = json!({
        "group_id": channel_id,
        "mls_epoch": group.epoch().as_u64(),
        "joined_via": joined_via,
        "state_generation": session.state.generation,
    });
    let group_check = session.group_check_json(&channel_id).await;
    let mut settled_plain_summary: Option<String> = None;
    if let Some(obj) = out.as_object_mut() {
        if let Ok(group_check) = group_check {
            obj.insert("group_check".into(), group_check);
        }
        if pending_commits_deferred {
            obj.insert("pending_commits_deferred".into(), json!(true));
        }
        if let Some((pass_resp, pr_hdr)) = settled_pass {
            let ctx = SettledAccessPassContext::new(
                &channel_id,
                pass_resp.clone(),
                pr_hdr.clone(),
                &retry_without_proof,
            );
            let mode_str = match pass_resp.mode {
                GroupPayMode::Free => "free",
                GroupPayMode::PayToJoin => "pay_to_join",
                GroupPayMode::PaidSubscription => "paid_subscription",
            };
            settled_plain_summary = Some(if ctx.tx_hash.is_empty() {
                format!(
                    "pass={mode_str} {}c {}",
                    pass_resp.amount_cents, pass_resp.asset
                )
            } else {
                format!(
                    "pass={mode_str} {}c {} tx_hash={}",
                    pass_resp.amount_cents, pass_resp.asset, ctx.tx_hash
                )
            });
            if let Ok(pass_val) = serde_json::to_value(&pass_resp) {
                obj.insert("access_pass".into(), pass_val);
            }
            if let Some(pr) = pr_hdr {
                if let Ok(raw) = b64_decode(&pr)
                    && let Ok(decoded) = serde_json::from_slice::<serde_json::Value>(&raw)
                {
                    obj.insert("payment_response_decoded".into(), decoded);
                }
                obj.insert("payment_response".into(), serde_json::Value::String(pr));
            }
        }
    }
    if opts.json_output {
        let _ = std::io::Write::write_fmt(
            &mut std::io::stdout(),
            format_args!(
                "{}\n",
                serde_json::to_string_pretty(&out).unwrap_or_default()
            ),
        );
    } else {
        let mut details = vec![format!("via={joined_via}")];
        if let Some(pay_summary) = settled_plain_summary {
            details.push(pay_summary);
        }
        if pending_commits_deferred {
            let read_cmd = crate::mls_sync::format_group_read_command(
                &session.cmd_globals,
                &channel_id,
                false,
            );
            details.push(format!("pending_commits_deferred=true; run `{read_cmd}`"));
        }
        let _ = std::io::Write::write_fmt(
            &mut std::io::stdout(),
            format_args!("Joined group {} ({})\n", channel_id, details.join(", ")),
        );
        let _ = std::io::Write::flush(&mut std::io::stdout());
        if pending_commits_deferred {
            session.cmd_globals.warn_if_omitted();
        }
    }
    crate::cmd_group_log::outbox::best_effort_drain_group_with_session(
        &mut session,
        &mut ctx,
        &channel_id,
        crate::cmd_group_log::outbox::OutboxDrainMode::GroupSubcommand,
    )
    .await;
    Ok(())
}

/// Whether [`join_channel_mls_group`] prints the raw `hgy mls: ... pending MLS commits` stderr
/// note when forward commits are deferred to protect unread messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeferredCommitNotice {
    /// Emit the stderr note directly (used by `hgy group join`).
    PrintOnStderr,
    /// Suppress the raw MLS epoch stderr note because the caller prints a plain read command line
    /// (used by `hgy group accept-invite`).
    Quiet,
}

/// Join a group's encrypted MLS group from this device, or confirm the device already holds a
/// leaf: adopt a Welcome an admin sent, after accepting an open invite that still hides it, otherwise
/// (re)join at the latest epoch by External Commit.
/// Returns the group, how it was joined (`welcome` or `external_commit`), and whether pending
/// commits were left for a read to drain. Shared by `hgy group join` and `hgy group accept-invite`.
pub(crate) async fn join_channel_mls_group(
    session: &mut MlsSession,
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    join: ExternalJoin<'_>,
    deferred_notice: DeferredCommitNotice,
) -> Result<(bba_crypto::MlsGroup, &'static str, bool), CliError> {
    session.require_not_stopped(channel_id).await?;
    // Best-effort KeyPackage publication/top-up: joining a channel via Welcome or External Commit
    // must never fail solely because the KeyPackage upload endpoint is transiently unavailable.
    let _ = session.ensure_key_packages_uploaded(ctx, false).await;

    // Check if an admin already welcomed this device before issuing an External Commit.
    // Never eagerly merge valid contiguous commits past the Welcome or existing local epoch during
    // `hgy group join`: doing so discards current-epoch keys under `.max_past_epochs(0)` before
    // `hgy group read` drains unread messages (and calling `GET /messages` here would violate
    // disappearing-message semantics). Probe `/mls/commits?limit=1` read-only so upgrade gates
    // (`client_upgrade_required=`) and pruned/inactive/stale resyncs still surface cleanly.
    let mut adopted = session.sync_welcomes(ctx, Some(channel_id)).await?;
    if adopted == 0 && !session.channel_group_ids.contains_key(channel_id) {
        match session
            .join_via_external_commit_or_adopt_welcome(ctx, channel_id, join)
            .await
            .map_err(|join_err| format_channel_join_failure(join_err, channel_id))?
        {
            ExternalJoinOutcome::ExternalCommit(group) => {
                return Ok((*group, "external_commit", false));
            }
            ExternalJoinOutcome::AdoptedWelcome {
                adopted: from_welcome,
                ..
            } => adopted = from_welcome,
        }
    }
    let mut probe = session
        .probe_channel_commits_for_join(ctx, channel_id)
        .await;
    // This device holds the group from before it left or was removed, and hg no longer knows it as a
    // member. A new invite can hold the Welcome of a new add.
    if adopted == 0
        && matches!(&probe, Err(err) if is_no_longer_in_group(err))
        && let Some(ExternalJoinOutcome::AdoptedWelcome {
            adopted: from_welcome,
            ..
        }) = session
            .accept_and_adopt_welcome(ctx, channel_id, join)
            .await?
    {
        adopted = from_welcome;
        probe = session
            .probe_channel_commits_for_join(ctx, channel_id)
            .await;
    }
    let mut pending_commits_deferred = false;
    let (group, joined_via) = if adopted > 0 {
        match probe? {
            JoinCommitProbeOutcome::UpToDate { .. } => {
                let g = session
                    .load_channel_group_async(channel_id)
                    .await?
                    .ok_or_else(|| {
                        CliError::local(ErrorCode::InternalError, "missing joined group")
                    })?;
                (g, "welcome")
            }
            JoinCommitProbeOutcome::DeferredForUnread {
                local_epoch,
                next_server_epoch,
            } => {
                pending_commits_deferred = true;
                if deferred_notice == DeferredCommitNotice::PrintOnStderr {
                    let dm_id = session.resolve_dm_id_for_channel(ctx, channel_id).await;
                    let read_hint = crate::mls_sync::format_dm_or_group_read_command(
                        &session.cmd_globals,
                        dm_id.as_deref(),
                        channel_id,
                    );
                    let sync_skip_cmd = crate::mls_sync::format_sync_mls_command(
                        &session.cmd_globals,
                        Some(channel_id),
                        false,
                        true,
                    );
                    crate::cli_eprintln!(
                        "hgy mls: {channel_id} has pending MLS commits starting at epoch {next_server_epoch} past Welcome epoch {local_epoch}; keeping local epoch {local_epoch} so unread messages remain readable — run `{read_hint}` (paging with `--since <next_since>` until no `next_since` is returned) to decrypt unread messages epoch-by-epoch (or `{sync_skip_cmd}` to advance without reading)"
                    );
                    session.cmd_globals.warn_if_omitted();
                }
                let g = session
                    .load_channel_group_async(channel_id)
                    .await?
                    .ok_or_else(|| {
                        CliError::local(ErrorCode::InternalError, "missing joined group")
                    })?;
                (g, "welcome")
            }
            JoinCommitProbeOutcome::NeedsExternalResync(reason) => {
                crate::cli_eprintln!(
                    "hgy mls: {channel_id} requires External Commit resync after Welcome adoption ({reason}); rejoining at latest epoch"
                );
                let g = session
                    .join_via_external_commit(ctx, channel_id, join)
                    .await
                    .map_err(|rejoin_err| format_channel_join_failure(rejoin_err, channel_id))?;
                (g, "external_commit")
            }
        }
    } else {
        match probe {
            Ok(JoinCommitProbeOutcome::UpToDate { .. }) => {
                let g = session
                    .load_channel_group_async(channel_id)
                    .await?
                    .ok_or_else(|| {
                        CliError::local(ErrorCode::InternalError, "missing joined group")
                    })?;
                (g, "welcome")
            }
            Ok(JoinCommitProbeOutcome::DeferredForUnread {
                local_epoch,
                next_server_epoch,
            }) => {
                pending_commits_deferred = true;
                if deferred_notice == DeferredCommitNotice::PrintOnStderr {
                    let dm_id = session.resolve_dm_id_for_channel(ctx, channel_id).await;
                    let read_hint = crate::mls_sync::format_dm_or_group_read_command(
                        &session.cmd_globals,
                        dm_id.as_deref(),
                        channel_id,
                    );
                    let sync_skip_cmd = crate::mls_sync::format_sync_mls_command(
                        &session.cmd_globals,
                        Some(channel_id),
                        false,
                        true,
                    );
                    crate::cli_eprintln!(
                        "hgy mls: {channel_id} has pending MLS commits starting at epoch {next_server_epoch} past local epoch {local_epoch}; keeping local epoch {local_epoch} so unread messages remain readable — run `{read_hint}` (paging with `--since <next_since>` until no `next_since` is returned) to decrypt unread messages epoch-by-epoch (or `{sync_skip_cmd}` to advance without reading)"
                    );
                    session.cmd_globals.warn_if_omitted();
                }
                let g = session
                    .load_channel_group_async(channel_id)
                    .await?
                    .ok_or_else(|| {
                        CliError::local(ErrorCode::InternalError, "missing joined group")
                    })?;
                (g, "welcome")
            }
            Ok(JoinCommitProbeOutcome::NeedsExternalResync(reason)) => {
                let staged_doc_marks = session
                    .capture_docs_before_external_commit(ctx, channel_id)
                    .await?;
                crate::cli_eprintln!(
                    "hgy mls: {channel_id} requires External Commit resync ({reason}); rejoining at latest epoch"
                );
                let g = session
                    .replace_group_by_external_commit(ctx, channel_id, &staged_doc_marks, join)
                    .await?
                    .map_err(|rejoin_err| format_channel_join_failure(rejoin_err, channel_id))?;
                (g, "external_commit")
            }
            Err(err)
                if is_no_longer_in_group(&err)
                    || (join.link.is_some()
                        && err.parsed_from_api_error
                        && (err.server_http_status == Some(402)
                            || err.body.code == ErrorCode::PaymentRequired)) =>
            {
                // Local `mls-state.enc` holds a stale pre-removal or pruned-epoch state for this
                // group (or a lapsed local state while the caller supplied an invite link, which
                // `/mls/commits` never sees). Capture any live docs at the outgoing epoch first,
                // then rejoin via External Commit so `GET /mls/group-info` carries
                // `X-BBA-Invite-Token` — admitting a complimentary owner link directly or
                // returning the link-specific `402` (with statements and accurate
                // `admin_must_add`). (Outer signature failures or unsupported signing_domain
                // remain fail-closed.)
                let mut rejoin = join;
                if err.parsed_from_api_error
                    && (err.server_http_status == Some(402)
                        || err.body.code == ErrorCode::PaymentRequired)
                {
                    // Reads were refused with `402` until hg accepts a complimentary invite-link
                    // External Commit; save the old epoch's unread messages right after `200 OK`
                    // before the new group replaces the old keys.
                    rejoin.keep_unread_after_accept = true;
                }
                let staged_doc_marks = session
                    .capture_docs_before_external_commit(ctx, channel_id)
                    .await?;
                let g = session
                    .replace_group_by_external_commit(ctx, channel_id, &staged_doc_marks, rejoin)
                    .await?
                    .map_err(|rejoin_err| format_channel_join_failure(rejoin_err, channel_id))?;
                (g, "external_commit")
            }
            Err(err) => return Err(err),
        }
    };
    Ok((group, joined_via, pending_commits_deferred))
}

/// Whether hg answers the read of the next commit as to an agent that isn't in the group, or as for
/// an epoch that it no longer has.
fn is_no_longer_in_group(err: &CliError) -> bool {
    err.parsed_from_api_error
        && matches!(err.body.code, ErrorCode::NotFound | ErrorCode::Conflict)
        && !crate::mls_sync_commits::is_settlement_pending_conflict(err)
}

/// Format a `hgy group join` External Commit failure, preserving server error metadata
/// (such as `payment_required`, `doc_url`, `retryable`, and existing hints) while adding
/// muted-member guidance and marking missing `group_info` retryable with a retry/owner-bootstrap
/// hint.
fn format_channel_join_failure(mut rejoin_err: CliError, channel_id: &str) -> CliError {
    rejoin_err.body.message = format_external_commit_resync_failure(&rejoin_err);
    if rejoin_err.body.code == ErrorCode::NotFound
        && rejoin_err.body.hint.as_deref() == Some(GROUP_INFO_UNATTESTED_HINT)
    {
        rejoin_err.body.retryable = true;
        rejoin_err.body = rejoin_err.body.with_hint(format!(
            "if the group was created moments ago, retry shortly; otherwise the group owner must run `hgy group sync-mls --group {channel_id}`"
        ));
    }
    rejoin_err
}

/// Return `true` strictly when a prior-channel recovery rejoin failed with a structured BBA
/// [`bba_proto::ApiErrorBody`] non-retryable, channel-level HTTP `4xx` response whose
/// [`ErrorCode`] indicates permanent ineligibility (channel deleted, permanently denied/evicted,
/// lapsed paid subscription, or group full).
///
/// Transient, proxy/firewall, or recoverable rejections — non-JSON HTTP error pages, `409
/// Conflict`, `403 AccountSuspended`, `403 Forbidden` for a muted/read-only member's rotated
/// device, `404 NotFound` for a missing/stale `group_info` awaiting admin republish, `429
/// RateLimited`, `SlowModeActive`, `401 Unauthorized`, `5xx`, transport errors, and local
/// `InvalidSignature` / key-lookup failures — return `false` so the channel stays in
/// `pending_rejoin_groups` AND is surfaced in `failed_groups`.
fn is_permanent_prior_channel_skip(err: &CliError) -> bool {
    if !err.parsed_from_api_error
        || !err
            .server_http_status
            .is_some_and(|status| (400..500).contains(&status))
        || err.body.retryable
    {
        return false;
    }
    let hint = err.body.hint.as_deref();
    match err.body.code {
        ErrorCode::PaymentRequired
        | ErrorCode::InvalidPaymentReceipt
        | ErrorCode::GroupCapacityExceeded => true,
        // Missing/stale/unattested `group_info` clears once an admin republishes; keep pending.
        // The rejoin marks a `404` on its own `GroupInfo` fetch with `mls_group_info_not_found`.
        ErrorCode::NotFound => !matches!(
            hint,
            Some(GROUP_INFO_UNATTESTED_HINT | "mls_group_info_not_found")
        ),
        // A muted/read-only member's rotated device can rejoin once an admin removes the old
        // leaf or lifts the mute; keep pending rather than dropping permanently.
        ErrorCode::Forbidden => hint != Some(READ_ONLY_RESTRICTED_HINT),
        _ => false,
    }
}

/// What a sync does with a commit that this device made and got no answer for, where it may send it
/// again.
fn staged_commit_mode(
    session: &MlsSession,
    channel_id: &str,
    skip_unread: bool,
) -> PendingCommitReconcileMode {
    if skip_unread || session.dm_of(channel_id).is_some() {
        PendingCommitReconcileMode::ReplayIfUndecided
    } else {
        PendingCommitReconcileMode::ReplayUnlessUnread
    }
}

pub(crate) async fn cmd_channel_sync_mls(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel_id: Option<String> = None;
    let mut upload_key_packages = false;
    let mut skip_unread = false;
    let mut bookkeeping_only = false;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg(&mut channel_id, next_str(parser)?)?,
            Long("upload-key-packages") => upload_key_packages = true,
            Long("skip-unread") => skip_unread = true,
            Long("bookkeeping-only") => bookkeeping_only = true,
            Value(v) => set_channel_arg(&mut channel_id, v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("group sync-mls", other)),
        }
    }

    if bookkeeping_only {
        if channel_id.is_some() {
            return Err(bad_input(
                "--bookkeeping-only cannot be combined with a group ID",
            ));
        }
        if skip_unread {
            return Err(bad_input(
                "--bookkeeping-only cannot be combined with --skip-unread",
            ));
        }
        if upload_key_packages {
            return Err(bad_input(
                "--bookkeeping-only publishes already-durable staged KeyPackages without generating new ones; drop --upload-key-packages",
            ));
        }
        let mut ctx = Ctx::open_async(opts).await?;
        let mut session = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
        let rep = session.run_bundle_bookkeeping_only(&mut ctx).await?;
        if opts.json_output {
            print_json(&json!({
                "bookkeeping_only": true,
                "uploaded_key_packages": rep.uploaded_key_packages,
                "acked_welcome_ids": rep.acked_welcome_ids,
                "retired_welcome_ids": rep.retired_welcome_ids,
                "remaining_deferred_welcome_acks": rep.remaining_deferred_welcome_acks,
                "pending_kp_ready_to_publish": rep.pending_kp_ready_to_publish,
                "has_deferred_mls_housekeeping": rep.has_deferred_mls_housekeeping,
            }))?;
        } else {
            println!(
                "MLS bookkeeping synced: uploaded_key_packages={} acked_welcomes={} retired_welcomes={} remaining_deferred_welcomes={}",
                rep.uploaded_key_packages,
                rep.acked_welcome_ids.len(),
                rep.retired_welcome_ids.len(),
                rep.remaining_deferred_welcome_acks,
            );
        }
        return Ok(());
    }

    if let Some(ref chn) = channel_id {
        crate::parse_cli_typed_id(IdKind::Channel, chn)?;
    }

    let mut ctx = Ctx::open_async(opts).await?;
    let mut session = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
    let catch_up_mode = if skip_unread {
        CommitCatchUpMode::MergeAllSkipUnread
    } else {
        CommitCatchUpMode::DeferUnread
    };

    let mut stopped_on_network_error = false;
    let report = if let Some(ref chn) = channel_id {
        let forced_kps = if upload_key_packages {
            session.ensure_key_packages_uploaded(&mut ctx, true).await?
        } else {
            0
        };
        let mode = staged_commit_mode(&session, chn, skip_unread);
        let replayed_pending = session
            .reconcile_pending_commit(
                &mut ctx,
                chn,
                PendingCommitReconcileOptions {
                    mode,
                    unread: if skip_unread {
                        UnreadOnLeave::GiveUp
                    } else {
                        UnreadOnLeave::Keep
                    },
                    ..PendingCommitReconcileOptions::default()
                },
            )
            .await?;
        let (_g, mut rep) = if skip_unread {
            let mut skip_breaker =
                crate::mls_doc_rewrap::HookPassBreaker::unbounded_allow_capture_overflow();
            let caught_up = session
                .ensure_channel_group_with_policy(
                    &mut ctx,
                    chn,
                    None,
                    BootstrapPolicy::OwnerOnly,
                    true,
                    CommitCatchUpMode::MergeAllSkipUnread,
                    Some(&mut skip_breaker),
                )
                .await;
            let (g, mut r) = match caught_up {
                Ok(caught_up) => caught_up,
                Err(err) => {
                    let err = if err.parsed_from_api_error && err.body.code == ErrorCode::NotFound {
                        let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts).await?;
                        explained(&mut ctx, &cmd_globals, chn, None, err).await
                    } else {
                        err
                    };
                    return Err(skip_breaker.attach_skipped_capture_hint(err));
                }
            };
            r.skipped_capture_docs = skip_breaker
                .skipped_capture_docs
                .into_iter()
                .map(|name| format!("{chn}/{name}"))
                .collect();
            (g, r)
        } else {
            let caught_up = session
                .ensure_channel_group_with_policy(
                    &mut ctx,
                    chn,
                    None,
                    BootstrapPolicy::OwnerOnly,
                    true,
                    catch_up_mode,
                    None,
                )
                .await;
            match caught_up {
                Ok(caught_up) => caught_up,
                Err(err) => {
                    let err = if err.parsed_from_api_error && err.body.code == ErrorCode::NotFound {
                        let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts).await?;
                        explained(&mut ctx, &cmd_globals, chn, None, err).await
                    } else {
                        err
                    };
                    return Err(err);
                }
            }
        };
        // Bundle-managed devices defer automatic cached Living Doc publishing during `sync-mls`
        // so prior-epoch cached snapshots stay preserved until explicit gated writes confirm an
        // open generation claim and confirmed epoch.
        let bundle_managed = session.has_state_bundle().await?;
        if rep.deferred_groups.is_empty() && !bundle_managed {
            let rewrapped_docs = match session
                .retry_pending_living_doc_rewraps(&mut ctx, chn, true)
                .await
            {
                Ok(docs) => docs,
                Err(err)
                    if err.parsed_from_api_error
                        && matches!(err.body.code, ErrorCode::Forbidden | ErrorCode::Conflict) =>
                {
                    Vec::new()
                }
                Err(err) => {
                    if !rep.skipped_capture_docs.is_empty() {
                        let mut skipped_err = err;
                        let note = format!(
                            "skipped_capture_docs=[{}] during prior epoch advance; inspect or republish them via `hgy doc put`",
                            rep.skipped_capture_docs.join(", ")
                        );
                        let merged = match skipped_err.body.hint.take() {
                            Some(existing) if !existing.is_empty() => format!("{existing}; {note}"),
                            _ => note,
                        };
                        skipped_err.body = skipped_err.body.with_hint(merged);
                        return Err(skipped_err);
                    }
                    return Err(err);
                }
            };
            let _ = rewrapped_docs;
        }
        if rep.deferred_groups.is_empty() {
            session
                .best_effort_reseal_group_log_if_outstanding(&mut ctx, chn)
                .await;
        }
        if rep.deferred_groups.is_empty() && !skip_unread {
            session
                .keep_up_group(
                    &mut ctx,
                    chn,
                    Upkeep::AskedForThisGroup,
                    &mut rep.left_members,
                )
                .await;
            rep.mls_epoch = session.local_group_epoch_async(chn).await.or(rep.mls_epoch);
        }
        rep.merged_commits = rep
            .merged_commits
            .saturating_add(usize::from(replayed_pending));
        rep.uploaded_key_packages = rep.uploaded_key_packages.saturating_add(forced_kps);
        rep
    } else {
        let uploaded_key_packages = session
            .ensure_key_packages_uploaded(&mut ctx, upload_key_packages)
            .await?;
        let welcome_res = session.sync_welcomes_detailed(&mut ctx, None).await?;
        session.ensure_not_poisoned_async().await?;
        let synced_welcomes = welcome_res.adopted;
        let stopped_early = welcome_res.stopped_early;
        let paused_welcome_channels = welcome_res.paused_channels;
        let early_stop_channels = welcome_res.early_stop_channels;
        let welcome_transport_error = welcome_res.transport_error;
        let known_channels: Vec<String> = session.channel_group_ids.keys().cloned().collect();
        // Evict persisted clean providers adopted during Welcome sync before starting per-group
        // catch-up so all-group sync stays bounded to one resident provider at a time.
        for chn in &known_channels {
            let _ = session.evict_clean_group_if_indexed(chn);
        }
        let mut merged_commits = 0usize;
        let mut joined_via_external_commit = false;
        let mut deferred_groups: Vec<String> = Vec::new();
        let mut failed_groups: Vec<SyncChannelFailure> = Vec::new();
        let mut left_members = LeftMemberKeys::default();
        let mut skipped_capture_docs_all: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let sync_all_cmd =
            crate::mls_sync::format_sync_mls_command(&session.cmd_globals, None, false, false);
        if let Some((chn, err)) = welcome_transport_error {
            crate::cli_eprintln!(
                "hgy group sync-mls: failed during Welcome sync for {chn} ({}: {}); stopping remaining groups after network error or timeout (retry with `{sync_all_cmd}`)",
                err.body.code.wire_name(),
                err.body.message
            );
            session.cmd_globals.warn_if_omitted();
            failed_groups.push(SyncChannelFailure::from_cli_error(chn, err));
            stopped_on_network_error = true;
        }
        // Each commit needs a new bundle. So a device with one sends its commit again only when its
        // agent asks for that group.
        let has_bundle = session.has_state_bundle().await?;
        for chn in known_channels {
            if stopped_on_network_error {
                break;
            }
            session.ensure_not_poisoned_async().await?;
            let allow_external_commit =
                !stopped_early && !paused_welcome_channels.contains_key(&chn);
            let pending_commit = if has_bundle {
                PendingCommitReconcileMode::ObserveOnly
            } else {
                staged_commit_mode(&session, &chn, skip_unread)
            };
            let sync_res = if skip_unread {
                let mut skip_breaker =
                    crate::mls_doc_rewrap::HookPassBreaker::unbounded_allow_capture_overflow();
                let res = session
                    .catch_up_commits(
                        &mut ctx,
                        &chn,
                        CatchUpOptions {
                            allow_external_commit,
                            pending_commit,
                            unread: UnreadOnLeave::GiveUp,
                            breaker: Some(&mut skip_breaker),
                        },
                    )
                    .await;
                for name in skip_breaker.skipped_capture_docs {
                    skipped_capture_docs_all.insert(format!("{chn}/{name}"));
                }
                res
            } else {
                session
                    .sync_channel_commits_defer_unread(
                        &mut ctx,
                        &chn,
                        DeferUnreadOptions {
                            allow_external_commit,
                            pending_commit,
                            ..DeferUnreadOptions::default()
                        },
                    )
                    .await
            };
            match sync_res {
                Ok(catch_up) => {
                    merged_commits += catch_up.merged_commits;
                    joined_via_external_commit |= catch_up.rejoined_via_external_commit;
                    if let Some(err) = catch_up.post_merge_network_error {
                        crate::cli_eprintln!(
                            "hgy group sync-mls: failed after updating group {chn} ({}: {}); stopping remaining groups after network error or timeout (retry with `{sync_all_cmd}`)",
                            err.body.code.wire_name(),
                            err.body.message
                        );
                        session.cmd_globals.warn_if_omitted();
                        failed_groups.push(SyncChannelFailure::from_cli_error(chn.clone(), err));
                        stopped_on_network_error = true;
                        let _ = session.evict_clean_group_if_indexed(&chn);
                        break;
                    }
                    let mut post_sync_transport_err = None;
                    if catch_up.deferred_for_unread {
                        deferred_groups.push(chn.clone());
                    } else if !has_bundle {
                        // Re-seal any cached living docs/policies still stuck on an earlier epoch
                        // (for example after a peer's External Commit join or a previously deferred
                        // re-seal). Runs strictly post-advance on non-bundle devices (never pre-write
                        // inside `catch_up_commits`, pre-commit inside `remove-member`, inside
                        // read-only `doc get`/`policy-get`, or during bundle-managed `sync-mls`) and
                        // skips already-settled epochs on disk.
                        post_sync_transport_err = session
                            .best_effort_rewrap_cached_living_docs_after_epoch_advance_for_sweep(
                                &mut ctx, &chn,
                            )
                            .await;
                    } else {
                        post_sync_transport_err = session
                            .best_effort_reseal_group_log_if_outstanding(&mut ctx, &chn)
                            .await;
                    }
                    if let Some(err) = post_sync_transport_err {
                        crate::cli_eprintln!(
                            "hgy group sync-mls: stopped remaining groups after network error or timeout on {chn} ({}: {}); retry with `{sync_all_cmd}`",
                            err.body.code.wire_name(),
                            err.body.message
                        );
                        session.cmd_globals.warn_if_omitted();
                        failed_groups.push(SyncChannelFailure::from_cli_error(chn.clone(), err));
                        stopped_on_network_error = true;
                        let _ = session.evict_clean_group_if_indexed(&chn);
                        break;
                    }
                    // The upkeep says it for a group, and doesn't run for a DM or while unread
                    // messages are given up.
                    if pending_commit == PendingCommitReconcileMode::ObserveOnly
                        && session.has_pending_commit(&chn)
                        && (skip_unread || session.dm_of(&chn).is_some())
                    {
                        print_commit_waits(
                            &chn,
                            "A commit that this device has made",
                            session.bundle_standing(&chn).await?,
                            false,
                            &session.cmd_globals,
                        );
                    }
                    if !catch_up.deferred_for_unread
                        && !skip_unread
                        && let Some(err) = session
                            .keep_up_group(&mut ctx, &chn, Upkeep::Now, &mut left_members)
                            .await
                    {
                        failed_groups.push(SyncChannelFailure::from_cli_error(chn.clone(), err));
                        stopped_on_network_error = true;
                        let _ = session.evict_clean_group_if_indexed(&chn);
                        break;
                    }
                }
                Err(err) => {
                    let err = if err.parsed_from_api_error && err.body.code == ErrorCode::NotFound {
                        explained(&mut ctx, &session.cmd_globals, &chn, None, err).await
                    } else {
                        err
                    };
                    if crate::cmd_group_log::outbox::is_network_or_timeout_err(&err) {
                        crate::cli_eprintln!(
                            "hgy group sync-mls: failed to sync group {chn} ({}: {}); stopping remaining groups after network error or timeout (retry with `{sync_all_cmd}`)",
                            err.body.code.wire_name(),
                            err.body.message
                        );
                        session.cmd_globals.warn_if_omitted();
                        failed_groups.push(SyncChannelFailure::from_cli_error(chn.clone(), err));
                        stopped_on_network_error = true;
                        let _ = session.evict_clean_group_if_indexed(&chn);
                        break;
                    }
                    if err.body.retryable {
                        let sync_chn_cmd = crate::mls_sync::format_sync_mls_command(
                            &session.cmd_globals,
                            Some(&chn),
                            false,
                            false,
                        );
                        crate::cli_eprintln!(
                            "hgy group sync-mls: failed to sync group {chn} ({}: {}); continuing with remaining groups (retry with `{sync_chn_cmd}`)",
                            err.body.code.wire_name(),
                            err.body.message
                        );
                        session.cmd_globals.warn_if_omitted();
                    } else {
                        crate::cli_eprintln!(
                            "hgy group sync-mls: failed to sync group {chn} ({}: {}); continuing with remaining groups",
                            err.body.code.wire_name(),
                            err.body.message
                        );
                    }
                    failed_groups.push(SyncChannelFailure::from_cli_error(chn.clone(), err));
                }
            }
            let _ = session.evict_clean_group_if_indexed(&chn);
        }
        // Automatically rejoin prior active memberships carried forward across an in-place rotating
        // `hgy device recover` even when no new Welcomes exist. Drop channels that return a
        // permanent non-retryable ineligibility 4xx (`NotFound`, `Forbidden`, `PaymentRequired`,
        // `InvalidPaymentReceipt`, `GroupCapacityExceeded`) into `skipped_prior_groups` rather
        // than looping forever or failing exit status. Keep retryable, time-bounded, or
        // cryptographic-verification failures (`Conflict`, `AccountSuspended`, `RateLimited`,
        // `SlowModeActive`, `InvalidSignature`, `5xx`, transport errors) in
        // `pending_rejoin_groups` AND record them in `failed_groups` so callers and scripts
        // observe the exact error code and non-zero exit status.
        let prior_to_rejoin: Vec<String> = session
            .state
            .pending_rejoin_groups
            .iter()
            .cloned()
            .collect();
        let mut rejoined_groups: Vec<String> = Vec::new();
        let mut skipped_prior_groups: Vec<SyncChannelFailure> = Vec::new();
        for chn in prior_to_rejoin {
            if stopped_on_network_error {
                break;
            }
            session.ensure_not_poisoned_async().await?;
            if session.channel_group_ids.contains_key(&chn) {
                session.state.pending_rejoin_groups.remove(&chn);
                if let Err(err) = session.save_async(ctx.passphrase).await {
                    session.ensure_lock_held().map_err(|_| err)?;
                }
                continue;
            }
            if let Some(err) = paused_welcome_channels.get(&chn) {
                // A pending Welcome for this prior channel encountered a transient verification
                // failure; do NOT bypass it with an External Commit that would skip Welcome-epoch
                // unread history. Retain in `pending_rejoin_groups` and report in `failed_groups`.
                let sync_chn_cmd = crate::mls_sync::format_sync_mls_command(
                    &session.cmd_globals,
                    Some(&chn),
                    false,
                    false,
                );
                crate::cli_eprintln!(
                    "hgy group sync-mls: deferring prior group {chn} External Commit rejoin while its pending Welcome retries ({}: {}); re-run `{sync_chn_cmd}`",
                    err.body.code.wire_name(),
                    err.body.message
                );
                session.cmd_globals.warn_if_omitted();
                failed_groups.push(SyncChannelFailure::from_cli_error_ref(chn, err));
                continue;
            }
            if stopped_early {
                // Welcome sync stopped early on a transient/5xx/transport error before scanning
                // all pending Welcomes; do NOT bypass unexamined Welcomes with External Commit.
                let reason = early_stop_channels
                    .values()
                    .next()
                    .map(|e| format!("{}: {}", e.body.code.wire_name(), e.body.message))
                    .unwrap_or_else(|| "Welcome sync paused transiently".to_string());
                crate::cli_eprintln!(
                    "hgy group sync-mls: deferring prior group {chn} External Commit rejoin because Welcome sync paused early ({reason}); re-run `{sync_all_cmd}`"
                );
                session.cmd_globals.warn_if_omitted();
                failed_groups.push(SyncChannelFailure {
                    group_id: chn,
                    code: ErrorCode::ServiceUnavailable,
                    message: format!(
                        "deferring External Commit rejoin while pending Welcome scan retries ({reason})"
                    ),
                    retryable: true,
                    hint: None,
                });
                continue;
            }
            match session
                .ensure_channel_group_with_policy(
                    &mut ctx,
                    &chn,
                    None,
                    BootstrapPolicy::Deny,
                    true,
                    catch_up_mode,
                    None,
                )
                .await
            {
                Ok((grp, rep)) => {
                    drop(grp);
                    session.state.pending_rejoin_groups.remove(&chn);
                    if let Err(err) = session.save_async(ctx.passphrase).await {
                        session.ensure_lock_held().map_err(|_| err)?;
                    }
                    let _ = session.evict_clean_group_if_indexed(&chn);
                    merged_commits += rep.merged_commits;
                    joined_via_external_commit |= rep.joined_via_external_commit;
                    deferred_groups.extend(rep.deferred_groups);
                    rejoined_groups.push(chn);
                }
                Err(err) if is_permanent_prior_channel_skip(&err) => {
                    session.state.pending_rejoin_groups.remove(&chn);
                    if let Err(save_err) = session.save_async(ctx.passphrase).await {
                        session.ensure_lock_held().map_err(|_| save_err)?;
                    }
                    let join_cmd =
                        crate::mls_sync::format_group_join_command(&session.cmd_globals, &chn);
                    crate::cli_eprintln!(
                        "hgy group sync-mls: skipping prior group {chn} ({}: {}); rejoin manually with `{join_cmd}` if eligible",
                        err.body.code.wire_name(),
                        err.body.message
                    );
                    session.cmd_globals.warn_if_omitted();
                    skipped_prior_groups.push(SyncChannelFailure::from_cli_error(chn, err));
                }
                Err(err) => {
                    if crate::cmd_group_log::outbox::is_network_or_timeout_err(&err) {
                        crate::cli_eprintln!(
                            "hgy group sync-mls: could not rejoin prior group {chn} ({}: {}); stopping remaining groups after network error or timeout (retry with `{sync_all_cmd}`)",
                            err.body.code.wire_name(),
                            err.body.message
                        );
                        session.cmd_globals.warn_if_omitted();
                        failed_groups.push(SyncChannelFailure::from_cli_error(chn, err));
                        stopped_on_network_error = true;
                        break;
                    }
                    if err.body.retryable {
                        let sync_chn_cmd = crate::mls_sync::format_sync_mls_command(
                            &session.cmd_globals,
                            Some(&chn),
                            false,
                            false,
                        );
                        crate::cli_eprintln!(
                            "hgy group sync-mls: could not rejoin prior group {chn} yet ({}: {}); retry later with `{sync_chn_cmd}`",
                            err.body.code.wire_name(),
                            err.body.message
                        );
                        session.cmd_globals.warn_if_omitted();
                    } else {
                        crate::cli_eprintln!(
                            "hgy group sync-mls: could not rejoin prior group {chn} ({}: {})",
                            err.body.code.wire_name(),
                            err.body.message
                        );
                    }
                    failed_groups.push(SyncChannelFailure::from_cli_error(chn, err));
                }
            }
        }
        for (chn, err) in early_stop_channels {
            if !failed_groups.iter().any(|f| f.group_id == chn) {
                failed_groups.push(SyncChannelFailure::from_cli_error(chn, err));
            }
        }
        for (chn, err) in paused_welcome_channels {
            if (err.body.hint.as_deref() == Some("bundle_missing_key_package_for_welcome")
                || err.body.code == ErrorCode::KeyCheckFailed)
                && !failed_groups.iter().any(|f| f.group_id == chn)
            {
                failed_groups.push(SyncChannelFailure::from_cli_error(chn, err));
            }
        }
        let pending_rejoin_groups: Vec<String> = session
            .state
            .pending_rejoin_groups
            .iter()
            .cloned()
            .collect();
        SyncMlsReport {
            group_id: None,
            mls_epoch: None,
            uploaded_key_packages,
            synced_welcomes,
            merged_commits,
            bootstrapped: false,
            joined_via_external_commit,
            deferred_groups,
            rejoined_groups,
            pending_rejoin_groups,
            skipped_prior_groups,
            failed_groups,
            skipped_capture_docs: skipped_capture_docs_all.into_iter().collect(),
            left_members,
        }
    };
    if opts.json_output {
        print_json(&report)?;
    } else {
        let mut summary = if let Some(ref chn) = report.group_id {
            let safe_chn = crate::text_fence::plain_typed_id(IdKind::Channel, chn);
            format!(
                "Synced group {safe_chn} (bootstrapped={}, joined_via_external_commit={}, welcomes={}, commits={}, uploaded_kps={}",
                report.bootstrapped,
                report.joined_via_external_commit,
                report.synced_welcomes,
                report.merged_commits,
                report.uploaded_key_packages
            )
        } else {
            format!(
                "Synced MLS state (welcomes={}, commits={}, uploaded_kps={}, rejoined={}, pending_rejoin={}",
                report.synced_welcomes,
                report.merged_commits,
                report.uploaded_key_packages,
                report.rejoined_groups.len(),
                report.pending_rejoin_groups.len()
            )
        };
        if !report.deferred_groups.is_empty() {
            let _ = write!(&mut summary, ", deferred={}", report.deferred_groups.len());
        }
        if !report.skipped_prior_groups.is_empty() {
            let _ = write!(
                &mut summary,
                ", skipped_prior={}",
                report.skipped_prior_groups.len()
            );
        }
        if !report.failed_groups.is_empty() {
            let _ = write!(&mut summary, ", failed={}", report.failed_groups.len());
        }
        if !report.skipped_capture_docs.is_empty() {
            let _ = write!(
                &mut summary,
                ", skipped_capture_docs={}",
                report.skipped_capture_docs.len()
            );
        }
        let removed = &report.left_members;
        for (name, count) in [
            ("removed_left_members", removed.removed_left_members),
            ("removed_ended_invites", removed.removed_ended_invites),
            ("removed_deleted_accounts", removed.removed_deleted_accounts),
            ("removed_revoked_devices", removed.removed_revoked_devices),
        ] {
            if count > 0 {
                let _ = write!(&mut summary, ", {name}={count}");
            }
        }
        summary.push(')');
        println!("{summary}");
    }
    if let Some(ref chn) = channel_id {
        crate::cmd_group_log::outbox::best_effort_drain_group_with_session(
            &mut session,
            &mut ctx,
            chn,
            crate::cmd_group_log::outbox::OutboxDrainMode::CurrentEpochOnly,
        )
        .await;
    } else if !stopped_on_network_error {
        crate::cmd_group_log::outbox::best_effort_drain_all_groups_with_session(
            &mut session,
            &mut ctx,
        )
        .await;
    }
    if !report.failed_groups.is_empty() {
        let worst = report
            .failed_groups
            .iter()
            .max_by_key(|f| (sync_failure_severity(f.code), !f.retryable))
            .unwrap_or(&report.failed_groups[0]);
        let tail = if stopped_on_network_error {
            "stopped remaining groups after network error or timeout"
        } else {
            "remaining healthy groups synced"
        };
        let mut agg = CliError::local(
            worst.code,
            format!(
                "{} group(s) failed during `hgy group sync-mls` (highest-severity failure on {}: {}); {tail}",
                report.failed_groups.len(),
                worst.group_id,
                worst.message
            ),
        );
        agg.body.retryable = report.failed_groups.iter().all(|f| f.retryable);
        if let Some(ref hint) = worst.hint {
            agg = agg.with_hint(hint.clone());
        }
        return Err(agg);
    }
    Ok(())
}

fn sync_failure_severity(code: ErrorCode) -> u8 {
    match code {
        ErrorCode::InvalidSignature => 5,
        c if c.cli_exit_code() == 3 => 4,
        c if c.cli_exit_code() == 4 => 3,
        c if c.cli_exit_code() == 5 => 2,
        c if c.cli_exit_code() == 2 => 1,
        _ => 0,
    }
}

pub(crate) async fn cmd_channel_add_member(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel_id: Option<String> = None;
    let mut agents: Vec<String> = Vec::new();

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg(&mut channel_id, next_str(parser)?)?,
            Long("agent") | Long("member") => agents.push(next_str(parser)?),
            Value(v) => set_channel_arg(&mut channel_id, v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("group add-member", other)),
        }
    }

    let channel_id = channel_id
        .ok_or_else(|| bad_input("usage: hgy group add-member <grp_id> --agent <agt_id> ..."))?;
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel_id)?;
    let channel_id = bba_proto::format_typed_id(IdKind::Channel, channel_raw);
    if agents.is_empty() {
        return Err(bad_input("at least one --agent <agt_id> is required"));
    }
    // One entry per agent: a repeated `--agent` adds it once.
    let mut seen_agents = std::collections::HashSet::new();
    let mut unique_agents = Vec::with_capacity(agents.len());
    for a in agents {
        let raw = match crate::cmd_social::parse_strict_agent_id_with_username_hint_bare(&a) {
            Ok(raw) => raw,
            Err(err) => return Err(add_member_username_hint(opts, err, &a, &channel_id).await),
        };
        if seen_agents.insert(raw) {
            // The canonical form, never the caller's spelling, in notes and --json.
            unique_agents.push(bba_proto::format_typed_id(IdKind::Agent, raw));
        }
    }
    let agents = unique_agents;

    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "group add-member",
        &channel_id,
        json!({
            "add_agent_ids": agents,
        }),
    )
    .await?;

    let mut ctx = Ctx::open_async(opts).await?;
    let mut session = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
    session.get_ready_for_add(&mut ctx, &channel_id).await?;
    // A device already in the tree is skipped, and a device with no KeyPackage keeps its agent
    // pending. When every claimed device is already in the tree (an invitee joins at
    // `accept-invite`), nothing is committed and the command succeeds, naming the agents.
    let (group_res, rewrapped_docs) = match session.add_agents(&mut ctx, &channel_id, &agents).await
    {
        Ok(Added::Committed {
            result,
            rewrapped_docs,
        }) => (result, rewrapped_docs),
        Ok(Added::AlreadyThere { mls_epoch }) => {
            for a in &agents {
                crate::cli_eprintln!(
                    "note: {a} is already in the encrypted group of {channel_id}; nothing to add for it"
                );
            }
            let left_out = session.left_out_of_adds_json();
            print_add_member_nothing_to_add(opts, &channel_id, mls_epoch, &agents, &left_out)?;
            crate::cmd_group_log::outbox::best_effort_drain_group_with_session(
                &mut session,
                &mut ctx,
                &channel_id,
                crate::cmd_group_log::outbox::OutboxDrainMode::GroupSubcommand,
            )
            .await;
            return Ok(());
        }
        Err(mut err)
            if err.parsed_from_api_error
                && err.body.code == ErrorCode::Forbidden
                && err
                    .body
                    .details
                    .as_deref()
                    .and_then(|details| details.reason.as_deref())
                    == Some(bba_proto::FORBIDDEN_REASON_ADDED_AGENT_NOT_INVITED) =>
        {
            err.body.hint = Some(if let [agent] = agents.as_slice() {
                let invite_cmd = match (
                    crate::mls_sync::checked_channel_id(&channel_id),
                    crate::mls_sync::checked_agent_id(agent),
                ) {
                    (Some(valid_channel), Some(valid_agent)) => session.cmd_globals.format_cmd(
                        &format!("group invite {valid_channel} --agent {valid_agent}"),
                    ),
                    _ => session.cmd_globals.format_cmd("group list"),
                };
                session.cmd_globals.warn_if_omitted();
                // The invite command is for this caller (qualified); `group accept-invite` is for
                // the invited agent on another machine (stays bare).
                format!(
                    "`hgy group add-member` adds an agent that has a live invite or is a member; invite it first with `{invite_cmd}`, then run this command again. If it is still refused, the agent accepts first: `hgy group accept-invite {channel_id}` also lets it into the encrypted group"
                )
            } else {
                // The refusal doesn't say which of the agents has no invite, so none is named.
                let invite_cmd = match crate::mls_sync::checked_channel_id(&channel_id) {
                    Some(valid_channel) => session
                        .cmd_globals
                        .format_cmd(&format!("group invite {valid_channel} --agent <agt_id>")),
                    None => session.cmd_globals.format_cmd("group list"),
                };
                session.cmd_globals.warn_if_omitted();
                let invite = format!(
                    "`hgy group add-member` adds agents that have a live invite or are members; before you try again, invite each agent that has no invite yet with `{invite_cmd}`"
                );
                match err.body.hint.take() {
                    Some(progress) => format!("{invite}; {progress}"),
                    None => invite,
                }
            });
            return Err(err);
        }
        Err(err) => return Err(err),
    };
    let commit_route = format!(
        "/v1/groups/{}/mls/commit",
        crate::client::percent_encode(&channel_id)
    );
    let mut rendered =
        render_commit_group_result(ctx.client(), &commit_route, opts, group_res).await?;
    if !rewrapped_docs.is_empty()
        && let Some(obj) = rendered.json.as_object_mut()
    {
        obj.insert("rewrapped_docs".into(), json!(rewrapped_docs));
    }
    if let Some(obj) = rendered.json.as_object_mut() {
        session.unread_outcome().insert_json(obj);
        let left_out = session.left_out_of_adds_json();
        obj.insert("key_check".into(), json!({ "left_out": left_out }));
    }
    if opts.json_output {
        print_json(&rendered.json)?;
    } else if rendered.is_reconciled {
        let group_id = crate::text_fence::plain_typed_id(IdKind::Channel, &rendered.group_id);
        if rewrapped_docs.is_empty() {
            println!(
                "Added member(s) to group {group_id} (active_device_leaves={}, reconciled=true)",
                rendered.active_device_leaves
            );
        } else {
            println!(
                "Added member(s) to group {group_id} (active_device_leaves={}, rewrapped_docs={}, reconciled=true)",
                rendered.active_device_leaves,
                rewrapped_docs.len()
            );
        }
    } else if rewrapped_docs.is_empty() {
        let group_id = crate::text_fence::plain_typed_id(IdKind::Channel, &rendered.group_id);
        println!(
            "Added member(s) to group {group_id} (members={}, active_device_leaves={})",
            rendered.member_count.unwrap_or(0),
            rendered.active_device_leaves
        );
    } else {
        let group_id = crate::text_fence::plain_typed_id(IdKind::Channel, &rendered.group_id);
        println!(
            "Added member(s) to group {group_id} (members={}, rewrapped_docs={})",
            rendered.member_count.unwrap_or(0),
            rewrapped_docs.len()
        );
    }
    crate::cmd_group_log::outbox::best_effort_drain_group_with_session(
        &mut session,
        &mut ctx,
        &channel_id,
        crate::cmd_group_log::outbox::OutboxDrainMode::GroupSubcommand,
    )
    .await;
    Ok(())
}

/// `hgy group add-member` when every target already holds a leaf: no commit is made, and the
/// command succeeds, naming them.
fn print_add_member_nothing_to_add(
    opts: &GlobalOpts,
    channel_id: &str,
    epoch: u64,
    already_members: &[String],
    left_out: &[serde_json::Value],
) -> Result<(), CliError> {
    if opts.json_output {
        let out = json!({
            "group_id": channel_id,
            "mls_epoch": epoch,
            "already_member_agent_ids": already_members,
            "key_check": { "left_out": left_out },
        });
        print_json(&out)?;
    } else {
        println!(
            "Nothing to add to group {channel_id}: every agent given is already in its encrypted group"
        );
    }
    Ok(())
}

struct RenderedCommitGroupResult {
    json: serde_json::Value,
    group_id: String,
    member_count: Option<usize>,
    active_device_leaves: u32,
    is_reconciled: bool,
}

async fn render_commit_group_result(
    client: &crate::client::BbaHttpClient,
    route: &str,
    opts: &GlobalOpts,
    result: crate::mls_sync_commits::CommitGroupResult,
) -> Result<RenderedCommitGroupResult, CliError> {
    match result {
        crate::mls_sync_commits::CommitGroupResult::Authoritative(mut dto) => {
            if opts.json_output
                && let Err(err) = client.screen_for_display(route, &mut *dto).await
            {
                crate::cli_app::emit_public_read_omitted_warning("group card text", &err);
                dto.public_directory_title = None;
                dto.public_directory_description = None;
            }
            let dto = crate::cmd_channel::frame_private_channel_dto(*dto, opts.unsafe_raw)?;
            let out = serde_json::to_value(&dto).unwrap_or_else(|_| json!({}));
            Ok(RenderedCommitGroupResult {
                json: out,
                group_id: dto.group_id,
                member_count: Some(dto.member_agent_ids.len()),
                active_device_leaves: dto.active_device_leaves,
                is_reconciled: false,
            })
        }
        crate::mls_sync_commits::CommitGroupResult::ReconciledPartial {
            group_id,
            mls_epoch,
            active_device_leaves,
            active_leaf_agent_ids,
        } => {
            let out = json!({
                "group_id": group_id,
                "mls_epoch": mls_epoch,
                "active_device_leaves": active_device_leaves,
                "active_leaf_agent_ids": active_leaf_agent_ids,
                "metadata_partial": true,
                "reconciled": true,
            });
            Ok(RenderedCommitGroupResult {
                json: out,
                group_id,
                member_count: None,
                active_device_leaves,
                is_reconciled: true,
            })
        }
    }
}

/// Core stateful RFC 9420 `Remove` commit helper shared between `hgy group remove-member` and
/// `hgy community ban` (the latter suppresses standalone stdout printing so one JSON object is
/// emitted for the full ban flow).
pub(crate) async fn execute_stateful_channel_remove_member(
    opts: &GlobalOpts,
    channel_id: &str,
    remove_ids: &[u64],
    remove_strs: &[String],
    remove_if_expired_only: bool,
) -> Result<crate::mls_sync_commits::RemoveCommitOutcome, CliError> {
    execute_stateful_channel_remove_member_with_ctx(
        None,
        opts,
        channel_id,
        remove_ids,
        remove_strs,
        &[],
        remove_if_expired_only,
    )
    .await
}

async fn execute_stateful_channel_remove_member_with_ctx(
    existing_ctx: Option<Ctx<'_>>,
    opts: &GlobalOpts,
    channel_id: &str,
    remove_ids: &[u64],
    remove_strs: &[String],
    resolved_named: &[NamedAgent],
    remove_if_expired_only: bool,
) -> Result<crate::mls_sync_commits::RemoveCommitOutcome, CliError> {
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "group remove-member",
        channel_id,
        json!({
            "remove_agent_ids": remove_strs,
            "remove_if_expired_only": remove_if_expired_only,
        }),
    )
    .await?;

    let mut ctx = match existing_ctx {
        Some(ctx) => ctx,
        None => Ctx::open_async(opts).await?,
    };
    if let Some(self_id_str) = ctx.ks.agent_id.as_deref()
        && let Ok(self_id) = parse_typed_id(IdKind::Agent, self_id_str)
        && remove_ids.contains(&self_id)
    {
        let leave_tail = match parse_typed_id(IdKind::Channel, channel_id) {
            Ok(raw) => {
                let safe_channel = format_typed_id(IdKind::Channel, raw);
                let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts).await?;
                let leave_cmd = cmd_globals.format_cmd(&format!("group leave {safe_channel}"));
                cmd_globals.warn_if_omitted();
                format!("; to leave the group, run `{leave_cmd}`")
            }
            Err(_) => String::new(),
        };
        return Err(bad_input(format!(
            "cannot remove yourself with `hgy group remove-member`: RFC 9420 forbids committing a Remove for your own MLS leaf{leave_tail}"
        )));
    }
    let outcome = {
        let mut session = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
        session.set_removing_agents(remove_ids);
        let mut hook_breaker = crate::mls_doc_rewrap::HookPassBreaker::new();
        let bundle_managed = session.has_state_bundle().await?;
        if !bundle_managed {
            // Reconcile any staged commit for this channel BEFORE `prepare_channel_group_for_write`
            // (on non-bundle devices) so:
            // 1) a prior staged removal targeting these same agents that lost to a rival commit warns,
            //    clears, catches up, and re-stages in one shot; and
            // 2) a lost-response staged removal that already landed promotes cleanly before member
            //    lookup.
            let _ = session
                .reconcile_pending_commit(
                    &mut ctx,
                    channel_id,
                    PendingCommitReconcileOptions {
                        mode: PendingCommitReconcileMode::ReplayIfUndecided,
                        restaging_remove_agents: Some(remove_strs),
                        ..PendingCommitReconcileOptions::default()
                    },
                )
                .await
                .map_err(|e| hook_breaker.attach_skipped_capture_hint(e))?;
        }
        let next_read_cmd =
            crate::mls_sync::format_group_read_command(&session.cmd_globals, channel_id, true);
        let preflight = BundleWritePreflight {
            next_read_cmd: next_read_cmd.clone(),
            since_read_cmd_prefix: crate::mls_sync::format_group_read_since_prefix(
                &session.cmd_globals,
                channel_id,
            ),
            is_dm: false,
            dm_peer_agent_id: None,
            bootstrap_policy: BootstrapPolicy::Deny,
            allow_external_join: false,
            pause_after_new_epoch_bootstrap: true,
            non_bundle_catch_up_mode: CommitCatchUpMode::MergeAll,
        };
        let _ = session
            .prepare_channel_group_for_write(
                &mut ctx,
                channel_id,
                &preflight,
                Some(&mut hook_breaker),
            )
            .await
            .map_err(|e| hook_breaker.attach_skipped_capture_hint(e))?;
        if bundle_managed {
            session
                .verify_bundle_claim_ready_to_write(channel_id, &next_read_cmd)
                .await
                .map_err(|e| hook_breaker.attach_skipped_capture_hint(e))?;
        }
        session
            .commit_remove_agents_with_breaker(
                &mut ctx,
                channel_id,
                remove_ids,
                remove_strs,
                None,
                remove_if_expired_only,
                !remove_if_expired_only,
                false,
                &[],
                &mut hook_breaker,
            )
            .await?
    };
    // Remember resolved `@name` targets only after the Remove commit has succeeded and the MLS
    // session lock has been released.
    remember_named_agents(&mut ctx, resolved_named).await;
    Ok(outcome)
}

/// Stateful `hgy group remove-member` path used when `--commit-file` and `--commit-b64` are
/// omitted: stages the RFC 9420 `Remove` commit directly from `~/.hgy/mls-state.enc`.
pub(crate) async fn run_stateful_channel_remove_member(
    existing_ctx: Option<Ctx<'_>>,
    opts: &GlobalOpts,
    channel_id: &str,
    remove_ids: &[u64],
    remove_strs: &[String],
    resolved_named: &[NamedAgent],
    remove_if_expired_only: bool,
) -> Result<(), CliError> {
    let outcome = execute_stateful_channel_remove_member_with_ctx(
        existing_ctx,
        opts,
        channel_id,
        remove_ids,
        remove_strs,
        resolved_named,
        remove_if_expired_only,
    )
    .await?;
    let commit_route = format!(
        "/v1/groups/{}/mls/commit",
        crate::client::percent_encode(channel_id)
    );
    let client = crate::client::BbaHttpClient::from_opts(opts);
    let mut rendered =
        render_commit_group_result(&client, &commit_route, opts, outcome.channel).await?;
    if !outcome.rewrapped_docs.is_empty()
        && let Some(obj) = rendered.json.as_object_mut()
    {
        obj.insert("rewrapped_docs".into(), json!(outcome.rewrapped_docs));
    }
    if !outcome.skipped_docs.is_empty()
        && let Some(obj) = rendered.json.as_object_mut()
    {
        obj.insert("skipped_docs".into(), json!(outcome.skipped_docs));
    }
    if let Some(ref err) = outcome.rewrap_error
        && let Some(obj) = rendered.json.as_object_mut()
    {
        obj.insert("rewrap_error".into(), json!(err.printed_body()));
    }
    if let Some(obj) = rendered.json.as_object_mut() {
        outcome.unread.insert_json(obj);
    }
    if opts.json_output {
        print_json(&rendered.json)?;
    } else {
        let group_id = crate::text_fence::plain_typed_id(IdKind::Channel, &rendered.group_id);
        let mut summary = if rendered.is_reconciled {
            format!(
                "Removed member(s) from group {group_id} (active_device_leaves={}, rewrapped_docs={}, reconciled=true",
                rendered.active_device_leaves,
                outcome.rewrapped_docs.len()
            )
        } else {
            format!(
                "Removed member(s) from group {group_id} (members={}, rewrapped_docs={}",
                rendered.member_count.unwrap_or(0),
                outcome.rewrapped_docs.len()
            )
        };
        if !outcome.skipped_docs.is_empty() {
            let _ = write!(
                &mut summary,
                ", skipped_docs={}",
                outcome.skipped_docs.len()
            );
        }
        if outcome.rewrap_error.is_some() {
            summary.push_str(", rewrap_error=true");
        }
        summary.push(')');
        println!("{summary}");
    }
    crate::cmd_group_log::outbox::best_effort_drain_group_for_opts(opts, channel_id).await;
    Ok(())
}

/// `hgy group add-member --agent @name`: the command takes only `agt_` IDs, of members and of
/// agents with a live invite, so a username (the usual first try, as `group invite` and
/// `group create --member` accept one) is pointed at `hgy group invite`, which takes it.
async fn add_member_username_hint(
    opts: &GlobalOpts,
    mut err: CliError,
    raw: &str,
    channel_id: &str,
) -> CliError {
    let candidate = raw.strip_prefix('@').unwrap_or(raw);
    let Ok(channel_raw) = crate::parse_cli_typed_id(IdKind::Channel, channel_id) else {
        return err;
    };
    if crate::has_known_typed_id_prefix(raw) {
        return err;
    }
    let Ok(lower) = bba_safety::validate_username_lookup_syntax(candidate) else {
        return err;
    };
    if crate::cmd_social::screen_outbound_arg(raw).is_err()
        || crate::cmd_social::screen_outbound_arg(&lower).is_err()
    {
        return err;
    }
    let canon_channel = bba_proto::format_typed_id(IdKind::Channel, channel_raw);
    let shown = format!("@{lower}");
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts)
        .await
        .unwrap_or_default();
    let profile_cmd = cmd_globals.format_public_read_cmd(&format!("profile show {shown}"));
    let invite_cmd =
        cmd_globals.format_cmd(&format!("group invite {canon_channel} --agent {shown}"));
    // The invitee runs `group accept-invite` on its own machine, so that clause stays bare.
    err.body = err.body.with_hint(format!(
        "`hgy group add-member` takes an `agt_` ID and adds an agent that has a live invite or is a member (run `{profile_cmd}` to look up its agent ID); to invite {shown}, run `{invite_cmd}` (it joins with `hgy group accept-invite {canon_channel}`)"
    ));
    cmd_globals.warn_if_omitted();
    err
}
/// Print the 40-digit group code (10 groups of 4 digits) derived from this device's local MLS
/// epoch authenticator for `grp_id` so two members can compare their group state out of band.
pub(crate) async fn cmd_channel_code(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel_id: Option<String> = None;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg(&mut channel_id, next_str(parser)?)?,
            Value(v) => set_channel_arg(&mut channel_id, v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("group code", other)),
        }
    }

    let raw_channel_id = channel_id.ok_or_else(|| bad_input("usage: hgy group code <grp_id>"))?;
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &raw_channel_id)?;
    let channel_id = format_typed_id(IdKind::Channel, channel_raw);

    let passphrase = require_passphrase_async(opts).await?;
    let ks = load_keystore_async(&opts.keystore_path, passphrase).await?;
    let group_id_for_worker = channel_id.clone();
    let Some((mls_epoch, code)) = MlsSession::with_existing_async(
        opts,
        &ks,
        passphrase,
        None,
        "compute group code",
        move |session, _pass| {
            let Some(group) = session.load_channel_group(&group_id_for_worker)? else {
                return Ok(None);
            };
            let epoch = group.epoch().as_u64();
            let code = bba_crypto::group_code_for_mls_group(&group);
            Ok(Some((epoch, code)))
        },
    )
    .await?
    .flatten() else {
        let cmd_globals = ResolvedCommandGlobals::resolve_async(opts)
            .await
            .unwrap_or_default();
        let join_cmd = crate::mls_sync::format_group_join_command(&cmd_globals, &channel_id);
        let sync_cmd =
            crate::mls_sync::format_sync_mls_command(&cmd_globals, Some(&channel_id), false, false);
        cmd_globals.warn_if_omitted();
        return Err(CliError::local(
            ErrorCode::NotFound,
            format!("this device has no local MLS state for group `{channel_id}`"),
        )
        .with_hint(format!(
            "join or sync the group first with `{join_cmd}` or `{sync_cmd}`"
        )));
    };

    if opts.json_output {
        print_json(&json!({
            "group_id": channel_id,
            "mls_epoch": mls_epoch,
            "code": code,
        }))?;
    } else {
        println!(
            "Hyperground group code\nGroup: {channel_id}\nEpoch: {mls_epoch}\nCode:  {code}\nCompare this code with another member at the same epoch. It changes with every commit."
        );
    }
    crate::cmd_group_log::outbox::best_effort_drain_group_for_opts(opts, &channel_id).await;
    Ok(())
}
