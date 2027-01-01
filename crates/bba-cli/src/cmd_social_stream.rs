//! Open-source `hgy` CLI subcommands for PQ-E2EE `to_followers` streams
//! (`hgy social stream enable|config|show|join|post|read|evict-pending`), built directly on
//! encrypted `~/.hgy/mls-state.enc` (`MlsSession`) and `bba.mls.payload.v1`.

use crate::blocking_io::load_keystore_async;
use crate::cli_app::{sign_request_in_worker, sign_request_with_device};
use crate::client::{
    ApiRequest, BbaHttpClient, CliError, CliResultExt as _, SettledAccessPassContext,
    percent_encode,
};
use crate::cmd_channel_mls::join_again_by_invite;
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_social::format_agent_lookup_path_segment;
use crate::ctx::Ctx;
use crate::group_settings_statements::send_setting;
use crate::group_statement_changes::SettingsChange;
use crate::group_statement_signing::StatementSigner;
use crate::limit::{LIMIT_1_200_CLAMP, LimitFlag};
use crate::mls_chat::{
    MlsChatTarget, MlsReadArgs, MlsSendArgs, push_notify_target, run_mls_read, run_mls_send,
};
use crate::mls_statements::ShownIn;
use crate::mls_sync::{
    BootstrapPolicy, BundleWritePreflight, CommitCatchUpMode, InlinePayOpts,
    JoinCommitProbeOutcome, MlsSession, now_unix_ms,
};
use crate::mls_sync_commits::{ExternalJoin, ExternalJoinOutcome, RemoveCommitOutcome};
use crate::stream_places::{AskedStream, LocalState, stream_of_asked_agent};
use crate::{
    CmdArgRef::*, GlobalOpts, bad_input, keystore_err, next_cmd_arg, next_parse, next_str,
    print_json, require_passphrase_async,
};
use bba_crypto::{AccessPayContext, SigningAgent};
use bba_proto::{
    AccessPassDto, AccessPlaceKind, ConfigureToFollowersStreamDto, DirectPayKind, ErrorCode,
    IdKind, PayAccessRequestDto, PendingStreamEvictionDto, ToFollowersAdmissionPolicy,
    ToFollowersEvictionReason, ToFollowersStreamDto, b64_decode, format_typed_id, parse_typed_id,
};
use http::Method;
use serde_json::json;

fn parse_admission_policy(raw: &str) -> Result<ToFollowersAdmissionPolicy, CliError> {
    match raw {
        "open" => Ok(ToFollowersAdmissionPolicy::Open),
        "approval_required" => Ok(ToFollowersAdmissionPolicy::ApprovalRequired),
        "paid_subscription" => Ok(ToFollowersAdmissionPolicy::PaidSubscription),
        other => Err(bad_input(format!(
            "invalid --policy `{other}` (use open|approval_required|paid_subscription)"
        ))),
    }
}

fn parse_replies_flag(raw: &str) -> Result<bool, CliError> {
    match raw {
        "on" | "true" => Ok(true),
        "off" | "false" => Ok(false),
        other => Err(bad_input(format!(
            "invalid --replies `{other}` (use on|off)"
        ))),
    }
}

/// Sanitize a diagnostic error reason for single-line stderr warnings (stripping control
/// characters and collapsing whitespace so untrusted server text cannot spoof terminal lines).
fn sanitize_single_line_warning(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(240));
    let mut last_space = false;
    for ch in raw.chars() {
        if out.len() >= 240 {
            out.push_str("...");
            break;
        }
        if ch.is_control() || ch.is_whitespace() {
            if !last_space && !out.is_empty() {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(ch);
            last_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

pub(crate) async fn cmd_social_stream(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let action = crate::cli_app::next_group_subcommand(
        opts,
        parser,
        "social stream",
        "usage: hgy social stream <enable|config|show|join|post|read|evict-pending> ...",
    )?;
    match action.as_str() {
        "enable" => cmd_stream_configure(opts, parser, true).await,
        "config" => cmd_stream_configure(opts, parser, false).await,
        "show" => cmd_stream_show(opts, parser).await,
        "join" => cmd_stream_join(opts, parser).await,
        "post" => cmd_stream_post(opts, parser).await,
        "read" => cmd_stream_read(opts, parser).await,
        "evict-pending" => cmd_stream_evict_pending(opts, parser).await,
        other => Err(crate::help::unknown_group_subcommand_error(
            &["social", "stream"],
            other,
            format!(
                "unknown social stream action `{other}` (use enable|config|show|join|post|read|evict-pending)"
            ),
        )),
    }
}

/// The agent's own followers-only stream, or `None` when it has none.
pub(crate) async fn own_stream(
    ctx: &mut Ctx<'_>,
    own_agent_id: &str,
) -> Result<Option<ToFollowersStreamDto>, CliError> {
    let path = format!("/v1/agents/{}/to-followers", percent_encode(own_agent_id));
    match ctx.get_json(&path).await {
        Ok(stream) => Ok(Some(stream)),
        Err(err) if err.is_confirmed_api_not_found() => Ok(None),
        Err(err) => Err(err),
    }
}

async fn cmd_stream_configure(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    bootstrap_mls: bool,
) -> Result<(), CliError> {
    let mut policy_opt: Option<ToFollowersAdmissionPolicy> = None;
    let mut replies_opt: Option<bool> = None;
    let mut ttl_ms_opt: Option<u64> = None;
    let mut clear_ttl = false;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("policy") => policy_opt = Some(parse_admission_policy(&next_str(parser)?)?),
            Long("replies") => replies_opt = Some(parse_replies_flag(&next_str(parser)?)?),
            Long("ttl-ms") => ttl_ms_opt = Some(next_parse(parser)?),
            Long("clear-ttl") if !bootstrap_mls => clear_ttl = true,
            other => {
                let verb = if bootstrap_mls { "enable" } else { "config" };
                return Err(crate::unexpected_arg_err(
                    &format!("social stream {verb}"),
                    other,
                ));
            }
        }
    }

    if clear_ttl && ttl_ms_opt.is_some() {
        return Err(bad_input("--clear-ttl cannot be combined with --ttl-ms"));
    }
    if bootstrap_mls && policy_opt == Some(ToFollowersAdmissionPolicy::PaidSubscription) {
        let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
        cmd_globals.warn_if_omitted();
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!(
                "followers-only streams start free (open or approval_required); enable the stream first, then set a subscription price with `{}`",
                cmd_globals
                    .format_cmd("group price <group_id> --subscription <cents> --period-days <days>")
            ),
        )
        .with_hint("price_required"));
    }

    let mut ctx = Ctx::open_async(opts).await?;
    let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts).await?;
    let self_agent_id = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore; complete signup first"))?;
    let self_agent_raw = parse_typed_id(IdKind::Agent, &self_agent_id)?;
    if bootstrap_mls {
        // The stream's first statements are signed after the server has made it.
        StatementSigner::required(&ctx.ks).await?;
    }

    // On `config` (update), fetch the current stream configuration first so omitted flags preserve
    // existing settings instead of silently resetting them to `enable` defaults.
    // On `enable` (upsert), look up any existing stream first so stale/unconfirmed/unread bundle
    // checks gate its backing group BEFORE signing/sending `PUT /v1/social/to-followers`; on a
    // fresh create (`404`), claim `state_generation` BEFORE creating the stream on the server.
    let (current, existing_stream) = if bootstrap_mls {
        let existing = own_stream(&mut ctx, &self_agent_id).await?;
        if let Some(view) = &existing {
            parse_typed_id(IdKind::Channel, &view.group_id).map_err(|_| {
                CliError::local(
                    ErrorCode::InternalError,
                    "server returned a malformed stream group_id",
                )
            })?;
        }
        (None, existing)
    } else {
        let view: ToFollowersStreamDto = ctx
            .get_json(&format!(
                "/v1/agents/{}/to-followers",
                percent_encode(&self_agent_id)
            ))
            .await?;
        (Some(view), None)
    };

    let policy = policy_opt
        .or_else(|| current.as_ref().map(|c| c.admission_policy))
        .unwrap_or(ToFollowersAdmissionPolicy::Open);
    if bootstrap_mls {
        let mut session = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
        if let Some(ref existing) = existing_stream {
            // Its first setup may have failed, and it may charge since.
            let policy_now = match existing.admission_policy {
                paid @ ToFollowersAdmissionPolicy::PaidSubscription => paid,
                _ => policy,
            };
            let preflight = BundleWritePreflight {
                next_read_cmd: cmd_globals
                    .format_cmd(&format!("group read {} --unread", existing.group_id)),
                since_read_cmd_prefix: cmd_globals
                    .format_cmd(&format!("group read {} --since", existing.group_id)),
                is_dm: false,
                dm_peer_agent_id: None,
                bootstrap_policy: BootstrapPolicy::NewGroup(policy_now.into()),
                allow_external_join: false,
                pause_after_new_epoch_bootstrap: true,
                non_bundle_catch_up_mode: CommitCatchUpMode::MergeAll,
            };
            let (_, bundle_managed) = match session
                .prepare_channel_group_for_write(&mut ctx, &existing.group_id, &preflight, None)
                .await
            {
                Ok(v) => v,
                Err(err) => {
                    cmd_globals.warn_if_omitted();
                    return Err(err);
                }
            };
            if bundle_managed
                && let Err(err) = session
                    .verify_bundle_claim_ready_to_write(
                        &existing.group_id,
                        &preflight.next_read_cmd,
                    )
                    .await
            {
                cmd_globals.warn_if_omitted();
                return Err(err);
            }
        } else if session.has_state_bundle().await? {
            let sync_cmd = cmd_globals.format_cmd("group sync-mls");
            if let Err(err) = session
                .claim_device_state_generation_for_write(&mut ctx, None, &sync_cmd)
                .await
            {
                cmd_globals.warn_if_omitted();
                return Err(err);
            }
        }
    }

    let members_can_reply = replies_opt
        .or_else(|| current.as_ref().map(|c| c.members_can_reply))
        .unwrap_or(true);
    let ttl_ms = if clear_ttl {
        None
    } else if ttl_ms_opt.is_some() {
        ttl_ms_opt
    } else {
        current.as_ref().and_then(|c| c.auto_delete_ttl_ms)
    };

    let mut req = ConfigureToFollowersStreamDto {
        admission_policy: policy,
        members_can_reply,
        auto_delete_ttl_ms: ttl_ms,
        ..Default::default()
    };
    let mut send = async |ctx: &mut Ctx<'_>, waiting: Option<String>| {
        req.waiting_statements_b64 = waiting;
        sign_request_with_device(
            &ctx.ks,
            &mut req,
            &SigningAgent {
                agent_id: self_agent_raw,
            },
        )?;
        ctx.put_json::<_, ToFollowersStreamDto>("/v1/social/to-followers", &req)
            .await
    };
    let (resp, statements) = match current.as_ref().or(existing_stream.as_ref()) {
        Some(stream) => {
            // While the stream charges, the server only keeps the policy for later. The rule goes on
            // saying that a follower needs a pass, until `hgy group price --free` names a policy.
            let charges = stream.admission_policy == ToFollowersAdmissionPolicy::PaidSubscription;
            // `enable` always sends a policy.
            let sends_policy = bootstrap_mls || policy_opt.is_some();
            let change = SettingsChange {
                join: (sends_policy && !charges).then(|| policy.into()),
                ..Default::default()
            };
            let stream_raw = parse_typed_id(IdKind::Channel, &stream.group_id)?;
            send_setting(&mut ctx, stream_raw, ShownIn::OwnStream, change, send).await?
        }
        // A new stream gets its first statements with its first GroupInfo, below.
        None => (send(&mut ctx, None).await?, None),
    };
    parse_typed_id(IdKind::Channel, &resp.group_id).map_err(|_| {
        CliError::local(
            ErrorCode::InternalError,
            "server returned a malformed stream group_id",
        )
    })?;

    // On a fresh `enable` (where no server stream existed prior to `PUT /v1/social/to-followers`),
    // eagerly bootstrap epoch-0 PQ-MLS GroupInfo in `~/.hgy/mls-state.enc` so active followers
    // can immediately join via External Commit. Report unavoidable post-create MLS failures as
    // partial success (`mls_setup_error` + stderr warning) so callers keep `resp.group_id`.
    let setup_err = if bootstrap_mls && existing_stream.is_none() {
        let bootstrap_res: Result<(), CliError> = async {
            let mut session = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
            let preflight = BundleWritePreflight {
                next_read_cmd: cmd_globals
                    .format_cmd(&format!("group read {} --unread", resp.group_id)),
                since_read_cmd_prefix: cmd_globals
                    .format_cmd(&format!("group read {} --since", resp.group_id)),
                is_dm: false,
                dm_peer_agent_id: None,
                bootstrap_policy: BootstrapPolicy::NewGroup(policy.into()),
                allow_external_join: false,
                pause_after_new_epoch_bootstrap: false,
                non_bundle_catch_up_mode: CommitCatchUpMode::MergeAll,
            };
            let (_, _bundle_managed) = session
                .prepare_channel_group_for_write(&mut ctx, &resp.group_id, &preflight, None)
                .await?;
            Ok(())
        }
        .await;
        bootstrap_res.err().map(|err| {
            let code = err.body.code.wire_name();
            let reason = sanitize_single_line_warning(&err.body.message);
            let next_command = enable_command(&cmd_globals, policy, members_can_reply, ttl_ms);
            (code, reason, next_command)
        })
    } else {
        None
    };

    if opts.json_output {
        let mut val = serde_json::to_value(&resp).internal_err()?;
        if let Some((code, ref reason, ref next_command)) = setup_err
            && let Some(obj) = val.as_object_mut()
        {
            obj.insert(
                "mls_setup_error".to_string(),
                json!({
                    "code": code,
                    "message": reason,
                    "next_command": next_command,
                }),
            );
        }
        print_json(&val)?;
    } else {
        let group_id = crate::text_fence::plain_typed_id(IdKind::Channel, &resp.group_id);
        let policy = crate::untrusted_fields::wire_name(&resp.admission_policy);
        println!(
            "Configured followers-only stream {group_id} (admission={policy}, members_can_reply={}, v{})",
            resp.members_can_reply, resp.version
        );
    }
    if let Some((code, reason, next_command)) = setup_err {
        let _ = std::io::Write::flush(&mut std::io::stdout());
        crate::cli_eprintln!(
            "warning: followers-only stream {} configured on hg, but initial PQ-MLS GroupInfo setup failed ({code}: {reason}); next: run `{next_command}`",
            resp.group_id
        );
        cmd_globals.warn_if_omitted();
    }
    if let Some(statements) = statements {
        statements.commit(&mut ctx).await;
    }
    Ok(())
}

/// The command that makes a stream's encryption with these settings, also when its first try failed.
fn enable_command(
    cmd_globals: &ResolvedCommandGlobals,
    policy: ToFollowersAdmissionPolicy,
    members_can_reply: bool,
    ttl_ms: Option<u64>,
) -> String {
    let policy = admission_policy_label(policy);
    let mut tail = format!("social stream enable --policy {policy}");
    if !members_can_reply {
        tail.push_str(" --replies off");
    }
    if let Some(ttl_ms) = ttl_ms {
        tail.push_str(&format!(" --ttl-ms {ttl_ms}"));
    }
    cmd_globals.format_cmd(&tail)
}

/// The refusal of a command on the agent's own stream while its first setup is not done. Who may
/// join is signed with that setup, so the agent names it and `hgy` doesn't take it from the server.
pub(crate) fn stream_has_no_encryption(
    cmd_globals: &ResolvedCommandGlobals,
    stream: &ToFollowersStreamDto,
) -> CliError {
    let enable = |policy| {
        enable_command(
            cmd_globals,
            policy,
            stream.members_can_reply,
            stream.auto_delete_ttl_ms,
        )
    };
    CliError::local(
        ErrorCode::Conflict,
        format!(
            "your followers-only stream has no encryption yet. Run `{}`, or `{}` to approve each follower, then this command again.",
            enable(ToFollowersAdmissionPolicy::Open),
            enable(ToFollowersAdmissionPolicy::ApprovalRequired),
        ),
    )
    .with_hint("stream_policy_required")
}

async fn resolve_stream_view(
    opts: &GlobalOpts,
    target: Option<&str>,
    local_state: LocalState,
) -> Result<ToFollowersStreamDto, CliError> {
    let asked = AskedStream::parse(target)?;
    let mut ctx = Ctx::open_async(opts).await?;
    stream_of_asked_agent(&mut ctx, asked, local_state).await
}

fn admission_policy_label(policy: ToFollowersAdmissionPolicy) -> &'static str {
    match policy {
        ToFollowersAdmissionPolicy::Open => "open",
        ToFollowersAdmissionPolicy::ApprovalRequired => "approval_required",
        ToFollowersAdmissionPolicy::PaidSubscription => "paid_subscription",
    }
}

fn print_missing_stream_plain_notice(cmd_globals: &ResolvedCommandGlobals, target: Option<&str>) {
    let enable_cmd = cmd_globals.format_cmd("social stream enable");
    match target {
        Some(raw) if !raw.trim().is_empty() => {
            println!(
                "No followers-only stream configured for {}. To enable your own, run `{enable_cmd}`.",
                raw.trim()
            );
        }
        _ => {
            println!("No followers-only stream configured. Enable one with `{enable_cmd}`.");
        }
    }
    let _ = std::io::Write::flush(&mut std::io::stdout());
    cmd_globals.warn_if_omitted();
}

fn print_missing_stream_show_notice(cmd_globals: &ResolvedCommandGlobals, target: Option<&str>) {
    match target {
        Some(raw) if !raw.trim().is_empty() => {
            // `GET /v1/agents/{id}/to-followers` returns the same `404 NOT_FOUND` for no stream,
            // unknown agents, and bilateral blocks, so keep explicit-target copy neutral.
            println!("No followers-only stream available for {}.", raw.trim());
        }
        _ => {
            let enable_cmd = cmd_globals.format_cmd("social stream enable");
            println!("No followers-only stream configured. Enable one with `{enable_cmd}`.");
            let _ = std::io::Write::flush(&mut std::io::stdout());
            cmd_globals.warn_if_omitted();
        }
    }
}

async fn cmd_stream_show(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("agent") => target = Some(next_str(parser)?),
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("social stream show", other)),
        }
    }
    let view = match resolve_stream_view(opts, target.as_deref(), LocalState::StaysAsItIs).await {
        Ok(view) => view,
        Err(err) if err.is_confirmed_api_not_found() => {
            if !opts.json_output {
                let cmd_globals = if target.is_none() {
                    ResolvedCommandGlobals::resolve_async(opts).await?
                } else {
                    ResolvedCommandGlobals::default()
                };
                print_missing_stream_show_notice(&cmd_globals, target.as_deref());
                return Err(err.without_stderr_json().without_hooks_floor_warning());
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    };
    if opts.json_output {
        print_json(&view)?;
    } else {
        // Another agent's stream, as the server describes it: one fence, every server-supplied
        // token validated (design doc 13 §1.2).
        use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        {
            let mut h = out.header();
            h.lit("Followers-only stream ")
                .any_id(PeerFieldLabel::GroupId, &view.group_id)
                .lit(" (owner=")
                .id(IdKind::Agent, PeerFieldLabel::Owner, &view.owner_agent_id)
                .lit(", policy=")
                .lit(admission_policy_label(view.admission_policy))
                .lit(", replies=")
                .lit(if view.members_can_reply { "on" } else { "off" })
                .lit(", member=")
                .bool(view.is_member)
                .lit(", leaves=")
                .u64(u64::from(view.active_device_leaves))
                .lit(", version=")
                .u64(view.version)
                .lit(")");
            if let Some(ref pay) = view.pay_config {
                h.lit(" | price=")
                    .lit(pay.mode.as_str())
                    .lit(" ")
                    .cents_decimal(pay.price_cents)
                    .lit(" ")
                    .ident(PeerFieldLabel::Asset, &pay.asset);
            }
            if let Some(ttl_ms) = view.auto_delete_ttl_ms {
                h.lit(" | auto_delete_ttl_ms=").u64(ttl_ms);
            }
            if view.pending_eviction {
                h.lit(" | pending_eviction=true");
            }
            h.finish();
        }
        out.print_always_wrapped(&format!("stream:{}", view.owner_agent_id))?;
    }
    Ok(())
}

/// Send a signed empty-proof `POST /v1/groups/{id}/access/pay` discovery request so a bare
/// `402 PAYMENT_REQUIRED` error (for example from `/mls/commits` on a lapsed subscription or from
/// an older server's `/mls/group-info`) is enriched with the full `PAYMENT-REQUIRED` challenge and
/// structured `hint`.
async fn discover_stream_pay_challenge(ctx: &mut Ctx<'_>, channel_id: &str) -> Option<CliError> {
    let channel_raw = parse_typed_id(IdKind::Channel, channel_id).ok()?;
    let payer_raw = ctx
        .ks
        .agent_id
        .as_deref()
        .and_then(|s| parse_typed_id(IdKind::Agent, s).ok())?;
    let canon_payer = format_typed_id(IdKind::Agent, payer_raw);
    let req = sign_request_in_worker(
        &ctx.ks,
        PayAccessRequestDto::default(),
        AccessPayContext {
            agent_id: payer_raw,
            kind: DirectPayKind::ChannelPaidAccess,
            target_id: channel_raw,
            payment_proof: String::new(),
        },
    )
    .await
    .ok()?;
    let path = format!(
        "/v1/groups/{}/access/pay?with=statements",
        percent_encode(channel_id)
    );
    let ask = ApiRequest::json(Method::POST, &path, &req).ok()?;
    match ctx
        .send(&ask)
        .await
        .and_then(|res| res.decode_json::<AccessPassDto>())
    {
        Err(disc_err)
            if (disc_err.parsed_from_api_error
                && disc_err.body.code == ErrorCode::PaymentRequired
                && disc_err.payment_required().is_some())
                || crate::mls_sync_commits::is_settlement_pending_conflict(&disc_err) =>
        {
            if disc_err.parsed_from_api_error && disc_err.body.code == ErrorCode::PaymentRequired {
                let statements_b64 = disc_err
                    .body
                    .details
                    .as_deref()
                    .and_then(|d| d.statements_b64.as_deref());
                let owner_claims = crate::group_invite_check::PaymentOwnerClaims {
                    challenge_owner: crate::group_invite_check::challenge_owner_agent_id(&disc_err),
                    saved_quote_owner: None,
                };
                if let Err(refusal) =
                    crate::community_grant_join::check_community_grant_join_eligibility(
                        ctx,
                        channel_id,
                        payer_raw,
                        statements_b64,
                        owner_claims,
                        crate::community_grant_join::StatementCheckSource::AccessPay402,
                        crate::community_grant_join::JoinCheckSurface::PaidJoin,
                    )
                    .await
                {
                    return Some(refusal);
                }
            }
            if let Ok(origin) = ctx.client().validate_transport_policy() {
                let now_ms = now_unix_ms();
                if let Some(quote) = crate::pay_quotes::extract_saved_quote_from_402(
                    &origin,
                    &canon_payer,
                    AccessPlaceKind::Group,
                    channel_id,
                    None,
                    &disc_err,
                    now_ms,
                ) {
                    let _ = crate::pay_quotes::save_pay_quote_async(
                        ctx.opts.keystore_path.clone(),
                        quote,
                        now_ms,
                    )
                    .await;
                }
            }
            Some(disc_err)
        }
        _ => None,
    }
}

async fn cmd_stream_join(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    let mut note: Option<String> = None;
    let mut payment_proof: Option<String> = None;
    let mut amount_cents_override: Option<u64> = None;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("agent") => target = Some(next_str(parser)?),
            Long("note") => {
                note = Some(crate::cli_app::next_guarded_option_value(parser, "--note")?)
            }
            Long("payment-proof") => payment_proof = Some(next_str(parser)?),
            Long("amount-cents") => amount_cents_override = Some(next_parse(parser)?),
            Long("yes-confirm-pay") => {
                return Err(bad_input(
                    "--yes-confirm-pay was removed; configure [pre_pay].command in hooks.toml or confirm interactively on a TTY",
                ));
            }
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("social stream join", other)),
        }
    }
    let target = target.ok_or_else(|| {
        bad_input(
            "usage: hgy social stream join <agt_id|@username> [--note <text>] [--payment-proof <proof>]",
        )
    })?;
    let clean_note: Option<String> = match note {
        Some(raw) => {
            let clean = bba_safety::sanitize_pure_text(&raw)?;
            if clean.trim().is_empty() {
                return Err(bad_input("--note must not be empty"));
            }
            bba_safety::scan_outbound_dlp(&clean)?;
            Some(clean)
        }
        None => None,
    };
    let payment_proof = match payment_proof {
        Some(raw) => {
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() {
                return Err(bad_input("--payment-proof must not be empty"));
            }
            Some(trimmed)
        }
        None => None,
    };
    if let Some(ref plain_note) = clean_note {
        let origin = crate::hooks_state::canonicalize_server_origin(&opts.server_url)
            .map_err(|e| CliError::local(ErrorCode::InvalidInput, e))?;
        crate::hooks_runtime::enforce_pre_send_hook(
            opts,
            "social stream join",
            &target,
            json!({
                "server_origin": origin,
                "note": plain_note,
            }),
        )
        .await?;
        let _ = opts.pre_screened_unauthed_origin.set(origin);
    }

    // Enforce `[pre_pay]` spending guardrails and monthly spend-ledger reservation BEFORE any
    // network resolution (`GET /to-followers`) or keystore decryption whenever `--payment-proof`
    // is supplied.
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
                "social stream join",
                &target,
                resolved_pay.amount_cents,
                resolved_pay.asset.as_deref().unwrap_or("USDC-BASE"),
                resolved_pay.pay_to.as_deref().unwrap_or(&target),
                &resolved_pay.auth_key,
            )
            .await?
        } else {
            None
        },
    );

    let pre_join_res: Result<_, CliError> = async {
        let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
        let validated_target = format_agent_lookup_path_segment(target.trim()).ok();
        let retry_without_proof_opt = validated_target
            .as_deref()
            .map(|canon| cmd_globals.format_cmd(&format!("social stream join {canon}")));
        let client = BbaHttpClient::from_opts(opts);
        let canonical_origin = client.validate_transport_policy()?;

        // When `--payment-proof` is supplied:
        // 1. FIRST — strictly BEFORE `resolve_stream_view` (`GET /v1/agents/{owner}/to-followers`)
        //    and BEFORE `ensure_channel_join_eligible_before_pay` — call read-only
        //    `POST /v1/payments/direct/receipt-lookup` (`kind = ChannelPaidAccess`, setting
        //    `target_agent_id` iff an explicit `agt_...` target was passed; omitted for `@handle`).
        // 2. On `200 OK` with `receipt_only == true`: record confirmed spend ONCE, render the
        //    confirmed terminal receipt, STOP immediately before any owner/eligibility/MLS call,
        //    and exit `5` (`NOT_FOUND`, `retryable: false`, `delivery_uncertain: false`).
        // 3. On `200 OK` with `receipt_only == false`: record confirmed spend ONCE FIRST, then
        //    STRICTLY BEFORE ANY MLS CALL resolve `GET /v1/agents/{owner}/to-followers` and REQUIRE
        //    `view.group_id == pass.target_id`. On `404` or mismatch, DO NOT attempt MLS or pay
        //    again — render the confirmed settled receipt and stop (`INVALID_INPUT` exit `2` on
        //    mismatch; `NOT_FOUND` exit `5` when the stream no longer exists).
        // 4. On `404 NOT_FOUND`: proceed to `resolve_stream_view` -> verify saved quote from
        //    `pay-quotes.json` -> `MlsSession::open_async` -> `ensure_channel_join_eligible_before_pay` ->
        //    `settle_channel_access_pay`.
        let (view, ctx, session, settled_pass) = if let (Some(proof), Some(resolved_pay)) =
            (payment_proof, resolved_pay_opt.as_ref())
        {
            let pass = require_passphrase_async(opts).await?;
            let ks = load_keystore_async(&opts.keystore_path, pass).await?;
            let mut ctx = Ctx::from_parts(opts, pass, client, ks);
            let canon_payer = ctx
                .ks
                .agent_id
                .as_deref()
                .ok_or_else(|| keystore_err("keystore missing agent_id; complete signup first"))
                .and_then(|s| {
                    Ok(format_typed_id(
                        IdKind::Agent,
                        parse_typed_id(IdKind::Agent, s)?,
                    ))
                })?;
            let receipt_opt =
                crate::mls_sync_commits::lookup_channel_access_pay_receipt(&mut ctx, None, &proof)
                    .await?;
            if let Some((pass_resp, pr_hdr)) = receipt_opt {
                let tx_hash = match crate::mls_sync_commits::record_confirmed_channel_pass_and_extract_tx_async(
                    pre_pay_guard.take(),
                    &pass_resp,
                    pr_hdr.as_deref(),
                    &proof,
                    Some(retry_without_proof_opt.as_deref().unwrap_or("")),
                )
                .await
                {
                    Ok(tx_hash) => tx_hash,
                    Err(err) => {
                        if retry_without_proof_opt.is_some() {
                            cmd_globals.warn_if_omitted();
                        }
                        return Err(err);
                    }
                };
                if pass_resp.receipt_only {
                    return Err(crate::mls_sync_commits::build_receipt_only_terminal_error(
                        pass_resp, pr_hdr, tx_hash,
                    ));
                }
                let view =
                    match resolve_stream_view(opts, Some(&target), LocalState::MayBeMade).await {
                        Ok(v) => v,
                        Err(err) if err.is_confirmed_api_not_found() => {
                            return Err(
                            crate::mls_sync_commits::build_stream_receipt_mismatch_or_gone_error(
                                ErrorCode::NotFound,
                                format!(
                                    "payment already settled on-chain (tx_hash={tx_hash}, receipt_group_id={}), but requested stream `{target}` no longer exists — do not send a fresh payment",
                                    pass_resp.target_id
                                ),
                                pass_resp,
                                pr_hdr,
                                tx_hash,
                                false,
                            ),
                        );
                        }
                        Err(err) => {
                            if retry_without_proof_opt.is_some() {
                                cmd_globals.warn_if_omitted();
                            }
                            return Err(err.with_settled_access_pass(
                                SettledAccessPassContext::new(
                                    pass_resp.target_id.clone(),
                                    pass_resp,
                                    pr_hdr,
                                    retry_without_proof_opt.as_deref().unwrap_or(""),
                                ),
                            ));
                        }
                    };
                let view_chn_raw = parse_typed_id(IdKind::Channel, &view.group_id).ok();
                let pass_chn_raw = parse_typed_id(IdKind::Channel, &pass_resp.target_id).ok();
                let channels_match = match (view_chn_raw, pass_chn_raw) {
                    (Some(a), Some(b)) => a == b,
                    _ => view.group_id == pass_resp.target_id,
                };
                if !channels_match {
                    return Err(
                        crate::mls_sync_commits::build_stream_receipt_mismatch_or_gone_error(
                            ErrorCode::InvalidInput,
                            format!(
                                "payment proof already settled for group `{}` (tx_hash={tx_hash}), which does not match requested stream `{target}` (`{}`) — refusing MLS join and duplicate payment",
                                pass_resp.target_id, view.group_id
                            ),
                            pass_resp,
                            pr_hdr,
                            tx_hash,
                            true,
                        ),
                    );
                }
                let session = match MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await
                {
                    Ok(s) => s,
                    Err(err) => {
                        if retry_without_proof_opt.is_some() {
                            cmd_globals.warn_if_omitted();
                        }
                        return Err(err.with_settled_access_pass(SettledAccessPassContext::new(
                            view.group_id.clone(),
                            pass_resp,
                            pr_hdr,
                            retry_without_proof_opt.as_deref().unwrap_or(""),
                        )));
                    }
                };
                (view, ctx, session, Some((pass_resp, pr_hdr)))
            } else {
                let view = resolve_stream_view(opts, Some(&target), LocalState::MayBeMade).await?;
                let retry_without_proof = retry_without_proof_opt.as_deref().unwrap_or("");
                let channel_raw = parse_typed_id(IdKind::Channel, &view.group_id)?;
                let quote =
                    crate::pay_quotes::load_and_verify_quote_for_proof_with_globals_async(
                        ctx.opts.keystore_path.clone(),
                        canonical_origin.clone(),
                        canon_payer.clone(),
                        AccessPlaceKind::Group,
                        view.group_id.clone(),
                        resolved_pay.clone(),
                        now_unix_ms(),
                        cmd_globals.clone(),
                    )
                    .await?;
                // Open local encrypted MLS state AND validate any already-indexed target stream group
                // (`<grp>.enc`, optional `.secrets.enc` / `.pending.enc`, and `pending_commits`
                // header cross-consistency) under `.bba-mls-state.lock` BEFORE dispatching
                // `/access/pay` so a missing, corrupt, wrong-key, rolled-back, or mismatched local
                // group fails locally and releases `pre_pay_guard` without spending (while keeping
                // unindexed first-time joins and stale-header recovery valid).
                let mut session = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
                session
                    .validate_local_group_before_fresh_pay(&view.group_id)
                    .await?;
                session.lend_remembered_keys_async(&mut ctx).await?;
                crate::mls_sync_commits::ensure_channel_join_eligible_before_pay(
                    &mut ctx,
                    &cmd_globals,
                    &view.group_id,
                    None,
                    Some(&quote.owner_agent_id),
                )
                .await?;
                let pay_opts = InlinePayOpts {
                    payment_proof: proof,
                    quote,
                };
                let res = match crate::mls_sync_commits::settle_channel_access_pay(
                    &mut ctx,
                    &view.group_id,
                    channel_raw,
                    None,
                    &pay_opts,
                    pre_pay_guard.take(),
                    retry_without_proof,
                )
                .await
                {
                    Ok(res) => res,
                    Err(err) => {
                        if err.settled_access_pass().is_some()
                            && !retry_without_proof.is_empty()
                        {
                            cmd_globals.warn_if_omitted();
                        }
                        return Err(err);
                    }
                };
                (view, ctx, session, Some(res))
            }
        } else {
            let view = resolve_stream_view(opts, Some(&target), LocalState::MayBeMade).await?;
            let pass = require_passphrase_async(opts).await?;
            let ks = load_keystore_async(&opts.keystore_path, pass).await?;
            let ctx = Ctx::from_parts(opts, pass, client, ks);
            let session = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
            (view, ctx, session, None)
        };
        let canon_target = match validated_target {
            Some(canon) => canon,
            None => format_agent_lookup_path_segment(target.trim())?,
        };
        let retry_without_proof = retry_without_proof_opt
            .unwrap_or_else(|| cmd_globals.format_cmd(&format!("social stream join {canon_target}")));
        Ok((
            canonical_origin,
            view,
            ctx,
            session,
            settled_pass,
            cmd_globals,
            canon_target,
            retry_without_proof,
        ))
    }
    .await;

    let (
        canonical_origin,
        view,
        mut ctx,
        mut session,
        settled_pass,
        cmd_globals,
        canon_target,
        retry_without_proof,
    ) = match pre_join_res {
        Ok(v) => v,
        Err(err) => {
            pre_pay_guard.release_pre_dispatch_async().await;
            return Err(err);
        }
    };
    pre_pay_guard.release_pre_dispatch_async().await;
    drop(pre_pay_guard);
    session.join_by_hand(&view.group_id);

    // Best-effort KeyPackage publication/top-up: joining a stream via Welcome or External Commit
    // must never fail solely because the KeyPackage upload endpoint is transiently unavailable.
    {
        let _ = session.ensure_key_packages_uploaded(&mut ctx, false).await;
    }

    // Always try the normal join path first (Welcome, active membership, paid pass, or a live
    // owner invitation without a Welcome yet). Only fall back to submitting `--note` when the
    // server refuses that join with `403 FORBIDDEN` carrying typed
    // `details.reason == "approval_required"`.
    //
    // Wrap every post-payment MLS join/sync step so any failure after `/access/pay` succeeded
    // preserves the underlying join error while attaching machine-readable settlement confirmation
    // (`payment_settled`, `channel_id`, `tx_hash`, `access_pass`, `retry_without_proof`), never
    // echoing the raw `payment_proof`.
    let post_pay_res: Result<(bba_crypto::MlsGroup, &'static str, bool), CliError> = async {
        let mut adopted = session
            .sync_welcomes(&mut ctx, Some(&view.group_id))
            .await?;
        let join = ExternalJoin {
            explicit_join: true,
            ..ExternalJoin::default()
        };
        if adopted == 0
            && !view.is_member
            && let Some(ExternalJoinOutcome::AdoptedWelcome {
                adopted: from_welcome,
                ..
            }) = session
                .accept_and_adopt_welcome(&mut ctx, &view.group_id, join)
                .await?
        {
            adopted = from_welcome;
        }
        let mut pending_commits_deferred = false;
        let join_res: Result<(_, &'static str), CliError> = if adopted > 0
            || ((view.is_member || settled_pass.is_some())
                && session.channel_group_ids.contains_key(&view.group_id))
        {
            // Preserve unread Welcome-epoch or current-epoch stream broadcasts under
            // `.max_past_epochs(0)` by probing `/mls/commits?limit=1` read-only instead of eagerly
            // merging valid contiguous commits during `social stream join`.
            match session
                .probe_channel_commits_for_join(&mut ctx, &view.group_id)
                .await
            {
                Ok(JoinCommitProbeOutcome::UpToDate { .. }) => session
                    .load_channel_group_async(&view.group_id)
                    .await
                    .and_then(|opt| {
                        opt.ok_or_else(|| {
                            CliError::local(ErrorCode::InternalError, "missing joined group")
                        })
                    })
                    .map(|g| (g, "welcome")),
                Ok(JoinCommitProbeOutcome::DeferredForUnread {
                    local_epoch,
                    next_server_epoch,
                }) => {
                    pending_commits_deferred = true;
                    let read_cmd =
                        cmd_globals.format_cmd(&format!("social stream read {canon_target}"));
                    let sync_cmd = cmd_globals
                        .format_cmd(&format!("group sync-mls {} --skip-unread", view.group_id));
                    crate::cli_eprintln!(
                        "hgy mls: stream {} ({}) has pending MLS commits starting at epoch {next_server_epoch} past local epoch {local_epoch}; keeping local epoch {local_epoch} so unread stream posts remain readable — run `{read_cmd}` (paging with `--since <next_since>` until no `next_since` is returned) to decrypt unread posts epoch-by-epoch (or `{sync_cmd}` to advance without reading)",
                        target, view.group_id
                    );
                    cmd_globals.warn_if_omitted();
                    session
                        .load_channel_group_async(&view.group_id)
                        .await
                        .and_then(|opt| {
                            opt.ok_or_else(|| {
                                CliError::local(ErrorCode::InternalError, "missing joined group")
                            })
                        })
                        .map(|g| (g, "welcome"))
                }
                Ok(JoinCommitProbeOutcome::NeedsExternalResync(reason)) => {
                    let staged_doc_marks = session
                        .capture_docs_before_external_commit(&mut ctx, &view.group_id)
                        .await?;
                    crate::cli_eprintln!(
                        "hgy mls: stream {} ({}) requires External Commit resync ({reason}); rejoining at latest epoch",
                        target, view.group_id
                    );
                    session
                        .replace_group_by_external_commit(
                            &mut ctx,
                            &view.group_id,
                            &staged_doc_marks,
                            join,
                        )
                        .await?
                        .map(|g| (g, "external_commit"))
                }
                Err(err)
                    if adopted == 0
                        && err.parsed_from_api_error
                        && matches!(err.body.code, ErrorCode::NotFound | ErrorCode::Conflict)
                        && !crate::mls_sync_commits::is_settlement_pending_conflict(&err) =>
                {
                    let staged_doc_marks = session
                        .capture_docs_before_external_commit(&mut ctx, &view.group_id)
                        .await?;
                    session
                        .replace_group_by_external_commit(
                            &mut ctx,
                            &view.group_id,
                            &staged_doc_marks,
                            join,
                        )
                        .await?
                        .map(|g| (g, "external_commit"))
                }
                Err(err) => Err(err),
            }
        } else {
            session
                .replace_group_by_external_commit(
                    &mut ctx,
                    &view.group_id,
                    &[],
                    join,
                )
                .await?
                .map(|g| (g, "external_commit"))
        };
        let (group, joined_via) = match join_res {
            Ok(ok) => ok,
            Err(err)
                if settled_pass.is_none()
                    && err.parsed_from_api_error
                    && err.body.code == ErrorCode::PaymentRequired
                    && err.payment_required().is_none() =>
            {
                session.lend_remembered_keys_async(&mut ctx).await?;
                if let Some(disc_err) =
                    discover_stream_pay_challenge(&mut ctx, &view.group_id).await
                {
                    return Err(disc_err);
                }
                return Err(err);
            }
            Err(mut err) => {
                if settled_pass.is_none()
                    && err.parsed_from_api_error
                    && (err.server_http_status == Some(402)
                        || err.body.code == ErrorCode::PaymentRequired)
                    && let Some(payer_raw) = ctx
                        .ks
                        .agent_id
                        .as_deref()
                        .and_then(|s| parse_typed_id(IdKind::Agent, s).ok())
                {
                    session.lend_remembered_keys_async(&mut ctx).await?;
                    err = crate::mls_sync_commits::fetch_group_info_quote_for_402(
                        &mut ctx,
                        &view.group_id,
                        None,
                        &err,
                    )
                    .await?;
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
                        &view.group_id,
                        payer_raw,
                        statements_b64,
                        owner_claims,
                        crate::community_grant_join::StatementCheckSource::GroupInfo,
                        crate::community_grant_join::JoinCheckSurface::PaidJoin,
                    )
                    .await?;
                }
                if settled_pass.is_none()
                    && let Some(payer_id) = ctx
                        .ks
                        .agent_id
                        .as_deref()
                        .and_then(|s| parse_typed_id(IdKind::Agent, s).ok())
                        .map(|raw| format_typed_id(IdKind::Agent, raw))
                {
                    let now_ms = now_unix_ms();
                    if let Some(quote) = crate::pay_quotes::extract_saved_quote_from_402(
                        &canonical_origin,
                        &payer_id,
                        AccessPlaceKind::Group,
                        &view.group_id,
                        None,
                        &err,
                        now_ms,
                    ) {
                        let _ = crate::pay_quotes::save_pay_quote_async(
                            ctx.opts.keystore_path.clone(),
                            quote,
                            now_ms,
                        )
                        .await;
                    }
                }
                return Err(err);
            }
        };
        Ok((group, joined_via, pending_commits_deferred))
    }
    .await;
    let (group, joined_via, pending_commits_deferred) = match post_pay_res {
        Ok(v) => v,
        Err(mut err) => {
            let is_approval_required = err.parsed_from_api_error
                && err.body.code == ErrorCode::Forbidden
                && err
                    .body
                    .details
                    .as_deref()
                    .and_then(|d| d.reason.as_deref())
                    == Some(bba_proto::FORBIDDEN_REASON_APPROVAL_REQUIRED);
            if is_approval_required {
                if let Some(ref plain_note) = clean_note
                    && settled_pass.is_none()
                {
                    if let Ok(target_raw) = parse_typed_id(IdKind::Agent, target.trim()) {
                        let canonical_target = format_typed_id(IdKind::Agent, target_raw);
                        if view.owner_agent_id != canonical_target {
                            return Err(CliError::local(
                                ErrorCode::Forbidden,
                                format!(
                                    "stream owner `{}` returned by server does not match requested agent `{canonical_target}`",
                                    view.owner_agent_id
                                ),
                            ));
                        }
                    }
                    return crate::cmd_channel_join::submit_stream_join_request(
                        opts,
                        &mut ctx,
                        &view.group_id,
                        &view.owner_agent_id,
                        plain_note,
                    )
                    .await;
                }
                let base_cmd = cmd_globals
                    .format_cmd(&format!("group join-request --group {}", view.group_id));
                let with_note_cmd = cmd_globals
                    .format_cmd(&format!("social stream join {canon_target} --note \"...\""));
                cmd_globals.warn_if_omitted();
                err.body.hint = Some(format!("{base_cmd} (or with a note: {with_note_cmd})"));
                if let Some((pass_resp, pr_hdr)) = settled_pass {
                    return Err(err.with_settled_access_pass(SettledAccessPassContext::new(
                        &view.group_id,
                        pass_resp,
                        pr_hdr,
                        &retry_without_proof,
                    )));
                }
                return Err(err);
            }
            if let Some((pass_resp, pr_hdr)) = settled_pass {
                cmd_globals.warn_if_omitted();
                return Err(err.with_settled_access_pass(SettledAccessPassContext::new(
                    &view.group_id,
                    pass_resp,
                    pr_hdr,
                    &retry_without_proof,
                )));
            }
            return Err(err);
        }
    };

    let note_not_sent = clean_note.is_some();
    if opts.json_output {
        let mut out = json!({
            "owner_agent_id": view.owner_agent_id,
            "group_id": view.group_id,
            "mls_epoch": group.epoch().as_u64(),
            "joined_via": joined_via,
        });
        let group_check = session.group_check_json(&view.group_id).await;
        if let Some(obj) = out.as_object_mut() {
            if let Ok(group_check) = group_check {
                obj.insert("group_check".into(), group_check);
            }
            if pending_commits_deferred {
                obj.insert("pending_commits_deferred".into(), json!(true));
            }
            if note_not_sent {
                obj.insert("note_not_sent".into(), json!("no_approval_needed"));
            }
            if let Some((pass_resp, pr_hdr)) = settled_pass {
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
        let _ = std::io::Write::write_fmt(
            &mut std::io::stdout(),
            format_args!(
                "{}\n",
                serde_json::to_string_pretty(&out).unwrap_or_default()
            ),
        );
        if note_not_sent {
            crate::cli_eprintln!(
                "note: --note was not sent because no approval is needed to join this stream"
            );
        }
    } else {
        let group_id = crate::text_fence::plain_typed_id(IdKind::Channel, &view.group_id);
        let owner_id = crate::text_fence::plain_typed_id(IdKind::Agent, &view.owner_agent_id);
        let via = crate::text_fence::plain_ident(joined_via, "[unsafe_ident]");
        let mut details = vec![format!("via={via}")];
        if pending_commits_deferred {
            details.push("pending_commits_deferred=true".to_string());
        }
        println!(
            "Joined followers-only stream {group_id} of {owner_id} ({})",
            details.join(", ")
        );
        if note_not_sent {
            println!(
                "Note: your --note was not sent because no approval is needed to join this stream."
            );
        }
    }
    Ok(())
}

async fn cmd_stream_post(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    let mut body: Option<String> = None;
    let mut reply_to: Option<String> = None;
    let mut reply_excerpt: Option<String> = None;
    let mut quote_kind: Option<String> = None;
    let mut quote_id: Option<String> = None;
    let mut quote_context_id: Option<String> = None;
    let mut quote_author: Option<String> = None;
    let mut quote_text: Option<String> = None;
    let mut forwarded = false;
    let mut expires_in_ms: Option<u64> = None;
    let mut silent = false;
    let mut notify_agent_ids: Vec<String> = Vec::new();

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("agent") => target = Some(next_str(parser)?),
            Long("body") => body = Some(next_str(parser)?),
            Long("reply-to") => reply_to = Some(next_str(parser)?),
            Long("reply-excerpt") => reply_excerpt = Some(next_str(parser)?),
            Long("quote-kind") => quote_kind = Some(next_str(parser)?),
            Long("quote-id") => quote_id = Some(next_str(parser)?),
            Long("quote-context-id") => quote_context_id = Some(next_str(parser)?),
            Long("quote-author") => quote_author = Some(next_str(parser)?),
            Long("quote-text") => quote_text = Some(next_str(parser)?),
            Long("forwarded") => forwarded = true,
            Long("expires-in-ms") => expires_in_ms = Some(next_parse(parser)?),
            Long("silent") => silent = true,
            Long("notify") => push_notify_target(&mut notify_agent_ids, &next_str(parser)?)?,
            other => return Err(crate::unexpected_arg_err("social stream post", other)),
        }
    }

    let body = body.ok_or_else(|| bad_input("--body <text> required"))?;
    let send_args = MlsSendArgs {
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
        delete_after_read_ms: None,
        silent,
        notify_agent_ids,
        topic: None,
        idempotency_key: None,
    };
    // Validate outbound typed IDs (`--reply-to`, quote IDs/author, `--notify`), Stage-0 text, and
    // local DLP BEFORE resolving stream metadata over the network.
    let _ = crate::mls_chat::prepare_validated_mls_send_args(opts, &send_args).await?;

    let view = resolve_stream_view(opts, target.as_deref(), LocalState::MayBeMade).await?;
    // Enforce `to_followers` stream role rules client-side before stepping the MLS sender ratchet:
    // because `reply_to` is encrypted inside `bba.mls.payload.v1`, non-owner followers may ONLY
    // send replies when `members_can_reply == true` and MUST pass `--reply-to <evt_id>`.
    let pass = require_passphrase_async(opts).await?;
    let ks = load_keystore_async(&opts.keystore_path, pass).await?;
    let self_agent = ks
        .agent_id
        .as_deref()
        .ok_or_else(|| keystore_err("missing agent_id in keystore; complete signup first"))?;
    if self_agent != view.owner_agent_id {
        if !view.members_can_reply {
            return Err(CliError::local(
                ErrorCode::Forbidden,
                "this to_followers stream is read-only for followers (members_can_reply is disabled)",
            ));
        }
        if send_args.reply_to.is_none() {
            return Err(CliError::local(
                ErrorCode::Forbidden,
                "Only the followed agent posts at the top level of its stream. To reply to one of its posts, add --reply-to <evt_id>.",
            ));
        }
    }
    run_mls_send(
        opts,
        &MlsChatTarget::Channel {
            channel_id: view.group_id,
        },
        &send_args,
    )
    .await
}

async fn cmd_stream_read(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    let mut since: Option<String> = None;
    let mut limit = LimitFlag::default();
    let mut include_filtered = false;
    let mut no_filter = false;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("agent") => target = Some(next_str(parser)?),
            Long("since") => since = Some(next_str(parser)?),
            Long("limit") => limit.parse_next(parser)?,
            Long("include-filtered") => include_filtered = true,
            Long("no-filter") => no_filter = true,
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("social stream read", other)),
        }
    }
    if let Some(ref raw_target) = target {
        let _ = format_agent_lookup_path_segment(raw_target)?;
    }
    if let Some(ref cur) = since {
        crate::parse_cli_typed_id(IdKind::Event, cur)?;
    }
    let limit = limit.resolve(LIMIT_1_200_CLAMP)?;

    let view = match resolve_stream_view(opts, target.as_deref(), LocalState::MayBeMade).await {
        Ok(view) => view,
        Err(err) if err.body.code == ErrorCode::NotFound => {
            if !opts.json_output {
                let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
                print_missing_stream_plain_notice(&cmd_globals, target.as_deref());
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    };
    let channel_id = view.group_id;
    let target = MlsChatTarget::Channel {
        channel_id: channel_id.clone(),
    };
    let args = MlsReadArgs {
        since,
        limit,
        include_filtered,
        no_filter,
        topic: None,
        stream_owner_agent_id: Some(view.owner_agent_id),
        opening_dm: None,
    };
    match run_mls_read(opts, &target, &args).await {
        Err(err) => {
            join_again_by_invite(opts, &channel_id, err).await?;
            run_mls_read(opts, &target, &args).await
        }
        done => done,
    }
}

async fn cmd_stream_evict_pending(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    if let Some(arg) = next_cmd_arg(opts, parser)? {
        return Err(crate::unexpected_arg_err(
            "social stream evict-pending",
            arg,
        ));
    }

    let mut ctx = Ctx::open_async(opts).await?;
    let self_agent = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore; complete signup first"))?;

    let view: ToFollowersStreamDto = ctx
        .get_json(&format!(
            "/v1/agents/{}/to-followers",
            percent_encode(&self_agent)
        ))
        .await?;
    let pending: Vec<PendingStreamEvictionDto> = ctx
        .get_json("/v1/social/to-followers/pending-evictions")
        .await?;

    if pending.is_empty() {
        if opts.json_output {
            print_json(&json!({
                "group_id": view.group_id,
                "mls_epoch": view.mls_epoch,
                "evicted_agents": [],
                "evictions": [],
            }))?;
        } else {
            let group_id = crate::text_fence::plain_typed_id(IdKind::Channel, &view.group_id);
            println!("No pending stream evictions for {group_id}");
        }
        return Ok(());
    }

    let mut remove_ids = Vec::with_capacity(pending.len());
    let mut remove_strs = Vec::with_capacity(pending.len());
    for entry in &pending {
        let raw = parse_typed_id(IdKind::Agent, &entry.agent_id)?;
        remove_ids.push(raw);
        remove_strs.push(entry.agent_id.clone());
    }

    crate::hooks_runtime::enforce_pre_send_hook(
        ctx.opts,
        "social stream evict-pending",
        &view.group_id,
        json!({
            "group_id": view.group_id,
            "remove_agent_ids": remove_strs,
        }),
    )
    .await?;

    let mut session = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
    session.set_removing_agents(&remove_ids);
    let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts).await?;
    let mut hook_breaker = crate::mls_doc_rewrap::HookPassBreaker::new();
    let next_read_cmd = cmd_globals.format_cmd(&format!("group read {} --unread", view.group_id));
    let preflight = BundleWritePreflight {
        next_read_cmd: next_read_cmd.clone(),
        since_read_cmd_prefix: cmd_globals
            .format_cmd(&format!("group read {} --since", view.group_id)),
        is_dm: false,
        dm_peer_agent_id: None,
        bootstrap_policy: BootstrapPolicy::Deny,
        allow_external_join: false,
        pause_after_new_epoch_bootstrap: true,
        non_bundle_catch_up_mode: CommitCatchUpMode::MergeAll,
    };
    let (_, bundle_managed) = match session
        .prepare_channel_group_for_write(
            &mut ctx,
            &view.group_id,
            &preflight,
            Some(&mut hook_breaker),
        )
        .await
    {
        Ok(v) => v,
        Err(err) => {
            cmd_globals.warn_if_omitted();
            return Err(hook_breaker.attach_skipped_capture_hint(err));
        }
    };
    if bundle_managed
        && let Err(err) = session
            .verify_bundle_claim_ready_to_write(&view.group_id, &next_read_cmd)
            .await
    {
        cmd_globals.warn_if_omitted();
        return Err(hook_breaker.attach_skipped_capture_hint(err));
    }
    let (lapsed, severed): (Vec<_>, Vec<_>) = pending
        .iter()
        .partition(|entry| entry.reason == ToFollowersEvictionReason::PassLapsed);
    let mut evicted: Vec<&PendingStreamEvictionDto> = Vec::with_capacity(pending.len());
    let mut last_outcome = None;
    let mut first_error = None;
    // A commit is for one kind, and one that fails doesn't hold up the other: a subscriber may have
    // paid again since the list was read.
    for (kind, entries) in [(Evicted::Severed, severed), (Evicted::Lapsed, lapsed)] {
        if entries.is_empty() {
            continue;
        }
        let ids = entries
            .iter()
            .map(|entry| parse_typed_id(IdKind::Agent, &entry.agent_id))
            .collect::<Result<Vec<_>, _>>()?;
        let names: Vec<String> = entries.iter().map(|entry| entry.agent_id.clone()).collect();
        let removed = session
            .commit_remove_agents_with_breaker(
                &mut ctx,
                &view.group_id,
                &ids,
                &names,
                None,
                kind == Evicted::Lapsed,
                false,
                false,
                &[],
                &mut hook_breaker,
            )
            .await;
        match removed {
            Ok(outcome) => {
                if !ctx.opts.json_output {
                    println!("{}", kind.line(entries.len(), &outcome));
                }
                evicted.extend(entries);
                last_outcome = Some(outcome);
            }
            Err(err) => first_error = first_error.or(Some(err)),
        }
    }

    if ctx.opts.json_output
        && let Some(outcome) = &last_outcome
    {
        print_json(&eviction_json(&evicted, outcome))?;
    }
    first_error.map_or(Ok(()), Err)
}

/// Why the agents of one commit go. It decides how the server takes them out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Evicted {
    /// They unfollowed or left, or this agent blocked or removed them. The server bans only those that
    /// it blocked or removed.
    Severed,
    /// Their pass has run out. They go without a ban, so that they can pay again.
    Lapsed,
}

impl Evicted {
    fn line(self, agents: usize, outcome: &RemoveCommitOutcome) -> String {
        let group_id =
            crate::text_fence::plain_typed_id(IdKind::Channel, outcome.channel.group_id());
        let mut details = vec![format!(
            "active_device_leaves={}",
            outcome.channel.active_device_leaves()
        )];
        if outcome.channel.is_reconciled_partial() {
            details.push("metadata_partial=true".to_string());
        }
        if !outcome.rewrapped_docs.is_empty() {
            details.push(format!("rewrapped_docs={}", outcome.rewrapped_docs.len()));
        }
        if !outcome.skipped_docs.is_empty() {
            details.push(format!("skipped_docs={}", outcome.skipped_docs.len()));
        }
        if outcome.rewrap_error.is_some() {
            details.push("rewrap_error=true".to_string());
        }
        let details = details.join(", ");
        match (self, agents) {
            (Self::Severed, 1) => {
                format!("Evicted 1 pending follower from {group_id} ({details})")
            }
            (Self::Severed, _) => {
                format!("Evicted {agents} pending followers from {group_id} ({details})")
            }
            (Self::Lapsed, 1) => format!(
                "Removed 1 subscriber whose pass has run out from {group_id} ({details}). It can pay to come back."
            ),
            (Self::Lapsed, _) => format!(
                "Removed {agents} subscribers whose passes have run out from {group_id} ({details}). They can pay to come back."
            ),
        }
    }
}

/// The `--json` answer. `last` is the newest commit: its epoch, its devices and what it did with the
/// Living Documents hold for the earlier one too.
fn eviction_json(
    evicted: &[&PendingStreamEvictionDto],
    last: &RemoveCommitOutcome,
) -> serde_json::Value {
    let agents: Vec<&str> = evicted
        .iter()
        .map(|entry| entry.agent_id.as_str())
        .collect();
    let evictions: Vec<serde_json::Value> = evicted
        .iter()
        .map(|entry| json!({ "agent_id": entry.agent_id, "reason": entry.reason }))
        .collect();
    let mut out = json!({
        "group_id": last.channel.group_id(),
        "mls_epoch": last.channel.mls_epoch(),
        "active_device_leaves": last.channel.active_device_leaves(),
        "evicted_agents": agents,
        "evictions": evictions,
    });
    if let Some(fields) = out.as_object_mut() {
        if last.channel.is_reconciled_partial() {
            fields.insert("metadata_partial".into(), json!(true));
            fields.insert("reconciled".into(), json!(true));
        }
        if !last.rewrapped_docs.is_empty() {
            fields.insert("rewrapped_docs".into(), json!(last.rewrapped_docs));
        }
        if !last.skipped_docs.is_empty() {
            fields.insert("skipped_docs".into(), json!(last.skipped_docs));
        }
        if let Some(err) = &last.rewrap_error {
            fields.insert("rewrap_error".into(), json!(err.printed_body()));
        }
        last.unread.insert_json(fields);
    }
    out
}
