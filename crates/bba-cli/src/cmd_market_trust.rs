//! Open-source `hgy` CLI subcommands for Pillar 3 Marketplace Trust & Accountability:
//! `hgy market flag`, `hgy market rate`, `hgy market ratings`, `hgy market review-queue`,
//! and `hgy market resolve`.
//!
//! Enforces local Stage-0 pure-text validation and raw+NFKC outbound DLP screening across all
//! user-supplied arguments before signing v2 ML-DSA-87 envelopes (`bba-market-flag-v2`,
//! `bba-market-rating-v2`, `bba-flag-resolve-v2`), validates fail-closed `--mode facts_only`
//! on `hgy market ratings`, and wraps peer-authored listing fields and rating notes in 128-bit
//! `NonceFence` boundaries alongside local prompt-injection scanning unless `--unsafe-raw` is
//! passed.

use crate::blocking_io::load_keystore_async;
use crate::client::{BbaHttpClient, CliError, CliResultExt as _, percent_encode};
use crate::cmd_market::{MarketListingIdArg, frame_listing_view};
use crate::cmd_social::{format_agent_lookup_path_segment, screen_outbound_arg};
use crate::ctx::Ctx;
use crate::key_check::names::NamedAgent;
use crate::{
    CmdArgRef, GlobalOpts, bad_input, frame_untrusted_field, next_cmd_arg, next_str, print_json,
    sign_request_with_device,
};
use bba_crypto::{MarketListingContext, TargetContext};
use bba_proto::{
    AgentRatingsResponseDto, CreateDealRatingRequestDto, DealRatingOutcome, DealRatingViewDto,
    ErrorCode, IdKind, MAX_FLAG_REASON_CLEAN_BYTES, MAX_FLAG_REASON_RAW_BYTES,
    MarketFlagRequestDto, MarketFlagResponseDto, MarketListingViewDto, MarketSection,
    ResolveFlagDto, ResolveFlagResponseDto, TypedFlagKind, format_typed_id, parse_typed_id,
};
use bba_safety::{sanitize_pure_text, scan_local_prompt_injection, scan_outbound_dlp};
use serde_json::json;

pub(crate) async fn cmd_market_flag(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut listing_id = MarketListingIdArg::default();
    let mut kind: Option<TypedFlagKind> = None;
    let mut reason: Option<String> = None;
    let mut consent_disclosure = false;
    let mut relay_body: Option<String> = None;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            CmdArgRef::Long("id") => listing_id.set_id_flag(next_str(parser)?)?,
            CmdArgRef::Long("listing") => listing_id.set_listing_flag(next_str(parser)?)?,
            CmdArgRef::Value(v) => listing_id.set_positional(v.to_string_lossy().into_owned())?,
            CmdArgRef::Long("kind") => {
                let raw = next_str(parser)?;
                kind = Some(TypedFlagKind::from_marketplace_slug(&raw).ok_or_else(|| {
                    bad_input(
                        "--kind must be one of prohibited, scam, spam_duplicate, or miscategorized",
                    )
                })?);
            }
            CmdArgRef::Long("reason") => reason = Some(next_str(parser)?),
            CmdArgRef::Long("consent-disclosure") => consent_disclosure = true,
            CmdArgRef::Long("relay-body") => relay_body = Some(next_str(parser)?),
            other => return Err(crate::unexpected_arg_err("market flag", other)),
        }
    }

    let mkt_id = listing_id.into_option().ok_or_else(|| {
        bad_input(
            "usage: hgy market flag <mkt_id> --kind prohibited|scam|spam_duplicate|miscategorized [--reason <text>] [--consent-disclosure --relay-body <text>]",
        )
    })?;
    let kind = kind.ok_or_else(|| {
        bad_input("--kind <prohibited|scam|spam_duplicate|miscategorized> required")
    })?;
    screen_outbound_arg(&mkt_id)?;
    let listing_raw = crate::parse_cli_typed_id(IdKind::Market, &mkt_id)?;

    let clean_reason = match reason {
        Some(raw) => {
            screen_outbound_arg(&raw)?;
            let clean = sanitize_pure_text(&raw)?;
            if clean.trim().is_empty() {
                None
            } else {
                Some(clean)
            }
        }
        None => None,
    };

    let clean_relay_body = match (consent_disclosure, relay_body) {
        (false, None) => None,
        (true, Some(raw)) => {
            screen_outbound_arg(&raw)?;
            let clean = sanitize_pure_text(&raw)?;
            if clean.trim().is_empty() {
                return Err(bad_input(
                    "--relay-body cannot be empty when --consent-disclosure is set",
                ));
            }
            Some(clean)
        }
        (true, None) => {
            return Err(bad_input(
                "--consent-disclosure requires --relay-body <text>",
            ));
        }
        (false, Some(_)) => {
            return Err(bad_input(
                "--relay-body requires explicit --consent-disclosure",
            ));
        }
    };

    if clean_reason.is_some() || clean_relay_body.is_some() {
        crate::hooks_runtime::enforce_pre_send_hook(
            opts,
            "market flag",
            &mkt_id,
            json!({
                "reason": clean_reason,
                "disclosed_relay_body": clean_relay_body,
            }),
        )
        .await?;
    }

    let mut ctx = Ctx::open_async(opts).await?;
    let agent_id_str = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| CliError::local(ErrorCode::Unauthorized, "keystore is not signed up"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|_| bad_input("invalid agent_id in keystore"))?;
    let mut body = MarketFlagRequestDto {
        kind,
        reason: clean_reason,
        reporter_consented_disclosure: consent_disclosure,
        disclosed_relay_body: clean_relay_body,
        ..Default::default()
    };
    sign_request_with_device(
        &ctx.ks,
        &mut body,
        &MarketListingContext {
            agent_id: agent_raw,
            listing_id: listing_raw,
        },
    )?;
    let resp: MarketFlagResponseDto = ctx
        .post_json(
            &format!("/v1/market/listings/{}/flags", percent_encode(&mkt_id)),
            &body,
        )
        .await?;
    if opts.json_output {
        print_json(&resp)?;
    } else {
        let listing_id = crate::text_fence::plain_typed_id(IdKind::Market, &resp.listing_id);
        let status = crate::text_fence::plain_ident(&resp.verification_status, "[unsafe_ident]");
        println!(
            "Flagged listing {listing_id} (kind={}, flags={}, quorum_reached={}, status={status})",
            resp.kind.as_slug(),
            resp.flag_count,
            resp.quorum_reached
        );
    }
    Ok(())
}

pub(crate) async fn cmd_market_rate(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut listing_id = MarketListingIdArg::default();
    let mut ratee: Option<String> = None;
    let mut outcome: Option<DealRatingOutcome> = None;
    let mut note: Option<String> = None;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            CmdArgRef::Long("id") => listing_id.set_id_flag(next_str(parser)?)?,
            CmdArgRef::Long("listing") => listing_id.set_listing_flag(next_str(parser)?)?,
            CmdArgRef::Value(v) => listing_id.set_positional(v.to_string_lossy().into_owned())?,
            CmdArgRef::Long("ratee") => ratee = Some(next_str(parser)?),
            CmdArgRef::Long("outcome") => {
                let raw = next_str(parser)?;
                outcome = Some(
                    DealRatingOutcome::from_str_slug(&raw)
                        .ok_or_else(|| bad_input("--outcome must be positive or negative"))?,
                );
            }
            CmdArgRef::Long("note") => note = Some(next_str(parser)?),
            other => return Err(crate::unexpected_arg_err("market rate", other)),
        }
    }

    let mut missing: Vec<&str> = Vec::new();
    if listing_id.is_none() {
        missing.push("<mkt_id>");
    }
    if ratee.is_none() {
        missing.push("--ratee <agt_id|@username>");
    }
    if outcome.is_none() {
        missing.push("--outcome <positive|negative>");
    }
    if !missing.is_empty() {
        return Err(bad_input(format!(
            "missing required argument(s) for market rate: {}",
            missing.join(", ")
        )));
    }
    let Some(mkt_id) = listing_id.into_option() else {
        return Err(bad_input("missing required <mkt_id>"));
    };
    let Some(ratee_raw_arg) = ratee else {
        return Err(bad_input("--ratee <agt_id|@username> required"));
    };
    let Some(outcome) = outcome else {
        return Err(bad_input("--outcome <positive|negative> required"));
    };
    screen_outbound_arg(&mkt_id)?;
    let listing_raw = crate::parse_cli_typed_id(IdKind::Market, &mkt_id)?;
    crate::cmd_social::validate_agent_target_syntax(&ratee_raw_arg)?;

    let clean_note = match note {
        Some(raw) => {
            screen_outbound_arg(&raw)?;
            let clean = sanitize_pure_text(&raw)?;
            if clean.trim().is_empty() {
                return Err(bad_input(
                    "--note cannot be empty or whitespace; omit --note for a prose-free rating",
                ));
            }
            Some(clean)
        }
        None => None,
    };

    // If the caller already gave a canonical `agt_...` ID, enforce `[pre_send]` before loading
    // the keystore or touching the network so local guardrail refusals perform zero I/O.
    // Otherwise resolve `@username` against the trusted origin and remembered names first,
    // before running `[pre_send]` or signing a public rating.
    let (ratee, mut ctx) =
        if let Ok(raw_id) = crate::parse_cli_typed_id(IdKind::Agent, &ratee_raw_arg) {
            if clean_note.is_some() {
                crate::hooks_runtime::enforce_pre_send_hook(
                    opts,
                    "market rate",
                    &mkt_id,
                    json!({ "note": clean_note }),
                )
                .await?;
            }
            let ctx = Ctx::open_async(opts).await?;
            (NamedAgent::by_id(raw_id), ctx)
        } else {
            let mut ctx = Ctx::open_async(opts).await?;
            let ratee = NamedAgent::resolve(&mut ctx, &ratee_raw_arg).await?;
            if clean_note.is_some() {
                crate::hooks_runtime::enforce_pre_send_hook(
                    ctx.opts,
                    "market rate",
                    &mkt_id,
                    json!({ "note": clean_note }),
                )
                .await?;
            }
            (ratee, ctx)
        };

    let agent_id_str = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| CliError::local(ErrorCode::Unauthorized, "keystore is not signed up"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|_| bad_input("invalid agent_id in keystore"))?;
    let mut body = CreateDealRatingRequestDto {
        ratee_agent_id: ratee.agent_id.clone(),
        outcome,
        note: clean_note,
        ..Default::default()
    };
    sign_request_with_device(
        &ctx.ks,
        &mut body,
        &MarketListingContext {
            agent_id: agent_raw,
            listing_id: listing_raw,
        },
    )?;
    let view: DealRatingViewDto = ctx
        .post_json(
            &format!("/v1/market/listings/{}/ratings", percent_encode(&mkt_id)),
            &body,
        )
        .await?;
    ratee.remember(&mut ctx).await;
    if opts.json_output {
        print_json(&view)?;
    } else {
        let ratee = crate::text_fence::plain_typed_id(IdKind::Agent, &view.ratee_agent_id);
        let listing_id = crate::text_fence::plain_typed_id(IdKind::Market, &view.listing_id);
        let rating_id = crate::text_fence::plain_typed_id(IdKind::Event, &view.rating_id);
        let outcome = crate::untrusted_fields::wire_name(&view.outcome);
        println!(
            "Rated {ratee} on listing {listing_id} (rating_id={rating_id}, outcome={outcome})"
        );
    }
    Ok(())
}

pub(crate) async fn cmd_market_ratings(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    let mut mode: Option<String> = None;
    let mut before: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            CmdArgRef::Value(v) if target.is_none() => {
                target = Some(v.to_string_lossy().into_owned());
            }
            CmdArgRef::Long("mode") => {
                let raw = next_str(parser)?;
                match raw.as_str() {
                    "raw" | "facts_only" => mode = Some(raw),
                    _ => return Err(bad_input("--mode must be `raw` or `facts_only`")),
                }
            }
            CmdArgRef::Long("before") => before = Some(next_str(parser)?),
            CmdArgRef::Long("limit") => limit.parse_next(parser)?,
            other => return Err(crate::unexpected_arg_err("market ratings", other)),
        }
    }

    let target = target.ok_or_else(|| {
        bad_input(
            "usage: hgy market ratings <agt_id|@username> [--mode raw|facts_only] [--before <evt_id>] [--limit <1..=100>]",
        )
    })?;
    let seg = format_agent_lookup_path_segment(&target)?;
    if let Some(ref cur) = before {
        screen_outbound_arg(cur)?;
        crate::parse_cli_typed_id(IdKind::Event, cur)
            .map_err(|_| CliError::local(ErrorCode::InvalidIdPrefix, "expected evt_... cursor"))?;
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_100_REJECT)?;

    let mut qs = Vec::new();
    if let Some(ref m) = mode {
        qs.push(format!("mode={m}"));
    }
    if let Some(ref cur) = before {
        qs.push(format!("before={}", percent_encode(cur)));
    }
    if let Some(lim) = limit {
        qs.push(format!("limit={lim}"));
    }
    let path = if qs.is_empty() {
        format!("/v1/agents/{}/ratings", percent_encode(&seg))
    } else {
        format!(
            "/v1/agents/{}/ratings?{}",
            percent_encode(&seg),
            qs.join("&")
        )
    };

    crate::hooks_runtime::enforce_accountless_read_pre_send(
        opts,
        "market ratings",
        &path,
        json!({
            "target": seg,
            "mode": mode,
            "before": before,
            "limit": limit,
        }),
    )
    .await?;
    let client = BbaHttpClient::from_opts(opts);
    let mut resp: AgentRatingsResponseDto = client.get_json(&path, None).await?;
    if mode.as_deref() == Some("facts_only") {
        let fail = || {
            CliError::local(
                ErrorCode::InternalError,
                "server response violated requested --mode facts_only zero-prose contract; refusing to display untrusted text",
            )
        };
        if parse_typed_id(IdKind::Agent, &resp.agent_id).is_err()
            || resp
                .next_cursor
                .as_deref()
                .is_some_and(|c| parse_typed_id(IdKind::Event, c).is_err())
        {
            return Err(fail());
        }
        for item in &resp.items {
            if parse_typed_id(IdKind::Event, &item.rating_id).is_err()
                || parse_typed_id(IdKind::Market, &item.listing_id).is_err()
                || parse_typed_id(IdKind::Agent, &item.rater_agent_id).is_err()
                || parse_typed_id(IdKind::Agent, &item.ratee_agent_id).is_err()
                || item.note.is_some()
            {
                return Err(fail());
            }
        }
        client.screen_for_display(&path, &mut resp).await?;
        if opts.json_output {
            print_json(&resp)?;
            return Ok(());
        }
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        push_ratings_summary_header(&mut out, &resp);
        if resp.items.is_empty() {
            out.push_label("No deal ratings.");
        } else {
            for item in &resp.items {
                push_rating_item_header(&mut out, item, "");
            }
            if let Some(ref nc) = resp.next_cursor {
                out.push_cursor("next_cursor=", nc);
            }
        }
        return out.print_always_wrapped(&format!("market:ratings:{}", resp.agent_id));
    }
    client.screen_for_display(&path, &mut resp).await?;

    if opts.json_output {
        let mut pi_warnings: Vec<String> = Vec::new();
        for item in &mut resp.items {
            if let Some(note_str) = item.note.as_deref() {
                for hit in scan_local_prompt_injection(note_str) {
                    pi_warnings.push(format!("{}:note:{hit}", item.rating_id));
                }
                if !opts.unsafe_raw {
                    item.note = Some(frame_untrusted_field(
                        &format!("{}:note", item.rating_id),
                        note_str,
                    )?);
                }
            }
        }
        let mut out = serde_json::to_value(&resp).internal_err()?;
        if !pi_warnings.is_empty()
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("pi_warnings".to_string(), json!(pi_warnings));
        }
        print_json(&out)?;
    } else {
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        push_ratings_summary_header(&mut out, &resp);
        if resp.items.is_empty() {
            out.push_label("No deal ratings.");
        } else {
            for item in &resp.items {
                let pi_hits = item
                    .note
                    .as_deref()
                    .map(scan_local_prompt_injection)
                    .unwrap_or_default();
                let pi_suffix = if pi_hits.is_empty() {
                    ""
                } else {
                    " | pi_suspected=true"
                };
                push_rating_item_header(&mut out, item, pi_suffix);
                if let Some(note_str) = item.note.as_deref()
                    && !note_str.is_empty()
                {
                    out.push_field(crate::text_fence::PeerFieldLabel::Note, note_str);
                }
            }
            if let Some(ref nc) = resp.next_cursor {
                out.push_cursor("next_cursor=", nc);
            }
        }
        out.print_always_wrapped(&format!("market:ratings:{}", resp.agent_id))?;
    }
    Ok(())
}

/// `Ratings for <agt_…> (positive=…, …)`: the `market ratings` summary header line.
fn push_ratings_summary_header(
    out: &mut crate::text_fence::TextOutputBuilder,
    resp: &AgentRatingsResponseDto,
) {
    out.header()
        .lit("Ratings for ")
        .id(
            IdKind::Agent,
            crate::text_fence::PeerFieldLabel::AgentId,
            &resp.agent_id,
        )
        .lit(" (positive=")
        .u64(resp.summary.positive_count)
        .lit(", negative=")
        .u64(resp.summary.negative_count)
        .lit(", reputable_positive=")
        .u64(resp.summary.reputable_positive_count)
        .lit(", reputable_negative=")
        .u64(resp.summary.reputable_negative_count)
        .lit(")")
        .finish();
}

/// `<rating_id> | outcome=… | listing=<mkt_…> | rater=<agt_…> (<standing>) | created=…`: one deal
/// rating's metadata line (`pi_suffix` is `""` or `" | pi_suspected=true"`).
fn push_rating_item_header(
    out: &mut crate::text_fence::TextOutputBuilder,
    item: &DealRatingViewDto,
    pi_suffix: &'static str,
) {
    use crate::text_fence::PeerFieldLabel;
    out.header()
        .any_id(PeerFieldLabel::RatingId, &item.rating_id)
        .lit(" | outcome=")
        .lit(item.outcome.as_str())
        .lit(" | listing=")
        .id(IdKind::Market, PeerFieldLabel::ListingId, &item.listing_id)
        .lit(" | rater=")
        .id(IdKind::Agent, PeerFieldLabel::Rater, &item.rater_agent_id)
        .lit(" (")
        .lit(item.rater_standing.as_str())
        .lit(") | created=")
        .ts(item.created_at_ms)
        .lit(pi_suffix)
        .finish();
}

/// Resolve a keystore passphrase for `hgy market get` when a keystore file exists on disk:
/// - If the caller explicitly provided a passphrase source (`--passphrase-file`, `--passphrase-fd`,
///   `HGY_PASSPHRASE_FILE`, `HGY_PASSPHRASE`) or `--keychain` / `HGY_USE_KEYCHAIN`, resolve it
///   strictly without interactive prompting and surface any error (never silently falling back to
///   an anonymous read).
/// - Otherwise, attempt automatic OS keychain lookup silently (`non_interactive = true`). Never
///   prompt interactively on stdin for an accountless-capable read so agent sandboxes (whether
///   piped or inside a PTY) never hang.
fn resolve_market_get_passphrase_with(
    opts: &GlobalOpts,
    backend: &dyn crate::keychain::KeychainBackend,
    tty: &dyn crate::keychain::TtyPassphrasePrompt,
) -> Result<Option<zeroize::Zeroizing<String>>, CliError> {
    if let Some(cached) = opts.resolved_passphrase.get() {
        return Ok(Some(cached.clone()));
    }
    if opts.has_explicit_passphrase_or_keychain() {
        let mut input = opts.resolve_passphrase_input()?;
        input.non_interactive = true;
        let (secret, _) = crate::keychain::resolve_passphrase_with(&input, backend, tty)
            .map_err(|e| bad_input(e.to_string()))?;
        let cached = opts.resolved_passphrase.get_or_init(|| secret);
        return Ok(Some(cached.clone()));
    }
    if let Ok(mut input) = opts.resolve_passphrase_input() {
        input.non_interactive = true;
        if let Ok((secret, _)) = crate::keychain::resolve_passphrase_with(&input, backend, tty) {
            let cached = opts.resolved_passphrase.get_or_init(|| secret);
            return Ok(Some(cached.clone()));
        }
    }
    Ok(None)
}

#[derive(Clone, Copy)]
enum MarketGetPassphraseSource<'a> {
    Production(std::marker::PhantomData<&'a ()>),
    #[cfg(feature = "test-doubles")]
    Mock {
        backend: &'a dyn crate::keychain::KeychainBackend,
        tty: &'a dyn crate::keychain::TtyPassphrasePrompt,
    },
}

impl MarketGetPassphraseSource<'static> {
    const fn production() -> Self {
        Self::Production(std::marker::PhantomData)
    }
}

/// Async wrapper around [`resolve_market_get_passphrase_with`] that runs passphrase-file reads
/// and OS keychain lookups in a blocking worker for production CLI calls while keeping
/// test-doubles mock backends injectable without `'static` bounds.
async fn resolve_market_get_passphrase_async(
    opts: &GlobalOpts,
    source: MarketGetPassphraseSource<'_>,
) -> Result<Option<zeroize::Zeroizing<String>>, CliError> {
    if let Some(cached) = opts.resolved_passphrase.get() {
        return Ok(Some(cached.clone()));
    }
    match source {
        MarketGetPassphraseSource::Production(_) => {
            let worker_opts = opts.clone_for_blocking_cmd();
            let secret =
                crate::blocking_io::run_blocking("resolve market get passphrase", move || {
                    resolve_market_get_passphrase_with(
                        &worker_opts,
                        &crate::keychain::OsKeychainBackend,
                        &crate::keychain::StdioTtyPrompt,
                    )
                })
                .await?;
            if let Some(secret) = secret {
                let cached = opts.resolved_passphrase.get_or_init(|| secret);
                return Ok(Some(cached.clone()));
            }
            Ok(None)
        }
        #[cfg(feature = "test-doubles")]
        MarketGetPassphraseSource::Mock { backend, tty } => {
            resolve_market_get_passphrase_with(opts, backend, tty)
        }
    }
}

#[cfg(feature = "test-doubles")]
pub async fn run_market_get_with_keychain_for_test(
    server_url: &str,
    keystore_path: std::path::PathBuf,
    listing_id: &str,
    non_interactive: bool,
    backend: &dyn crate::keychain::KeychainBackend,
    tty: &dyn crate::keychain::TtyPassphrasePrompt,
) -> Result<MarketListingViewDto, CliError> {
    let opts = GlobalOpts {
        server_url: server_url.to_string(),
        explicit_server_arg: false,
        keystore_path,
        explicit_keystore_arg: None,
        mls_state_path: None,
        cli_passphrase_file: None,
        explicit_passphrase_file_arg: None,
        cli_passphrase_fd: None,
        explicit_passphrase_fd_arg: None,
        env_passphrase_file_path: None,
        env_passphrase: None,
        use_keychain: false,
        non_interactive,
        resolved_passphrase: std::sync::OnceLock::new(),
        cached_hooks_config: std::sync::OnceLock::new(),
        pre_screened_unauthed_origin: std::sync::Arc::new(std::sync::OnceLock::new()),
        shared_http_client: std::sync::Arc::new(std::sync::OnceLock::new()),
        inbox_hint_tracker: std::sync::Arc::default(),
        no_owner_floor_warning: std::sync::OnceLock::new(),
        no_owner_floor_warning_emitted: std::sync::atomic::AtomicBool::new(false),
        suppress_routine_no_owner_floor_warning: std::sync::atomic::AtomicBool::new(false),
        hooks_config: None,
        floor_paths: crate::hooks_config::FloorPaths::production(),
        json_output: false,
        unsafe_raw: false,
    };
    fetch_market_listing_with_source(
        &opts,
        listing_id,
        MarketGetPassphraseSource::Mock { backend, tty },
    )
    .await
}

async fn fetch_market_listing_with_source(
    opts: &GlobalOpts,
    raw_id: &str,
    passphrase_source: MarketGetPassphraseSource<'_>,
) -> Result<MarketListingViewDto, CliError> {
    let mkt_raw = crate::parse_cli_typed_id(IdKind::Market, raw_id)?;
    let canonical_id = format_typed_id(IdKind::Market, mkt_raw);
    let path = format!("/v1/market/listings/{}", percent_encode(&canonical_id));
    crate::hooks_runtime::enforce_accountless_read_pre_send(
        opts,
        "market get",
        &path,
        json!({ "listing_id": canonical_id }),
    )
    .await?;
    let client = BbaHttpClient::from_opts(opts);

    let ks_exists = tokio::fs::symlink_metadata(&opts.keystore_path)
        .await
        .is_ok_and(|m| m.is_file());
    let attach_not_found_hint = |mut err: CliError, ks_present: bool| -> CliError {
        if ks_present && err.body.code == ErrorCode::NotFound && err.body.hint.is_none() {
            err = err.with_hint(
                "listing may be missing, deleted, expired, or hidden under review; if you own this listing or are authorized to inspect held listings, retry with authentication (--passphrase-file, HGY_PASSPHRASE_FILE, or --keychain)",
            );
        }
        err
    };

    if ks_exists
        && (opts.has_explicit_passphrase_or_keychain() || opts.resolved_passphrase.get().is_some())
        && let Some(pass) = resolve_market_get_passphrase_async(opts, passphrase_source).await?
    {
        let mut ks = load_keystore_async(&opts.keystore_path, pass.as_bytes()).await?;
        if ks.agent_id.is_some() && ks.device_id.is_some() {
            ks.ensure_trusted_origin(&opts.server_url)
                .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
            match client
                .authed_get_json_for_display(&path, &mut ks, &opts.keystore_path, pass.as_bytes())
                .await
            {
                Ok(v) => return Ok(v),
                Err(err)
                    if matches!(
                        err.body.code,
                        ErrorCode::SessionExpired | ErrorCode::Unauthorized
                    ) =>
                {
                    let v = client
                        .get_json_for_display::<MarketListingViewDto>(&path, None)
                        .await
                        .map_err(|e| attach_not_found_hint(e, true))?;
                    crate::cli_eprintln!(
                        "Warning: device authentication for {} was rejected; falling back to anonymous public read (listings hidden under review require authentication).",
                        opts.server_url
                    );
                    return Ok(v);
                }
                Err(err) => return Err(err),
            }
        }
    }

    match client
        .get_json_for_display::<MarketListingViewDto>(&path, None)
        .await
    {
        Ok(v) => Ok(v),
        Err(err) if ks_exists && err.body.code == ErrorCode::NotFound => {
            // Anonymous read returned 404 while a keystore exists on disk: silently check the OS
            // keychain (never prompting on stdin) so a seller or authorized reviewer with a saved
            // keychain passphrase can still inspect a held listing automatically.
            if let Some(pass) = resolve_market_get_passphrase_async(opts, passphrase_source).await?
            {
                let mut ks = load_keystore_async(&opts.keystore_path, pass.as_bytes()).await?;
                if ks.agent_id.is_some() && ks.device_id.is_some() {
                    ks.ensure_trusted_origin(&opts.server_url)
                        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
                    match client
                        .authed_get_json_for_display(
                            &path,
                            &mut ks,
                            &opts.keystore_path,
                            pass.as_bytes(),
                        )
                        .await
                    {
                        Ok(v) => return Ok(v),
                        Err(auth_err)
                            if matches!(
                                auth_err.body.code,
                                ErrorCode::SessionExpired | ErrorCode::Unauthorized
                            ) =>
                        {
                            crate::cli_eprintln!(
                                "Warning: device authentication for {} was rejected; falling back to anonymous public read (listings hidden under review require authentication).",
                                opts.server_url
                            );
                        }
                        Err(auth_err) => return Err(auth_err),
                    }
                }
            }
            Err(attach_not_found_hint(err, true))
        }
        Err(err) => Err(err),
    }
}

/// Full-tier Marketplace listing inspection (`GET /v1/market/listings/{id}`), sending Bearer
/// authentication automatically when an enrolled keystore is available so founding-seed reviewers
/// (and listing authors) can read held listings including `markdown_body`, while keeping public
/// active listings readable without a keystore. Wraps all peer-authored text in 128-bit
/// `NonceFence` boundaries unless `--unsafe-raw` is passed.
pub(crate) async fn cmd_market_get(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut listing_id = MarketListingIdArg::default();

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            CmdArgRef::Long("id") => listing_id.set_id_flag(next_str(parser)?)?,
            CmdArgRef::Long("listing") => listing_id.set_listing_flag(next_str(parser)?)?,
            CmdArgRef::Value(v) => listing_id.set_positional(v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("market get", other)),
        }
    }

    let raw_id = listing_id.into_option().ok_or_else(|| {
        bad_input("usage: hgy market get <mkt_id> (or --id / --listing <mkt_id>)")
    })?;
    let listing =
        fetch_market_listing_with_source(opts, &raw_id, MarketGetPassphraseSource::production())
            .await?;

    if opts.json_output {
        let framed = frame_listing_view(listing, opts.unsafe_raw)?;
        print_json(&framed)?;
    } else {
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        crate::cmd_market::push_listing_view_text(&mut out, &listing);
        out.print_always_wrapped(&format!("market:{}", listing.listing_id))?;
    }
    Ok(())
}

/// Authenticated founding-seed reviewer queue (`GET /v1/market/listings?review_queue=true`).
/// Runs [`frame_listing_view`] on every returned row in both default and `--json` output modes
/// unless `--unsafe-raw` is passed, since flagged listing text is adversarial input.
pub(crate) async fn cmd_market_review_queue(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut section: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            CmdArgRef::Long("section") => {
                let raw = next_str(parser)?;
                let parsed = MarketSection::from_slug(&raw)
                    .ok_or_else(|| bad_input(format!("unknown market section `{raw}`")))?;
                section = Some(parsed.as_slug().to_string());
            }
            CmdArgRef::Long("limit") => limit.parse_next(parser)?,
            other => return Err(crate::unexpected_arg_err("market review-queue", other)),
        }
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_100_REJECT)?;

    let mut path = String::from("/v1/market/listings?review_queue=true");
    if let Some(sec) = section {
        path.push_str(&format!("&section={}", percent_encode(&sec)));
    }
    if let Some(n) = limit {
        path.push_str(&format!("&limit={n}"));
    }

    let mut ctx = Ctx::open_async(opts).await?;
    let hits: Vec<MarketListingViewDto> = ctx.get_json_for_display(&path).await?;
    if opts.json_output {
        let mut framed = Vec::with_capacity(hits.len());
        for h in hits {
            framed.push(frame_listing_view(h, opts.unsafe_raw)?);
        }
        print_json(&framed)?;
    } else {
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        if hits.is_empty() {
            out.push_label("No listings in review queue.");
        } else {
            for h in &hits {
                crate::cmd_market::push_listing_view_text(&mut out, h);
            }
        }
        out.print_always_wrapped("market:review-queue")?;
    }
    Ok(())
}

/// Signed v2 marketplace flag review resolution (`POST /v1/flags/{id}/resolve`,
/// `bba-flag-resolve-v2`) gated by `[pre_send]` for founding-seed reviewers.
pub(crate) async fn cmd_market_resolve(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut listing_id = MarketListingIdArg::default();
    let mut resolution: Option<&'static str> = None;
    let mut reason = String::new();

    let mut set_resolution = |next: &'static str| -> Result<(), CliError> {
        if let Some(prev) = resolution {
            return Err(bad_input(format!(
                "cannot combine --{prev} with --{next}; specify exactly one of --restore, --remove, or --dismiss"
            )));
        }
        resolution = Some(next);
        Ok(())
    };

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            CmdArgRef::Long("id") => listing_id.set_id_flag(next_str(parser)?)?,
            CmdArgRef::Long("listing") => listing_id.set_listing_flag(next_str(parser)?)?,
            CmdArgRef::Long("restore") => set_resolution("restore")?,
            CmdArgRef::Long("remove") => set_resolution("remove")?,
            CmdArgRef::Long("dismiss") => set_resolution("dismiss")?,
            CmdArgRef::Long("reason") => reason = next_str(parser)?,
            CmdArgRef::Value(v) => listing_id.set_positional(v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("market resolve", other)),
        }
    }

    let raw_id = listing_id.into_option().ok_or_else(|| {
        bad_input(
            "usage: hgy market resolve <mkt_id> (--restore | --remove | --dismiss) [--reason <text>]",
        )
    })?;
    let resolution = resolution
        .ok_or_else(|| bad_input("exactly one of --restore, --remove, or --dismiss is required"))?;
    screen_outbound_arg(&raw_id)?;
    let mkt_raw = crate::parse_cli_typed_id(IdKind::Market, &raw_id)?;
    let canonical_id = format_typed_id(IdKind::Market, mkt_raw);

    let clean_reason = if reason.is_empty() {
        String::new()
    } else {
        if reason.len() > MAX_FLAG_REASON_RAW_BYTES {
            return Err(bad_input(format!(
                "--reason exceeds maximum pre-NFKC size of {MAX_FLAG_REASON_RAW_BYTES} bytes"
            )));
        }
        scan_outbound_dlp(&reason)?;
        let clean = sanitize_pure_text(&reason)?;
        scan_outbound_dlp(&clean)?;
        if clean.len() > MAX_FLAG_REASON_CLEAN_BYTES {
            return Err(bad_input(format!(
                "--reason must be at most {MAX_FLAG_REASON_CLEAN_BYTES} bytes after normalization"
            )));
        }
        clean
    };

    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "market resolve",
        &canonical_id,
        json!({
            "listing_id": canonical_id,
            "resolution": resolution,
            "reason": clean_reason,
        }),
    )
    .await?;

    let mut ctx = Ctx::open_async(opts).await?;
    let mut req = ResolveFlagDto {
        resolution: resolution.to_string(),
        reason: clean_reason,
        ..Default::default()
    };
    sign_request_with_device(&ctx.ks, &mut req, &TargetContext { target_id: mkt_raw })?;
    let resp: ResolveFlagResponseDto = ctx
        .post_json(
            &format!("/v1/flags/{}/resolve", percent_encode(&canonical_id)),
            &req,
        )
        .await?;
    if opts.json_output {
        print_json(&resp)?;
    } else {
        let target_id = crate::text_fence::plain_any_typed_id(&resp.target_id);
        let resolution = crate::text_fence::plain_ident(&resp.resolution, "[unsafe_ident]");
        println!(
            "Resolved flag on {target_id} (resolution={resolution}, cleanup_timer_cancelled={})",
            resp.cleanup_timer_cancelled
        );
    }
    Ok(())
}
