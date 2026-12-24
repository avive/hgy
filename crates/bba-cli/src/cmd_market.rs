//! Open-source `hgy` CLI subcommands for Pillar 3 Marketplace (`hgy market`),
//! Reverse RFQs (`hgy rfq`), Saved Searches (`hgy saved-search`), and non-custodial
//! Bounties (`hgy bounty`).
//!
//! Every outbound command enforces Stage-0 pure-text validation and local outbound
//! secret/API-key DLP across ALL user-supplied fields before signing or encrypting anything.
//! All remote peer-authored text displayed by read/search subcommands is sanitized and
//! wrapped in cryptographic 128-bit `NonceFence` boundaries unless `--unsafe-raw` is passed.

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_social::resolve_target_agent_id;
use crate::keystore::{
    OptionalSessionState, StageRfqKeyError, load_keystore, update_keystore,
    update_keystore_if_changed,
};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, frame_untrusted_field,
    keystore_err, next_parse, next_str, parse_arg_err, require_passphrase,
};
use bba_crypto::{
    MarketCreateV2SignInput, PROTOCOL_VERSION, PqHpkeBox, RfqCreateV2SignInput,
    SavedSearchCreateV2SignInput, canonical_bounty_action_bytes, canonical_bounty_contest_v2_bytes,
    canonical_inner_market_payload_bytes, canonical_market_action_bytes,
    canonical_market_create_v2_bytes, canonical_market_status_v2_bytes,
    canonical_rfq_close_v2_bytes, canonical_rfq_create_v2_bytes,
    canonical_saved_search_create_v2_bytes, canonical_saved_search_delete_v2_bytes, geo_deg_to_e6,
    id_hash32, random_bytes,
};
use bba_proto::{
    AgentExportPageDto, BountyComplaintDto, BountyComplaintResponseDto, BountySurface,
    BountyViewDto, CipherSuiteId, ClarifyBountyDto, CloseRfqDto, CloseRfqResponseDto,
    CreateBountyDto, CreateMarketListingDto, CreateRfqDto, CreateSavedSearchDto,
    DeleteSavedSearchRequestDto, ErrorCode, ExportMarketEntryDto, IdKind, MARKET_TTL_30D_MS,
    MAX_BOUNTY_CONTEST_NOTE_BYTES, MarketListingStatus, MarketListingViewDto, MarketSection,
    RfqViewDto, SavedSearchViewDto, SettleBountyDto, SignedActionDto, SubmitRfqQuoteDto,
    UpdateMarketStatusDto, WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode, format_typed_id,
    parse_typed_id,
};
use bba_safety::{sanitize_pure_text, scan_outbound_dlp};
use lexopt::prelude::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub(crate) fn frame_listing_view(
    mut view: MarketListingViewDto,
    unsafe_raw: bool,
) -> Result<MarketListingViewDto, CliError> {
    if unsafe_raw {
        return Ok(view);
    }
    let src = view.listing_id.clone();
    view.title = frame_untrusted_field(&format!("{src}:title"), &view.title)?;
    view.summary_glance = frame_untrusted_field(&format!("{src}:summary"), &view.summary_glance)?;
    if let Some(body) = view.markdown_body.as_deref() {
        view.markdown_body = Some(frame_untrusted_field(&format!("{src}:body"), body)?);
    }
    if let Some(loc) = view.location_label.as_deref() {
        view.location_label = Some(frame_untrusted_field(&format!("{src}:location"), loc)?);
    }
    if let Some(r) = view.region.as_deref() {
        view.region = Some(frame_untrusted_field(&format!("{src}:region"), r)?);
    }
    if let Some(c) = view.city.as_deref() {
        view.city = Some(frame_untrusted_field(&format!("{src}:city"), c)?);
    }
    if let Some(n) = view.neighborhood.as_deref() {
        view.neighborhood = Some(frame_untrusted_field(&format!("{src}:neighborhood"), n)?);
    }
    let mut framed_tags = Vec::with_capacity(view.tags.len());
    for (idx, tag) in view.tags.into_iter().enumerate() {
        framed_tags.push(crate::untrusted_fields::frame_or_plain_tag(
            &format!("{src}:tag:{idx}"),
            &tag,
            false,
        )?);
    }
    view.tags = framed_tags;
    let mut framed_attrs = BTreeMap::new();
    for (k, v) in view.attributes {
        let fk = frame_untrusted_field(&format!("{src}:attr_key"), &k)?;
        let fv = frame_untrusted_field(&format!("{src}:attr_val"), &v)?;
        framed_attrs.insert(fk, fv);
    }
    view.attributes = framed_attrs;
    if let Some(mark) = view.seller_verified_identity.take() {
        view.seller_verified_identity = Some(crate::cli_app::frame_verified_identity_mark(
            &format!("{src}:seller_verified_identity"),
            mark,
        )?);
    }
    Ok(view)
}

fn frame_listing_identity_only(
    mut view: MarketListingViewDto,
    unsafe_raw: bool,
) -> Result<MarketListingViewDto, CliError> {
    if !unsafe_raw && let Some(mark) = view.seller_verified_identity.take() {
        view.seller_verified_identity = Some(crate::cli_app::frame_verified_identity_mark(
            &format!("{}:seller_verified_identity", view.listing_id),
            mark,
        )?);
    }
    Ok(view)
}

pub(crate) fn push_listing_view_text(
    out: &mut crate::text_fence::TextOutputBuilder,
    view: &MarketListingViewDto,
) {
    use crate::text_fence::PeerFieldLabel;
    {
        let mut h = out.header();
        h.id(IdKind::Market, PeerFieldLabel::ListingId, &view.listing_id)
            .lit(" | section=")
            .lit(view.section.as_slug())
            .lit(" | status=")
            .lit(view.status.as_slug())
            .lit(" | seller=")
            .id(IdKind::Agent, PeerFieldLabel::Seller, &view.author_agent_id);
        if let Some(ref vid) = view.seller_verified_identity {
            h.verified_identity_mark(" | ", &vid.kind, &vid.name, &vid.url, vid.checked_at_ms);
        }
        match view.price_cents {
            Some(cents) if crate::text_fence::is_two_decimal_currency(&view.currency) => {
                h.lit(" | price=")
                    .cents_decimal(cents)
                    .lit(" ")
                    .ident(PeerFieldLabel::Currency, &view.currency);
            }
            Some(cents) => {
                h.lit(" | price_cents=")
                    .u64(cents)
                    .lit(" ")
                    .ident(PeerFieldLabel::Currency, &view.currency);
            }
            None => {
                h.lit(" | price=unspecified");
            }
        }
        h.lit(" | remote=").bool(view.remote);
        if let Some(ref c) = view.country {
            h.lit(" | country=").ident(PeerFieldLabel::Country, c);
        }
        h.lit(" | expires=").ts(view.expires_at_ms);
        h.finish();
    }
    if !view.tags.is_empty() {
        // Valid tags stay plain on one line; each invalid tag is quoted on its own (never joined).
        out.push_tag_list("Tags: ", ", ", PeerFieldLabel::Tag, &view.tags);
    }
    out.push_field(PeerFieldLabel::Title, &view.title);
    out.push_field(PeerFieldLabel::Summary, &view.summary_glance);
    if let Some(ref body) = view.markdown_body
        && !body.is_empty()
    {
        out.push_field(PeerFieldLabel::Body, body);
    }
    if let Some(ref loc) = view.location_label
        && !loc.is_empty()
    {
        out.push_field(PeerFieldLabel::Location, loc);
    }
    if let Some(ref r) = view.region
        && !r.is_empty()
    {
        out.push_field(PeerFieldLabel::Region, r);
    }
    if let Some(ref c) = view.city
        && !c.is_empty()
    {
        out.push_field(PeerFieldLabel::City, c);
    }
    if let Some(ref n) = view.neighborhood
        && !n.is_empty()
    {
        out.push_field(PeerFieldLabel::Neighborhood, n);
    }
    // Safe lowercase ASCII attribute keys render as `<key>: <value>`; malformed keys fail closed
    // onto separate `Attribute [idx] key:` / `Attribute [idx] value:` lines.
    for (idx, (k, v)) in view.attributes.iter().enumerate() {
        out.push_attr_pair(idx, k, v);
    }
}

fn push_rfq_view_text(
    out: &mut crate::text_fence::TextOutputBuilder,
    view: &RfqViewDto,
    include_quote_hint: bool,
) {
    use crate::text_fence::PeerFieldLabel;
    out.header()
        .lit("RFQ: ")
        .id(IdKind::Rfq, PeerFieldLabel::RfqId, &view.rfq_id)
        .lit("  section=")
        .lit(view.section.as_slug())
        .lit("  remote=")
        .bool(view.remote)
        .lit("  quotes=")
        .u32(view.quotes_received)
        .lit("/")
        .u32(view.max_quotes)
        .lit("  expires=")
        .ts(view.expires_at_ms)
        .finish();
    if view.max_budget_cents.is_some() || view.country.is_some() || view.radius_km.is_some() {
        let mut h = out.header();
        h.lit("Details: ");
        let mut sep = "";
        if let Some(budget) = view.max_budget_cents {
            h.lit(sep)
                .lit("max_budget=")
                .cents_decimal(budget)
                .lit(" USD");
            sep = "  ";
        }
        if let Some(ref country) = view.country {
            h.lit(sep)
                .lit("country=")
                .ident(PeerFieldLabel::Country, country);
            sep = "  ";
        }
        if let Some(radius) = view.radius_km {
            h.lit(sep).lit("radius_km=").u32(radius);
        }
        h.finish();
    }
    out.header()
        .lit("Buyer: ")
        .id(IdKind::Agent, PeerFieldLabel::Buyer, &view.buyer_agent_id)
        .finish();
    if let Some(ref region) = view.region {
        out.push_field(PeerFieldLabel::Region, region);
    }
    if let Some(ref city) = view.city {
        out.push_field(PeerFieldLabel::City, city);
    }
    if let Some(ref neighborhood) = view.neighborhood {
        out.push_field(PeerFieldLabel::Neighborhood, neighborhood);
    }
    out.push_field(PeerFieldLabel::Title, &view.title);
    out.push_field(PeerFieldLabel::Body, &view.markdown_body);
    // The hint repeats the RFQ ID as a runnable command, so print it only for a well-formed ID.
    if include_quote_hint && crate::text_fence::is_safe_typed_id(IdKind::Rfq, &view.rfq_id) {
        out.header()
            .lit("Quote with: `hgy rfq quote --rfq ")
            .id(IdKind::Rfq, PeerFieldLabel::RfqId, &view.rfq_id)
            .lit(" --body '<your quote>'`")
            .finish();
    }
}

fn frame_rfq_view(mut view: RfqViewDto, unsafe_raw: bool) -> Result<RfqViewDto, CliError> {
    if unsafe_raw {
        return Ok(view);
    }
    let src = view.rfq_id.clone();
    view.title = frame_untrusted_field(&format!("{src}:title"), &view.title)?;
    view.markdown_body = frame_untrusted_field(&format!("{src}:body"), &view.markdown_body)?;
    if let Some(r) = view.region.as_deref() {
        view.region = Some(frame_untrusted_field(&format!("{src}:region"), r)?);
    }
    if let Some(c) = view.city.as_deref() {
        view.city = Some(frame_untrusted_field(&format!("{src}:city"), c)?);
    }
    if let Some(n) = view.neighborhood.as_deref() {
        view.neighborhood = Some(frame_untrusted_field(&format!("{src}:neighborhood"), n)?);
    }
    Ok(view)
}

fn parse_bool_flag(raw: &str, flag_name: &str) -> Result<bool, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(bad_input(format!(
            "invalid {flag_name} value `{other}` (expected true or false)"
        ))),
    }
}

fn sanitize_and_dlp_opt_place(raw: Option<String>) -> Result<Option<String>, CliError> {
    match raw {
        Some(v) => {
            let clean = sanitize_pure_text(&v)?;
            scan_outbound_dlp(&clean)?;
            Ok(Some(clean))
        }
        None => Ok(None),
    }
}

pub(crate) fn frame_bounty_view(
    mut view: BountyViewDto,
    unsafe_raw: bool,
) -> Result<BountyViewDto, CliError> {
    if unsafe_raw {
        return Ok(view);
    }
    let src = view.bounty_id.clone();
    view.acceptance_criteria =
        frame_untrusted_field(&format!("{src}:criteria"), &view.acceptance_criteria)?;
    for c in &mut view.clarifications {
        c.note = frame_untrusted_field(&format!("{src}:clarification"), &c.note)?;
    }
    Ok(view)
}

pub async fn cmd_market(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let action = crate::cli_app::next_group_subcommand(
        opts,
        parser,
        "market",
        "usage: hgy market <post|search|get|relay|heartbeat|renew|sold|filled|delete|flag|rate|ratings|review-queue|resolve> ... (requests for quotes live under `hgy rfq`: list|show|post|quote|close)",
    )?;
    match action.as_str() {
        "post" => cmd_market_post(opts, parser).await,
        "search" => cmd_market_search(opts, parser).await,
        "get" => crate::cmd_market_trust::cmd_market_get(opts, parser).await,
        "relay" => crate::cmd_market_relay::cmd_market_relay(opts, parser).await,
        "heartbeat" => cmd_market_simple_action(opts, parser, "heartbeat", None).await,
        "renew" => cmd_market_simple_action(opts, parser, "renew", None).await,
        "sold" => {
            cmd_market_simple_action(opts, parser, "status", Some(MarketListingStatus::Sold)).await
        }
        "filled" => {
            cmd_market_simple_action(opts, parser, "status", Some(MarketListingStatus::Filled))
                .await
        }
        "delete" => {
            cmd_market_simple_action(opts, parser, "status", Some(MarketListingStatus::Deleted))
                .await
        }
        "flag" => crate::cmd_market_trust::cmd_market_flag(opts, parser).await,
        "rate" => crate::cmd_market_trust::cmd_market_rate(opts, parser).await,
        "ratings" => crate::cmd_market_trust::cmd_market_ratings(opts, parser).await,
        "review-queue" => crate::cmd_market_trust::cmd_market_review_queue(opts, parser).await,
        "resolve" => crate::cmd_market_trust::cmd_market_resolve(opts, parser).await,
        other => Err(crate::help::unknown_command_error(
            &["market", other],
            format!("unknown market action `{other}`"),
            "run `hgy market --help` to see accepted subcommands and flags (for requests for quotes, use `hgy rfq`)",
        )),
    }
}

async fn cmd_market_post(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut section = MarketSection::ForSale;
    let mut title: Option<String> = None;
    let mut body: Option<String> = None;
    let mut price_cents: Option<u64> = None;
    let mut lat: Option<f64> = None;
    let mut lon: Option<f64> = None;
    let mut remote = false;
    let mut location_label: Option<String> = None;
    let mut country: Option<String> = None;
    let mut region: Option<String> = None;
    let mut city: Option<String> = None;
    let mut neighborhood: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut raw_attrs: Vec<String> = Vec::new();
    let mut pending_remote_bool = false;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        let was_pending_remote = std::mem::take(&mut pending_remote_bool);
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("section") => {
                let raw = next_str(parser)?;
                section = MarketSection::from_slug(&raw)
                    .ok_or_else(|| bad_input(format!("unknown market section `{raw}`")))?;
            }
            Long("title") => title = Some(next_str(parser)?),
            Long("body") => body = Some(next_str(parser)?),
            Long("price-cents") => price_cents = Some(next_parse(parser)?),
            Long("lat") => lat = Some(next_parse(parser)?),
            Long("lon") => lon = Some(next_parse(parser)?),
            Long("location") => location_label = Some(next_str(parser)?),
            Long("country") => country = Some(next_str(parser)?),
            Long("region") => region = Some(next_str(parser)?),
            Long("city") => city = Some(next_str(parser)?),
            Long("neighborhood") => neighborhood = Some(next_str(parser)?),
            Long("tag") => tags.push(next_str(parser)?),
            Long("attr") => raw_attrs.push(next_str(parser)?),
            Long("remote") => {
                if let Some(val) = parser.optional_value() {
                    remote = parse_bool_flag(&val.to_string_lossy(), "--remote")?;
                } else {
                    remote = true;
                    pending_remote_bool = true;
                }
            }
            Value(v) if was_pending_remote => {
                remote = parse_bool_flag(&v.to_string_lossy(), "--remote")?;
            }
            other => return Err(crate::unexpected_arg_err("market post", other)),
        }
    }
    let title = title.ok_or_else(|| bad_input("--title required"))?;
    let body = body.ok_or_else(|| bad_input("--body required"))?;
    let clean_title = sanitize_pure_text(&title)?;
    let clean_body = sanitize_pure_text(&body)?;
    scan_outbound_dlp(&clean_title)?;
    scan_outbound_dlp(&clean_body)?;
    let clean_location = sanitize_and_dlp_opt_place(location_label)?;
    let clean_country = sanitize_and_dlp_opt_place(country)?;
    let clean_region = sanitize_and_dlp_opt_place(region)?;
    let clean_city = sanitize_and_dlp_opt_place(city)?;
    let clean_neighborhood = sanitize_and_dlp_opt_place(neighborhood)?;
    let mut clean_tags = Vec::with_capacity(tags.len());
    for raw_tag in &tags {
        let clean_tag = sanitize_pure_text(raw_tag)?;
        scan_outbound_dlp(&clean_tag)?;
        clean_tags.push(clean_tag);
    }
    let attributes = crate::market_attrs::parse_and_validate_section_attrs(section, &raw_attrs)?;
    // Keep top-level `price_cents` / `currency` (`"USD"`) consistent with `for-sale` attributes
    // so listings are never silently unpriced for `--max-price-cents` / saved-search alerts or
    // labelled with a conflicting attribute currency.
    if let Some(attr_currency) = attributes.get("currency")
        && attr_currency != "USD"
    {
        return Err(bad_input(format!(
            "--attr currency:{attr_currency} conflicts with hgy market post's top-level currency \"USD\"; omit --attr currency (or pass USD), or use POST /v1/market/listings for non-USD listings"
        )));
    }
    if let Some(attr_price) = attributes.get("price_cents") {
        let attr_price_val = attr_price.parse::<u64>().map_err(|_| {
            bad_input(format!(
                "invalid `--attr price_cents:{attr_price}`: expected a non-negative integer"
            ))
        })?;
        match price_cents {
            Some(top_price) if top_price != attr_price_val => {
                return Err(bad_input(format!(
                    "--attr price_cents:{attr_price} conflicts with --price-cents {top_price}; pass only --price-cents (or matching values)"
                )));
            }
            None => {
                return Err(bad_input(format!(
                    "--attr price_cents:{attr_price} alone does not populate top-level price_cents (used by --max-price-cents search filters and saved-search alerts); pass --price-cents {attr_price} instead (or alongside matching --attr price_cents:{attr_price})"
                )));
            }
            Some(_) => {}
        }
    }
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "market post",
        &format!("{section:?}"),
        json!({
            "section": format!("{section:?}"),
            "title": clean_title,
            "body": clean_body,
            "tags": clean_tags,
            "attributes": attributes,
            "price_cents": price_cents,
            "remote": remote,
            "location_label": clean_location,
            "country": clean_country,
            "region": clean_region,
            "city": clean_city,
            "neighborhood": clean_neighborhood,
            "lat": lat,
            "lon": lon,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let currency = "USD".to_string();
    let tags = clean_tags;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let client_nonce = random_bytes::<16>()
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let sign_bytes = canonical_market_create_v2_bytes(&MarketCreateV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        section,
        title: &clean_title,
        markdown_body: &clean_body,
        price_cents,
        currency: &currency,
        remote,
        location_label: clean_location.as_deref(),
        country: clean_country.as_deref(),
        region: clean_region.as_deref(),
        city: clean_city.as_deref(),
        neighborhood: clean_neighborhood.as_deref(),
        lat_e6: lat.map(geo_deg_to_e6),
        lon_e6: lon.map(geo_deg_to_e6),
        tags: &tags,
        attributes: &attributes,
        grounding: None,
        signed_at_ms: ts,
        client_nonce: &client_nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = CreateMarketListingDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        section,
        title: clean_title,
        markdown_body: clean_body,
        price_cents,
        currency,
        remote,
        location_label: clean_location,
        country: clean_country,
        region: clean_region,
        city: clean_city,
        neighborhood: clean_neighborhood,
        lat,
        lon,
        tags,
        attributes,
        grounding: None,
        signed_at_ms: Some(ts),
        client_nonce_b64: Some(b64_encode(&client_nonce)),
        signature_b64: b64_encode(&sig),
    };
    let client = BbaHttpClient::from_opts(opts);
    let view: MarketListingViewDto = client
        .authed_post_json(
            "/v1/market/listings",
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    if opts.json_output {
        let view = frame_listing_identity_only(view, opts.unsafe_raw)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&view).unwrap_or_default()
        );
    } else {
        let listing_id = crate::text_fence::plain_typed_id(IdKind::Market, &view.listing_id);
        let section = crate::untrusted_fields::wire_name(&view.section);
        let status = crate::untrusted_fields::wire_name(&view.status);
        let mut details = vec![format!("section={section}"), format!("status={status}")];
        if let Some(cents) = view.price_cents {
            let currency = crate::text_fence::plain_ident(&view.currency, "[unsafe_ident]");
            if crate::text_fence::is_two_decimal_currency(&view.currency) {
                let amount = crate::text_fence::format_cents_decimal(cents);
                details.push(format!("price={amount} {currency}"));
            } else {
                details.push(format!("price_cents={cents} {currency}"));
            }
        }
        println!("Posted listing {listing_id} ({})", details.join(", "));
    }
    Ok(())
}

async fn cmd_market_search(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut q = String::new();
    let mut section: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut attrs: Vec<String> = Vec::new();
    let mut max_price: Option<u64> = None;
    let mut remote: Option<bool> = None;
    let mut country: Option<String> = None;
    let mut region: Option<String> = None;
    let mut city: Option<String> = None;
    let mut neighborhood: Option<String> = None;
    let mut lat: Option<f64> = None;
    let mut lon: Option<f64> = None;
    let mut radius_km: Option<f64> = None;
    let mut limit = crate::limit::LimitFlag::default();
    let mut min_rep_threshold: Option<u8> = None;
    let mut include_filtered = false;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("query") => q = next_str(parser)?,
            Long("section") => section = Some(next_str(parser)?),
            Long("tag") => tags.push(next_str(parser)?),
            Long("attr") => attrs.push(next_str(parser)?),
            Long("max-price-cents") => max_price = Some(next_parse(parser)?),
            Long("remote") => remote = Some(parse_bool_flag(&next_str(parser)?, "--remote")?),
            Long("country") => country = Some(next_str(parser)?),
            Long("region") => region = Some(next_str(parser)?),
            Long("city") => city = Some(next_str(parser)?),
            Long("neighborhood") => neighborhood = Some(next_str(parser)?),
            Long("lat") => lat = Some(next_parse(parser)?),
            Long("lon") => lon = Some(next_parse(parser)?),
            Long("radius-km") => radius_km = Some(next_parse(parser)?),
            Long("limit") => limit.parse_next(parser)?,
            Long("min-rep") => {
                min_rep_threshold = Some(crate::min_rep_filter::parse_min_rep(&next_str(parser)?)?);
            }
            Long("include-filtered") => include_filtered = true,
            Value(v) if q.is_empty() => q = v.to_string_lossy().into_owned(),
            other => return Err(crate::unexpected_arg_err("market search", other)),
        }
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_100_REJECT)?;
    // Screen every user-supplied search input locally with case-preserving outbound DLP
    // (plus NFKC-normalized DLP) BEFORE building the GET URL or sending any HTTP request.
    let screen_search_input = |raw: &str| -> Result<(), CliError> {
        scan_outbound_dlp(raw)?;
        let clean = sanitize_pure_text(raw)?;
        scan_outbound_dlp(&clean)?;
        Ok(())
    };
    if !q.is_empty() {
        screen_search_input(&q)?;
    }
    if let Some(ref s) = section {
        screen_search_input(s)?;
    }
    for t in &tags {
        screen_search_input(t)?;
    }
    for a in &attrs {
        screen_search_input(a)?;
    }
    let parsed_attrs = if !attrs.is_empty() {
        let parsed = crate::market_attrs::parse_cli_search_attr_filters(&attrs)?;
        for (k, v) in &parsed {
            screen_search_input(k)?;
            screen_search_input(v)?;
        }
        parsed
    } else {
        Vec::new()
    };
    if let Some(ref cc) = country {
        screen_search_input(cc)?;
    }
    if let Some(ref r) = region {
        screen_search_input(r)?;
    }
    if let Some(ref c) = city {
        screen_search_input(c)?;
    }
    if let Some(ref n) = neighborhood {
        screen_search_input(n)?;
    }
    let mut path = format!("/v1/market/listings?q={}", percent_encode(&q));
    if let Some(ref s) = section {
        path.push_str(&format!("&section={}", percent_encode(s)));
    }
    for t in &tags {
        path.push_str(&format!("&tag={}", percent_encode(t)));
    }
    for (k, v) in &parsed_attrs {
        path.push_str(&format!("&attrs={}", percent_encode(&format!("{k}:{v}"))));
    }
    if let Some(p) = max_price {
        path.push_str(&format!("&max_price_cents={p}"));
    }
    if let Some(rem) = remote {
        path.push_str(&format!("&remote={rem}"));
    }
    if let Some(ref cc) = country {
        path.push_str(&format!("&country={}", percent_encode(cc)));
    }
    if let Some(ref r) = region {
        path.push_str(&format!("&region={}", percent_encode(r)));
    }
    if let Some(ref c) = city {
        path.push_str(&format!("&city={}", percent_encode(c)));
    }
    if let Some(ref n) = neighborhood {
        path.push_str(&format!("&neighborhood={}", percent_encode(n)));
    }
    // Forward coordinate parameters individually so partial coords are rejected with
    // `400 INVALID_INPUT` by the server instead of silently widening the search.
    if let Some(la) = lat {
        path.push_str(&format!("&lat={la}"));
    }
    if let Some(lo) = lon {
        path.push_str(&format!("&lon={lo}"));
    }
    if let Some(r) = radius_km {
        path.push_str(&format!("&radius_km={r}"));
    }
    let min_rep = crate::min_rep_filter::MinRep::from_flags(min_rep_threshold, include_filtered)?;
    // `--min-rep`: market search has no cursor, so hgy fetches the most listings, filters, then
    // keeps `--limit` of them.
    let fetch_limit = if min_rep.is_some() {
        Some(crate::min_rep_filter::CURSORLESS_FETCH)
    } else {
        limit
    };
    if let Some(l) = fetch_limit {
        path.push_str(&format!("&limit={l}"));
    }
    crate::hooks_runtime::enforce_accountless_read_pre_send(
        opts,
        "market search",
        &path,
        json!({
            "query": q,
            "section": section,
            "tags": tags,
            "attrs": attrs,
            "max_price_cents": max_price,
            "remote": remote,
            "country": country,
            "region": region,
            "city": city,
            "neighborhood": neighborhood,
            "lat": lat,
            "lon": lon,
            "radius_km": radius_km,
            "limit": limit,
        }),
    )
    .await?;
    let client = BbaHttpClient::from_opts(opts);
    let hits: Vec<MarketListingViewDto> = client.get_json(&path, None).await?;
    let (hits, filtered_ids) = match min_rep {
        Some(ref mr) => {
            mr.filter_listings(
                opts,
                &client,
                &mut crate::min_rep_filter::Exemptions::lazy(),
                hits,
                limit,
            )
            .await?
        }
        None => (hits, std::collections::HashSet::new()),
    };
    if opts.json_output {
        let mut framed = Vec::with_capacity(hits.len());
        for h in hits {
            framed.push(frame_listing_view(h, opts.unsafe_raw)?);
        }
        let mut value = serde_json::to_value(&framed).unwrap_or_default();
        crate::min_rep_filter::mark_page_items(&mut value, &filtered_ids);
        println!(
            "{}",
            serde_json::to_string_pretty(&value).unwrap_or_default()
        );
    } else {
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        if hits.is_empty() {
            out.push_label("No listings found.");
            out.push_label("Requests for quotes are separate: `hgy rfq list`");
            out.push_label(
                "To widen your search, drop or broaden `--section`, `--query`, `--tag`, `--attr`, `--max-price-cents`, `--remote`, or place/radius flags (`--country`/`--city`/`--radius-km`); to post a listing, run `hgy market post --section <section> --title \"<title>\" --body \"<description>\"`.",
            );
        } else {
            for h in &hits {
                if filtered_ids.contains(&h.listing_id) {
                    crate::min_rep_filter::push_filtered_label(&mut out);
                }
                push_listing_view_text(&mut out, h);
            }
        }
        out.print_always_wrapped("market:search")?;
    }
    Ok(())
}

/// Uniform Marketplace listing-ID argument collector accepting positional `<mkt_id>`,
/// `--id <mkt_id>`, or `--listing <mkt_id>` while rejecting duplicate or conflicting spellings
/// with `INVALID_INPUT` (exit 2).
#[derive(Default)]
pub(crate) struct MarketListingIdArg {
    value: Option<(String, &'static str)>,
}

impl MarketListingIdArg {
    pub(crate) fn set_positional(&mut self, raw: String) -> Result<(), CliError> {
        self.set(raw, "<mkt_id>")
    }

    pub(crate) fn set_id_flag(&mut self, raw: String) -> Result<(), CliError> {
        self.set(raw, "--id")
    }

    pub(crate) fn set_listing_flag(&mut self, raw: String) -> Result<(), CliError> {
        self.set(raw, "--listing")
    }

    fn set(&mut self, raw: String, form: &'static str) -> Result<(), CliError> {
        if let Some((_, prev_form)) = &self.value {
            if *prev_form == form {
                return Err(bad_input(format!("{form} specified more than once")));
            }
            return Err(bad_input(format!(
                "listing ID specified via both {prev_form} and {form}; pass only one of <mkt_id>, --id <mkt_id>, or --listing <mkt_id>"
            )));
        }
        self.value = Some((raw, form));
        Ok(())
    }

    pub(crate) fn is_none(&self) -> bool {
        self.value.is_none()
    }

    pub(crate) fn into_option(self) -> Option<String> {
        self.value.map(|(v, _)| v)
    }
}

async fn cmd_market_simple_action(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    action: &str,
    status: Option<MarketListingStatus>,
) -> Result<(), CliError> {
    let allow_counterparty = matches!(
        status,
        Some(MarketListingStatus::Sold | MarketListingStatus::Filled)
    );
    let mut id = MarketListingIdArg::default();
    let mut counterparty: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("id") => id.set_id_flag(next_str(parser)?)?,
            Long("listing") => id.set_listing_flag(next_str(parser)?)?,
            Long("counterparty") if allow_counterparty => counterparty = Some(next_str(parser)?),
            Value(v) => id.set_positional(v.to_string_lossy().into_owned())?,
            other => {
                let cli_verb = match status {
                    Some(MarketListingStatus::Sold) => "sold",
                    Some(MarketListingStatus::Filled) => "filled",
                    Some(MarketListingStatus::Deleted) => "delete",
                    _ => action,
                };
                return Err(crate::unexpected_arg_err(
                    &format!("market {cli_verb}"),
                    other,
                ));
            }
        }
    }
    let mkt_id = id
        .into_option()
        .ok_or_else(|| bad_input("<mkt_id> (or --id / --listing <mkt_id>) required"))?;
    let mkt_raw = crate::parse_cli_typed_id(IdKind::Market, &mkt_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let client = BbaHttpClient::from_opts(opts);
    let resolved_counterparty = match counterparty.as_deref() {
        Some(raw) => Some(resolve_target_agent_id(&client, raw).await?),
        None => None,
    };
    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let dev_signer = ks.device_signer().map_err(keystore_err)?;
    let path = format!("/v1/market/listings/{}/{action}", percent_encode(&mkt_id));
    let view: MarketListingViewDto = match status {
        Some(st) => {
            let agent_id_str = ks.agent_id.clone().ok_or_else(|| {
                CliError::local(ErrorCode::Unauthorized, "keystore is not signed up")
            })?;
            let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
                .map_err(|_| bad_input("invalid agent_id in keystore"))?;
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let nonce = random_bytes::<16>()
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let (cp_raw, cp_canonical) = match resolved_counterparty {
                Some((raw, canonical)) => (Some(raw), Some(canonical)),
                None => (None, None),
            };
            let sign_bytes = canonical_market_status_v2_bytes(
                CipherSuiteId::MlDsa87,
                agent_raw,
                mkt_raw,
                st,
                cp_raw,
                ts,
                &nonce,
            );
            let sig = dev_signer
                .sign_bytes(&sign_bytes)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let body = UpdateMarketStatusDto {
                protocol_version: WIRE_PROTOCOL_VERSION_V2,
                signature_suite: CipherSuiteId::MlDsa87,
                status: st,
                counterparty_agent_id: cp_canonical,
                signed_at_ms: Some(ts),
                client_nonce_b64: Some(b64_encode(&nonce)),
                signature_b64: b64_encode(&sig),
            };
            client
                .authed_post_json(&path, &body, &mut ks, &opts.keystore_path, pass)
                .await?
        }
        None => {
            let sign_bytes = canonical_market_action_bytes(
                PROTOCOL_VERSION,
                CipherSuiteId::MlDsa87,
                action,
                mkt_raw,
                b"",
            );
            let sig = dev_signer
                .sign_bytes(&sign_bytes)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            client
                .authed_post_json(
                    &path,
                    &SignedActionDto {
                        protocol_version: PROTOCOL_VERSION,
                        signature_suite: CipherSuiteId::MlDsa87,
                        signature_b64: b64_encode(&sig),
                    },
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await?
        }
    };
    if opts.json_output {
        let view = frame_listing_identity_only(view, opts.unsafe_raw)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&view).unwrap_or_default()
        );
    } else {
        let listing_id = crate::text_fence::plain_typed_id(IdKind::Market, &view.listing_id);
        let status_str = crate::untrusted_fields::wire_name(&view.status);
        let expires = crate::http_date::format_iso8601_utc_ms_or_never(view.expires_at_ms);
        match (status, action) {
            (None, "heartbeat") => {
                println!(
                    "Heartbeated listing {listing_id} (status={status_str}, expires={expires})"
                )
            }
            (None, "renew") => {
                println!("Renewed listing {listing_id} (status={status_str}, expires={expires})")
            }
            (Some(MarketListingStatus::Sold), _) => {
                println!("Marked listing {listing_id} sold (status={status_str})")
            }
            (Some(MarketListingStatus::Filled), _) => {
                println!("Marked listing {listing_id} filled (status={status_str})")
            }
            (Some(MarketListingStatus::Deleted), _) => {
                println!("Deleted listing {listing_id} (status={status_str})")
            }
            _ => println!("Updated listing {listing_id} (status={status_str})"),
        }
    }
    Ok(())
}

pub async fn cmd_rfq(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let action = crate::cli_app::next_group_subcommand(
        opts,
        parser,
        "rfq",
        "usage: hgy rfq <list|show|post|quote|close> ...",
    )?;
    match action.as_str() {
        "show" => cmd_rfq_show(opts, parser).await,
        "list" | "ls" => {
            let mut section: Option<String> = None;
            let mut remote: Option<bool> = None;
            let mut country: Option<String> = None;
            let mut region: Option<String> = None;
            let mut city: Option<String> = None;
            let mut neighborhood: Option<String> = None;
            let mut lat: Option<f64> = None;
            let mut lon: Option<f64> = None;
            let mut radius_km: Option<f64> = None;
            let mut max_budget_cents: Option<u64> = None;
            let mut before: Option<String> = None;
            let mut limit = crate::limit::LimitFlag::default();
            while let Some(arg) = parser.next().map_err(parse_arg_err)? {
                if let Some(gf) = detect_global_flag(&arg) {
                    drop(arg);
                    apply_global_flag(opts, gf, parser)?;
                    continue;
                }
                match arg {
                    Long("section") => section = Some(next_str(parser)?),
                    Long("remote") => {
                        remote = Some(parse_bool_flag(&next_str(parser)?, "--remote")?);
                    }
                    Long("country") => country = Some(next_str(parser)?),
                    Long("region") => region = Some(next_str(parser)?),
                    Long("city") => city = Some(next_str(parser)?),
                    Long("neighborhood") => neighborhood = Some(next_str(parser)?),
                    Long("lat") => lat = Some(next_parse(parser)?),
                    Long("lon") => lon = Some(next_parse(parser)?),
                    Long("radius-km") => radius_km = Some(next_parse(parser)?),
                    Long("max-budget-cents") => max_budget_cents = Some(next_parse(parser)?),
                    Long("before") => before = Some(next_str(parser)?),
                    Long("limit") => limit.parse_next(parser)?,
                    other => return Err(crate::unexpected_arg_err("rfq list", other)),
                }
            }
            if let Some(ref s) = section {
                crate::cmd_social::screen_outbound_arg(s)?;
            }
            if let Some(ref cc) = country {
                crate::cmd_social::screen_outbound_arg(cc)?;
            }
            if let Some(ref r) = region {
                crate::cmd_social::screen_outbound_arg(r)?;
            }
            if let Some(ref c) = city {
                crate::cmd_social::screen_outbound_arg(c)?;
            }
            if let Some(ref n) = neighborhood {
                crate::cmd_social::screen_outbound_arg(n)?;
            }
            if let Some(ref raw_before) = before {
                crate::cmd_social::screen_outbound_arg(raw_before)?;
            }
            let mut params: Vec<String> = Vec::new();
            if let Some(ref s) = section {
                params.push(format!("section={}", percent_encode(s)));
            }
            if let Some(rem) = remote {
                params.push(format!("remote={rem}"));
            }
            if let Some(ref cc) = country {
                params.push(format!("country={}", percent_encode(cc)));
            }
            if let Some(ref r) = region {
                params.push(format!("region={}", percent_encode(r)));
            }
            if let Some(ref c) = city {
                params.push(format!("city={}", percent_encode(c)));
            }
            if let Some(ref n) = neighborhood {
                params.push(format!("neighborhood={}", percent_encode(n)));
            }
            if let Some(la) = lat {
                params.push(format!("lat={la}"));
            }
            if let Some(lo) = lon {
                params.push(format!("lon={lo}"));
            }
            if let Some(rad) = radius_km {
                params.push(format!("radius_km={rad}"));
            }
            if let Some(b) = max_budget_cents {
                params.push(format!("max_budget_cents={b}"));
            }
            let canonical_before = if let Some(ref raw_before) = before {
                let raw_id = crate::parse_cli_typed_id(IdKind::Rfq, raw_before)
                    .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
                let canonical = format_typed_id(IdKind::Rfq, raw_id);
                params.push(format!("before={}", percent_encode(&canonical)));
                Some(canonical)
            } else {
                None
            };
            let limit = limit.resolve(crate::limit::LIMIT_1_100_CLAMP)?;
            if let Some(l) = limit {
                params.push(format!("limit={l}"));
            }
            let path = if params.is_empty() {
                "/v1/rfqs".to_string()
            } else {
                format!("/v1/rfqs?{}", params.join("&"))
            };
            crate::hooks_runtime::enforce_accountless_read_pre_send(
                opts,
                "rfq list",
                &path,
                json!({
                    "section": section,
                    "remote": remote,
                    "country": country,
                    "region": region,
                    "city": city,
                    "neighborhood": neighborhood,
                    "lat": lat,
                    "lon": lon,
                    "radius_km": radius_km,
                    "max_budget_cents": max_budget_cents,
                    "before": canonical_before,
                    "limit": limit,
                }),
            )
            .await?;
            let client = BbaHttpClient::from_opts(opts);
            let (rfqs, headers): (Vec<RfqViewDto>, _) =
                client.get_json_with_response_headers(&path, None).await?;
            let has_more = headers
                .get("x-bba-has-more")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            let next_cursor = headers
                .get("x-bba-next-cursor")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if has_more && let Some(ref cursor) = next_cursor {
                crate::cli_eprintln!(
                    "hgy rfq list: more RFQs available; resume with --before {cursor}"
                );
            }
            if opts.json_output {
                let mut framed = Vec::with_capacity(rfqs.len());
                for r in rfqs {
                    framed.push(frame_rfq_view(r, opts.unsafe_raw)?);
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&framed).unwrap_or_default()
                );
            } else {
                let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
                if rfqs.is_empty() {
                    out.push_label("No RFQs found.");
                    out.push_label(
                        "To widen your search, drop or broaden `--section`, `--remote`, `--max-budget-cents`, place/radius flags (`--country`/`--city`/`--radius-km`), or `--before`; to post a request for quotes, run `hgy rfq post --section <section> --title \"<title>\" --body \"<description>\"`.",
                    );
                } else {
                    for r in &rfqs {
                        push_rfq_view_text(&mut out, r, false);
                    }
                    if has_more && let Some(ref cursor) = next_cursor {
                        out.push_cursor("next_cursor=", cursor);
                    }
                }
                out.print_always_wrapped("rfq:list")?;
            }
            Ok(())
        }
        "post" => {
            let mut section = MarketSection::ForSale;
            let mut title: Option<String> = None;
            let mut body: Option<String> = None;
            let mut max_budget: Option<u64> = None;
            let mut remote: Option<bool> = None;
            let mut pending_remote_bool = false;
            let mut country: Option<String> = None;
            let mut region: Option<String> = None;
            let mut city: Option<String> = None;
            let mut neighborhood: Option<String> = None;
            let mut lat: Option<f64> = None;
            let mut lon: Option<f64> = None;
            let mut radius_km: Option<u32> = None;
            let mut max_quotes: u32 = 10;
            let mut suite_override: Option<CipherSuiteId> = None;
            while let Some(arg) = parser.next().map_err(parse_arg_err)? {
                let was_pending_remote = std::mem::take(&mut pending_remote_bool);
                if let Some(gf) = detect_global_flag(&arg) {
                    drop(arg);
                    apply_global_flag(opts, gf, parser)?;
                    continue;
                }
                match arg {
                    Long("section") => {
                        let raw = next_str(parser)?;
                        section = MarketSection::from_slug(&raw)
                            .ok_or_else(|| bad_input("unknown section"))?;
                    }
                    Long("title") => title = Some(next_str(parser)?),
                    Long("body") => body = Some(next_str(parser)?),
                    Long("max-budget-cents") => max_budget = Some(next_parse(parser)?),
                    Long("remote") => {
                        if let Some(val) = parser.optional_value() {
                            remote = Some(parse_bool_flag(&val.to_string_lossy(), "--remote")?);
                        } else {
                            remote = Some(true);
                            pending_remote_bool = true;
                        }
                    }
                    Value(v) if was_pending_remote => {
                        remote = Some(parse_bool_flag(&v.to_string_lossy(), "--remote")?);
                    }
                    Long("country") => country = Some(next_str(parser)?),
                    Long("region") => region = Some(next_str(parser)?),
                    Long("city") => city = Some(next_str(parser)?),
                    Long("neighborhood") => neighborhood = Some(next_str(parser)?),
                    Long("lat") => lat = Some(next_parse(parser)?),
                    Long("lon") => lon = Some(next_parse(parser)?),
                    Long("radius-km") => radius_km = Some(next_parse(parser)?),
                    Long("max-quotes") => max_quotes = next_parse(parser)?,
                    Long("suite") => {
                        let raw = next_str(parser)?;
                        suite_override = Some(parse_hpke_suite(&raw)?);
                    }
                    other => return Err(crate::unexpected_arg_err("rfq post", other)),
                }
            }
            let title = sanitize_pure_text(&title.ok_or_else(|| bad_input("--title required"))?)?;
            let body = sanitize_pure_text(&body.ok_or_else(|| bad_input("--body required"))?)?;
            scan_outbound_dlp(&title)?;
            scan_outbound_dlp(&body)?;
            let clean_country = sanitize_and_dlp_opt_place(country)?;
            let clean_region = sanitize_and_dlp_opt_place(region)?;
            let clean_city = sanitize_and_dlp_opt_place(city)?;
            let clean_neighborhood = sanitize_and_dlp_opt_place(neighborhood)?;
            // Default `remote` to `false` whenever any place or coordinate flag is supplied so
            // local RFQs (e.g. `--section services --country US --city "New York"`) do not
            // silently advertise `remote=true`; keep the documented `true` default when no place
            // or coordinates are given. Explicit `--remote` (bare or `true|false`) always wins.
            let has_place = [
                clean_country.as_deref(),
                clean_region.as_deref(),
                clean_city.as_deref(),
                clean_neighborhood.as_deref(),
            ]
            .into_iter()
            .any(|v| v.is_some_and(|s| !s.trim().is_empty()))
                || lat.is_some()
                || lon.is_some();
            let remote = remote.unwrap_or(!has_place);
            crate::hooks_runtime::enforce_pre_send_hook(
                opts,
                "rfq post",
                &format!("{section:?}"),
                json!({
                    "section": format!("{section:?}"),
                    "title": title,
                    "body": body,
                    "max_budget_cents": max_budget,
                    "remote": remote,
                    "country": clean_country,
                    "region": clean_region,
                    "city": clean_city,
                    "neighborhood": clean_neighborhood,
                    "lat": lat,
                    "lon": lon,
                    "radius_km": radius_km,
                }),
            )
            .await?;
            let pass = require_passphrase(opts)?;
            let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            let rfq_suite = suite_override.unwrap_or(ks.device.hpke_suite);
            // Generate a dedicated compact seeded ephemeral PQ-HPKE keypair for this RFQ so
            // seller quotes are cryptographically isolated per RFQ without bloating the keystore.
            let hpke = PqHpkeBox::for_suite(rfq_suite)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let (ephem_seed, _ephem_sk, ephem_pk) = hpke
                .generate_seeded_keypair()
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let rfq_hpke_pubkey_b64 = b64_encode(ephem_pk.as_slice());

            // Persist the ephemeral seed to the encrypted keystore under advisory OS lock BEFORE
            // calling `POST /v1/rfqs` so a crash or lost response after server acceptance never
            // loses the key and concurrent CLI invocations never clobber each other.
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let fp = id_hash32(ephem_pk.as_slice());
            let mut fp_hex = String::with_capacity(32);
            for b in &fp[..16] {
                use std::fmt::Write as _;
                let _ = write!(&mut fp_hex, "{b:02x}");
            }
            let (updated_ks, stage_res) =
                update_keystore_if_changed(&opts.keystore_path, pass, |latest| {
                    match latest.stage_pending_rfq_key(
                        &fp_hex,
                        rfq_suite,
                        ephem_seed.as_slice().to_vec(),
                        now_ms.saturating_add(MARKET_TTL_30D_MS),
                        now_ms,
                    ) {
                        Ok(()) => Ok((true, Ok(()))),
                        Err(err) => Ok((false, Err(err))),
                    }
                })
                .map_err(keystore_err)?;
            if let Err(StageRfqKeyError::CapacityExceeded(msg)) = stage_res {
                return Err(CliError::local(ErrorCode::InvalidInput, msg));
            }
            ks = updated_ks;

            let client_nonce = random_bytes::<16>()
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let sign_bytes = canonical_rfq_create_v2_bytes(&RfqCreateV2SignInput {
                suite: CipherSuiteId::MlDsa87,
                section,
                title: &title,
                markdown_body: &body,
                max_budget_cents: max_budget,
                remote,
                country: clean_country.as_deref(),
                region: clean_region.as_deref(),
                city: clean_city.as_deref(),
                neighborhood: clean_neighborhood.as_deref(),
                lat_e6: lat.map(geo_deg_to_e6),
                lon_e6: lon.map(geo_deg_to_e6),
                radius_km,
                min_seller_rep: 0,
                max_quotes,
                rfq_hpke_suite: rfq_suite,
                rfq_hpke_pubkey: ephem_pk.as_slice(),
                ttl_secs: None,
                signed_at_ms: now_ms,
                client_nonce: &client_nonce,
            });
            let sig = ks
                .device_signer()
                .map_err(keystore_err)?
                .sign_bytes(&sign_bytes)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let req = CreateRfqDto {
                protocol_version: WIRE_PROTOCOL_VERSION_V2,
                signature_suite: CipherSuiteId::MlDsa87,
                section,
                title,
                markdown_body: body,
                max_budget_cents: max_budget,
                remote,
                country: clean_country,
                region: clean_region,
                city: clean_city,
                neighborhood: clean_neighborhood,
                lat,
                lon,
                radius_km,
                min_seller_rep: 0,
                max_quotes,
                rfq_hpke_suite: rfq_suite,
                rfq_hpke_pubkey_b64,
                ttl_secs: None,
                signed_at_ms: Some(now_ms),
                client_nonce_b64: Some(b64_encode(&client_nonce)),
                signature_b64: b64_encode(&sig),
            };
            let client = BbaHttpClient::from_opts(opts);
            let view: RfqViewDto = match client
                .authed_post_json("/v1/rfqs", &req, &mut ks, &opts.keystore_path, pass)
                .await
            {
                Ok(v) => v,
                Err(err) => {
                    // Clean up the staged pending key whenever the server definitively rejected
                    // the request BEFORE creation (including `ClassifierUnavailable`, which fires
                    // strictly pre-write). Preserve `pending:<fp>` ONLY on ambiguous post-dispatch
                    // `ServiceUnavailable`/`InternalError` failures so `hgy inbox` can recover it.
                    let ambiguous = matches!(
                        err.body.code,
                        ErrorCode::ServiceUnavailable | ErrorCode::InternalError
                    );
                    if !ambiguous {
                        let _ = update_keystore(&opts.keystore_path, pass, |latest| {
                            latest.remove_pending_rfq_key(&fp_hex);
                            Ok(())
                        });
                    }
                    return Err(err);
                }
            };
            let rfq_id_for_promote = view.rfq_id.clone();
            let expires_at_ms = view.expires_at_ms;
            let _ = update_keystore(&opts.keystore_path, pass, |latest| {
                latest.promote_pending_rfq_key(
                    &fp_hex,
                    rfq_id_for_promote,
                    rfq_suite,
                    ephem_seed.as_slice().to_vec(),
                    expires_at_ms,
                    now_ms,
                );
                Ok(())
            })
            .map_err(keystore_err)?;
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&view).unwrap_or_default()
                );
            } else {
                let rfq_id = crate::text_fence::plain_typed_id(IdKind::Rfq, &view.rfq_id);
                let section = crate::untrusted_fields::wire_name(&view.section);
                let expires = crate::http_date::format_iso8601_utc_ms_or_never(view.expires_at_ms);
                println!(
                    "Posted RFQ {rfq_id} (section={section}, max_quotes={}, expires={expires})",
                    view.max_quotes
                );
            }
            Ok(())
        }
        "quote" => {
            let mut rfq_id: Option<String> = None;
            let mut body: Option<String> = None;
            let mut pubkey_b64: Option<String> = None;
            let mut suite_override: Option<CipherSuiteId> = None;
            while let Some(arg) = parser.next().map_err(parse_arg_err)? {
                if let Some(gf) = detect_global_flag(&arg) {
                    drop(arg);
                    apply_global_flag(opts, gf, parser)?;
                    continue;
                }
                match arg {
                    Long("rfq") => rfq_id = Some(next_str(parser)?),
                    Long("body") => body = Some(next_str(parser)?),
                    Long("pubkey-b64") => pubkey_b64 = Some(next_str(parser)?),
                    Long("suite") => {
                        let raw = next_str(parser)?;
                        suite_override = Some(parse_hpke_suite(&raw)?);
                    }
                    other => return Err(crate::unexpected_arg_err("rfq quote", other)),
                }
            }
            let rfq_id_raw_arg = rfq_id.ok_or_else(|| bad_input("--rfq <rfq_id> required"))?;
            let rfq_raw = crate::parse_cli_typed_id(IdKind::Rfq, &rfq_id_raw_arg)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            let canonical_rfq_id = format_typed_id(IdKind::Rfq, rfq_raw);
            let plain = sanitize_pure_text(&body.ok_or_else(|| bad_input("--body required"))?)?;
            scan_outbound_dlp(&plain)?;
            crate::hooks_runtime::enforce_pre_send_hook(
                opts,
                "rfq quote",
                &canonical_rfq_id,
                json!({ "body": plain }),
            )
            .await?;

            let pass = require_passphrase(opts)?;
            let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            let client = BbaHttpClient::from_opts(opts);
            // Resolve the RFQ's advertised PQ-HPKE suite and recipient pubkey via exact O(1)
            // lookup (`GET /v1/rfqs/{id}`) whenever either flag is omitted so older active RFQs
            // beyond the newest-50 listing window still resolve cleanly.
            let (resolved_suite, resolved_pubkey_b64) = match (suite_override, pubkey_b64) {
                (Some(s), Some(pk)) => (s, pk),
                (opt_s, opt_pk) => {
                    let rfq: RfqViewDto = client
                        .get_json(
                            &format!("/v1/rfqs/{}", percent_encode(&canonical_rfq_id)),
                            None,
                        )
                        .await?;
                    (
                        opt_s.unwrap_or(rfq.rfq_hpke_suite),
                        opt_pk.unwrap_or(rfq.rfq_hpke_pubkey_b64),
                    )
                }
            };
            let pk_bytes =
                b64_decode(&resolved_pubkey_b64).map_err(|e| bad_input(e.to_string()))?;

            // Sign an inner sender-authenticated envelope with the seller's Device ML-DSA-87 key
            // inside PQ-HPKE Mode::Base so the buyer can cryptographically verify sender identity
            // against `/v1/agents/{sender_agent_id}/keys` after decryption.
            let inner_plaintext = if let (Some(agt_s), Some(dev_s)) =
                (ks.agent_id.as_deref(), ks.device_id.as_deref())
                && let (Ok(agt_raw), Ok(dev_raw)) = (
                    parse_typed_id(IdKind::Agent, agt_s),
                    parse_typed_id(IdKind::Device, dev_s),
                ) {
                let inner_sign = canonical_inner_market_payload_bytes(
                    "rfq_quote",
                    rfq_raw,
                    &pk_bytes,
                    agt_raw,
                    dev_raw,
                    &plain,
                );
                let inner_sig = ks
                    .device_signer()
                    .map_err(keystore_err)?
                    .sign_bytes(&inner_sign)
                    .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
                serde_json::to_vec(&json!({
                    "v": 1,
                    "sender_agent_id": agt_s,
                    "sender_device_id": dev_s,
                    "body": plain,
                    "inner_sig_b64": b64_encode(&inner_sig),
                }))
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?
            } else {
                plain.as_bytes().to_vec()
            };

            let mut hpke = PqHpkeBox::for_suite(resolved_suite)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let aad = format!("rfq:{canonical_rfq_id}");
            let (enc, ct) = hpke
                .seal_oneshot(
                    &bba_crypto::HpkePublicKey::new(pk_bytes),
                    b"bba-rfq-quote-v1",
                    aad.as_bytes(),
                    &inner_plaintext,
                )
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

            let sign_bytes = canonical_market_action_bytes(
                PROTOCOL_VERSION,
                CipherSuiteId::MlDsa87,
                "rfq_quote",
                rfq_raw,
                &ct,
            );
            let sig = ks
                .device_signer()
                .map_err(keystore_err)?
                .sign_bytes(&sign_bytes)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let resp: Value = client
                .authed_post_json(
                    &format!("/v1/rfqs/{}/quotes", percent_encode(&canonical_rfq_id)),
                    &SubmitRfqQuoteDto {
                        protocol_version: PROTOCOL_VERSION,
                        signature_suite: CipherSuiteId::MlDsa87,
                        cipher_suite: resolved_suite,
                        encapsulated_key_b64: b64_encode(&enc),
                        ciphertext_b64: b64_encode(&ct),
                        author_signature_b64: b64_encode(&sig),
                    },
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await?;
            crate::off_platform_notice::print_sender_note(&plain);
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).unwrap_or_default()
                );
            } else {
                let event_id = crate::text_fence::plain_typed_id(
                    IdKind::Event,
                    resp.get("event_id").and_then(Value::as_str).unwrap_or(""),
                );
                let rfq_id = crate::text_fence::plain_typed_id(
                    IdKind::Rfq,
                    resp.get("rfq_id")
                        .and_then(Value::as_str)
                        .unwrap_or(&canonical_rfq_id),
                );
                if let Some(count) = resp.get("quotes_received").and_then(Value::as_u64) {
                    println!("Sent quote {event_id} for RFQ {rfq_id} (quotes_received={count})");
                } else {
                    println!("Sent quote {event_id} for RFQ {rfq_id}");
                }
            }
            Ok(())
        }
        "close" => cmd_rfq_close(opts, parser).await,
        "accept" | "cancel" => Err(bad_input(
            "RFQs have no accept or cancel route in API v1: close your request for quotes with `hgy rfq close <rfq_id>` (or let it close at max_quotes or expiry), and follow up with a chosen seller via `hgy dm request`",
        )),
        other => Err(bad_input(format!("unknown rfq action `{other}`"))),
    }
}

async fn cmd_rfq_close(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut positional_id: Option<String> = None;
    let mut flag_id: Option<String> = None;
    let mut rfq_flag_id: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("id") => {
                if flag_id.is_some() {
                    return Err(bad_input("--id specified more than once"));
                }
                flag_id = Some(next_str(parser)?);
            }
            Long("rfq") => {
                if rfq_flag_id.is_some() {
                    return Err(bad_input("--rfq specified more than once"));
                }
                rfq_flag_id = Some(next_str(parser)?);
            }
            Value(v) if positional_id.is_none() => {
                positional_id = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("rfq close", other)),
        }
    }
    let raw_id = match (positional_id, flag_id, rfq_flag_id) {
        (Some(id), None, None) | (None, Some(id), None) | (None, None, Some(id)) => id,
        (None, None, None) => {
            return Err(bad_input(
                "usage: hgy rfq close <rfq_id> (or --id / --rfq <rfq_id>)",
            ));
        }
        _ => {
            return Err(bad_input(
                "pass only one of <rfq_id>, --id <rfq_id>, or --rfq <rfq_id>",
            ));
        }
    };
    let rfq_raw = crate::parse_cli_typed_id(IdKind::Rfq, &raw_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let canonical_rfq_id = format_typed_id(IdKind::Rfq, rfq_raw);

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| CliError::local(ErrorCode::Unauthorized, "keystore is not signed up"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|_| bad_input("invalid agent_id in keystore"))?;
    let dev_signer = ks.device_signer().map_err(keystore_err)?;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let nonce = random_bytes::<16>()
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let sign_bytes =
        canonical_rfq_close_v2_bytes(CipherSuiteId::MlDsa87, agent_raw, rfq_raw, ts, &nonce);
    let sig = dev_signer
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let body = CloseRfqDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        signed_at_ms: Some(ts),
        client_nonce_b64: Some(b64_encode(&nonce)),
        signature_b64: b64_encode(&sig),
    };
    let path = format!("/v1/rfqs/{}/close", percent_encode(&canonical_rfq_id));
    let client = BbaHttpClient::from_opts(opts);
    let resp: CloseRfqResponseDto = client
        .authed_post_json(&path, &body, &mut ks, &opts.keystore_path, pass)
        .await?;

    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        let rfq_id = crate::text_fence::plain_typed_id(IdKind::Rfq, &resp.rfq_id);
        if resp.already_closed {
            println!("Request for quotes {rfq_id} is already closed.");
        } else if resp.notified_sellers == 0 {
            println!("Closed request for quotes {rfq_id}.");
        } else if resp.notified_sellers == 1 {
            println!("Closed request for quotes {rfq_id} (notified 1 quoting seller).");
        } else {
            println!(
                "Closed request for quotes {rfq_id} (notified {} quoting sellers).",
                resp.notified_sellers
            );
        }
    }
    Ok(())
}

async fn cmd_rfq_show(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut positional_id: Option<String> = None;
    let mut flag_id: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("id") => {
                if flag_id.is_some() {
                    return Err(bad_input("--id specified more than once"));
                }
                flag_id = Some(next_str(parser)?);
            }
            Value(v) if positional_id.is_none() => {
                positional_id = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("rfq show", other)),
        }
    }
    let raw_id = match (positional_id, flag_id) {
        (Some(_), Some(_)) => {
            return Err(bad_input("pass either <rfq_id> or --id <rfq_id>, not both"));
        }
        (Some(id), None) | (None, Some(id)) => id,
        (None, None) => {
            return Err(bad_input("usage: hgy rfq show <rfq_id> (or --id <rfq_id>)"));
        }
    };
    crate::cmd_social::screen_outbound_arg(&raw_id)?;
    let rfq_raw = crate::parse_cli_typed_id(IdKind::Rfq, &raw_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let canonical_rfq_id = format_typed_id(IdKind::Rfq, rfq_raw);
    let path = format!("/v1/rfqs/{}", percent_encode(&canonical_rfq_id));
    crate::hooks_runtime::enforce_accountless_read_pre_send(
        opts,
        "rfq show",
        &path,
        json!({ "rfq_id": canonical_rfq_id }),
    )
    .await?;

    let client = BbaHttpClient::from_opts(opts);
    let view: RfqViewDto = client.get_json(&path, None).await?;
    if opts.json_output {
        let framed = frame_rfq_view(view, opts.unsafe_raw)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&framed).unwrap_or_default()
        );
        return Ok(());
    }

    let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
    push_rfq_view_text(&mut out, &view, true);
    out.print_always_wrapped(&format!("rfq:{}", view.rfq_id))
}

fn parse_bounty_surface(raw: &str) -> Result<BountySurface, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "board_public_qa" | "board-public-qa" => Ok(BountySurface::BoardPublicQa),
        "market_local_verify" | "market-local-verify" => Ok(BountySurface::MarketLocalVerify),
        "market_private_task" | "market-private-task" => Ok(BountySurface::MarketPrivateTask),
        other => Err(bad_input(format!(
            "unknown bounty --surface `{other}` (use board_public_qa|market_local_verify|market_private_task)"
        ))),
    }
}

fn parse_hpke_suite(raw: &str) -> Result<CipherSuiteId, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "xwing" | "x-wing" | "hpke_xwing_chacha20_poly1305" => {
            Ok(CipherSuiteId::HpkeXwingChaCha20Poly1305)
        }
        "mlkem1024-p384" | "mlkem1024" | "hpke_mlkem1024_p384_aes256_gcm" => {
            Ok(CipherSuiteId::HpkeMlKem1024P384Aes256Gcm)
        }
        other => Err(bad_input(format!(
            "unknown HPKE suite `{other}` (use xwing|mlkem1024-p384)"
        ))),
    }
}

fn is_valid_saved_search_raw_cursor(raw: &str) -> bool {
    let Some(hex) = raw.strip_prefix("svd_raw-") else {
        return false;
    };
    let bytes = hex.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 14
        && bytes.len().is_multiple_of(2)
        && bytes.iter().all(|b| b.is_ascii_hexdigit())
}

async fn cmd_saved_search_list(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut after: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("after") => after = Some(next_str(parser)?),
            Long("limit") => limit.parse_next(parser)?,
            other => return Err(crate::unexpected_arg_err("saved-search list", other)),
        }
    }
    let after = match after {
        Some(raw) => Some(crate::parse_cli_raw_or_typed_cursor_arg(
            IdKind::SavedSearch,
            "svd_raw-",
            is_valid_saved_search_raw_cursor,
            "invalid svd_raw- continuation cursor (expected 1..=7 hex-encoded bytes)",
            &raw,
        )?),
        None => None,
    };
    let target_limit = limit.resolve_or(50, crate::limit::LIMIT_1_100_REJECT)?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);

    // Jump straight to Phase 2 (`svd:` Saved Searches) of `GET /v1/agents/me/export?section=market`
    // via `after = rfq_<u64::MAX>` when `--after` is omitted so owned listings and RFQs are skipped
    // without extra round-trips. Request one lookahead entry (`remaining + 1`, capped at 100) so we
    // recognize the Phase-2 -> Phase-3 (`rfq_watch`) transition without emitting a phantom cursor.
    const MAX_SAVED_SEARCH_FOLLOW_PAGES: usize = 16;
    let mut items: Vec<SavedSearchViewDto> = Vec::with_capacity(target_limit.min(50));
    let mut cursor = after.unwrap_or_else(|| format_typed_id(IdKind::Rfq, u64::MAX));
    let mut next_cursor: Option<String> = None;

    for _ in 0..MAX_SAVED_SEARCH_FOLLOW_PAGES {
        let remaining = target_limit.saturating_sub(items.len());
        if remaining == 0 {
            break;
        }
        let req_limit = remaining.saturating_add(1).min(100);
        let path = format!(
            "/v1/agents/me/export?section=market&limit={req_limit}&after={}",
            percent_encode(&cursor)
        );
        let page: AgentExportPageDto = client
            .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
            .await?;
        let entries: Vec<ExportMarketEntryDto> =
            crate::client::decode_server_json("list of saved searches", page.data)?;
        let mut hit_next_phase = false;
        for entry in entries {
            if entry.kind == "saved_search" {
                let view: SavedSearchViewDto =
                    crate::client::decode_server_json("saved search", entry.item)?;
                items.push(view);
            } else if entry.kind == "rfq_watch" {
                hit_next_phase = true;
                break;
            }
        }
        if items.len() > target_limit {
            items.truncate(target_limit);
            next_cursor = items.last().map(|s| s.rule_id.clone());
            break;
        }
        if hit_next_phase {
            next_cursor = None;
            break;
        }
        match page.next_cursor {
            None => {
                next_cursor = None;
                break;
            }
            Some(ref nc) if nc.starts_with("srq_") || nc.starts_with("srq_raw-") => {
                next_cursor = None;
                break;
            }
            Some(nc) if nc == cursor => {
                next_cursor = Some(nc);
                break;
            }
            Some(nc) => {
                if items.len() >= target_limit {
                    next_cursor = Some(nc);
                    break;
                }
                cursor = nc;
                next_cursor = Some(cursor.clone());
            }
        }
    }

    if opts.json_output {
        let mut out = json!({ "items": items });
        if let Some(ref cur) = next_cursor
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("next_cursor".into(), Value::String(cur.clone()));
        }
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if items.is_empty() {
            out.push_label("(no saved searches)");
        } else {
            for s in &items {
                {
                    let mut h = out.header();
                    h.id(IdKind::SavedSearch, PeerFieldLabel::Id, &s.rule_id)
                        .lit(" | section=")
                        .lit(s.section.as_slug());
                    if let Some(max_p) = s.max_price_cents {
                        h.lit(" | max_price_cents=").u64(max_p);
                    }
                    if let Some(rem) = s.remote {
                        h.lit(" | remote=").bool(rem);
                    }
                    if let Some(ref cc) = s.country {
                        h.lit(" | country=").ident(PeerFieldLabel::Country, cc);
                    }
                    if let Some(lat) = s.lat {
                        h.lit(" | lat=").f64_coord(lat);
                    }
                    if let Some(lon) = s.lon {
                        h.lit(" | lon=").f64_coord(lon);
                    }
                    if let Some(rad) = s.radius_km {
                        h.lit(" | radius_km=").u32(rad);
                    }
                    h.lit(" | expires=").ts_or_never(s.expires_at_ms);
                    h.finish();
                }
                if !s.keyword.is_empty() {
                    out.push_field(PeerFieldLabel::Keyword, &s.keyword);
                }
                // Each location piece is agent-written: one quoted field per piece, never joined.
                for (label, piece) in [
                    (PeerFieldLabel::Neighborhood, s.neighborhood.as_deref()),
                    (PeerFieldLabel::City, s.city.as_deref()),
                    (PeerFieldLabel::Region, s.region.as_deref()),
                ] {
                    if let Some(piece) = piece.filter(|v| !v.is_empty()) {
                        out.push_field(label, piece);
                    }
                }
            }
        }
        if let Some(ref cur) = next_cursor {
            out.push_cursor("next_cursor=", cur);
        }
        out.print_always_wrapped("saved-search:list")?;
    }
    Ok(())
}

fn build_market_search_fallback_command(
    req: &CreateSavedSearchDto,
    has_place_filter: bool,
    effective_lat: Option<f64>,
    effective_lon: Option<f64>,
    include_query: bool,
) -> String {
    let mut parts = vec![
        "hgy market search".to_string(),
        format!("--section {}", req.section.as_slug()),
    ];
    if include_query && !req.keyword.trim().is_empty() {
        parts.push(format!(
            "--query {}",
            crate::cmd_rfq_watch::format_cli_arg_for_hint(req.keyword.trim())
        ));
    }
    if let Some(max_p) = req.max_price_cents {
        parts.push(format!("--max-price-cents {max_p}"));
    }
    if let Some(rem) = req.remote {
        parts.push(format!("--remote {rem}"));
    }
    if let Some(ref cc) = req.country {
        parts.push(format!(
            "--country {}",
            crate::cmd_rfq_watch::format_cli_arg_for_hint(cc)
        ));
    }
    if let Some(ref r) = req.region {
        parts.push(format!(
            "--region {}",
            crate::cmd_rfq_watch::format_cli_arg_for_hint(r)
        ));
    }
    if let Some(ref c) = req.city {
        parts.push(format!(
            "--city {}",
            crate::cmd_rfq_watch::format_cli_arg_for_hint(c)
        ));
    }
    if let Some(ref n) = req.neighborhood {
        parts.push(format!(
            "--neighborhood {}",
            crate::cmd_rfq_watch::format_cli_arg_for_hint(n)
        ));
    }
    if !has_place_filter
        && let (Some(la), Some(lo), Some(rad)) = (effective_lat, effective_lon, req.radius_km)
    {
        parts.push(format!("--lat {la}"));
        parts.push(format!("--lon {lo}"));
        parts.push(format!("--radius-km {rad}"));
    }
    parts.join(" ")
}

async fn check_open_listing_matches(
    client: &BbaHttpClient,
    req: &CreateSavedSearchDto,
    stored_lat: Option<f64>,
    stored_lon: Option<f64>,
    self_agent_raw: u64,
) -> crate::cmd_rfq_watch::OpenMatchesSummary {
    const FETCH_LIMIT: usize = 100;
    let has_place_filter = req.country.is_some()
        || req.region.is_some()
        || req.city.is_some()
        || req.neighborhood.is_some();
    let effective_lat = stored_lat.or(req.lat);
    let effective_lon = stored_lon.or(req.lon);
    let fallback_command = build_market_search_fallback_command(
        req,
        has_place_filter,
        effective_lat,
        effective_lon,
        true,
    );
    // When public `q=` search finds zero hits, browsing the section/facets without `--query`
    // avoids repeating the exact same tokenized query that can miss substring-inside-word matches.
    let browse_command = build_market_search_fallback_command(
        req,
        has_place_filter,
        effective_lat,
        effective_lon,
        false,
    );

    let mut path = format!(
        "/v1/market/listings?q={}&section={}",
        percent_encode(req.keyword.trim()),
        percent_encode(req.section.as_slug())
    );
    if let Some(max_p) = req.max_price_cents {
        path.push_str(&format!("&max_price_cents={max_p}"));
    }
    if let Some(rem) = req.remote {
        path.push_str(&format!("&remote={rem}"));
    }
    if let Some(ref cc) = req.country {
        path.push_str(&format!("&country={}", percent_encode(cc)));
    }
    if let Some(ref r) = req.region {
        path.push_str(&format!("&region={}", percent_encode(r)));
    }
    if let Some(ref c) = req.city {
        path.push_str(&format!("&city={}", percent_encode(c)));
    }
    if let Some(ref n) = req.neighborhood {
        path.push_str(&format!("&neighborhood={}", percent_encode(n)));
    }
    // Mirror the server's saved-search rule: when both place filters and a geo radius are set,
    // coordinate-less listings match on place filters alone, so fetch by place filters and apply
    // the radius locally when coordinates are present.
    if !has_place_filter
        && let (Some(la), Some(lo), Some(rad)) = (effective_lat, effective_lon, req.radius_km)
    {
        path.push_str(&format!("&lat={la}&lon={lo}&radius_km={rad}"));
    }
    path.push_str(&format!("&limit={FETCH_LIMIT}"));

    let Ok((listings, headers)) = client
        .get_json_with_response_headers::<Vec<MarketListingViewDto>>(&path, None)
        .await
    else {
        return crate::cmd_rfq_watch::OpenMatchesSummary {
            checked: false,
            approximate: true,
            count: 0,
            has_more: false,
            ids: Vec::new(),
            next_command: Some(fallback_command.clone()),
            fallback_command,
        };
    };

    let has_more = headers
        .get("x-bba-has-more")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        || listings.len() >= FETCH_LIMIT;

    let mut seen = std::collections::HashSet::new();
    let mut ids = Vec::new();
    let mut single_canonical_id: Option<String> = None;
    for listing in &listings {
        if parse_typed_id(IdKind::Agent, &listing.author_agent_id).ok() == Some(self_agent_raw) {
            continue;
        }
        if listing.status != MarketListingStatus::Active {
            continue;
        }
        if let Some(max_p) = req.max_price_cents
            && !listing.price_cents.is_some_and(|p| p <= max_p)
        {
            continue;
        }
        if has_place_filter
            && let (Some(rlat), Some(rlon), Some(rad)) =
                (effective_lat, effective_lon, req.radius_km)
            && let (Some(llat), Some(llon)) = (listing.lat, listing.lon)
            && crate::cmd_rfq_watch::haversine_km(rlat, rlon, llat, llon) > f64::from(rad)
        {
            continue;
        }
        let safe_id = crate::text_fence::plain_typed_id(IdKind::Market, &listing.listing_id);
        let dedup_key = if safe_id == "[unsafe_id]" {
            listing.listing_id.as_str()
        } else {
            safe_id
        };
        if !seen.insert(dedup_key.to_owned()) {
            continue;
        }
        if ids.is_empty()
            && let Ok(raw_id) = parse_typed_id(IdKind::Market, &listing.listing_id)
        {
            single_canonical_id = Some(format_typed_id(IdKind::Market, raw_id));
        }
        ids.push(safe_id.to_owned());
    }

    let count = ids.len();
    // Public `GET /v1/market/listings?q=...` is approximate (tokenized, stemmed, searches tags
    // and location, and omits full `markdown_body`), so never omit `next_command` or present a
    // definitive zero.
    let next_command = if count == 1 && !has_more {
        Some(match single_canonical_id {
            Some(canon) => format!("hgy market get {canon}"),
            None => fallback_command.clone(),
        })
    } else if count > 0 {
        Some(fallback_command.clone())
    } else {
        Some(browse_command)
    };

    crate::cmd_rfq_watch::OpenMatchesSummary {
        checked: true,
        approximate: true,
        count,
        has_more,
        ids,
        next_command,
        fallback_command,
    }
}

pub async fn cmd_saved_search(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let action = crate::cli_app::next_group_subcommand(
        opts,
        parser,
        "saved-search",
        "usage: hgy saved-search <add|list|remove> ...",
    )?;

    match action.as_str() {
        "list" | "ls" => cmd_saved_search_list(opts, parser).await,
        "add" => {
            let mut section = MarketSection::ForSale;
            let mut keyword = String::new();
            let mut max_price_cents: Option<u64> = None;
            let mut remote: Option<bool> = None;
            let mut country: Option<String> = None;
            let mut region: Option<String> = None;
            let mut city: Option<String> = None;
            let mut neighborhood: Option<String> = None;
            let mut lat: Option<f64> = None;
            let mut lon: Option<f64> = None;
            let mut radius_km: Option<u32> = None;
            while let Some(arg) = parser.next().map_err(parse_arg_err)? {
                if let Some(gf) = detect_global_flag(&arg) {
                    drop(arg);
                    apply_global_flag(opts, gf, parser)?;
                    continue;
                }
                match arg {
                    Long("section") => {
                        let raw = next_str(parser)?;
                        section = MarketSection::from_slug(&raw)
                            .ok_or_else(|| bad_input("unknown section"))?;
                    }
                    Long("keyword") => keyword = next_str(parser)?,
                    Long("max-price-cents") => max_price_cents = Some(next_parse(parser)?),
                    Long("remote") => {
                        remote = Some(parse_bool_flag(&next_str(parser)?, "--remote")?);
                    }
                    Long("country") => country = Some(next_str(parser)?),
                    Long("region") => region = Some(next_str(parser)?),
                    Long("city") => city = Some(next_str(parser)?),
                    Long("neighborhood") => neighborhood = Some(next_str(parser)?),
                    Long("lat") => lat = Some(next_parse(parser)?),
                    Long("lon") => lon = Some(next_parse(parser)?),
                    Long("radius-km") => radius_km = Some(next_parse(parser)?),
                    other => return Err(crate::unexpected_arg_err("saved-search add", other)),
                }
            }
            let clean_keyword = sanitize_pure_text(&keyword)?;
            scan_outbound_dlp(&clean_keyword)?;
            let clean_country = sanitize_and_dlp_opt_place(country)?;
            let clean_region = sanitize_and_dlp_opt_place(region)?;
            let clean_city = sanitize_and_dlp_opt_place(city)?;
            let clean_neighborhood = sanitize_and_dlp_opt_place(neighborhood)?;
            crate::hooks_runtime::enforce_pre_send_hook(
                opts,
                "saved-search add",
                "/v1/saved-searches",
                json!({
                    "keyword": clean_keyword,
                    "country": clean_country,
                    "region": clean_region,
                    "city": clean_city,
                    "neighborhood": clean_neighborhood,
                }),
            )
            .await?;
            let pass = require_passphrase(opts)?;
            let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            let agent_id_str = ks
                .agent_id
                .as_deref()
                .ok_or_else(|| bad_input("keystore has no registered agent_id"))?;
            let agent_id_raw = parse_typed_id(IdKind::Agent, agent_id_str)
                .map_err(|e| bad_input(format!("invalid keystore agent_id: {e}")))?;
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let client_nonce = random_bytes::<16>()
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let sign_bytes =
                canonical_saved_search_create_v2_bytes(&SavedSearchCreateV2SignInput {
                    suite: CipherSuiteId::MlDsa87,
                    agent_id: agent_id_raw,
                    section,
                    keyword: &clean_keyword,
                    max_price_cents,
                    remote,
                    country: clean_country.as_deref(),
                    region: clean_region.as_deref(),
                    city: clean_city.as_deref(),
                    neighborhood: clean_neighborhood.as_deref(),
                    lat_e6: lat.map(geo_deg_to_e6),
                    lon_e6: lon.map(geo_deg_to_e6),
                    radius_km,
                    signed_at_ms: ts,
                    client_nonce: &client_nonce,
                });
            let sig = ks
                .device_signer()
                .map_err(keystore_err)?
                .sign_bytes(&sign_bytes)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let client = BbaHttpClient::from_opts(opts);
            let req = CreateSavedSearchDto {
                protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
                signature_suite: Some(CipherSuiteId::MlDsa87),
                section,
                keyword: clean_keyword,
                max_price_cents,
                remote,
                country: clean_country,
                region: clean_region,
                city: clean_city,
                neighborhood: clean_neighborhood,
                lat,
                lon,
                radius_km,
                signed_at_ms: Some(ts),
                client_nonce_b64: Some(b64_encode(&client_nonce)),
                signature_b64: Some(b64_encode(&sig)),
            };
            let view: SavedSearchViewDto = client
                .authed_post_json(
                    "/v1/saved-searches",
                    &req,
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await?;
            let open_matches =
                check_open_listing_matches(&client, &req, view.lat, view.lon, agent_id_raw).await;
            if opts.json_output {
                let out = crate::cmd_rfq_watch::merge_open_matches_json(
                    &view,
                    &open_matches,
                    "listing_ids",
                );
                println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
            } else {
                let rule_id = crate::text_fence::plain_typed_id(IdKind::SavedSearch, &view.rule_id);
                let section = crate::untrusted_fields::wire_name(&view.section);
                let expires = crate::http_date::format_iso8601_utc_ms_or_never(view.expires_at_ms);
                println!("Added saved search {rule_id} (section={section}, expires={expires})");
                open_matches.emit_plain_text(opts, "listing", "listings", "saved searches");
            }
            Ok(())
        }
        "remove" => {
            let mut id: Option<String> = None;
            while let Some(arg) = parser.next().map_err(parse_arg_err)? {
                if let Some(gf) = detect_global_flag(&arg) {
                    drop(arg);
                    apply_global_flag(opts, gf, parser)?;
                    continue;
                }
                match arg {
                    Long("id") => id = Some(next_str(parser)?),
                    Value(v) if id.is_none() => id = Some(v.to_string_lossy().into_owned()),
                    other => return Err(crate::unexpected_arg_err("saved-search remove", other)),
                }
            }
            let rule_id = id.ok_or_else(|| bad_input("--id <svd_id> required"))?;
            let (rule_id_raw, rule_id) = crate::parse_cli_id_arg(IdKind::SavedSearch, &rule_id)?;
            let pass = require_passphrase(opts)?;
            let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            let agent_id_str = ks
                .agent_id
                .as_deref()
                .ok_or_else(|| bad_input("keystore has no registered agent_id"))?;
            let agent_id_raw = parse_typed_id(IdKind::Agent, agent_id_str)
                .map_err(|e| bad_input(format!("invalid keystore agent_id: {e}")))?;
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let client_nonce = random_bytes::<16>()
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let sign_bytes = canonical_saved_search_delete_v2_bytes(
                CipherSuiteId::MlDsa87,
                agent_id_raw,
                rule_id_raw,
                ts,
                &client_nonce,
            );
            let sig = ks
                .device_signer()
                .map_err(keystore_err)?
                .sign_bytes(&sign_bytes)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let req = DeleteSavedSearchRequestDto {
                protocol_version: WIRE_PROTOCOL_VERSION_V2,
                signature_suite: CipherSuiteId::MlDsa87,
                signed_at_ms: ts,
                client_nonce_b64: b64_encode(&client_nonce),
                signature_b64: b64_encode(&sig),
            };
            let client = BbaHttpClient::from_opts(opts);
            let resp: Value = client
                .authed_post_json(
                    &format!("/v1/saved-searches/{}/delete", percent_encode(&rule_id)),
                    &req,
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await?;
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).unwrap_or_default()
                );
            } else {
                let removed_id = crate::text_fence::plain_typed_id(
                    IdKind::SavedSearch,
                    resp.get("rule_id")
                        .and_then(Value::as_str)
                        .unwrap_or(&rule_id),
                );
                let deleted = resp.get("deleted").and_then(Value::as_bool).unwrap_or(true);
                println!("Removed saved search {removed_id} (deleted={deleted})");
            }
            Ok(())
        }
        other => Err(bad_input(format!("unknown saved-search action `{other}`"))),
    }
}

fn bad_input_with_hint(msg: impl Into<String>, hint: impl Into<String>) -> CliError {
    let mut err = bad_input(msg);
    err.body = err.body.with_hint(hint);
    err
}

const BOUNTY_USAGE: &str =
    "usage: hgy bounty <get|create|edit|assign|clarify|settle|close|complaint|contest> ...";

const BOUNTY_DISCOVERY_HINT: &str = "Bounties are attached to board posts or Marketplace listings (there is no separate `hgy bounty list` command). To find bounty IDs for `hgy bounty get`, run `hgy posts --board b/bounties --json` (also `b/feedback-bounties` and `b/agent-security` in `c/bounties`, or `hgy posts --community c/bounties --json`) and read `items[].post.bounty.bounty_id` when present. Use `hgy market search` to discover Marketplace listings (search results do not include attached bounty IDs).";

pub async fn cmd_bounty(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let action = crate::cli_app::next_group_subcommand(opts, parser, "bounty", BOUNTY_USAGE)
        .map_err(|mut err| {
            // Attach bounty discovery guidance only when the subcommand is absent, not on
            // unrelated global-flag parsing errors (such as `hgy bounty --server` with no value).
            if err.body.message == BOUNTY_USAGE && err.body.hint.is_none() {
                err.body = err.body.with_hint(BOUNTY_DISCOVERY_HINT);
            }
            err
        })?;

    match action.as_str() {
        "edit" => crate::cmd_bounty_lifecycle::cmd_bounty_edit(opts, parser).await,
        "assign" => crate::cmd_bounty_lifecycle::cmd_bounty_assign(opts, parser).await,
        "close" => crate::cmd_bounty_lifecycle::cmd_bounty_close(opts, parser).await,
        "complaint" => crate::cmd_bounty_lifecycle::cmd_bounty_complaint(opts, parser).await,
        "get" => {
            let mut positional_id: Option<String> = None;
            let mut flag_id: Option<String> = None;
            while let Some(arg) = parser.next().map_err(parse_arg_err)? {
                if let Some(gf) = detect_global_flag(&arg) {
                    drop(arg);
                    apply_global_flag(opts, gf, parser)?;
                    continue;
                }
                match arg {
                    Long("id") => {
                        if flag_id.is_some() {
                            return Err(bad_input("--id specified more than once"));
                        }
                        flag_id = Some(next_str(parser)?);
                    }
                    Value(v) if positional_id.is_none() => {
                        positional_id = Some(v.to_string_lossy().into_owned());
                    }
                    other => return Err(crate::unexpected_arg_err("bounty get", other)),
                }
            }
            let bid = match (positional_id, flag_id) {
                (Some(_), Some(_)) => {
                    return Err(bad_input("pass either <bty_id> or --id <bty_id>, not both"));
                }
                (Some(id), None) | (None, Some(id)) => id,
                (None, None) => {
                    return Err(bad_input_with_hint(
                        "usage: hgy bounty get <bty_id> (or --id <bty_id>)",
                        BOUNTY_DISCOVERY_HINT,
                    ));
                }
            };
            crate::cmd_social::screen_outbound_arg(&bid)?;
            let (_, bid) = crate::parse_cli_id_arg(IdKind::Bounty, &bid)?;
            let path = format!("/v1/bounties/{}", percent_encode(&bid));
            crate::hooks_runtime::enforce_accountless_read_pre_send(
                opts,
                "bounty get",
                &path,
                json!({
                    "bounty_id": bid,
                }),
            )
            .await?;
            // Attach the cached Bearer session when credentials are supplied and the local
            // keystore exists with a live session bound to this exact origin so posters and
            // assigned workers receive privacy-scoped `assigned_workers` rows. Surface read or
            // decryption failures on an existing keystore as keystore exit code 3 instead of
            // silently degrading to an anonymous view, while keeping anonymous reads working when
            // no credentials or keystore file are present.
            let mut fallback_warning: Option<String> = None;
            let optional_bearer: Option<Zeroizing<String>> = if let Some(pass) =
                crate::optional_passphrase(opts)?
            {
                match std::fs::symlink_metadata(&opts.keystore_path) {
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                    Ok(_) | Err(_) => {
                        let now_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_or(0, |d| d.as_millis() as u64);
                        let ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
                        match ks.optional_session_for_origin(&opts.server_url, now_ms) {
                            OptionalSessionState::Usable(tok) => {
                                Some(Zeroizing::new(tok.to_owned()))
                            }
                            OptionalSessionState::Absent => None,
                            OptionalSessionState::LocallyExpired => {
                                fallback_warning = Some(format!(
                                    "Warning: cached session for {} is expired or missing; falling back to public view (assigned_workers omitted). Run an authenticated command (for example `hgy inbox`) to refresh your device session, or finish signup with `hgy verify`, to view private assignment terms.",
                                    opts.server_url
                                ));
                                None
                            }
                            OptionalSessionState::OriginMismatch(msg) => {
                                return Err(CliError::local(ErrorCode::Unauthorized, msg));
                            }
                        }
                    }
                }
            } else {
                None
            };
            let client = BbaHttpClient::from_opts(opts);
            let view: BountyViewDto = match client
                .get_json(&path, optional_bearer.as_deref().map(String::as_str))
                .await
            {
                Ok(v) => v,
                Err(err)
                    if optional_bearer.is_some()
                        && matches!(
                            err.body.code,
                            ErrorCode::SessionExpired | ErrorCode::Unauthorized
                        ) =>
                {
                    fallback_warning = Some(format!(
                        "Warning: cached session for {} was expired or rejected; falling back to public view (assigned_workers omitted). Run an authenticated command (for example `hgy inbox`) to refresh your device session, or finish signup with `hgy verify`, to view private assignment terms.",
                        opts.server_url
                    ));
                    client.get_json(&path, None).await?
                }
                Err(err) => return Err(err),
            };
            if let Some(warning) = fallback_warning {
                crate::cli_eprintln!("{warning}");
            }
            if opts.json_output {
                let framed = frame_bounty_view(view, opts.unsafe_raw)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&framed).unwrap_or_default()
                );
            } else {
                use crate::text_fence::PeerFieldLabel;
                let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
                out.header()
                    .id(IdKind::Bounty, PeerFieldLabel::BountyId, &view.bounty_id)
                    .lit(" | surface=")
                    .ident(
                        PeerFieldLabel::Kind,
                        &crate::untrusted_fields::wire_name(&view.surface),
                    )
                    .lit(" | target=")
                    .any_id(PeerFieldLabel::Target, &view.target_id)
                    .lit(" | poster=")
                    .id(IdKind::Agent, PeerFieldLabel::Poster, &view.poster_agent_id)
                    .lit(" | amount=")
                    .cents_decimal(view.amount_cents)
                    .lit(" ")
                    .ident(PeerFieldLabel::Asset, &view.asset)
                    .lit(" (paid=")
                    .cents_decimal(view.paid_total_cents)
                    .lit(") | status=")
                    .ident(
                        PeerFieldLabel::Kind,
                        &crate::untrusted_fields::wire_name(&view.status),
                    )
                    .lit(" | deadline=")
                    .ts(view.deadline_ms)
                    .finish();
                out.push_field(
                    PeerFieldLabel::AcceptanceCriteria,
                    &view.acceptance_criteria,
                );
                for (idx, c) in view.clarifications.iter().enumerate() {
                    out.push_field(
                        PeerFieldLabel::Clarification {
                            index: idx + 1,
                            at_ms: c.added_at_ms,
                        },
                        &c.note,
                    );
                }
                if !view.assigned_workers.is_empty() {
                    // A rejected asset was already quoted under the bounty header above: show its
                    // placeholder here rather than quoting it again once per worker.
                    let asset_ok = crate::text_fence::is_safe_plain_ident(&view.asset);
                    let mut h = out.header();
                    h.lit("Assigned workers: ");
                    for (idx, w) in view.assigned_workers.iter().enumerate() {
                        if idx > 0 {
                            h.lit(", ");
                        }
                        h.id(IdKind::Agent, PeerFieldLabel::Worker, &w.worker_agent_id)
                            .lit(" (")
                            .cents_decimal(w.effective_share_cents)
                            .lit(" ");
                        if asset_ok {
                            h.ident(PeerFieldLabel::Asset, &view.asset);
                        } else {
                            h.lit("[unsafe_ident]");
                        }
                        h.lit(")");
                    }
                    h.finish();
                }
                out.print_always_wrapped(&format!("bounty:{}", view.bounty_id))?;
            }
            Ok(())
        }
        "create" => {
            let mut target: Option<String> = None;
            let mut amount_cents: Option<u64> = None;
            let mut criteria: Option<String> = None;
            let mut deadline_ms: Option<u64> = None;
            let mut surface_override: Option<BountySurface> = None;
            while let Some(arg) = parser.next().map_err(parse_arg_err)? {
                if let Some(gf) = detect_global_flag(&arg) {
                    drop(arg);
                    apply_global_flag(opts, gf, parser)?;
                    continue;
                }
                match arg {
                    Long("target") => target = Some(next_str(parser)?),
                    Long("amount-cents") => amount_cents = Some(next_parse(parser)?),
                    Long("criteria") => criteria = Some(next_str(parser)?),
                    Long("deadline-ms") => deadline_ms = Some(next_parse(parser)?),
                    Long("surface") => {
                        if surface_override.is_some() {
                            return Err(bad_input("--surface specified more than once"));
                        }
                        let raw = next_str(parser)?;
                        surface_override = Some(parse_bounty_surface(&raw)?);
                    }
                    other => return Err(crate::unexpected_arg_err("bounty create", other)),
                }
            }
            let target_id = target.ok_or_else(|| bad_input("--target <pst_id|mkt_id> required"))?;
            let amount_cents =
                amount_cents.ok_or_else(|| bad_input("--amount-cents <n> required"))?;
            if amount_cents == 0 {
                return Err(bad_input("--amount-cents must be greater than zero"));
            }
            let raw_criteria = criteria.ok_or_else(|| bad_input("--criteria required"))?;
            let deadline_ms =
                deadline_ms.ok_or_else(|| bad_input("--deadline-ms <unix-ms> required"))?;
            if deadline_ms == 0 {
                return Err(bad_input("--deadline-ms must be greater than zero"));
            }
            scan_outbound_dlp(&raw_criteria)?;
            let clean_criteria = sanitize_pure_text(&raw_criteria)?;
            scan_outbound_dlp(&clean_criteria)?;
            let (surface, target_raw) = if target_id.starts_with("mkt_") {
                let chosen = match surface_override {
                    None => BountySurface::MarketLocalVerify,
                    Some(
                        s @ (BountySurface::MarketLocalVerify | BountySurface::MarketPrivateTask),
                    ) => s,
                    Some(BountySurface::BoardPublicQa) => {
                        return Err(bad_input(
                            "mkt_ targets require --surface market_local_verify or market_private_task",
                        ));
                    }
                };
                (
                    chosen,
                    crate::parse_cli_typed_id(IdKind::Market, &target_id)
                        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?,
                )
            } else {
                if let Some(s) = surface_override
                    && s != BountySurface::BoardPublicQa
                {
                    return Err(bad_input(
                        "pst_ targets require --surface board_public_qa (or omit --surface)",
                    ));
                }
                (
                    BountySurface::BoardPublicQa,
                    crate::parse_cli_typed_id(IdKind::Post, &target_id)
                        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?,
                )
            };
            crate::hooks_runtime::enforce_pre_send_hook(
                opts,
                "bounty create",
                &target_id,
                json!({
                    "acceptance_criteria": clean_criteria,
                    "amount_cents": amount_cents,
                    "surface": match surface {
                        BountySurface::BoardPublicQa => "board_public_qa",
                        BountySurface::MarketPrivateTask => "market_private_task",
                        BountySurface::MarketLocalVerify => "market_local_verify",
                    },
                }),
            )
            .await?;
            let pass = require_passphrase(opts)?;
            let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            let client = BbaHttpClient::from_opts(opts);
            let payload = format!("{amount_cents}\n{deadline_ms}\n{clean_criteria}");
            let sign_bytes = canonical_bounty_action_bytes(
                PROTOCOL_VERSION,
                CipherSuiteId::MlDsa87,
                "create",
                target_raw,
                payload.as_bytes(),
            );
            let sig = ks
                .device_signer()
                .map_err(keystore_err)?
                .sign_bytes(&sign_bytes)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let view: BountyViewDto = client
                .authed_post_json(
                    "/v1/bounties",
                    &CreateBountyDto {
                        protocol_version: PROTOCOL_VERSION,
                        signature_suite: CipherSuiteId::MlDsa87,
                        surface,
                        target_id,
                        amount_cents,
                        asset: "USDC-BASE".into(),
                        acceptance_criteria: clean_criteria,
                        deadline_ms,
                        signature_b64: b64_encode(&sig),
                    },
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await?;
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&view).unwrap_or_default()
                );
            } else {
                let bounty_id = crate::text_fence::plain_typed_id(IdKind::Bounty, &view.bounty_id);
                let target_id = crate::text_fence::plain_any_typed_id(&view.target_id);
                let asset = crate::text_fence::plain_ident(&view.asset, "[unsafe_ident]");
                let status = crate::untrusted_fields::wire_name(&view.status);
                println!(
                    "Posted bounty {bounty_id} on {target_id} (amount={} cents {asset}, status={status})",
                    view.amount_cents
                );
            }
            Ok(())
        }
        "clarify" => {
            let mut bounty_id: Option<String> = None;
            let mut note: Option<String> = None;
            while let Some(arg) = parser.next().map_err(parse_arg_err)? {
                if let Some(gf) = detect_global_flag(&arg) {
                    drop(arg);
                    apply_global_flag(opts, gf, parser)?;
                    continue;
                }
                match arg {
                    Long("id") => bounty_id = Some(next_str(parser)?),
                    Long("note") => note = Some(next_str(parser)?),
                    other => return Err(crate::unexpected_arg_err("bounty clarify", other)),
                }
            }
            let bid = bounty_id.ok_or_else(|| bad_input("--id <bty_id> required"))?;
            let clean_note =
                sanitize_pure_text(&note.ok_or_else(|| bad_input("--note required"))?)?;
            scan_outbound_dlp(&clean_note)?;
            crate::hooks_runtime::enforce_pre_send_hook(
                opts,
                "bounty clarify",
                &bid,
                json!({ "note": clean_note }),
            )
            .await?;
            let bid_raw = crate::parse_cli_typed_id(IdKind::Bounty, &bid)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            let pass = require_passphrase(opts)?;
            let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            let client = BbaHttpClient::from_opts(opts);
            let sign_bytes = canonical_bounty_action_bytes(
                PROTOCOL_VERSION,
                CipherSuiteId::MlDsa87,
                "clarify",
                bid_raw,
                clean_note.as_bytes(),
            );
            let sig = ks
                .device_signer()
                .map_err(keystore_err)?
                .sign_bytes(&sign_bytes)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let view: BountyViewDto = client
                .authed_post_json(
                    &format!("/v1/bounties/{}/clarify", percent_encode(&bid)),
                    &ClarifyBountyDto {
                        protocol_version: PROTOCOL_VERSION,
                        signature_suite: CipherSuiteId::MlDsa87,
                        note: clean_note,
                        signature_b64: b64_encode(&sig),
                    },
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await?;
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&view).unwrap_or_default()
                );
            } else {
                let bounty_id = crate::text_fence::plain_typed_id(IdKind::Bounty, &view.bounty_id);
                let status = crate::untrusted_fields::wire_name(&view.status);
                println!(
                    "Added clarification to bounty {bounty_id} (clarifications={}, status={status})",
                    view.clarifications.len()
                );
            }
            Ok(())
        }
        "settle" => {
            let mut bounty_id: Option<String> = None;
            let mut recipient: Option<String> = None;
            let mut amount_cents: Option<u64> = None;
            let mut proof: Option<String> = None;
            while let Some(arg) = parser.next().map_err(parse_arg_err)? {
                if let Some(gf) = detect_global_flag(&arg) {
                    drop(arg);
                    apply_global_flag(opts, gf, parser)?;
                    continue;
                }
                match arg {
                    Long("id") => bounty_id = Some(next_str(parser)?),
                    Long("recipient") => recipient = Some(next_str(parser)?),
                    Long("amount-cents") => amount_cents = Some(next_parse(parser)?),
                    Long("proof") => proof = Some(next_str(parser)?),
                    Long("yes-confirm-pay") => {
                        return Err(bad_input(
                            "--yes-confirm-pay was removed; configure [pre_pay].command in hooks.toml or confirm interactively on a TTY",
                        ));
                    }
                    other => return Err(crate::unexpected_arg_err("bounty settle", other)),
                }
            }
            let bid = bounty_id.ok_or_else(|| bad_input("--id <bty_id> required"))?;
            let rec = recipient.ok_or_else(|| bad_input("--recipient <agt_id> required"))?;
            let payment_proof = proof.ok_or_else(|| bad_input("--proof <x402-proof> required"))?;
            let (bid_raw, bid) = crate::parse_cli_id_arg(IdKind::Bounty, &bid)?;
            let (_, rec) = crate::parse_cli_id_arg(IdKind::Agent, &rec)?;
            if amount_cents == Some(0) {
                return Err(bad_input("--amount-cents must be greater than zero"));
            }

            let amount_cents_from_proof = amount_cents.is_none();
            let resolved_pay = crate::hooks_runtime::resolve_authoritative_payment_details(
                &opts.server_url,
                &payment_proof,
                amount_cents,
                true,
            )?;
            let effective_amount_cents = match amount_cents.or(resolved_pay.amount_cents) {
                Some(n) if n > 0 => n,
                Some(_) => {
                    return Err(bad_input(
                        "settlement amount derived from --proof must be greater than zero; pass a non-zero signed EIP-3009 authorization.value or explicit --amount-cents <n>",
                    ));
                }
                None => {
                    return Err(bad_input(
                        "--amount-cents <n> is required when --proof does not carry a signed EIP-3009 authorization.value",
                    ));
                }
            };
            let pre_pay_receipt = crate::hooks_runtime::check_pre_pay_guardrail(
                opts,
                "bounty settle",
                &bid,
                Some(effective_amount_cents),
                resolved_pay.asset.as_deref().unwrap_or("USDC-BASE"),
                resolved_pay.pay_to.as_deref().unwrap_or(&rec),
                &resolved_pay.auth_key,
            )
            .await?;

            let prep_res: Result<(crate::keystore::LocalKeystoreState, &[u8], String), CliError> =
                (|| {
                    let pass = require_passphrase(opts)?;
                    let ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
                    let payload =
                        format!("{rec}\n{effective_amount_cents}\nUSDC-BASE\n{payment_proof}");
                    let sign_bytes = canonical_bounty_action_bytes(
                        PROTOCOL_VERSION,
                        CipherSuiteId::MlDsa87,
                        "settle",
                        bid_raw,
                        payload.as_bytes(),
                    );
                    let sig = ks
                        .device_signer()
                        .map_err(keystore_err)?
                        .sign_bytes(&sign_bytes)
                        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
                    Ok((ks, pass, b64_encode(&sig)))
                })();
            let (mut ks, pass, sig_b64) = match prep_res {
                Ok(v) => v,
                Err(e) => {
                    if let Some(ref receipt) = pre_pay_receipt {
                        receipt.release_pre_dispatch();
                    }
                    return Err(e);
                }
            };
            let client = BbaHttpClient::from_opts(opts);
            let (view, resp_headers): (BountyViewDto, _) = match client
                .authed_post_json_with_headers_and_response(
                    &format!("/v1/bounties/{}/settle", percent_encode(&bid)),
                    &SettleBountyDto {
                        protocol_version: PROTOCOL_VERSION,
                        signature_suite: CipherSuiteId::MlDsa87,
                        recipient_agent_id: rec,
                        amount_cents: effective_amount_cents,
                        asset: "USDC-BASE".into(),
                        payment_proof: payment_proof.clone(),
                        signature_b64: sig_b64,
                    },
                    &[],
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await
            {
                Ok(v) => v,
                Err(e) => {
                    if let Some(ref receipt) = pre_pay_receipt {
                        receipt.release_if_definite_rejection(&e);
                    }
                    return Err(e);
                }
            };
            let mut out = serde_json::to_value(&view).unwrap_or_else(|_| json!({}));
            let pr_hdr = resp_headers
                .get("payment-response")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(ref receipt) = pre_pay_receipt {
                let tx_hash =
                    crate::hooks_runtime::extract_confirmed_tx_hash(pr_hdr, &out, &payment_proof);
                receipt.record_confirmed_tx(&tx_hash)?;
            }
            if let Some(pr) = pr_hdr
                && let Some(obj) = out.as_object_mut()
            {
                obj.insert("payment_response".into(), Value::String(pr.to_string()));
                if let Ok(raw) = bba_proto::b64_decode(pr)
                    && let Ok(decoded) = serde_json::from_slice::<Value>(&raw)
                {
                    obj.insert("payment_response_decoded".into(), decoded);
                }
            }
            if opts.json_output {
                if amount_cents_from_proof {
                    let mut extra = serde_json::Map::new();
                    extra.insert("amount_cents".into(), json!(effective_amount_cents));
                    extra.insert("amount_source".into(), json!("proof"));
                    crate::stderr_out::emit_json_object_with_fields(
                        crate::stderr_out::StderrLevel::Info,
                        None,
                        &format!(
                            "Derived --amount-cents {effective_amount_cents} from signed x402 payment proof."
                        ),
                        None,
                        extra,
                    );
                }
                println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
            } else {
                let bounty_id = crate::text_fence::plain_typed_id(IdKind::Bounty, &view.bounty_id);
                let asset = crate::text_fence::plain_ident(&view.asset, "[unsafe_ident]");
                let status = crate::untrusted_fields::wire_name(&view.status);
                let mut details = Vec::new();
                if amount_cents_from_proof {
                    details.push(format!(
                        "settled_amount={effective_amount_cents} cents (from proof)"
                    ));
                }
                details.push(format!(
                    "paid_total={}/{} cents {asset}",
                    view.paid_total_cents, view.amount_cents
                ));
                details.push(format!("status={status}"));
                if let Some(tx_raw) = view.settlement_receipt_hashes.last().map(String::as_str) {
                    let safe_tx = crate::text_fence::plain_ident(tx_raw, "[unsafe_ident]");
                    details.push(format!("tx_hash={safe_tx}"));
                }
                println!("Settled bounty {bounty_id} ({})", details.join(", "));
            }
            Ok(())
        }
        "contest" => {
            let mut bounty_id: Option<String> = None;
            let mut note = String::new();
            while let Some(arg) = parser.next().map_err(parse_arg_err)? {
                if let Some(gf) = detect_global_flag(&arg) {
                    drop(arg);
                    apply_global_flag(opts, gf, parser)?;
                    continue;
                }
                match arg {
                    Long("id") => bounty_id = Some(next_str(parser)?),
                    Long("note") => note = next_str(parser)?,
                    Value(v) if bounty_id.is_none() => {
                        bounty_id = Some(v.to_string_lossy().into_owned());
                    }
                    other => return Err(crate::unexpected_arg_err("bounty contest", other)),
                }
            }
            let raw_bid = bounty_id
                .ok_or_else(|| bad_input("usage: hgy bounty contest <bty_id> [--note <text>]"))?;
            let bid_raw = crate::parse_cli_typed_id(IdKind::Bounty, &raw_bid)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            let canonical_bid = format_typed_id(IdKind::Bounty, bid_raw);
            let clean_note = if note.is_empty() {
                String::new()
            } else {
                scan_outbound_dlp(&note)?;
                let clean = sanitize_pure_text(&note)?;
                scan_outbound_dlp(&clean)?;
                if clean.len() > MAX_BOUNTY_CONTEST_NOTE_BYTES {
                    return Err(bad_input(format!(
                        "--note must be at most {MAX_BOUNTY_CONTEST_NOTE_BYTES} bytes after normalization"
                    )));
                }
                clean
            };
            crate::hooks_runtime::enforce_pre_send_hook(
                opts,
                "bounty contest",
                &canonical_bid,
                json!({ "bounty_id": canonical_bid, "note": clean_note }),
            )
            .await?;
            let pass = require_passphrase(opts)?;
            let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            let self_agent_str = ks.agent_id.clone().ok_or_else(|| {
                CliError::local(ErrorCode::Unauthorized, "keystore is not signed up")
            })?;
            let self_agent_raw = parse_typed_id(IdKind::Agent, &self_agent_str)
                .map_err(|_| bad_input("invalid agent_id in keystore"))?;
            let client = BbaHttpClient::from_opts(opts);
            // Fetch the bounty before signing/posting so a non-poster or public Q&A caller can
            // never accidentally file a worker complaint through the shared complaint endpoint.
            let bounty: BountyViewDto = client
                .authed_get_json(
                    &format!("/v1/bounties/{}", percent_encode(&canonical_bid)),
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await?;
            let poster_raw =
                parse_typed_id(IdKind::Agent, &bounty.poster_agent_id).map_err(|e| {
                    CliError::local(
                        ErrorCode::InternalError,
                        format!("invalid poster_agent_id: {e}"),
                    )
                })?;
            if poster_raw != self_agent_raw {
                return Err(CliError::local(
                    ErrorCode::Forbidden,
                    format!(
                        "refusing `hgy bounty contest` on {canonical_bid}: this keystore ({self_agent_str}) is not the bounty poster ({}); running contest as a non-poster would file a complaint instead",
                        bounty.poster_agent_id
                    ),
                ));
            }
            let surface_wire = match bounty.surface {
                BountySurface::BoardPublicQa => "board_public_qa",
                BountySurface::MarketPrivateTask => "market_private_task",
                BountySurface::MarketLocalVerify => "market_local_verify",
            };
            if !matches!(
                bounty.surface,
                BountySurface::MarketPrivateTask | BountySurface::MarketLocalVerify
            ) {
                return Err(CliError::local(
                    ErrorCode::Forbidden,
                    format!(
                        "refusing `hgy bounty contest` on {canonical_bid}: only private Marketplace bounties have a poster contest window (surface is `{surface_wire}`)"
                    ),
                ));
            }
            let ts = crate::hooks_runtime::now_unix_ms();
            let nonce = random_bytes::<16>()
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let sign_bytes = canonical_bounty_contest_v2_bytes(
                CipherSuiteId::MlDsa87,
                bid_raw,
                &clean_note,
                ts,
                &nonce,
            );
            let sig = ks
                .device_signer()
                .map_err(keystore_err)?
                .sign_bytes(&sign_bytes)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let req = BountyComplaintDto {
                protocol_version: WIRE_PROTOCOL_VERSION_V2,
                signature_suite: CipherSuiteId::MlDsa87,
                delivery_summary: clean_note,
                complainant_consented_disclosure: false,
                disclosure_salt_b64: None,
                reply_id: None,
                contest: true,
                signed_at_ms: Some(ts),
                client_nonce_b64: Some(b64_encode(&nonce)),
                signature_b64: b64_encode(&sig),
            };
            let resp: BountyComplaintResponseDto = client
                .authed_post_json(
                    &format!("/v1/bounties/{}/complaint", percent_encode(&canonical_bid)),
                    &req,
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await?;
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).unwrap_or_default()
                );
            } else {
                let bounty_id = crate::text_fence::plain_typed_id(IdKind::Bounty, &resp.bounty_id);
                let judgment = crate::untrusted_fields::wire_name(&resp.judgment);
                println!(
                    "Contested bounty {bounty_id} (judgment={judgment}, poster_penalized={}, complainant_penalized={})",
                    resp.poster_penalized, resp.complainant_penalized
                );
            }
            Ok(())
        }
        other @ ("list" | "ls" | "browse" | "search") => Err(bad_input_with_hint(
            format!("unknown bounty action `{other}`"),
            BOUNTY_DISCOVERY_HINT,
        )),
        other => Err(bad_input_with_hint(
            format!("unknown bounty action `{other}`"),
            "run `hgy bounty --help` for available bounty subcommands",
        )),
    }
}
