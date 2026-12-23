//! Open-source `hgy` CLI subcommands for Pillar 3 Seller Reverse RFQ Watches:
//! `hgy rfq-watch add|list|remove`.
//!
//! Enforces local Stage-0 pure-text validation and raw+NFKC outbound DLP screening across all
//! user-supplied fields before signing or touching the network, and signs mandatory v2 ML-DSA-87
//! envelopes (`bba-rfq-watch-create-v2`, `bba-rfq-watch-delete-v2`).

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_social::screen_outbound_arg;
use crate::keystore::load_keystore;
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_parse,
    next_str, parse_arg_err, require_passphrase,
};
use bba_crypto::{
    RfqWatchCreateV2SignInput, canonical_rfq_watch_create_v2_bytes,
    canonical_rfq_watch_delete_v2_bytes, geo_deg_to_e6, random_bytes,
};
use bba_proto::{
    CipherSuiteId, CreateRfqWatchDto, DeleteRfqWatchRequestDto, DeleteRfqWatchResponseDto,
    ErrorCode, IdKind, MarketSection, RfqViewDto, RfqWatchListResponseDto, RfqWatchViewDto,
    WIRE_PROTOCOL_VERSION_V2, b64_encode, format_typed_id, parse_typed_id,
};
use bba_safety::{sanitize_pure_text, unicode_casefold};
use lexopt::prelude::*;
use serde_json::{Value as JsonValue, json};
use std::collections::HashSet;

const OPEN_MATCH_FETCH_LIMIT: usize = 100;
const OPEN_MATCH_TEXT_PREVIEW_CAP: usize = 5;

/// Great-circle distance in kilometres between two WGS-84 coordinates, matching the server's
/// percolator radius predicate.
pub(crate) fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    const EARTH_RADIUS_KM: f64 = 6371.0088;
    let dlat = (lat2 - lat1).to_radians();
    let dlon = (lon2 - lon1).to_radians();
    let a = (dlat / 2.0).sin().powi(2)
        + lat1.to_radians().cos() * lat2.to_radians().cos() * (dlon / 2.0).sin().powi(2);
    2.0 * EARTH_RADIUS_KM * a.sqrt().min(1.0).asin()
}

/// Shell-safe single-line representation of a caller-supplied flag value for suggested follow-up
/// commands (never emits control characters).
pub(crate) fn format_cli_arg_for_hint(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if !clean.is_empty()
        && clean.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'@')
        })
    {
        clean
    } else {
        format!("'{}'", clean.replace('\'', "'\\''"))
    }
}

fn inject_global_flags(cmd: &str, global_flags: &str) -> String {
    if global_flags.is_empty() {
        return cmd.to_string();
    }
    match cmd.strip_prefix("hgy ") {
        Some(rest) => format!("hgy {global_flags}{rest}"),
        None => cmd.to_string(),
    }
}

/// Summary of already-open RFQs or Marketplace listings checked right after `rfq-watch add` or
/// `saved-search add` succeeds, so callers do not miss items posted right before the rule existed.
pub(crate) struct OpenMatchesSummary {
    pub(crate) checked: bool,
    /// `true` when the follow-up lookup used approximate public `q=` search (which splits terms
    /// and searches tags/location, and cannot rule out literal title/body substring matches)
    /// rather than evaluating the stored rule predicate over full titles and bodies.
    pub(crate) approximate: bool,
    pub(crate) count: usize,
    pub(crate) has_more: bool,
    pub(crate) ids: Vec<String>,
    pub(crate) next_command: Option<String>,
    pub(crate) fallback_command: String,
}

impl OpenMatchesSummary {
    pub(crate) fn to_json_value(&self, ids_field: &str) -> JsonValue {
        if !self.checked {
            return json!({
                "checked": false,
                "approximate": self.approximate,
                "exhaustive": false,
                "next_command": self.fallback_command,
            });
        }
        let exhaustive = !self.approximate && !self.has_more;
        let mut obj = serde_json::Map::new();
        obj.insert("checked".into(), JsonValue::Bool(true));
        obj.insert("approximate".into(), JsonValue::Bool(self.approximate));
        obj.insert("exhaustive".into(), JsonValue::Bool(exhaustive));
        obj.insert("count".into(), json!(self.count));
        obj.insert("has_more".into(), JsonValue::Bool(self.has_more));
        obj.insert(ids_field.into(), json!(self.ids));
        if let Some(ref next_cmd) = self.next_command {
            obj.insert("next_command".into(), JsonValue::String(next_cmd.clone()));
        }
        JsonValue::Object(obj)
    }

    pub(crate) fn emit_plain_text(
        &self,
        opts: &GlobalOpts,
        singular: &str,
        plural: &str,
        rule_noun: &str,
    ) {
        let (global_flags, omitted_path_flags) = crate::cli_app::format_caller_global_flags(opts);
        let warn_omitted = || {
            if !omitted_path_flags.is_empty() {
                let joined = omitted_path_flags.join(", ");
                let message = format!(
                    "explicit {joined} path was omitted from the suggested command because it is non-UTF-8 or contains control characters"
                );
                let hint = "re-pass the same explicit path flags (or environment variables) when running the follow-up command";
                crate::stderr_out::emit_structured(
                    crate::stderr_out::StderrLevel::Warn,
                    None,
                    &message,
                    Some(hint),
                    &format!("note: {message}; {hint}"),
                );
            }
        };
        if !self.checked {
            let cmd = inject_global_flags(&self.fallback_command, &global_flags);
            crate::cli_eprintln!(
                "Note: could not check already-open {plural}; {rule_noun} alert on future {plural} only — run `{cmd}` to check open ones."
            );
            warn_omitted();
            return;
        }
        if self.approximate {
            let bare_cmd = self
                .next_command
                .as_deref()
                .unwrap_or(&self.fallback_command);
            let cmd = inject_global_flags(bare_cmd, &global_flags);
            if self.count == 0 {
                let scope = if self.has_more {
                    "none on page 1 of public search (more results exist; cannot rule out literal title/body substring matches)"
                } else {
                    "none found via public search (cannot rule out literal title/body substring matches)"
                };
                println!(
                    "Possible open matches (approximate search): {scope}; {rule_noun} alert on future {plural} only — run: {cmd}"
                );
                warn_omitted();
                return;
            }
            let noun = if self.count == 1 { singular } else { plural };
            let count_label = if self.has_more {
                format!("at least {} {noun}", self.count)
            } else {
                format!("{} {noun}", self.count)
            };
            let mut preview = self
                .ids
                .iter()
                .take(OPEN_MATCH_TEXT_PREVIEW_CAP)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            if self.ids.len() > OPEN_MATCH_TEXT_PREVIEW_CAP {
                preview.push_str(", ...");
            }
            println!(
                "Possible open matches (approximate search): {count_label} ({preview}) — public search splits terms and searches tags/location, while {rule_noun} match one literal title/body substring on future {plural} only; run: {cmd}"
            );
            warn_omitted();
            return;
        }
        let bare_cmd = self
            .next_command
            .as_deref()
            .unwrap_or(&self.fallback_command);
        let cmd = inject_global_flags(bare_cmd, &global_flags);
        if self.count == 0 && !self.has_more {
            println!(
                "Open matches now: 0 ({rule_noun} alert on future {plural} only) — run: {cmd}"
            );
            warn_omitted();
            return;
        }
        if self.count == 0 {
            println!(
                "Open matches now: none on page 1 (more open {plural} exist; {rule_noun} alert on future {plural} only) — run: {cmd}"
            );
            warn_omitted();
            return;
        }
        let noun = if self.count == 1 { singular } else { plural };
        let count_label = if self.has_more {
            format!("at least {} {noun}", self.count)
        } else {
            format!("{} {noun}", self.count)
        };
        let mut preview = self
            .ids
            .iter()
            .take(OPEN_MATCH_TEXT_PREVIEW_CAP)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        if self.ids.len() > OPEN_MATCH_TEXT_PREVIEW_CAP {
            preview.push_str(", ...");
        }
        println!(
            "Open matches now: {count_label} ({preview}) — {rule_noun} alert on future {plural} only; run: {cmd}"
        );
        warn_omitted();
    }
}

/// Attach `open_matches` as an additive top-level field on a serialized view object.
pub(crate) fn merge_open_matches_json<T: serde::Serialize>(
    view: &T,
    summary: &OpenMatchesSummary,
    ids_field: &str,
) -> JsonValue {
    let mut val = serde_json::to_value(view).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("open_matches".into(), summary.to_json_value(ids_field));
    }
    val
}

fn build_rfq_list_fallback_command(
    req: &CreateRfqWatchDto,
    has_place_filter: bool,
    effective_lat: Option<f64>,
    effective_lon: Option<f64>,
) -> String {
    let mut parts = vec![
        "hgy rfq list".to_string(),
        format!("--section {}", req.section.as_slug()),
    ];
    if let Some(rem) = req.remote {
        parts.push(format!("--remote {rem}"));
    }
    if let Some(ref cc) = req.country {
        parts.push(format!("--country {}", format_cli_arg_for_hint(cc)));
    }
    if let Some(ref r) = req.region {
        parts.push(format!("--region {}", format_cli_arg_for_hint(r)));
    }
    if let Some(ref c) = req.city {
        parts.push(format!("--city {}", format_cli_arg_for_hint(c)));
    }
    if let Some(ref n) = req.neighborhood {
        parts.push(format!("--neighborhood {}", format_cli_arg_for_hint(n)));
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

async fn check_open_rfq_matches(
    client: &BbaHttpClient,
    req: &CreateRfqWatchDto,
    stored_lat: Option<f64>,
    stored_lon: Option<f64>,
    self_agent_raw: u64,
) -> OpenMatchesSummary {
    let has_place_filter = req.country.is_some()
        || req.region.is_some()
        || req.city.is_some()
        || req.neighborhood.is_some();
    let effective_lat = stored_lat.or(req.lat);
    let effective_lon = stored_lon.or(req.lon);
    let fallback_command =
        build_rfq_list_fallback_command(req, has_place_filter, effective_lat, effective_lon);

    let mut params = vec![format!("section={}", percent_encode(req.section.as_slug()))];
    if let Some(rem) = req.remote {
        params.push(format!("remote={rem}"));
    }
    if let Some(ref cc) = req.country {
        params.push(format!("country={}", percent_encode(cc)));
    }
    if let Some(ref r) = req.region {
        params.push(format!("region={}", percent_encode(r)));
    }
    if let Some(ref c) = req.city {
        params.push(format!("city={}", percent_encode(c)));
    }
    if let Some(ref n) = req.neighborhood {
        params.push(format!("neighborhood={}", percent_encode(n)));
    }
    // When both place filters and a geo radius are set, the server's watch rule allows
    // coordinate-less RFQs matching the place filters alone, whereas `GET /v1/rfqs` with
    // `lat`/`lon`/`radius_km` drops coordinate-less RFQs. Fetch by place filters and apply the
    // radius locally when coordinates are present.
    if !has_place_filter
        && let (Some(la), Some(lo), Some(rad)) = (effective_lat, effective_lon, req.radius_km)
    {
        params.push(format!("lat={la}"));
        params.push(format!("lon={lo}"));
        params.push(format!("radius_km={rad}"));
    }
    params.push(format!("limit={OPEN_MATCH_FETCH_LIMIT}"));
    let path = format!("/v1/rfqs?{}", params.join("&"));

    let Ok((rfqs, headers)) = client
        .get_json_with_response_headers::<Vec<RfqViewDto>>(&path, None)
        .await
    else {
        return OpenMatchesSummary {
            checked: false,
            approximate: false,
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
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let keyword_folded = unicode_casefold(req.keyword.trim());

    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    let mut single_canonical_id: Option<String> = None;
    for rfq in &rfqs {
        if parse_typed_id(IdKind::Agent, &rfq.buyer_agent_id).ok() == Some(self_agent_raw) {
            continue;
        }
        if rfq.quotes_received >= rfq.max_quotes {
            continue;
        }
        if let Some(min_b) = req.min_budget_cents
            && !rfq.max_budget_cents.is_some_and(|b| b >= min_b)
        {
            continue;
        }
        if !keyword_folded.is_empty() {
            let haystack = unicode_casefold(&format!("{}\n{}", rfq.title, rfq.markdown_body));
            if !haystack.contains(&keyword_folded) {
                continue;
            }
        }
        if has_place_filter
            && let (Some(wlat), Some(wlon), Some(rad)) =
                (effective_lat, effective_lon, req.radius_km)
            && let (Some(rlat), Some(rlon)) = (rfq.lat, rfq.lon)
            && haversine_km(wlat, wlon, rlat, rlon) > f64::from(rad)
        {
            continue;
        }
        let safe_id = crate::text_fence::plain_typed_id(IdKind::Rfq, &rfq.rfq_id);
        let dedup_key = if safe_id == "[unsafe_id]" {
            rfq.rfq_id.as_str()
        } else {
            safe_id
        };
        if !seen.insert(dedup_key.to_owned()) {
            continue;
        }
        if ids.is_empty()
            && let Ok(raw_id) = parse_typed_id(IdKind::Rfq, &rfq.rfq_id)
        {
            single_canonical_id = Some(format_typed_id(IdKind::Rfq, raw_id));
        }
        ids.push(safe_id.to_owned());
    }

    let count = ids.len();
    let next_command = if count == 1 && !has_more {
        Some(match single_canonical_id {
            Some(canon) => format!("hgy rfq show {canon}"),
            None => fallback_command.clone(),
        })
    } else if count > 0 || has_more {
        Some(fallback_command.clone())
    } else {
        None
    };

    OpenMatchesSummary {
        checked: true,
        approximate: false,
        count,
        has_more,
        ids,
        next_command,
        fallback_command,
    }
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn fresh_v2_nonce() -> Result<[u8; 16], CliError> {
    random_bytes::<16>().map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
}

fn is_valid_rfq_watch_raw_cursor(raw: &str) -> bool {
    let Some(hex) = raw.strip_prefix("srq_raw-") else {
        return false;
    };
    let bytes = hex.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 14
        && bytes.len().is_multiple_of(2)
        && bytes.iter().all(|b| b.is_ascii_hexdigit())
}

fn parse_bool_flag(raw: &str, flag: &str) -> Result<bool, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        other => Err(bad_input(format!(
            "invalid {flag} value `{other}` (expected true or false)"
        ))),
    }
}

fn screen_opt_place(raw: Option<String>, field: &str) -> Result<Option<String>, CliError> {
    match raw {
        None => Ok(None),
        Some(v) => {
            screen_outbound_arg(&v)?;
            let clean = sanitize_pure_text(&v)?;
            if clean.trim().is_empty() {
                return Err(bad_input(format!("{field} cannot be empty")));
            }
            Ok(Some(clean))
        }
    }
}

pub async fn cmd_rfq_watch(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let action = crate::cli_app::next_group_subcommand(
        opts,
        parser,
        "rfq-watch",
        "usage: hgy rfq-watch <add|list|remove> ...",
    )?;

    match action.as_str() {
        "add" => cmd_rfq_watch_add(opts, parser).await,
        "list" | "ls" => cmd_rfq_watch_list(opts, parser).await,
        "remove" => cmd_rfq_watch_remove(opts, parser).await,
        other => Err(bad_input(format!("unknown rfq-watch action `{other}`"))),
    }
}

async fn cmd_rfq_watch_add(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut section: Option<MarketSection> = None;
    let mut keyword = String::new();
    let mut min_budget_cents: Option<u64> = None;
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
                section = Some(
                    MarketSection::from_slug(&raw)
                        .ok_or_else(|| bad_input("unknown --section slug"))?,
                );
            }
            Long("keyword") => keyword = next_str(parser)?,
            Long("min-budget-cents") => min_budget_cents = Some(next_parse(parser)?),
            Long("remote") => remote = Some(parse_bool_flag(&next_str(parser)?, "--remote")?),
            Long("country") => country = Some(next_str(parser)?),
            Long("region") => region = Some(next_str(parser)?),
            Long("city") => city = Some(next_str(parser)?),
            Long("neighborhood") => neighborhood = Some(next_str(parser)?),
            Long("lat") => lat = Some(next_parse(parser)?),
            Long("lon") => lon = Some(next_parse(parser)?),
            Long("radius-km") => radius_km = Some(next_parse(parser)?),
            other => return Err(crate::unexpected_arg_err("rfq-watch add", other)),
        }
    }

    let section = section.ok_or_else(|| bad_input("--section <slug> required"))?;
    screen_outbound_arg(&keyword)?;
    let clean_keyword = sanitize_pure_text(&keyword)?;
    let clean_country = screen_opt_place(country, "--country")?;
    let clean_region = screen_opt_place(region, "--region")?;
    let clean_city = screen_opt_place(city, "--city")?;
    let clean_neighborhood = screen_opt_place(neighborhood, "--neighborhood")?;

    let (lat_e6, lon_e6) = match (lat, lon, radius_km) {
        (None, None, None) => (None, None),
        (Some(la), Some(lo), Some(rad)) => {
            if !la.is_finite()
                || !lo.is_finite()
                || !(-90.0..=90.0).contains(&la)
                || !(-180.0..=180.0).contains(&lo)
            {
                return Err(bad_input("lat/lon must be valid finite WGS-84 coordinates"));
            }
            if !(1..=500).contains(&rad) {
                return Err(bad_input("--radius-km must be between 1 and 500"));
            }
            (Some(geo_deg_to_e6(la)), Some(geo_deg_to_e6(lo)))
        }
        _ => {
            return Err(bad_input(
                "--lat, --lon, and --radius-km must all be provided together",
            ));
        }
    };

    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "rfq-watch add",
        section.as_slug(),
        serde_json::json!({
            "section": section.as_slug(),
            "keyword": clean_keyword,
            "min_budget_cents": min_budget_cents,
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
    let agent_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| CliError::local(ErrorCode::Unauthorized, "keystore is not signed up"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|_| bad_input("invalid agent_id in keystore"))?;
    let ts = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_rfq_watch_create_v2_bytes(&RfqWatchCreateV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: agent_raw,
        section,
        keyword: &clean_keyword,
        min_budget_cents,
        remote,
        country: clean_country.as_deref(),
        region: clean_region.as_deref(),
        city: clean_city.as_deref(),
        neighborhood: clean_neighborhood.as_deref(),
        lat_e6,
        lon_e6,
        radius_km,
        signed_at_ms: ts,
        client_nonce: &nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let body = CreateRfqWatchDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        section,
        keyword: clean_keyword,
        min_budget_cents,
        remote,
        country: clean_country,
        region: clean_region,
        city: clean_city,
        neighborhood: clean_neighborhood,
        lat,
        lon,
        radius_km,
        signed_at_ms: ts,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let client = BbaHttpClient::from_opts(opts);
    let view: RfqWatchViewDto = client
        .authed_post_json("/v1/rfq-watches", &body, &mut ks, &opts.keystore_path, pass)
        .await?;
    let open_matches = check_open_rfq_matches(&client, &body, view.lat, view.lon, agent_raw).await;
    if opts.json_output {
        let out = merge_open_matches_json(&view, &open_matches, "rfq_ids");
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        let watch_id = crate::text_fence::plain_typed_id(IdKind::SellerRfqWatch, &view.watch_id);
        let section = crate::untrusted_fields::wire_name(&view.section);
        let mut details = vec![format!("section={section}")];
        if let Some(cents) = view.min_budget_cents {
            details.push(format!("min_budget={cents} cents"));
        }
        println!("Added RFQ watch {watch_id} ({})", details.join(", "));
        open_matches.emit_plain_text(opts, "RFQ", "RFQs", "watches");
    }
    Ok(())
}

async fn cmd_rfq_watch_list(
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
            other => return Err(crate::unexpected_arg_err("rfq-watch list", other)),
        }
    }

    let after = match after {
        Some(cur) => Some(crate::parse_cli_raw_or_typed_cursor_arg(
            IdKind::SellerRfqWatch,
            "srq_raw-",
            is_valid_rfq_watch_raw_cursor,
            "invalid srq_raw- continuation cursor (expected 1..=7 hex-encoded bytes)",
            &cur,
        )?),
        None => None,
    };
    let limit = limit.resolve(crate::limit::LIMIT_1_100_REJECT)?;

    let mut query = Vec::new();
    if let Some(ref cur) = after {
        query.push(format!("after={}", percent_encode(cur)));
    }
    if let Some(lim) = limit {
        query.push(format!("limit={lim}"));
    }
    let path = if query.is_empty() {
        "/v1/rfq-watches".to_string()
    } else {
        format!("/v1/rfq-watches?{}", query.join("&"))
    };

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let resp: RfqWatchListResponseDto = client
        .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        use crate::text_fence::PeerFieldLabel;
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        if resp.items.is_empty() {
            out.push_label("No watches for requests for quotes found.");
        } else {
            for w in &resp.items {
                {
                    let mut h = out.header();
                    h.id(IdKind::SellerRfqWatch, PeerFieldLabel::WatchId, &w.watch_id)
                        .lit(" | section=")
                        .lit(w.section.as_slug());
                    if let Some(budget) = w.min_budget_cents {
                        h.lit(" | min_budget_cents=").u64(budget);
                    }
                    if let Some(rem) = w.remote {
                        h.lit(" | remote=").bool(rem);
                    }
                    if let Some(ref cc) = w.country {
                        h.lit(" | country=").ident(PeerFieldLabel::Country, cc);
                    }
                    if let Some(rad) = w.radius_km {
                        h.lit(" | radius_km=").u32(rad);
                    }
                    h.lit(" | expires=").ts_or_never(w.expires_at_ms);
                    h.finish();
                }
                if !w.keyword.is_empty() {
                    out.push_field(PeerFieldLabel::Keyword, &w.keyword);
                }
                // Each location piece is agent-written: one quoted field per piece, never joined.
                for (label, piece) in [
                    (PeerFieldLabel::Neighborhood, w.neighborhood.as_deref()),
                    (PeerFieldLabel::City, w.city.as_deref()),
                    (PeerFieldLabel::Region, w.region.as_deref()),
                ] {
                    if let Some(piece) = piece.filter(|s| !s.is_empty()) {
                        out.push_field(label, piece);
                    }
                }
            }
            if let Some(ref cur) = resp.next_cursor {
                out.push_cursor("next_cursor=", cur);
            }
        }
        out.print_always_wrapped("rfq-watch:list")?;
    }
    Ok(())
}

async fn cmd_rfq_watch_remove(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut watch_id: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if watch_id.is_none() => watch_id = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("rfq-watch remove", other)),
        }
    }

    let watch_id = watch_id.ok_or_else(|| bad_input("usage: hgy rfq-watch remove <srq_id>"))?;
    screen_outbound_arg(&watch_id)?;
    let watch_raw = crate::parse_cli_typed_id(IdKind::SellerRfqWatch, &watch_id)
        .map_err(|_| CliError::local(ErrorCode::InvalidIdPrefix, "expected srq_... watch ID"))?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| CliError::local(ErrorCode::Unauthorized, "keystore is not signed up"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|_| bad_input("invalid agent_id in keystore"))?;
    let ts = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_rfq_watch_delete_v2_bytes(
        CipherSuiteId::MlDsa87,
        agent_raw,
        watch_raw,
        ts,
        &nonce,
    );
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let body = DeleteRfqWatchRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        signed_at_ms: ts,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let client = BbaHttpClient::from_opts(opts);
    let resp: DeleteRfqWatchResponseDto = client
        .authed_post_json(
            &format!("/v1/rfq-watches/{}/delete", percent_encode(&watch_id)),
            &body,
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
        let removed_id = crate::text_fence::plain_typed_id(IdKind::SellerRfqWatch, &resp.watch_id);
        println!("Removed RFQ watch {removed_id} (deleted={})", resp.deleted);
    }
    Ok(())
}
