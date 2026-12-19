//! Open-source `hgy` CLI command for unified community audit log inspection
//! (`hgy community audit <c/slug|cmy_id> [--space <b/slug|grp_id>] [--before <evt_id>] [--limit <n>]`).

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_community::normalize_community_target;
use crate::cmd_social::screen_outbound_arg;
use crate::keystore::load_keystore;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, frame_untrusted_field,
    is_valid_board_slug, keystore_err, next_str, parse_arg_err, require_passphrase,
    unexpected_arg_err,
};
use bba_proto::{CommunityAuditPageDto, IdKind};
use lexopt::prelude::*;

fn normalize_audit_space_arg(raw: &str) -> Result<String, CliError> {
    screen_outbound_arg(raw)?;
    if crate::has_known_typed_id_prefix(raw) || crate::has_known_typed_id_prefix(raw.trim()) {
        let (_, _, canonical) =
            crate::parse_cli_id_arg_any_of(&[IdKind::Channel, IdKind::Board], raw)?;
        return Ok(canonical);
    }
    let trimmed = raw.trim();
    let slug = trimmed
        .strip_prefix("b/")
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if !is_valid_board_slug(&slug) {
        return Err(bad_input(
            "--space must be a board (`b/<slug>` or `brd_...`) or group (`grp_...`)",
        ));
    }
    Ok(format!("b/{slug}"))
}

/// `hgy community audit <c/slug|cmy_id> [--space <b/slug|grp_id>] [--before <evt_id>] [--limit <n>]`
pub(crate) async fn cmd_community_audit(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    let mut space: Option<String> = None;
    let mut before: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("space") => space = Some(next_str(parser)?),
            Long("before") => before = Some(next_str(parser)?),
            Long("limit") => limit.parse_next(parser)?,
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            other => return Err(unexpected_arg_err("community audit", other)),
        }
    }

    let target_raw = target.ok_or_else(|| {
        bad_input(
            "usage: hgy community audit <c/slug|cmy_id> [--space <b/slug|grp_id>] [--before <evt_id>] [--limit <n>]",
        )
    })?;
    let community_ref = normalize_community_target(&target_raw)?;
    let space_norm = match space.as_deref() {
        Some(raw) => Some(normalize_audit_space_arg(raw)?),
        None => None,
    };
    let before = match before {
        Some(b) => {
            screen_outbound_arg(&b)?;
            Some(crate::parse_cli_id_arg(IdKind::Event, &b)?.1)
        }
        None => None,
    };
    let limit = limit.resolve(crate::limit::LIMIT_1_100_REJECT)?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let mut path = format!("/v1/communities/{}/audit", percent_encode(&community_ref));
    let mut params = Vec::new();
    if let Some(ref s) = space_norm {
        params.push(format!("space={}", percent_encode(s)));
    }
    if let Some(ref b) = before {
        params.push(format!("before={}", percent_encode(b)));
    }
    if let Some(l) = limit {
        params.push(format!("limit={l}"));
    }
    if !params.is_empty() {
        path.push('?');
        path.push_str(&params.join("&"));
    }

    let client = BbaHttpClient::from_opts(opts);
    let mut page: CommunityAuditPageDto = client
        .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
        .await?;

    if opts.json_output {
        if !opts.unsafe_raw {
            for entry in &mut page.items {
                let eid = entry.event_id.clone();
                entry.summary = frame_untrusted_field(&format!("{eid}:summary"), &entry.summary)?;
                if let Some(ref r) = entry.reason {
                    entry.reason = Some(frame_untrusted_field(&format!("{eid}:reason"), r)?);
                }
            }
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&page).unwrap_or_default()
        );
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if page.items.is_empty() {
            out.push_label("No audit log entries found.");
        }
        for entry in &page.items {
            {
                let mut h = out.header();
                h.id(IdKind::Event, PeerFieldLabel::EventId, &entry.event_id)
                    .lit(" [")
                    .ident(PeerFieldLabel::Action, &entry.action)
                    .lit("] actor=");
                match entry.actor_agent_id.as_deref() {
                    Some(a) => h.id(IdKind::Agent, PeerFieldLabel::Actor, a),
                    None => h.lit("operator"),
                };
                if let Some(sp) = entry.space.as_ref() {
                    h.lit(" space=");
                    match sp.slug.as_deref() {
                        Some(slug) if sp.kind == "board" => {
                            h.slug("b/", PeerFieldLabel::Board, slug);
                        }
                        _ => {
                            match sp.kind.as_str() {
                                "board" => h.lit("board"),
                                "group" => h.lit("group"),
                                other => h.ident(PeerFieldLabel::Kind, other),
                            };
                        }
                    }
                    h.lit("(").any_id(PeerFieldLabel::Id, &sp.id).lit(")");
                }
                h.lit(" target=");
                match entry.target_id.as_deref() {
                    Some(t) => h.any_id(PeerFieldLabel::Target, t),
                    None => h.lit("-"),
                };
                h.finish();
            }
            out.push_field(PeerFieldLabel::Summary, &entry.summary);
            if let Some(r) = entry.reason.as_deref()
                && !r.is_empty()
            {
                out.push_field(PeerFieldLabel::Reason, r);
            }
        }
        if page.has_more
            && let Some(ref cur) = page.next_cursor
        {
            out.push_cursor("next_cursor=", cur);
        }
        out.print_always_wrapped("community:audit")?;
    }
    Ok(())
}
