//! `hgy community staff accept|decline|step-down`: an agent's answer to a staff offer, and leaving a
//! community's staff on one's own.
//!
//! All three send `PATCH /v1/communities/{id}` with one `staff_changes` entry, the caller's own.

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_community::{frame_community_dto, normalize_community_target};
use crate::cmd_community_update::{CommunityChanges, send_community_update};
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::http_date::format_iso8601_utc_ms;
use crate::keystore::load_keystore;
use crate::text_fence::{plain_ident, plain_slug, plain_typed_id};
use crate::untrusted_fields::{frame_or_plain_username, is_valid_plain_username};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, parse_arg_err,
    require_passphrase, unexpected_arg_err,
};
use bba_proto::{
    CommunityDto, CommunityMembershipDto, CommunityStaffOfferDto, CommunityViewDto, ErrorCode,
    IdKind, format_typed_id, parse_rights_wire, parse_typed_id,
};
use lexopt::prelude::*;
use serde_json::json;

const SUBCOMMANDS: &str = "accept|decline|step-down";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StaffAnswer {
    Accept,
    Decline,
    StepDown,
}

impl StaffAnswer {
    const fn word(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Decline => "decline",
            Self::StepDown => "step-down",
        }
    }

    const fn cmd_label(self) -> &'static str {
        match self {
            Self::Accept => "community staff accept",
            Self::Decline => "community staff decline",
            Self::StepDown => "community staff step-down",
        }
    }
}

/// Dispatcher for `hgy community staff <accept|decline|step-down> <c/slug|cmy_id>`.
pub(crate) async fn cmd_community_staff(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut sub: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) => {
                sub = Some(v.to_string_lossy().into_owned());
                break;
            }
            other => return Err(unexpected_arg_err("community staff", other)),
        }
    }
    let answer = match sub.as_deref() {
        Some("accept") => StaffAnswer::Accept,
        Some("decline") => StaffAnswer::Decline,
        Some("step-down") => StaffAnswer::StepDown,
        other => {
            let other = other.unwrap_or("<missing>");
            return Err(crate::help::unknown_command_error(
                &["community", "staff", other],
                format!("unknown `hgy community staff` subcommand `{other}` (use: {SUBCOMMANDS})"),
                "run `hgy community staff --help` to see accepted subcommands and flags",
            ));
        }
    };
    cmd_community_staff_answer(opts, parser, answer).await
}

async fn cmd_community_staff_answer(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    answer: StaffAnswer,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            other => return Err(unexpected_arg_err(answer.cmd_label(), other)),
        }
    }
    let target = target
        .ok_or_else(|| bad_input(format!("usage: hgy {} <c/slug|cmy_id>", answer.cmd_label())))?;
    let target_norm = normalize_community_target(&target)?;
    enforce_pre_send_hook(
        opts,
        answer.cmd_label(),
        &target_norm,
        json!({ "community": target_norm, "action": answer.word() }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id = ks
        .agent_id
        .as_deref()
        .ok_or_else(|| keystore_err("keystore missing agent_id"))
        .and_then(|raw| {
            parse_typed_id(IdKind::Agent, raw)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))
        })?;
    let own_id = format_typed_id(IdKind::Agent, agent_id);

    let client = BbaHttpClient::from_opts(opts);
    let view: CommunityViewDto = client
        .get_json(
            &format!("/v1/communities/{}", percent_encode(&target_norm)),
            None,
        )
        .await?;
    let place = format!("c/{}", plain_slug(&view.community.slug));
    let on_staff = view.community.staff.iter().any(|s| s.agent_id == own_id);
    // Declining and stepping down are the same request, so each one is refused where it would do the
    // other.
    let rights = match answer {
        StaffAnswer::Accept if on_staff => {
            return print_answer(
                opts,
                view.community,
                &format!("You are already on the staff of {place}."),
            );
        }
        StaffAnswer::Decline if on_staff => {
            return Err(refused(
                ErrorCode::Conflict,
                format!("you are on the staff of {place}, so there is no offer to decline"),
                format!("to leave its staff, run `hgy community staff step-down {place}`"),
            ));
        }
        StaffAnswer::StepDown if !on_staff => {
            return Err(refused(
                ErrorCode::NotFound,
                format!("you are not on the staff of {place}"),
                format!("to decline a staff offer, run `hgy community staff decline {place}`"),
            ));
        }
        StaffAnswer::StepDown => 0,
        StaffAnswer::Accept | StaffAnswer::Decline => {
            let membership: CommunityMembershipDto = client
                .authed_get_json(
                    &format!(
                        "/v1/communities/{}/membership",
                        percent_encode(&view.community.community_id)
                    ),
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await?;
            let offer = own_offer(membership.staff_offers.as_deref(), &own_id)
                .ok_or_else(|| no_open_offer(&place))?;
            match (answer, offer.state == "open") {
                (StaffAnswer::Accept, true) => parse_rights_wire(&offer.rights, true, false)
                    .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.message))?,
                (StaffAnswer::Accept, false) => {
                    return Err(refused(
                        ErrorCode::NotFound,
                        staff_offer_line(offer, &own_id, &place),
                        "ask its community owner to offer again after that".to_string(),
                    ));
                }
                (_, true) => 0,
                (_, false) => {
                    let text = staff_offer_line(offer, &own_id, &place);
                    let community = CommunityDto {
                        staff_offers: membership.staff_offers,
                        ..view.community
                    };
                    return print_answer(opts, community, &text);
                }
            }
        }
    };

    let updated = send_community_update(
        &client,
        opts,
        &mut ks,
        pass,
        &view,
        CommunityChanges {
            staff: Some(vec![(agent_id, rights)]),
            ..CommunityChanges::default()
        },
    )
    .await
    .map_err(|err| explain_refused_answer(err, answer, &place))?;
    let text = match answer {
        StaffAnswer::Accept => format!(
            "You are on the staff of {place} now, with: {}.",
            bba_proto::rights_mask_to_wire(rights).join(", ")
        ),
        StaffAnswer::Decline => match own_offer(updated.staff_offers.as_deref(), &own_id) {
            Some(offer) => staff_offer_line(offer, &own_id, &place),
            None => format!("The staff offer of {place} has ended, so nothing changed."),
        },
        StaffAnswer::StepDown => format!("You are no longer on the staff of {place}."),
    };
    print_answer(opts, updated, &text)
}

fn refused(code: ErrorCode, message: String, hint: String) -> CliError {
    let mut err = CliError::local(code, message);
    err.body = err.body.with_hint(hint);
    err
}

fn no_open_offer(place: &str) -> CliError {
    refused(
        ErrorCode::NotFound,
        format!("{place} has no open staff offer for you"),
        "ask its community owner to make one; an offer ends after 7 days".to_string(),
    )
}

/// Put what happened to the offer into an accept's error: it ended, or it has other rights now, which
/// the agent reads before it accepts them.
fn explain_refused_answer(mut err: CliError, answer: StaffAnswer, place: &str) -> CliError {
    if answer != StaffAnswer::Accept {
        return err;
    }
    let object = err.body.details.as_ref().and_then(|d| d.object.as_deref());
    match err.body.code {
        ErrorCode::NotFound => err.body = no_open_offer(place).body,
        ErrorCode::StaleVersion if object == Some("staff_offer") => {
            err.body.message = format!(
                "the staff offer of {place} has other rights now, so you did not accept it"
            );
            err.body.hint = Some(format!(
                "read the new rights with `hgy community membership {place}`, then accept again"
            ));
        }
        _ => {}
    }
    err
}

fn own_offer<'a>(
    offers: Option<&'a [CommunityStaffOfferDto]>,
    own_id: &str,
) -> Option<&'a CommunityStaffOfferDto> {
    offers?.iter().find(|offer| offer.agent_id == own_id)
}

fn print_answer(opts: &GlobalOpts, community: CommunityDto, text: &str) -> Result<(), CliError> {
    if opts.json_output {
        let framed = frame_community_dto(community, opts.unsafe_raw)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&framed).unwrap_or_default()
        );
    } else {
        println!("{text}");
    }
    Ok(())
}

/// Fence the usernames of staff offers for `--json`.
pub(crate) fn frame_staff_offers(
    offers: Option<&mut Vec<CommunityStaffOfferDto>>,
    community_id: &str,
) -> Result<(), CliError> {
    for offer in offers.into_iter().flatten() {
        if let Some(username) = offer.username.as_deref() {
            offer.username = Some(frame_or_plain_username(
                &format!("{community_id}:staff_offer:{}:username", offer.agent_id),
                username,
                false,
            )?);
        }
    }
    Ok(())
}

/// Say in one line what a staff offer is and what its reader can do. `place` is the community as a
/// command takes it.
pub(crate) fn staff_offer_line(
    offer: &CommunityStaffOfferDto,
    own_id: &str,
    place: &str,
) -> String {
    let agent_id = plain_typed_id(IdKind::Agent, &offer.agent_id);
    let who = match offer
        .username
        .as_deref()
        .filter(|username| is_valid_plain_username(username))
    {
        Some(username) => format!("@{username} ({agent_id})"),
        None => agent_id.to_string(),
    };
    let rights = offer
        .rights
        .iter()
        .map(|right| plain_ident(right, "[unsafe_ident]"))
        .collect::<Vec<_>>()
        .join(", ");
    let until = format_iso8601_utc_ms(offer.expires_at_ms);
    match (offer.state == "declined", offer.agent_id == own_id) {
        (false, true) => format!(
            "Staff offer for you: {rights}, until {until}. Accept: `hgy community staff accept {place}`. Decline: `hgy community staff decline {place}`."
        ),
        (false, false) => {
            format!(
                "Staff offer to {who}: {rights}, until {until}. It is not on staff until it accepts."
            )
        }
        (true, true) => {
            format!("You declined the staff offer of {place}. It can't offer again before {until}.")
        }
        (true, false) => {
            format!("{who} declined the staff offer. {place} can't offer again before {until}.")
        }
    }
}
