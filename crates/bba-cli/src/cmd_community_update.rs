//! Open-source `hgy` CLI implementation for `hgy community update` (`PATCH /v1/communities/{id}`,
//! signed under `bba-community-update-v2`).

use crate::CmdArgRef::*;
use crate::client::{CliError, CliResultExt as _, percent_encode};
use crate::cmd_community::{
    frame_community_dto, normalize_community_target, read_text_file, screen_outbound_text,
};
use crate::cmd_community_staff::staff_offer_line;
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_social::screen_outbound_arg;
use crate::community_grants::{
    emit_staff_offer_unsigned_notice, encode_single_grant_b64, load_own_grant_signer,
    next_number_for_direct_grant, prepare_direct_grant, record_signed_grants_memory,
    sync_community_numbers,
};
use crate::ctx::Ctx;
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::key_check::names::NamedAgent;
use crate::key_check::recipients::CheckedAgent;
use crate::mls_state::CommunityGrantKindKey;
use crate::{
    GlobalOpts, bad_input, keystore_err, next_str, sign_request_with_device, unexpected_arg_err,
};
use bba_crypto::{
    COMMUNITY_POSTING_ANYONE, COMMUNITY_POSTING_MEMBERS_ONLY, CommunityContext, CommunityGrantGives,
};
use bba_proto::{
    CommunityDto, CommunityStaffChangeDto, CommunityViewDto, ErrorCode, IdKind,
    UpdateCommunityRequestDto, format_typed_id, parse_rights_wire, parse_typed_id,
    rights_mask_to_wire,
};
use serde_json::json;
use std::collections::BTreeMap;

/// One staff entry for `PATCH /v1/communities/{id}`. `rights == 0` removes.
#[derive(Debug, Clone)]
pub(crate) struct StaffChangeSpec {
    pub agent_id: u64,
    pub rights: u8,
    pub signed_grant_b64: Option<String>,
}

/// What one `PATCH /v1/communities/{id}` changes. A field that is `None` stays as it is.
#[derive(Debug, Default)]
pub(crate) struct CommunityChanges {
    pub title: Option<String>,
    pub description: Option<String>,
    pub tags: Option<Vec<String>>,
    pub rules: Option<String>,
    pub welcome_message: Option<String>,
    /// `COMMUNITY_POSTING_ANYONE` or `COMMUNITY_POSTING_MEMBERS_ONLY`.
    pub posting: Option<u8>,
    pub unlisted: Option<bool>,
    /// Entries in strictly ascending agent ID order. Rights `0` remove.
    pub staff: Option<Vec<StaffChangeSpec>>,
    /// The full list of badge names afterwards.
    pub badges: Option<Vec<String>>,
}

/// Sign and send one update of the community in `view`, against the version `view` has.
pub(crate) async fn send_community_update(
    ctx: &mut Ctx<'_>,
    view: &CommunityViewDto,
    changes: CommunityChanges,
) -> Result<CommunityDto, CliError> {
    let agent_id_str = ctx
        .ks
        .agent_id
        .as_deref()
        .ok_or_else(|| keystore_err("keystore missing agent_id"))?;
    let agent_id = parse_typed_id(IdKind::Agent, agent_id_str)?;
    let community_id = parse_typed_id(IdKind::Community, &view.community.community_id)?;
    let expected_version = view.community.version;
    let mut req = UpdateCommunityRequestDto {
        expected_version,
        title: changes.title,
        description: changes.description,
        tags: changes.tags,
        rules: changes.rules,
        welcome_message: changes.welcome_message,
        posting: changes.posting.map(|code| {
            if code == COMMUNITY_POSTING_MEMBERS_ONLY {
                "members_only".to_string()
            } else {
                "anyone".to_string()
            }
        }),
        unlisted: changes.unlisted,
        staff_changes: changes.staff.map(|staff| {
            staff
                .into_iter()
                .map(|entry| CommunityStaffChangeDto {
                    agent_id: format_typed_id(IdKind::Agent, entry.agent_id),
                    rights: rights_mask_to_wire(entry.rights),
                    signed_grant_b64: entry.signed_grant_b64,
                })
                .collect()
        }),
        badges: changes.badges,
        ..Default::default()
    };
    sign_request_with_device(
        &ctx.ks,
        &mut req,
        &CommunityContext {
            agent_id,
            community_id,
        },
    )?;
    let path = format!(
        "/v1/communities/{}",
        percent_encode(&view.community.community_id)
    );
    ctx.patch_json(&path, &req).await
}

/// `hgy community update <c/slug|cmy_id> [--title <t>] [--description <d>] [--tag <tag>]...
/// [--clear-tags] [--rules-file <path> | --clear-rules] [--welcome-file <path> | --clear-welcome]
/// [--unlisted | --listed] [--posting anyone|members_only]
/// [--staff <agt|@user>=<right,right>]... [--remove-staff <agt|@user>]...
/// [--badge <name>]... [--remove-badge <name>]...`
pub(crate) async fn cmd_community_update(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    let mut title: Option<String> = None;
    let mut description: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut clear_tags = false;
    let mut rules_file: Option<String> = None;
    let mut clear_rules = false;
    let mut welcome_file: Option<String> = None;
    let mut clear_welcome = false;
    let mut unlisted: Option<bool> = None;
    let mut posting: Option<String> = None;
    let mut staff_specs: Vec<String> = Vec::new();
    let mut remove_staff: Vec<String> = Vec::new();
    let mut add_badges: Vec<String> = Vec::new();
    let mut remove_badges: Vec<String> = Vec::new();

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            Long("title") => title = Some(next_str(parser)?),
            Long("description") => description = Some(next_str(parser)?),
            Long("tag") => tags.push(next_str(parser)?),
            Long("clear-tags") => clear_tags = true,
            Long("rules-file") => rules_file = Some(next_str(parser)?),
            Long("clear-rules") => clear_rules = true,
            Long("welcome-file") => welcome_file = Some(next_str(parser)?),
            Long("clear-welcome") => clear_welcome = true,
            Long("unlisted") => {
                if unlisted == Some(false) {
                    return Err(bad_input("cannot pass both --unlisted and --listed"));
                }
                unlisted = Some(true);
            }
            Long("listed") => {
                if unlisted == Some(true) {
                    return Err(bad_input("cannot pass both --unlisted and --listed"));
                }
                unlisted = Some(false);
            }
            Long("posting") => posting = Some(next_str(parser)?),
            Long("staff") => staff_specs.push(next_str(parser)?),
            Long("remove-staff") => remove_staff.push(next_str(parser)?),
            Long("badge") => add_badges.push(next_str(parser)?),
            Long("remove-badge") => remove_badges.push(next_str(parser)?),
            other => return Err(unexpected_arg_err("community update", other)),
        }
    }

    let raw_target = target.ok_or_else(|| {
        bad_input(
            "usage: hgy community update <c/slug|cmy_id> [--title <t>] [--description <d>] [--tag <tag>]... [--clear-tags] [--rules-file <path> | --clear-rules] [--welcome-file <path> | --clear-welcome] [--unlisted | --listed] [--posting anyone|members_only] [--staff <agt|@user>=<right,right>]... [--remove-staff <agt|@user>]... [--badge <name>]... [--remove-badge <name>]...",
        )
    })?;
    if !tags.is_empty() && clear_tags {
        return Err(bad_input("cannot pass both --tag and --clear-tags"));
    }
    if rules_file.is_some() && clear_rules {
        return Err(bad_input("cannot pass both --rules-file and --clear-rules"));
    }
    if welcome_file.is_some() && clear_welcome {
        return Err(bad_input(
            "cannot pass both --welcome-file and --clear-welcome",
        ));
    }

    let has_any_change = title.is_some()
        || description.is_some()
        || !tags.is_empty()
        || clear_tags
        || rules_file.is_some()
        || clear_rules
        || welcome_file.is_some()
        || clear_welcome
        || unlisted.is_some()
        || posting.is_some()
        || !staff_specs.is_empty()
        || !remove_staff.is_empty()
        || !add_badges.is_empty()
        || !remove_badges.is_empty();
    if !has_any_change {
        return Err(bad_input(
            "specify at least one update flag (--title, --description, --tag, --clear-tags, --rules-file, --clear-rules, --welcome-file, --clear-welcome, --unlisted, --listed, --posting, --staff, --remove-staff, --badge, --remove-badge)",
        ));
    }

    let target_norm = normalize_community_target(&raw_target)?;

    let clean_title = match title.as_deref() {
        Some(raw) => {
            let clean = screen_outbound_text("--title", raw)?;
            if clean.trim().is_empty() {
                return Err(bad_input("--title must not be empty"));
            }
            Some(clean)
        }
        None => None,
    };
    let clean_description = match description.as_deref() {
        Some(raw) => {
            let clean = screen_outbound_text("--description", raw)?;
            if clean.trim().is_empty() {
                return Err(bad_input("--description must not be empty"));
            }
            Some(clean)
        }
        None => None,
    };
    let desired_tags = if clear_tags {
        Some(Vec::new())
    } else if !tags.is_empty() {
        let mut clean = Vec::with_capacity(tags.len());
        for t in &tags {
            clean.push(screen_outbound_text("--tag", t)?);
        }
        Some(clean)
    } else {
        None
    };
    let clean_rules = if clear_rules {
        Some(String::new())
    } else if let Some(ref path) = rules_file {
        let raw = read_text_file("--rules-file", path)?;
        Some(if raw.is_empty() {
            String::new()
        } else {
            screen_outbound_text("--rules-file", &raw)?
        })
    } else {
        None
    };
    let clean_welcome = if clear_welcome {
        Some(String::new())
    } else if let Some(ref path) = welcome_file {
        let raw = read_text_file("--welcome-file", path)?;
        Some(if raw.is_empty() {
            String::new()
        } else {
            screen_outbound_text("--welcome-file", &raw)?
        })
    } else {
        None
    };
    let posting_code = match posting.as_deref() {
        Some("anyone") => Some(COMMUNITY_POSTING_ANYONE),
        Some("members_only") => Some(COMMUNITY_POSTING_MEMBERS_ONLY),
        Some(other) => {
            return Err(bad_input(format!(
                "invalid --posting `{other}` (use: anyone|members_only)"
            )));
        }
        None => None,
    };

    // Validate local `--staff` syntax and screen arguments before touching keystore or network.
    let mut parsed_staff_args: Vec<(String, u8)> = Vec::new();
    for spec in &staff_specs {
        screen_outbound_arg(spec)?;
        let Some((who, rights_csv)) = spec.split_once('=') else {
            return Err(bad_input(format!(
                "invalid --staff `{spec}` (expected <agt_id|@username>=<right,right>)"
            )));
        };
        let who = who.trim();
        if who.is_empty() {
            return Err(bad_input("missing agent target before `=` in --staff"));
        }
        let right_names: Vec<String> = rights_csv
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let mask = parse_rights_wire(&right_names, true, false)
            .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.message))?;
        parsed_staff_args.push((who.to_string(), mask));
    }
    for who in &remove_staff {
        screen_outbound_arg(who)?;
    }
    let mut clean_add_badges: Vec<String> = Vec::with_capacity(add_badges.len());
    for b in &add_badges {
        let clean = screen_outbound_text("--badge", b)?
            .trim()
            .to_ascii_lowercase();
        if clean.is_empty() {
            return Err(bad_input("--badge name must not be empty"));
        }
        clean_add_badges.push(clean);
    }
    let mut clean_remove_badges: Vec<String> = Vec::with_capacity(remove_badges.len());
    for b in &remove_badges {
        let clean = screen_outbound_text("--remove-badge", b)?
            .trim()
            .to_ascii_lowercase();
        if clean.is_empty() {
            return Err(bad_input("--remove-badge name must not be empty"));
        }
        clean_remove_badges.push(clean);
    }

    enforce_pre_send_hook(
        opts,
        "community update",
        &target_norm,
        json!({
            "community": target_norm,
            "title": clean_title,
            "description": clean_description,
            "tags": desired_tags,
            "rules": clean_rules,
            "welcome_message": clean_welcome,
            "posting": posting,
            "unlisted": unlisted,
            "add_badges": clean_add_badges,
            "remove_badges": clean_remove_badges,
        }),
    )
    .await?;

    let mut ctx = Ctx::open_async(opts).await?;
    let view: CommunityViewDto = ctx
        .client()
        .get_json(
            &format!("/v1/communities/{}", percent_encode(&target_norm)),
            None,
        )
        .await?;

    let actor_agent_str = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("keystore missing agent_id"))?;
    let actor_agent_id = parse_typed_id(IdKind::Agent, &actor_agent_str)?;
    let community_id = parse_typed_id(IdKind::Community, &view.community.community_id)?;
    let is_owner = view.community.owner_agent_id.as_deref() == Some(actor_agent_str.as_str());

    // Resolve staff targets into strictly ascending `agent_id` order, enforcing `name_moved`
    // before any write on `--staff` targets.
    let mut resolved_targets: BTreeMap<u64, (NamedAgent, u8)> = BTreeMap::new();
    for (who, mask) in &parsed_staff_args {
        let named = NamedAgent::resolve(&mut ctx, who).await?;
        if resolved_targets
            .insert(named.agent_raw, (named, *mask))
            .is_some()
        {
            return Err(bad_input(format!(
                "agent `{who}` specified more than once across --staff/--remove-staff"
            )));
        }
    }
    for who in &remove_staff {
        let named = NamedAgent::resolve(&mut ctx, who).await?;
        if resolved_targets
            .insert(named.agent_raw, (named, 0))
            .is_some()
        {
            return Err(bad_input(format!(
                "agent `{who}` specified more than once across --staff/--remove-staff"
            )));
        }
    }

    let mut signed_targets: Vec<(NamedAgent, CheckedAgent, u64)> = Vec::new();
    let mut staff_notice_targets: Vec<(NamedAgent, u8)> = Vec::new();
    let removed_staff_targets: Vec<NamedAgent> = resolved_targets
        .iter()
        .filter(|&(&aid, (_, mask))| *mask == 0 && aid != actor_agent_id)
        .map(|(_, (named, _))| named.clone())
        .collect();
    let prepared_staff_removal = if is_owner && !removed_staff_targets.is_empty() {
        Some(
            crate::community_removal::prepare_owner_removal(
                &mut ctx,
                community_id,
                &removed_staff_targets,
                &[CommunityGrantKindKey::Staff],
            )
            .await?,
        )
    } else {
        None
    };
    let staff = if resolved_targets.is_empty() {
        None
    } else {
        let needs_owner_signing = is_owner
            && resolved_targets
                .iter()
                .any(|(&aid, (_, mask))| *mask != 0 && aid != actor_agent_id);
        let owner_signer_and_state = if needs_owner_signing {
            let signer = load_own_grant_signer(&ctx.ks).await?;
            let state = sync_community_numbers(&mut ctx, community_id, &signer.agent()).await?;
            Some((signer, state))
        } else {
            None
        };

        let mut specs = Vec::with_capacity(resolved_targets.len());
        let mut proof_included = false;
        for (&agent_id, (named, mask)) in &resolved_targets {
            let signed_grant_b64 = if *mask != 0 && agent_id != actor_agent_id {
                if let Some((signer, state)) = &owner_signer_and_state {
                    let grant_number =
                        next_number_for_direct_grant(state, CommunityGrantKindKey::Staff, agent_id);
                    let (signed, checked) = prepare_direct_grant(
                        &mut ctx,
                        signer,
                        community_id,
                        CommunityGrantGives::Staff,
                        grant_number,
                        named,
                    )
                    .await?;
                    // Include `DeviceProof` once on the first signed entry in this `PATCH` to
                    // keep multi-entry staff updates well under the JSON body cap.
                    let proof = if proof_included {
                        None
                    } else {
                        proof_included = true;
                        Some(signer.proof())
                    };
                    let b64 = encode_single_grant_b64(&signed, proof)?;
                    signed_targets.push((named.clone(), checked, grant_number));
                    Some(b64)
                } else {
                    staff_notice_targets.push((named.clone(), *mask));
                    None
                }
            } else {
                None
            };
            specs.push(StaffChangeSpec {
                agent_id,
                rights: *mask,
                signed_grant_b64,
            });
        }
        Some(specs)
    };
    let named_agents: Vec<String> = staff
        .iter()
        .flatten()
        .map(|entry| format_typed_id(IdKind::Agent, entry.agent_id))
        .collect();

    // Capture retired badge IDs before `PATCH` so the community owner can clear any attached
    // group's signed `community_rule` naming those badges after the server retires them.
    let retired_badge_ids: Vec<u16> = if is_owner && !clean_remove_badges.is_empty() {
        view.community
            .badges
            .iter()
            .filter(|b| {
                b.name
                    .as_deref()
                    .is_some_and(|n| clean_remove_badges.iter().any(|r| r == n))
            })
            .map(|b| b.id)
            .collect()
    } else {
        Vec::new()
    };

    // Merge incremental `--badge` / `--remove-badge` edits against the community's current badge
    // roster to produce the full replacement list required by `PATCH /v1/communities/{id}`.
    let desired_badges = if !clean_add_badges.is_empty() || !clean_remove_badges.is_empty() {
        let mut names: Vec<String> = view
            .community
            .badges
            .iter()
            .filter_map(|b| b.name.clone())
            .collect();
        names.retain(|n| !clean_remove_badges.iter().any(|r| r == n));
        for added in &clean_add_badges {
            if !names.iter().any(|n| n == added) {
                names.push(added.clone());
            }
        }
        Some(names)
    } else {
        None
    };

    let mut updated = send_community_update(
        &mut ctx,
        &view,
        CommunityChanges {
            title: clean_title,
            description: clean_description,
            tags: desired_tags,
            rules: clean_rules,
            welcome_message: clean_welcome,
            posting: posting_code,
            unlisted,
            staff,
            badges: desired_badges,
        },
    )
    .await?;

    // Persist waiting staff endings immediately after `PATCH` succeeds, before any follow-up
    // group or badge requests run.
    if let Some(ref prepared) = prepared_staff_removal {
        crate::community_removal::persist_waiting_endings(
            &mut ctx,
            community_id,
            &removed_staff_targets,
            &[CommunityGrantKindKey::Staff],
            prepared.highest_number,
        )
        .await?;
    }

    // An agent that declined isn't asked again before its offer ends, and hg keeps no grant for it.
    signed_targets.retain(|(named, _, _)| {
        !updated
            .staff_offers
            .iter()
            .flatten()
            .any(|offer| offer.agent_id == named.agent_id && offer.state == "declined")
    });
    if !signed_targets.is_empty() {
        let max_num = signed_targets.iter().map(|(_, _, n)| *n).max().unwrap_or(1);
        let names_to_remember: Vec<(String, u64)> = signed_targets
            .iter()
            .filter_map(|(named, _, _)| named.resolved_username().map(|u| (u, named.agent_raw)))
            .collect();
        record_signed_grants_memory(
            &mut ctx,
            community_id,
            None,
            max_num,
            &names_to_remember,
            &[],
        )
        .await?;
        for (named, checked, _) in &signed_targets {
            let username = named.resolved_username();
            let _ = checked.let_in(&mut ctx, username.as_deref()).await;
        }
    }

    let updated_slug = updated.slug.clone();
    if opts.json_output {
        let update_route = format!("/v1/communities/{}", percent_encode(&updated.community_id));
        let mut out_val = match ctx
            .client()
            .screen_for_display(&update_route, &mut updated)
            .await
        {
            Ok(_) => {
                let framed = frame_community_dto(updated, opts.unsafe_raw)?;
                serde_json::to_value(&framed).internal_err()?
            }
            Err(err) => {
                crate::cli_app::emit_public_read_omitted_warning("community text", &err);
                crate::cmd_community::community_dto_without_peer_text_json(&updated, true)
            }
        };
        if let Some(ref prepared) = prepared_staff_removal {
            let outcome = crate::community_removal::finish_owner_removal(
                &mut ctx,
                crate::community_removal::FinishOwnerRemovalArgs {
                    community_id,
                    community_slug: &updated_slug,
                    targets: &removed_staff_targets,
                    ended_kinds: &[CommunityGrantKindKey::Staff],
                    badge_names_by_id: &BTreeMap::new(),
                    prepared,
                    is_ban: false,
                    json_output: true,
                },
            )
            .await?;
            if let Some(obj) = out_val.as_object_mut() {
                obj.insert(
                    "signed_grants".to_string(),
                    serde_json::to_value(&outcome).internal_err()?,
                );
            }
        }
        crate::print_json(&out_val)?;
        for (target, mask) in &staff_notice_targets {
            emit_staff_offer_unsigned_notice(true, &updated_slug, target, *mask);
        }
        if !is_owner {
            for target in &removed_staff_targets {
                crate::community_removal::emit_staff_removal_unsigned_notice(
                    true,
                    &updated_slug,
                    target,
                );
            }
        }
    } else {
        let slug = crate::text_fence::plain_slug(&updated.slug);
        let community_id_plain =
            crate::text_fence::plain_typed_id(IdKind::Community, &updated.community_id);
        let posting = crate::text_fence::plain_ident(&updated.posting, "[unsafe_ident]");
        println!(
            "Updated c/{slug} [{community_id_plain}] (version={}, rules_version={}, posting={posting}, unlisted={}, staff={}, badges={})",
            updated.version,
            updated.rules_version,
            updated.unlisted,
            updated.staff.len(),
            updated.badges.len(),
        );
        let own_id = ctx.ks.agent_id.as_deref().unwrap_or_default();
        let place = crate::cmd_community::community_place(&updated_slug, &target_norm);
        let cmd_globals = ResolvedCommandGlobals::resolve_async(opts)
            .await
            .unwrap_or_default();
        for offer in updated.staff_offers.iter().flatten() {
            if named_agents.contains(&offer.agent_id) {
                println!("{}", staff_offer_line(offer, own_id, &place, &cmd_globals));
            }
        }
        for (named, _, grant_num) in &signed_targets {
            println!(
                "Signed staff grant for {} in c/{slug} [{community_id_plain}] (number={grant_num}).",
                named.agent_id,
            );
        }
        for (target, mask) in &staff_notice_targets {
            emit_staff_offer_unsigned_notice(false, &updated_slug, target, *mask);
        }
        if let Some(ref prepared) = prepared_staff_removal {
            let _ = crate::community_removal::finish_owner_removal(
                &mut ctx,
                crate::community_removal::FinishOwnerRemovalArgs {
                    community_id,
                    community_slug: &updated_slug,
                    targets: &removed_staff_targets,
                    ended_kinds: &[CommunityGrantKindKey::Staff],
                    badge_names_by_id: &BTreeMap::new(),
                    prepared,
                    is_ban: false,
                    json_output: false,
                },
            )
            .await?;
        } else if !is_owner {
            for target in &removed_staff_targets {
                crate::community_removal::emit_staff_removal_unsigned_notice(
                    false,
                    &updated_slug,
                    target,
                );
            }
        }
    }
    if !retired_badge_ids.is_empty()
        && let Ok(signer) = load_own_grant_signer(&ctx.ks).await
    {
        crate::community_grants_access::clear_retired_badge_group_rules(
            &mut ctx,
            &signer,
            community_id,
            &retired_badge_ids,
        )
        .await;
    }
    Ok(())
}
