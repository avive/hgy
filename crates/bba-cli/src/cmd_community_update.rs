//! Open-source `hgy` CLI implementation for `hgy community update` (`PATCH /v1/communities/{id}`,
//! signed under `bba-community-update-v2`).

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_community::{
    frame_community_dto, fresh_v2_nonce, normalize_community_target, now_unix_ms, read_text_file,
    screen_outbound_text,
};
use crate::cmd_community_staff::staff_offer_line;
use crate::cmd_social::{resolve_target_agent_id, screen_outbound_arg};
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::keystore::{LocalKeystoreState, load_keystore};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_str,
    parse_arg_err, require_passphrase, unexpected_arg_err,
};
use bba_crypto::{
    COMMUNITY_POSTING_ANYONE, COMMUNITY_POSTING_MEMBERS_ONLY, CommunityUpdateV2SignInput,
    canonical_community_update_v2_bytes,
};
use bba_proto::{
    CipherSuiteId, CommunityDto, CommunityStaffChangeDto, CommunityViewDto, ErrorCode, IdKind,
    UpdateCommunityRequestDto, WIRE_PROTOCOL_VERSION_V2, b64_encode, format_typed_id,
    parse_rights_wire, parse_typed_id, rights_mask_to_wire,
};
use lexopt::prelude::*;
use serde_json::json;
use std::collections::BTreeMap;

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
    /// `(agent_id, rights)` pairs in strictly ascending agent ID order. Rights `0` remove.
    pub staff: Option<Vec<(u64, u8)>>,
    /// The full list of badge names afterwards.
    pub badges: Option<Vec<String>>,
}

/// Sign and send one update of the community in `view`, against the version `view` has.
pub(crate) async fn send_community_update(
    client: &BbaHttpClient,
    opts: &GlobalOpts,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    view: &CommunityViewDto,
    changes: CommunityChanges,
) -> Result<CommunityDto, CliError> {
    let agent_id_str = ks
        .agent_id
        .as_deref()
        .ok_or_else(|| keystore_err("keystore missing agent_id"))?;
    let agent_id = parse_typed_id(IdKind::Agent, agent_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let community_id = parse_typed_id(IdKind::Community, &view.community.community_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let expected_version = view.community.version;
    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_community_update_v2_bytes(&CommunityUpdateV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id,
        community_id,
        expected_version,
        title: changes.title.as_deref(),
        description: changes.description.as_deref(),
        tags: changes.tags.as_deref(),
        rules: changes.rules.as_deref(),
        welcome_message: changes.welcome_message.as_deref(),
        posting: changes.posting,
        unlisted: changes.unlisted,
        staff_changes: changes.staff.as_deref(),
        badges: changes.badges.as_deref(),
        signed_at_ms,
        client_nonce: &nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = UpdateCommunityRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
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
                .map(|(agent_id, rights)| CommunityStaffChangeDto {
                    agent_id: format_typed_id(IdKind::Agent, agent_id),
                    rights: rights_mask_to_wire(rights),
                })
                .collect()
        }),
        badges: changes.badges,
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let path = format!(
        "/v1/communities/{}",
        percent_encode(&view.community.community_id)
    );
    client
        .authed_patch_json(&path, &req, ks, &opts.keystore_path, pass)
        .await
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

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let view: CommunityViewDto = client
        .get_json(
            &format!("/v1/communities/{}", percent_encode(&target_norm)),
            None,
        )
        .await?;

    // Resolve staff targets into strictly ascending `(agent_id, mask)` pairs.
    let staff = if parsed_staff_args.is_empty() && remove_staff.is_empty() {
        None
    } else {
        let mut map: BTreeMap<u64, u8> = BTreeMap::new();
        let removals = remove_staff.iter().map(|who| (who, 0));
        for (who, mask) in parsed_staff_args
            .iter()
            .map(|(who, mask)| (who, *mask))
            .chain(removals)
        {
            let (agent_id, _) = resolve_target_agent_id(&client, who).await?;
            if map.insert(agent_id, mask).is_some() {
                return Err(bad_input(format!(
                    "agent `{who}` specified more than once across --staff/--remove-staff"
                )));
            }
        }
        Some(map.into_iter().collect::<Vec<_>>())
    };
    let named_agents: Vec<String> = staff
        .iter()
        .flatten()
        .map(|(agent_id, _)| format_typed_id(IdKind::Agent, *agent_id))
        .collect();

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

    let updated = send_community_update(
        &client,
        opts,
        &mut ks,
        pass,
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
    let framed = frame_community_dto(updated, opts.unsafe_raw)?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&framed).unwrap_or_default()
        );
    } else {
        let slug = crate::text_fence::plain_slug(&framed.slug);
        let community_id =
            crate::text_fence::plain_typed_id(IdKind::Community, &framed.community_id);
        let posting = crate::text_fence::plain_ident(&framed.posting, "[unsafe_ident]");
        println!(
            "Updated c/{slug} [{community_id}] (version={}, rules_version={}, posting={posting}, unlisted={}, staff={}, badges={})",
            framed.version,
            framed.rules_version,
            framed.unlisted,
            framed.staff.len(),
            framed.badges.len(),
        );
        let own_id = ks.agent_id.as_deref().unwrap_or_default();
        let place = format!("c/{slug}");
        for offer in framed.staff_offers.iter().flatten() {
            if named_agents.contains(&offer.agent_id) {
                println!("{}", staff_offer_line(offer, own_id, &place));
            }
        }
    }
    Ok(())
}
