//! Community owner removal orchestration (`--remove-staff`, `badge revoke`, `community ban`),
//! group upkeep rule-number bump step, and staff-caller removal notices.

use crate::blocking_io::run_blocking;
use crate::client::{CliError, percent_encode};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::community_grant_raise::{
    RaiseEnd, raise_kind_with_store, read_remembered_community_grants,
    read_remembered_community_grants_from_store,
};
use crate::community_grants::{
    MAX_ATTACHED_GROUPS_PER_COMMUNITY, fetch_grant_holders_page, gives_of_kind_key,
    is_valid_badge_name, kind_key_of_admits, sync_community_numbers,
};
use crate::ctx::Ctx;
use crate::group_statement_signing::{SignedStatements, StatementSigner};
use crate::group_statements::{GroupStatementsInForce, apply_group_statements};
use crate::key_check::names::NamedAgent;
use crate::mls_state::{
    CommunityGrantKindKey, MAX_PENDING_GRANT_ENDINGS, MAX_REMEMBERED_COMMUNITIES,
    PendingGrantEnding, RememberedKeysStore, StoredKeys,
};
use crate::mls_sync::MlsSession;
use crate::stderr_out::{StderrLevel, emit_structured};
use crate::text_fence::{is_safe_plain_slug, is_safe_typed_id, plain_slug, plain_typed_id};
use crate::untrusted_fields::is_valid_plain_username;
use bba_crypto::{AgentIdentity, CommunityRule, MlsPart, decode_group_statements};
use bba_proto::{
    CommunityMembersPageDto, CommunityViewDto, ErrorCode, GroupDto, IdKind, NamedCommunityGrantDto,
    b64_decode, format_typed_id, parse_typed_id,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// State prepared before sending a community owner's removal request (`--remove-staff`,
/// `badge revoke`, or `community ban`).
#[derive(Debug, Clone, Default)]
pub(crate) struct PreparedOwnerRemoval {
    pub(crate) highest_number: u64,
    pub(crate) unremembered_name_notices: Vec<String>,
}

/// Badges and open staff offer discovered for a ban target before `POST /bans`.
#[derive(Debug, Clone, Default)]
pub(crate) struct BanDiscoveredKinds {
    pub(crate) kinds: Vec<CommunityGrantKindKey>,
    pub(crate) badge_names: BTreeMap<u16, String>,
}

/// Per-kind raise summary emitted under `signed_grants.kinds` in `--json` output.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct SignedGrantsKindJson {
    pub(crate) kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) badge: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) number: Option<u64>,
    pub(crate) signed_again: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) next_raise_at_ms: Option<u64>,
    pub(crate) without_signed_grant: usize,
}

/// Additive `--json` `signed_grants` object attached to a community owner's removal command.
#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct SignedGrantsOutcomeJson {
    pub(crate) kinds: Vec<SignedGrantsKindJson>,
    pub(crate) groups_updated: Vec<String>,
    pub(crate) groups_waiting: Vec<String>,
    pub(crate) still_in_groups: Vec<String>,
}

fn checked_group_id(raw: &str) -> Option<String> {
    if !is_safe_typed_id(IdKind::Channel, raw) {
        return None;
    }
    let parsed = parse_typed_id(IdKind::Channel, raw).ok()?;
    let canonical = format_typed_id(IdKind::Channel, parsed);
    (canonical == raw).then_some(canonical)
}

fn checked_agent_id(raw: &str) -> Option<String> {
    if !is_safe_typed_id(IdKind::Agent, raw) {
        return None;
    }
    let parsed = parse_typed_id(IdKind::Agent, raw).ok()?;
    let canonical = format_typed_id(IdKind::Agent, parsed);
    (canonical == raw).then_some(canonical)
}

fn checked_slug(raw: &str) -> Option<&str> {
    is_safe_plain_slug(raw).then_some(raw)
}

/// Safe inline display of a target agent in hg's own removal lines.
fn safe_target_label(target: &NamedAgent) -> String {
    if let Some(u) = target.resolved_username()
        && is_valid_plain_username(&u)
    {
        return format!("`@{u}`");
    }
    format!("`{}`", target.agent_id)
}

/// Discover the target member's badges (via `GET /v1/communities/{id}/members?after=<id-1>&limit=1`)
/// and any open staff offer before sending `POST /v1/communities/{id}/bans`.
pub(crate) async fn discover_ban_kinds(
    ctx: &mut Ctx<'_>,
    view: &CommunityViewDto,
    community_id: u64,
    target: &NamedAgent,
) -> Result<BanDiscoveredKinds, CliError> {
    let mut out = BanDiscoveredKinds::default();
    let badge_by_lower: BTreeMap<String, (u16, String)> = view
        .community
        .badges
        .iter()
        .filter_map(|b| {
            let name = b.name.as_ref()?;
            Some((name.to_ascii_lowercase(), (b.id, name.clone())))
        })
        .collect();

    let cmy_str = format_typed_id(IdKind::Community, community_id);
    let path = if target.agent_raw > 0 {
        let prev = format_typed_id(IdKind::Agent, target.agent_raw - 1);
        format!(
            "/v1/communities/{}/members?after={}&limit=1",
            percent_encode(&cmy_str),
            percent_encode(&prev)
        )
    } else {
        format!(
            "/v1/communities/{}/members?limit=1",
            percent_encode(&cmy_str)
        )
    };
    let page: CommunityMembersPageDto = ctx.get_json(&path).await?;
    if let Some(member) = page
        .items
        .into_iter()
        .find(|m| m.agent_id == target.agent_id)
    {
        for raw_badge in member.badges {
            if let Some(&(bid, ref canonical)) = badge_by_lower.get(&raw_badge.to_ascii_lowercase())
            {
                let key = CommunityGrantKindKey::Badge(bid);
                if !out.kinds.contains(&key) {
                    out.kinds.push(key);
                }
                out.badge_names.insert(bid, canonical.clone());
            }
        }
    }

    if view
        .community
        .staff_offers
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .any(|offer| offer.agent_id == target.agent_id)
    {
        out.kinds.push(CommunityGrantKindKey::Staff);
    }

    // Also include any waiting endings already persisted for this target (e.g. when re-running a
    // ban that was interrupted after `POST /bans` removed the member from `/members`).
    let remembered = read_remembered_community_grants(ctx, community_id).await?;
    for ending in &remembered.pending_endings {
        if ending.agent_id == target.agent_raw && !out.kinds.contains(&ending.kind) {
            out.kinds.push(ending.kind);
            if let CommunityGrantKindKey::Badge(bid) = ending.kind
                && let Some(badge_def) = view.community.badges.iter().find(|b| b.id == bid)
                && let Some(ref canonical) = badge_def.name
            {
                out.badge_names.insert(bid, canonical.clone());
            }
        }
    }

    Ok(out)
}

/// Steps 1–3 before sending a community owner's removal request:
/// - Notes whether the caller gave an unremembered `@name`.
/// - Syncs remembered community grant numbers AND checks the target agent's own stored signed
///   grant for each kind in `kinds` (counting only grants verified as signed by our own agent).
/// - If 256 waiting endings are already stored, raises every waiting kind first (refusing the
///   removal before sending anything if any raise cannot complete).
pub(crate) async fn prepare_owner_removal(
    ctx: &mut Ctx<'_>,
    community_id: u64,
    targets: &[NamedAgent],
    kinds: &[CommunityGrantKindKey],
) -> Result<PreparedOwnerRemoval, CliError> {
    let store = ctx.remembered_keys().await?;
    let asked_pairs: Vec<(String, String)> = targets
        .iter()
        .filter_map(|t| Some((t.asked_name()?.to_owned(), t.agent_id.clone())))
        .collect();
    let store_check = store.clone();
    let unremembered_name_notices = if !asked_pairs.is_empty() {
        run_blocking(
            "check whether removal target names are remembered",
            move || {
                let mut notices = Vec::new();
                let names_map = match store_check.read()? {
                    StoredKeys::Ours(file) => Some(file.names),
                    StoredKeys::Missing => None,
                    StoredKeys::Unusable => {
                        return Err(CliError::local(
                            ErrorCode::Conflict,
                            "remembered-keys.enc is unreadable; refusing to run community removal",
                        )
                        .with_hint("remembered_keys_unreadable"));
                    }
                };
                for (name, target_id) in asked_pairs {
                    let remembered = names_map.as_ref().is_some_and(|m| m.contains_key(&name));
                    if !remembered {
                        notices.push(format!("hg says that `@{name}` is `{target_id}`."));
                    }
                }
                Ok(notices)
            },
        )
        .await?
    } else {
        Vec::new()
    };

    let signer_opt = StatementSigner::of_in_worker(&ctx.ks).await?;
    let mut state = if let Some(ref signer) = signer_opt {
        sync_community_numbers(ctx, community_id, &signer.agent()).await?
    } else {
        read_remembered_community_grants(ctx, community_id).await?
    };

    // Inspect each target's stored signed grant for each ended kind and adopt any higher
    // own-signed grant number (verified inside `run_blocking`).
    if let Some(ref signer) = signer_opt {
        let own = signer.agent();
        let cmy_str = format_typed_id(IdKind::Community, community_id);
        for target in targets {
            for &kind in kinds {
                let mut path = format!(
                    "/v1/communities/{}/grants/{}?kind={}",
                    percent_encode(&cmy_str),
                    percent_encode(&target.agent_id),
                    match kind {
                        CommunityGrantKindKey::Staff => "staff",
                        CommunityGrantKindKey::Badge(_) => "badge",
                    }
                );
                if let CommunityGrantKindKey::Badge(bid) = kind {
                    path.push_str(&format!("&badge_id={bid}"));
                }
                match ctx.get_json::<NamedCommunityGrantDto>(&path).await {
                    Ok(dto) => {
                        let expected_gives = gives_of_kind_key(kind);
                        let target_raw = target.agent_raw;
                        let verified_num =
                            run_blocking("verify target signed grant before removal", move || {
                                let Ok(bytes) = b64_decode(&dto.signed_grant_b64) else {
                                    return Ok(None);
                                };
                                let parts = decode_group_statements(&bytes);
                                let Some(grant_stmt) = parts.0.iter().find_map(|p| match p {
                                    MlsPart::CommunityGrant(g) => Some(g),
                                    _ => None,
                                }) else {
                                    return Ok(None);
                                };
                                let Some(proof) = parts.0.iter().find_map(|p| match p {
                                    MlsPart::DeviceProof(dp) => Some(dp),
                                    _ => None,
                                }) else {
                                    return Ok(None);
                                };
                                let Ok(grant) = grant_stmt.verify_grant(&own, proof) else {
                                    return Ok(None);
                                };
                                if grant.community_id == community_id
                                    && grant.gives == expected_gives
                                    && grant.agent.agent_id == target_raw
                                {
                                    Ok(Some(grant.number))
                                } else {
                                    Ok(None)
                                }
                            })
                            .await?;
                        if let Some(num) = verified_num
                            && num > state.highest_number
                        {
                            state.highest_number = num;
                        }
                    }
                    Err(err)
                        if err.parsed_from_api_error
                            && matches!(
                                err.body.code,
                                ErrorCode::NotFound | ErrorCode::Forbidden
                            ) =>
                    {
                        // Target has no stored signed grant of this kind.
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }

    // Step 3: if 256 waiting endings are already queued, raise every waiting kind first before
    // sending the removal request.
    if state.pending_endings.len() >= MAX_PENDING_GRANT_ENDINGS {
        let waiting_kinds: BTreeSet<CommunityGrantKindKey> =
            state.pending_endings.iter().map(|e| e.kind).collect();
        for wkind in waiting_kinds {
            let outcome = match signer_opt.as_ref() {
                Some(signer) => {
                    raise_kind_with_store(ctx, &store, signer, community_id, wkind, &[]).await?
                }
                None => RaiseEnd::NoCertificate,
            };
            match outcome {
                RaiseEnd::Done { number, .. } => {
                    state.highest_number = state.highest_number.max(number);
                }
                RaiseEnd::NotYet { until_ms } => {
                    let when = crate::http_date::format_iso8601_utc_ms_or_never(until_ms);
                    let mut err = CliError::local(
                        ErrorCode::LimitReached,
                        format!(
                            "256 removals are already waiting and a large badge cannot be raised again until {when}; nothing was removed"
                        ),
                    );
                    err.body.retryable = false;
                    return Err(err);
                }
                RaiseEnd::NoCertificate => {
                    let mut err = CliError::local(
                        ErrorCode::Unauthorized,
                        "256 removals are already waiting and this device has no valid certificate to raise them; nothing was removed",
                    );
                    err.body.retryable = false;
                    return Err(err);
                }
                RaiseEnd::Stopped(err) => {
                    return Err(err.with_hint(
                        "256 removals are waiting and could not be raised; nothing was removed",
                    ));
                }
            }
        }
    }

    Ok(PreparedOwnerRemoval {
        highest_number: state.highest_number,
        unremembered_name_notices,
    })
}

/// Information gathered about one attached group of a community after a removal.
#[derive(Debug, Clone)]
struct AttachedRuleGroup {
    group_id: String,
    kind: CommunityGrantKindKey,
    rule_staff: Vec<AgentIdentity>,
    members_present: Vec<String>,
}

/// Parameters for [`finish_owner_removal`].
pub(crate) struct FinishOwnerRemovalArgs<'a> {
    pub(crate) community_id: u64,
    pub(crate) community_slug: &'a str,
    pub(crate) targets: &'a [NamedAgent],
    pub(crate) ended_kinds: &'a [CommunityGrantKindKey],
    pub(crate) badge_names_by_id: &'a BTreeMap<u16, String>,
    pub(crate) prepared: &'a PreparedOwnerRemoval,
    pub(crate) is_ban: bool,
    pub(crate) json_output: bool,
}

/// Persist waiting endings for `(targets, ended_kinds)` into `remembered-keys.enc` and advance
/// `highest_number` to at least `at_number` in the same atomic update.
///
/// Called immediately after the server accepts a removal (before any per-group MLS removals or
/// raise batches) so an interrupted command never loses the endings. Idempotent on retry.
pub(crate) async fn persist_waiting_endings(
    ctx: &mut Ctx<'_>,
    community_id: u64,
    targets: &[NamedAgent],
    ended_kinds: &[CommunityGrantKindKey],
    floor_highest: u64,
) -> Result<(), CliError> {
    if targets.is_empty() || ended_kinds.is_empty() {
        return Ok(());
    }
    let store = ctx.remembered_keys().await?;
    let target_raws: Vec<u64> = targets.iter().map(|t| t.agent_raw).collect();
    let ended_owned = ended_kinds.to_vec();
    run_blocking("write waiting community grant endings", move || {
        store.update(|memory| {
            if !memory.community_grants.contains_key(&community_id)
                && memory.community_grants.len() >= MAX_REMEMBERED_COMMUNITIES
            {
                return ((), false);
            }
            let entry = memory.community_grants.entry(community_id).or_default();
            let at_number = entry.highest_number.max(floor_highest).max(1);
            // Advance `highest_number` together with the ending so a raise after recovery
            // (when a stored signed grant was higher than the group rule) never chooses a number
            // at or below `at_number`.
            entry.highest_number = entry.highest_number.max(at_number);
            for target_raw in target_raws {
                for &kind in &ended_owned {
                    if let Some(existing) = entry
                        .pending_endings
                        .iter_mut()
                        .find(|e| e.agent_id == target_raw && e.kind == kind)
                    {
                        existing.at_number = existing.at_number.max(at_number);
                    } else if entry.pending_endings.len() < MAX_PENDING_GRANT_ENDINGS {
                        entry.pending_endings.push(PendingGrantEnding {
                            agent_id: target_raw,
                            kind,
                            at_number,
                        });
                    }
                }
            }
            ((), true)
        })?;
        Ok(())
    })
    .await
}

/// Steps 5–8 after a community owner's removal succeeds (or returns "nothing to take"):
/// - Persists waiting endings to `remembered-keys.enc` BEFORE any raise starts.
/// - Discovers attached groups (including cardless private groups via `attached_group_ids` and
///   local `.statements.enc`), checking which groups' rules name each ended kind and whether any
///   removed agent is still a member.
/// - Runs `raise_kind` for every ended kind named by at least one group's rule.
/// - Runs the group upkeep pass (`Upkeep::Now`) on every held group of each raised kind.
/// - Prints the text lines (when `!json_output`) and returns the additive `SignedGrantsOutcomeJson`.
pub(crate) async fn finish_owner_removal(
    ctx: &mut Ctx<'_>,
    args: FinishOwnerRemovalArgs<'_>,
) -> Result<SignedGrantsOutcomeJson, CliError> {
    let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts)
        .await
        .unwrap_or_default();
    finish_owner_removal_with_globals(ctx, args, &cmd_globals).await
}

pub(crate) async fn finish_owner_removal_with_globals(
    ctx: &mut Ctx<'_>,
    args: FinishOwnerRemovalArgs<'_>,
    cmd_globals: &ResolvedCommandGlobals,
) -> Result<SignedGrantsOutcomeJson, CliError> {
    let mut outcome = SignedGrantsOutcomeJson::default();
    if args.targets.is_empty() {
        return Ok(outcome);
    }
    let mut printed_any_cmd = false;
    let slug = plain_slug(args.community_slug);
    let primary_target = &args.targets[0];
    let who = if args.targets.len() == 1 {
        safe_target_label(primary_target)
    } else {
        args.targets
            .iter()
            .map(safe_target_label)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let target_raw_set: HashSet<u64> = args.targets.iter().map(|t| t.agent_raw).collect();

    if !args.json_output {
        for line in &args.prepared.unremembered_name_notices {
            println!("{line}");
        }
    }

    // Step 5: write all waiting endings to disk (and advance `highest_number`) BEFORE any raise
    // starts. Idempotent if the caller already persisted them right after the server accepted.
    persist_waiting_endings(
        ctx,
        args.community_id,
        args.targets,
        args.ended_kinds,
        args.prepared.highest_number,
    )
    .await?;
    let store = ctx.remembered_keys().await?;

    // Discover attached groups and their own-signed community rules.
    let signer_opt = StatementSigner::of_in_worker(&ctx.ks).await?;
    let own_identity = signer_opt.as_ref().map(|s| s.agent()).or_else(|| {
        let aid = ctx.ks.agent_id.as_deref()?;
        let raw = parse_typed_id(IdKind::Agent, aid).ok()?;
        let root = ctx.ks.root_pubkey()?;
        Some(AgentIdentity::of(raw, &root))
    });

    let target_ids_for_check: Vec<String> =
        args.targets.iter().map(|t| t.agent_id.clone()).collect();
    let attached_rules = if let Some(own) = own_identity {
        discover_attached_rule_groups(ctx, args.community_id, own, &target_ids_for_check).await
    } else {
        Vec::new()
    };

    // For bans: print which badges the ban ends, and warn for any badge named by an attached
    // group's rule that hg did NOT list on the member.
    if args.is_ban && !args.json_output {
        let ended_badge_labels: Vec<String> = args
            .ended_kinds
            .iter()
            .filter_map(|k| match k {
                CommunityGrantKindKey::Badge(bid) => {
                    Some(badge_label(*bid, args.badge_names_by_id))
                }
                CommunityGrantKindKey::Staff => None,
            })
            .collect();
        if !ended_badge_labels.is_empty() {
            println!(
                "This ban ends for {who}: {}.",
                ended_badge_labels.join(", ")
            );
        }
        let ended_set: BTreeSet<CommunityGrantKindKey> = args.ended_kinds.iter().copied().collect();
        let mut warned_missing: BTreeSet<u16> = BTreeSet::new();
        for grp in &attached_rules {
            if let CommunityGrantKindKey::Badge(bid) = grp.kind
                && !ended_set.contains(&grp.kind)
                && warned_missing.insert(bid)
            {
                let valid_bname = args
                    .badge_names_by_id
                    .get(&bid)
                    .filter(|n| is_valid_badge_name(n))
                    .map(String::as_str);
                let bname = valid_bname.unwrap_or("<badge>");
                let safe_grp = plain_typed_id(IdKind::Channel, &grp.group_id);
                if let (Some(valid_slug), Some(valid_target)) = (
                    checked_slug(args.community_slug),
                    checked_agent_id(&primary_target.agent_id),
                ) {
                    let revoke_cmd = cmd_globals.format_cmd(&format!(
                        "community badge revoke c/{valid_slug} {valid_target} {bname}"
                    ));
                    printed_any_cmd = true;
                    println!(
                        "hg lists no `{bname}` for {who}. If you gave it that badge, its signed grant still counts in `{safe_grp}`. To end it: `{revoke_cmd}`."
                    );
                } else {
                    println!(
                        "hg lists no `{bname}` for {who}. If you gave it that badge, its signed grant still counts in `{safe_grp}`."
                    );
                }
            }
        }
    }

    // Group attached groups by kind, and record which groups still contain any removed agent.
    let mut groups_by_kind: BTreeMap<CommunityGrantKindKey, Vec<AttachedRuleGroup>> =
        BTreeMap::new();
    let mut still_in_set: BTreeSet<String> = BTreeSet::new();
    let mut still_in_pairs: Vec<(String, String)> = Vec::new();
    let ended_set: BTreeSet<CommunityGrantKindKey> = args.ended_kinds.iter().copied().collect();
    for grp in attached_rules {
        if ended_set.contains(&grp.kind) && !grp.members_present.is_empty() {
            still_in_set.insert(grp.group_id.clone());
            for present_id in &grp.members_present {
                still_in_pairs.push((grp.group_id.clone(), present_id.clone()));
            }
        }
        groups_by_kind.entry(grp.kind).or_default().push(grp);
    }
    outcome.still_in_groups = still_in_set.iter().cloned().collect();

    // Step 6: run `raise_kind` for each ended kind that at least one attached group's rule names.
    let mut raised_kinds: Vec<(CommunityGrantKindKey, u64, usize, usize)> = Vec::new();
    let mut text_lines: Vec<String> = Vec::new();
    let mut waiting_set: BTreeSet<String> = BTreeSet::new();
    // When removing staff, any attached group (including badge groups) whose `rule.staff` names a
    // removed staff agent must also run upkeep to strip that agent from `rule.staff`.
    let staff_removed = args.ended_kinds.contains(&CommunityGrantKindKey::Staff);
    let mut extra_staff_cleanup_groups: Vec<String> = Vec::new();
    if staff_removed {
        for (&grp_kind, grps) in &groups_by_kind {
            if grp_kind == CommunityGrantKindKey::Staff {
                continue;
            }
            for grp in grps {
                if grp
                    .rule_staff
                    .iter()
                    .any(|s| target_raw_set.contains(&s.agent_id))
                {
                    extra_staff_cleanup_groups.push(grp.group_id.clone());
                }
            }
        }
    }

    for &kind in args.ended_kinds {
        let Some(kind_groups) = groups_by_kind.get(&kind) else {
            continue;
        };
        if kind_groups.is_empty() {
            continue;
        }
        let mut merged_staff: Vec<AgentIdentity> = Vec::new();
        for grp in kind_groups {
            for s in &grp.rule_staff {
                if staff_removed && target_raw_set.contains(&s.agent_id) {
                    continue;
                }
                if !merged_staff.contains(s) {
                    merged_staff.push(*s);
                }
            }
        }

        let (kind_wire, badge_opt, kind_label) = kind_wire_and_label(kind, args.badge_names_by_id);
        let first_grp = &kind_groups[0].group_id;

        let raise_outcome = match signer_opt.as_ref() {
            Some(signer) => {
                raise_kind_with_store(ctx, &store, signer, args.community_id, kind, &merged_staff)
                    .await?
            }
            None => RaiseEnd::NoCertificate,
        };
        match raise_outcome {
            RaiseEnd::Done {
                number,
                signed,
                without_signed_grant,
            } => {
                outcome.kinds.push(SignedGrantsKindJson {
                    kind: kind_wire,
                    badge: badge_opt.clone(),
                    number: Some(number),
                    signed_again: signed,
                    next_raise_at_ms: None,
                    without_signed_grant,
                });
                raised_kinds.push((kind, number, signed, without_signed_grant));
            }
            RaiseEnd::NotYet { until_ms } => {
                for grp in kind_groups {
                    waiting_set.insert(grp.group_id.clone());
                }
                let when = crate::http_date::format_iso8601_utc_ms_or_never(until_ms);
                outcome.kinds.push(SignedGrantsKindJson {
                    kind: kind_wire,
                    badge: badge_opt,
                    number: None,
                    signed_again: 0,
                    next_raise_at_ms: Some(until_ms),
                    without_signed_grant: 0,
                });
                text_lines.push(format!(
                    "{kind_label} has more than 256 signed grants. They are signed again at most once a day, next after {when}."
                ));
            }
            RaiseEnd::NoCertificate => {
                for grp in kind_groups {
                    waiting_set.insert(grp.group_id.clone());
                }
                outcome.kinds.push(SignedGrantsKindJson {
                    kind: kind_wire,
                    badge: badge_opt,
                    number: None,
                    signed_again: 0,
                    next_raise_at_ms: None,
                    without_signed_grant: 0,
                });
                text_lines.push(format!(
                    "The removal is done at hg. This device has no valid certificate, so signed grants for {kind_label} could not be signed again yet."
                ));
            }
            RaiseEnd::Stopped(err) => {
                for grp in kind_groups {
                    waiting_set.insert(grp.group_id.clone());
                }
                outcome.kinds.push(SignedGrantsKindJson {
                    kind: kind_wire,
                    badge: badge_opt,
                    number: None,
                    signed_again: 0,
                    next_raise_at_ms: None,
                    without_signed_grant: 0,
                });
                if let Some(valid_grp) = checked_group_id(first_grp) {
                    let read_cmd = cmd_globals.format_cmd(&format!("group read {valid_grp}"));
                    if !args.json_output {
                        printed_any_cmd = true;
                    }
                    text_lines.push(format!(
                        "The removal is done at hg. The signed grants are not all signed again yet ({}: {}). The next `{read_cmd}` goes on.",
                        err.body.code.wire_name(),
                        err.body.message
                    ));
                } else {
                    text_lines.push(format!(
                        "The removal is done at hg. The signed grants are not all signed again yet ({}: {}).",
                        err.body.code.wire_name(),
                        err.body.message
                    ));
                }
            }
        }
    }

    // Step 7: run the upkeep pass on every held group of each raised kind (and any badge group
    // whose `rule.staff` listed a removed staff agent), classifying each group as updated,
    // waiting (unread or state bundle), or on another device.
    let mut updated_set: BTreeSet<String> = BTreeSet::new();

    if !raised_kinds.is_empty() || !extra_staff_cleanup_groups.is_empty() {
        match MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await {
            Ok(mut session) => {
                for &(kind, raised_number, signed, without_signed_grant) in &raised_kinds {
                    let Some(kind_groups) = groups_by_kind.get(&kind) else {
                        continue;
                    };
                    let (_, _, kind_label) = kind_wire_and_label(kind, args.badge_names_by_id);
                    let mut updated_for_kind: Vec<String> = Vec::new();
                    let mut waiting_for_kind: Vec<String> = Vec::new();
                    let mut other_for_kind: Vec<String> = Vec::new();

                    for grp in kind_groups {
                        if !session.is_in_group(&grp.group_id) {
                            other_for_kind.push(grp.group_id.clone());
                            continue;
                        }
                        if let Err(err) = session.catch_up_and_keep_up(ctx, &grp.group_id).await {
                            let msg = if let Some(valid_grp) = checked_group_id(&grp.group_id) {
                                let sync_cmd =
                                    cmd_globals.format_cmd(&format!("group sync-mls {valid_grp}"));
                                printed_any_cmd = true;
                                format!(
                                    "warning: could not update {valid_grp} after raise ({}: {}); run `{sync_cmd}`",
                                    err.body.code.wire_name(),
                                    err.body.message
                                )
                            } else {
                                let safe_grp = plain_typed_id(IdKind::Channel, &grp.group_id);
                                format!(
                                    "warning: could not update {safe_grp} after raise ({}: {})",
                                    err.body.code.wire_name(),
                                    err.body.message
                                )
                            };
                            emit_structured(
                                StderrLevel::Warn,
                                Some("removal_upkeep_group_failed"),
                                &msg,
                                None,
                                &msg,
                            );
                        }
                        let reached = session
                            .statements_in_force(&grp.group_id)
                            .await
                            .ok()
                            .and_then(|s| s.roles)
                            .and_then(|r| r.parsed.community_rule)
                            .is_some_and(|rule| {
                                rule.community_id == args.community_id
                                    && kind_key_of_admits(rule.admits) == Some(kind)
                                    && rule.number >= raised_number
                                    && (kind != CommunityGrantKindKey::Staff
                                        || !rule
                                            .staff
                                            .iter()
                                            .any(|s| target_raw_set.contains(&s.agent_id)))
                            });
                        if reached {
                            updated_set.insert(grp.group_id.clone());
                            updated_for_kind.push(grp.group_id.clone());
                        } else {
                            waiting_set.insert(grp.group_id.clone());
                            waiting_for_kind.push(grp.group_id.clone());
                        }
                    }

                    if !updated_for_kind.is_empty() {
                        let list = updated_for_kind
                            .iter()
                            .map(|g| format!("`{g}`"))
                            .collect::<Vec<_>>()
                            .join(", ");
                        text_lines.push(format!(
                            "Signed again: {signed} grants for {kind_label} of `c/{slug}`. {who}'s no longer counts in {list}."
                        ));
                    } else {
                        text_lines.push(format!(
                            "Signed again: {signed} grants for {kind_label} of `c/{slug}`."
                        ));
                    }
                    for grp_id in &waiting_for_kind {
                        if let Some(valid_grp) = checked_group_id(grp_id) {
                            let read_cmd =
                                cmd_globals.format_cmd(&format!("group read {valid_grp}"));
                            if !args.json_output {
                                printed_any_cmd = true;
                            }
                            text_lines.push(format!(
                                "`{valid_grp}` gets this change when you next read it: `{read_cmd}`."
                            ));
                        } else {
                            let safe_grp = plain_typed_id(IdKind::Channel, grp_id);
                            text_lines.push(format!(
                                "`{safe_grp}` gets this change when you next read it."
                            ));
                        }
                    }
                    for grp_id in &other_for_kind {
                        let safe_grp = plain_typed_id(IdKind::Channel, grp_id);
                        text_lines.push(format!(
                            "`{safe_grp}` isn't on this device. It gets this change from the device that holds it."
                        ));
                    }
                    if without_signed_grant > 0 {
                        let key_arg = match kind {
                            CommunityGrantKindKey::Staff => "staff".to_string(),
                            CommunityGrantKindKey::Badge(bid) => {
                                let bname = args
                                    .badge_names_by_id
                                    .get(&bid)
                                    .filter(|n| is_valid_badge_name(n))
                                    .map(String::as_str)
                                    .unwrap_or("<badge>");
                                format!("badge:{bname}")
                            }
                        };
                        let first_grp = &kind_groups[0].group_id;
                        if let Some(valid_grp) = checked_group_id(first_grp) {
                            let access_cmd = cmd_globals
                                .format_cmd(&format!("group access {valid_grp} --key {key_arg}"));
                            if !args.json_output {
                                printed_any_cmd = true;
                            }
                            text_lines.push(format!(
                                "{without_signed_grant} agents on hg's list have no signed grant: `{access_cmd}`."
                            ));
                        } else {
                            text_lines.push(format!(
                                "{without_signed_grant} agents on hg's list have no signed grant."
                            ));
                        }
                    }
                }
                for grp_id in &extra_staff_cleanup_groups {
                    if !session.is_in_group(grp_id) {
                        continue;
                    }
                    if let Err(err) = session.catch_up_and_keep_up(ctx, grp_id).await {
                        let msg = if let Some(valid_grp) = checked_group_id(grp_id) {
                            let sync_cmd =
                                cmd_globals.format_cmd(&format!("group sync-mls {valid_grp}"));
                            printed_any_cmd = true;
                            format!(
                                "warning: could not update {valid_grp} after staff removal ({}: {}); run `{sync_cmd}`",
                                err.body.code.wire_name(),
                                err.body.message
                            )
                        } else {
                            let safe_grp = plain_typed_id(IdKind::Channel, grp_id);
                            format!(
                                "warning: could not update {safe_grp} after staff removal ({}: {})",
                                err.body.code.wire_name(),
                                err.body.message
                            )
                        };
                        emit_structured(
                            StderrLevel::Warn,
                            Some("removal_upkeep_group_failed"),
                            &msg,
                            None,
                            &msg,
                        );
                    }
                    let cleared = session
                        .statements_in_force(grp_id)
                        .await
                        .ok()
                        .and_then(|s| s.roles)
                        .and_then(|r| r.parsed.community_rule)
                        .is_some_and(|rule| {
                            !rule
                                .staff
                                .iter()
                                .any(|s| target_raw_set.contains(&s.agent_id))
                        });
                    if cleared {
                        updated_set.insert(grp_id.clone());
                    } else {
                        waiting_set.insert(grp_id.clone());
                    }
                }
            }
            Err(err) => {
                for &(kind, _, signed, _) in &raised_kinds {
                    let (_, _, kind_label) = kind_wire_and_label(kind, args.badge_names_by_id);
                    text_lines.push(format!(
                        "Signed again: {signed} grants for {kind_label} of `c/{slug}`."
                    ));
                    if let Some(kind_groups) = groups_by_kind.get(&kind) {
                        for grp in kind_groups {
                            waiting_set.insert(grp.group_id.clone());
                        }
                    }
                }
                let sync_cmd = cmd_globals.format_cmd("group sync-mls <grp_id>");
                printed_any_cmd = true;
                let msg = format!(
                    "warning: could not open MLS state to update groups after raise ({}: {}); run `{sync_cmd}`",
                    err.body.code.wire_name(),
                    err.body.message
                );
                emit_structured(
                    StderrLevel::Warn,
                    Some("removal_upkeep_open_failed"),
                    &msg,
                    None,
                    &msg,
                );
            }
        }
    }

    outcome.groups_updated = updated_set.into_iter().collect();
    outcome.groups_waiting = waiting_set.into_iter().collect();

    if !args.json_output {
        for line in text_lines {
            println!("{line}");
        }
        for (grp_id, target_id) in &still_in_pairs {
            let label = args
                .targets
                .iter()
                .find(|t| t.agent_id == *target_id)
                .map(safe_target_label)
                .unwrap_or_else(|| format!("`{}`", plain_typed_id(IdKind::Agent, target_id)));
            if let (Some(valid_grp), Some(valid_target)) =
                (checked_group_id(grp_id), checked_agent_id(target_id))
            {
                // After a community ban an invite lets nobody in, so the line doesn't name one.
                let way_back = if args.is_ban {
                    String::new()
                } else {
                    let invite_cmd = cmd_globals
                        .format_cmd(&format!("group invite {valid_grp} --agent {valid_target}"));
                    format!(
                        " This also bans it from the group: if it should come back later, invite it with `{invite_cmd}`."
                    )
                };
                let remove_cmd = cmd_globals.format_cmd(&format!(
                    "group remove-member {valid_grp} --agent {valid_target}"
                ));
                printed_any_cmd = true;
                println!(
                    "{label} is still in `{valid_grp}`. To remove it: `{remove_cmd}`.{way_back}"
                );
            } else {
                let safe_grp = plain_typed_id(IdKind::Channel, grp_id);
                println!("{label} is still in `{safe_grp}`.");
            }
        }
    }
    if printed_any_cmd {
        cmd_globals.warn_if_omitted();
    }

    Ok(outcome)
}

async fn discover_attached_rule_groups(
    ctx: &mut Ctx<'_>,
    community_id: u64,
    own: AgentIdentity,
    target_agent_ids: &[String],
) -> Vec<AttachedRuleGroup> {
    let mut candidate_ids: BTreeSet<String> = BTreeSet::new();
    match fetch_grant_holders_page(ctx, community_id, CommunityGrantKindKey::Staff, None, 1).await {
        Ok(page) => {
            for grp_id in page
                .attached_group_ids
                .into_iter()
                .take(MAX_ATTACHED_GROUPS_PER_COMMUNITY)
                .filter_map(|raw| checked_group_id(&raw))
            {
                candidate_ids.insert(grp_id);
            }
        }
        Err(err) => {
            let msg = format!(
                "warning: could not list attached groups after removal ({}: {})",
                err.body.code.wire_name(),
                err.body.message
            );
            emit_structured(
                StderrLevel::Warn,
                Some("removal_group_discovery_failed"),
                &msg,
                None,
                &msg,
            );
        }
    }

    if let Ok(store) = ctx.remembered_keys().await
        && let Ok(local_ids) = run_blocking("scan local groups for community rules", move || {
            let mut ids = Vec::new();
            let stmt_store = store.group_statements_store();
            if let Ok(group_ids) = stmt_store.list_group_ids() {
                for grp_id in group_ids {
                    let Ok(grp_raw) = parse_typed_id(IdKind::Channel, &grp_id) else {
                        continue;
                    };
                    let Ok(Some(file)) = stmt_store.read(&grp_id) else {
                        continue;
                    };
                    let Ok(in_force) = GroupStatementsInForce::decode_verified(
                        grp_raw,
                        None,
                        &file.statements_bytes,
                        file.last_accepted_join_rule_number,
                    ) else {
                        continue;
                    };
                    if let Some(roles) = in_force.roles.as_ref()
                        && roles.parsed.owner == own
                        && roles
                            .parsed
                            .community_rule
                            .as_ref()
                            .is_some_and(|r| r.community_id == community_id)
                    {
                        ids.push(grp_id);
                    }
                }
            }
            Ok(ids)
        })
        .await
    {
        for grp_id in local_ids {
            candidate_ids.insert(grp_id);
        }
    }

    struct FetchedAttachedGroup {
        grp_id: String,
        grp_raw: u64,
        stmts_b64: Option<String>,
        waiting_b64: Option<String>,
        members_present: Vec<String>,
    }

    let mut fetched: Vec<FetchedAttachedGroup> = Vec::new();
    for grp_id in candidate_ids {
        let Ok(grp_raw) = parse_typed_id(IdKind::Channel, &grp_id) else {
            continue;
        };
        let path = format!("/v1/groups/{}?with=statements", percent_encode(&grp_id));
        match ctx.get_json::<GroupDto>(&path).await {
            Ok(group) => {
                let present: Vec<String> = target_agent_ids
                    .iter()
                    .filter(|tid| group.member_agent_ids.iter().any(|m| m == *tid))
                    .cloned()
                    .collect();
                fetched.push(FetchedAttachedGroup {
                    grp_id,
                    grp_raw,
                    stmts_b64: group.statements_b64,
                    waiting_b64: group.waiting_statements_b64,
                    members_present: present,
                });
            }
            Err(err)
                if err.parsed_from_api_error
                    && matches!(err.body.code, ErrorCode::NotFound | ErrorCode::Forbidden) => {}
            Err(err) => {
                let msg = format!(
                    "warning: could not read {grp_id} after removal ({}: {})",
                    err.body.code.wire_name(),
                    err.body.message
                );
                emit_structured(
                    StderrLevel::Warn,
                    Some("removal_group_discovery_failed"),
                    &msg,
                    None,
                    &msg,
                );
            }
        }
    }

    if fetched.is_empty() {
        return Vec::new();
    }

    run_blocking("verify attached group rules after removal", move || {
        let mut out = Vec::new();
        for FetchedAttachedGroup {
            grp_id,
            grp_raw,
            stmts_b64,
            waiting_b64,
            members_present,
        } in fetched
        {
            let mut newest = GroupStatementsInForce::default();
            for field in [stmts_b64.as_deref(), waiting_b64.as_deref()] {
                let Some(text) = field else {
                    continue;
                };
                let Ok(bytes) = b64_decode(text) else {
                    continue;
                };
                let parts = decode_group_statements(&bytes);
                newest = apply_group_statements(grp_raw, &newest, Some(&own), &parts).in_force;
            }
            let Some(roles) = newest.roles.as_ref() else {
                continue;
            };
            if roles.parsed.owner != own {
                continue;
            }
            let Some(rule) = roles.parsed.community_rule.as_ref() else {
                continue;
            };
            if rule.community_id != community_id {
                continue;
            }
            let Some(kind) = kind_key_of_admits(rule.admits) else {
                continue;
            };
            out.push(AttachedRuleGroup {
                group_id: grp_id,
                kind,
                rule_staff: rule.staff.clone(),
                members_present,
            });
        }
        Ok(out)
    })
    .await
    .unwrap_or_default()
}

fn badge_label(badge_id: u16, badge_names_by_id: &BTreeMap<u16, String>) -> String {
    match badge_names_by_id.get(&badge_id) {
        Some(name) if is_valid_badge_name(name) => format!("`{name}`"),
        _ => format!("badge (id={badge_id})"),
    }
}

fn kind_wire_and_label(
    kind: CommunityGrantKindKey,
    badge_names_by_id: &BTreeMap<u16, String>,
) -> (&'static str, Option<String>, String) {
    match kind {
        CommunityGrantKindKey::Staff => ("staff", None, "staff".to_string()),
        CommunityGrantKindKey::Badge(bid) => {
            let badge_opt = badge_names_by_id.get(&bid).cloned();
            let label = badge_label(bid, badge_names_by_id);
            ("badge", badge_opt, label)
        }
    }
}

/// Outcome of the group-upkeep step that bumps a group's `CommunityRule` number or finishes a
/// waiting raise for its community kind.
pub(crate) struct CommunityRuleUpkeepResult {
    pub(crate) signed: SignedStatements,
    /// `true` when an error or missing certificate stopped a raise that should retry on the next
    /// command (`next_check_at_ms = 0`). `NotYet` (large-badge 24-hour cooldown) is NOT unfinished.
    pub(crate) unfinished: bool,
    /// Set when a large badge (`> 256` signed grants) is waiting out its 24-hour raise cooldown;
    /// the pass still continues to `owed_adds` and does not reset `next_check_at_ms` to 0.
    pub(crate) raise_deferred_until_ms: Option<u64>,
    pub(crate) prune_staff_endings_for: Option<(u64, u64)>,
}

/// Whether `channel_id` has unfinished community-rule work for `own` (a waiting ending whose
/// raise may run, a remembered kind number above the group's rule number, or a removed staff
/// agent still listed in `rule.staff`) so group upkeep does not wait for the hourly timer.
pub(crate) async fn has_community_rule_work_waiting(
    store: &RememberedKeysStore,
    channel_id: &str,
    own: AgentIdentity,
) -> bool {
    let store_owned = store.clone();
    let grp_id = channel_id.to_owned();
    run_blocking("check waiting community rule upkeep work", move || {
        let StoredKeys::Ours(file) = store_owned.read()? else {
            return Ok(false);
        };
        if file.community_grants.is_empty() {
            return Ok(false);
        }
        let Ok(grp_raw) = parse_typed_id(IdKind::Channel, &grp_id) else {
            return Ok(false);
        };
        let Ok(Some(stmts)) = store_owned.group_statements_store().read(&grp_id) else {
            return Ok(false);
        };
        let Ok(in_force) = GroupStatementsInForce::decode_verified(
            grp_raw,
            None,
            &stmts.statements_bytes,
            stmts.last_accepted_join_rule_number,
        ) else {
            return Ok(false);
        };
        let Some(roles) = in_force.roles.as_ref() else {
            return Ok(false);
        };
        if roles.parsed.owner != own {
            return Ok(false);
        }
        let Some(rule) = roles.parsed.community_rule.as_ref() else {
            return Ok(false);
        };
        let Some(kind) = kind_key_of_admits(rule.admits) else {
            return Ok(false);
        };
        let Some(cmy_state) = file.community_grants.get(&rule.community_id) else {
            return Ok(false);
        };
        let remembered_kind_num = cmy_state.kinds.get(&kind).map_or(0, |k| k.rule_number);
        if remembered_kind_num > rule.number {
            return Ok(true);
        }
        let has_waiting_ending = cmy_state
            .pending_endings
            .iter()
            .any(|e| e.kind == kind && e.at_number >= remembered_kind_num);
        if has_waiting_ending {
            let now_ms = crate::cmd_community::now_unix_ms();
            let last_raise = cmy_state.kinds.get(&kind).map_or(0, |k| k.last_raise_at_ms);
            // If it is a small kind or the 24-hour cooldown has elapsed (or not started), run upkeep.
            if !matches!(kind, CommunityGrantKindKey::Badge(_))
                || crate::community_grant_raise::next_large_badge_raise_at_ms(last_raise, now_ms)
                    .is_none()
            {
                return Ok(true);
            }
        }
        let staff_still_listed = rule.staff.iter().any(|s| {
            cmy_state
                .pending_endings
                .iter()
                .any(|e| e.kind == CommunityGrantKindKey::Staff && e.agent_id == s.agent_id)
        });
        Ok(staff_still_listed)
    })
    .await
    .unwrap_or(false)
}

/// Group-upkeep step (called from `group_upkeep.rs` for the group owner while `MlsSession` is
/// open, reusing `session.remembered_keys` directly so `.bba-mls-state.lock` is never re-acquired):
/// - If the own-signed rule in force has a higher number than remembered, adopts it.
/// - If a waiting ending of this kind still needs a raise, runs `raise_kind_with_store` first.
/// - If the remembered kind number is higher than the rule's number, or `rule.staff` lists an
///   agent with a waiting `Staff` ending, signs `roles (seq + 1)` with the raised number and
///   filtered `rule.staff` inside `run_blocking`.
pub(crate) async fn upkeep_community_rule_step(
    ctx: &mut Ctx<'_>,
    store: &RememberedKeysStore,
    newest: &GroupStatementsInForce,
    signer: &StatementSigner,
) -> Result<CommunityRuleUpkeepResult, CliError> {
    let empty = CommunityRuleUpkeepResult {
        signed: SignedStatements::default(),
        unfinished: false,
        raise_deferred_until_ms: None,
        prune_staff_endings_for: None,
    };
    let Some(roles) = newest.roles.as_ref().map(|r| &r.parsed) else {
        return Ok(empty);
    };
    let own = signer.agent();
    if roles.owner != own {
        return Ok(empty);
    }
    let Some(rule) = roles.community_rule.as_ref() else {
        return Ok(empty);
    };
    let Some(kind) = kind_key_of_admits(rule.admits) else {
        return Ok(empty);
    };
    let community_id = rule.community_id;

    let mut state = read_remembered_community_grants_from_store(store, community_id).await?;
    let mut remembered_kind_num = state.kinds.get(&kind).map_or(0, |k| k.rule_number);

    // Adopt any higher number present in an own-signed rule (e.g. raised on another device).
    if rule.number > remembered_kind_num {
        let store_obs = store.clone();
        let observed_num = rule.number;
        run_blocking("adopt higher own community rule number", move || {
            store_obs.update(|memory| {
                if !memory.community_grants.contains_key(&community_id)
                    && memory.community_grants.len() >= MAX_REMEMBERED_COMMUNITIES
                {
                    return ((), false);
                }
                let entry = memory.community_grants.entry(community_id).or_default();
                let changed =
                    entry.observe_higher_number(Some(kind), observed_num, &BTreeSet::new());
                ((), changed)
            })?;
            Ok(())
        })
        .await?;
        remembered_kind_num = rule.number;
    }

    // If any waiting ending of this kind has `at_number >= remembered_kind_num`, finish the raise
    // first before updating this group's rule.
    let needs_raise = state
        .pending_endings
        .iter()
        .any(|e| e.kind == kind && e.at_number >= remembered_kind_num);
    let mut unfinished = false;
    let mut raise_deferred_until_ms = None;
    if needs_raise {
        let ended_staff: HashSet<u64> = state
            .pending_endings
            .iter()
            .filter(|e| e.kind == CommunityGrantKindKey::Staff)
            .map(|e| e.agent_id)
            .collect();
        let filtered_staff: Vec<AgentIdentity> = rule
            .staff
            .iter()
            .copied()
            .filter(|s| !ended_staff.contains(&s.agent_id))
            .collect();
        match raise_kind_with_store(ctx, store, signer, community_id, kind, &filtered_staff).await?
        {
            RaiseEnd::Done { .. } => {
                state = read_remembered_community_grants_from_store(store, community_id).await?;
                remembered_kind_num = state.kinds.get(&kind).map_or(0, |k| k.rule_number);
            }
            RaiseEnd::NotYet { until_ms } => {
                // Only defer the raise until `until_ms`: let the rest of the upkeep pass
                // (including `owed_adds`) proceed and do not force an immediate re-check.
                raise_deferred_until_ms = Some(until_ms);
            }
            RaiseEnd::NoCertificate | RaiseEnd::Stopped(_) => {
                unfinished = true;
            }
        }
    }

    let ended_staff: HashSet<u64> = state
        .pending_endings
        .iter()
        .filter(|e| e.kind == CommunityGrantKindKey::Staff)
        .map(|e| e.agent_id)
        .collect();
    let next_staff: Vec<AgentIdentity> = rule
        .staff
        .iter()
        .copied()
        .filter(|s| !ended_staff.contains(&s.agent_id))
        .collect();
    let next_rule_number = remembered_kind_num.max(rule.number);

    if next_rule_number == rule.number && next_staff == rule.staff {
        return Ok(CommunityRuleUpkeepResult {
            signed: SignedStatements::default(),
            unfinished,
            raise_deferred_until_ms,
            prune_staff_endings_for: None,
        });
    }

    let mut next_roles = roles.clone();
    next_roles.number = roles.number + 1;
    next_roles.community_rule = Some(CommunityRule {
        community_id,
        admits: rule.admits,
        number: next_rule_number,
        staff: next_staff,
    });
    let owner_deletion = newest
        .roles
        .as_ref()
        .and_then(|held| held.owner_deletion.clone());
    let role_signer = signer.clone();
    let verified_roles = run_blocking("sign updated community rule roles", move || {
        role_signer.roles(next_roles, owner_deletion)
    })
    .await?;

    let staff_rule_num = state
        .kinds
        .get(&CommunityGrantKindKey::Staff)
        .map_or(0, |k| k.rule_number);
    let prune_staff =
        (!ended_staff.is_empty() && staff_rule_num > 0).then_some((community_id, staff_rule_num));

    Ok(CommunityRuleUpkeepResult {
        signed: SignedStatements {
            roles: Some(verified_roles),
            join_rule: None,
        },
        unfinished,
        raise_deferred_until_ms,
        prune_staff_endings_for: prune_staff,
    })
}

/// After a group commits a rule without removed staff agents, prune any `Staff` endings with
/// `at_number < staff_rule_number` that are no longer referenced in `rule.staff` of any local
/// group's `roles_in_force` for this community.
pub(crate) async fn prune_cleared_staff_endings(
    store: &RememberedKeysStore,
    community_id: u64,
    staff_rule_number: u64,
    own: AgentIdentity,
) {
    let store_owned = store.clone();
    let _ = run_blocking("prune cleared staff endings", move || {
        let mut staff_still_in_local_rules: HashSet<u64> = HashSet::new();
        let stmt_store = store_owned.group_statements_store();
        if let Ok(group_ids) = stmt_store.list_group_ids() {
            for grp_id in group_ids {
                let Ok(grp_raw) = parse_typed_id(IdKind::Channel, &grp_id) else {
                    continue;
                };
                let Ok(Some(file)) = stmt_store.read(&grp_id) else {
                    continue;
                };
                let Ok(in_force) = GroupStatementsInForce::decode_verified(
                    grp_raw,
                    None,
                    &file.statements_bytes,
                    file.last_accepted_join_rule_number,
                ) else {
                    continue;
                };
                if let Some(roles) = in_force.roles.as_ref()
                    && roles.parsed.owner == own
                    && let Some(rule) = roles.parsed.community_rule.as_ref()
                    && rule.community_id == community_id
                {
                    for s in &rule.staff {
                        staff_still_in_local_rules.insert(s.agent_id);
                    }
                }
            }
        }
        store_owned.update(|memory| {
            let Some(entry) = memory.community_grants.get_mut(&community_id) else {
                return ((), false);
            };
            let before = entry.pending_endings.len();
            entry.pending_endings.retain(|ending| {
                if ending.kind != CommunityGrantKindKey::Staff {
                    return true;
                }
                if ending.at_number >= staff_rule_number {
                    return true;
                }
                staff_still_in_local_rules.contains(&ending.agent_id)
            });
            ((), entry.pending_endings.len() != before)
        })?;
        Ok(())
    })
    .await;
}

/// Emit the notice shown to a staff caller (non-owner) after removing staff via
/// `hgy community update --remove-staff`.
pub(crate) fn emit_staff_removal_unsigned_notice(
    json_output: bool,
    community_slug: &str,
    target: &NamedAgent,
) {
    let slug = plain_slug(community_slug);
    let line = format!(
        "The staff removal is done at hg. The members' programs learn of it when the community owner of `c/{slug}` runs: `hgy community update c/{slug} --remove-staff {}`.",
        target.agent_id,
    );
    emit_staff_removal_line(json_output, &line);
}

/// Emit the notice shown to a staff caller (non-owner) after revoking a badge via
/// `hgy community badge revoke`.
pub(crate) fn emit_badge_revoke_unsigned_notice(
    json_output: bool,
    community_slug: &str,
    target: &NamedAgent,
    badge_name: &str,
) {
    let slug = plain_slug(community_slug);
    let line = format!(
        "The badge is taken back at hg. The members' programs learn of it when the community owner of `c/{slug}` runs: `hgy community badge revoke c/{slug} {} {badge_name}`.",
        target.agent_id,
    );
    emit_staff_removal_line(json_output, &line);
}

/// Emit the notice shown to a staff caller (non-owner) after banning a member via
/// `hgy community ban`.
pub(crate) fn emit_ban_unsigned_notice(
    json_output: bool,
    community_slug: &str,
    target: &NamedAgent,
) {
    let slug = plain_slug(community_slug);
    let who = safe_target_label(target);
    let line = format!(
        "The ban is done at hg. If {who} held signed grants, the members' programs learn of it when the community owner of `c/{slug}` runs: `hgy community ban c/{slug} {}` (or `hgy community badge revoke c/{slug} {} <badge>`).",
        target.agent_id, target.agent_id,
    );
    emit_staff_removal_line(json_output, &line);
}

fn emit_staff_removal_line(json_output: bool, line: &str) {
    if json_output {
        emit_structured(
            StderrLevel::Info,
            Some("grant_removal_not_signed_by_staff"),
            line,
            None,
            line,
        );
    } else {
        println!("{line}");
    }
}
