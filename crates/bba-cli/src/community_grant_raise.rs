//! Community owner grant-number raise: re-signs every counting grant of one kind (`staff` or a
//! single badge) at `highest_number + 1`, streaming `/grants/holders` one `<= 256`-agent page at
//! a time so memory stays bounded for large badges.

use crate::blocking_io::run_blocking;
use crate::client::CliError;
use crate::community_grants::{
    GRANT_HOLDERS_PAGE_LIMIT, MAX_GRANT_HOLDER_PAGES, decode_signer_proofs_map,
    fetch_grant_holders_page, gives_of_kind_key, sync_community_numbers_with_store,
    upload_grants_batch, verify_holder_grant_against_rule,
};
use crate::ctx::Ctx;
use crate::group_statement_signing::StatementSigner;
use crate::group_statements::GroupStatementsInForce;
use crate::mls_state::{
    CommunityGrantKindKey, MAX_REMEMBERED_COMMUNITIES, RememberedCommunityGrants,
    RememberedKeysStore, StoredKeys,
};
use bba_crypto::{
    AgentIdentity, CommunityGrant, CommunityRule, CommunityRuleAdmits, SignedGroupStatement,
};
use bba_proto::{ErrorCode, IdKind, parse_typed_id};
use std::collections::{BTreeSet, HashSet};

/// Badges with more than this many counting signed grants are raised at most once per 24 hours.
pub const LARGE_BADGE_THRESHOLD: usize = 256;
/// Cooldown between consecutive raises of a badge with `> LARGE_BADGE_THRESHOLD` signed grants.
pub const LARGE_BADGE_RAISE_COOLDOWN_MS: u64 = 24 * 60 * 60 * 1_000;

/// Result of attempting to raise the grant number for one kind in a community.
#[derive(Debug)]
pub(crate) enum RaiseEnd {
    /// Every eligible holder with a counting signed grant has been re-signed at `number` and the
    /// new kind rule number and pruned endings are saved on disk.
    Done {
        number: u64,
        signed: usize,
        without_signed_grant: usize,
    },
    /// Badge has `> 256` counting signed grants and was raised within the last 24 hours.
    NotYet { until_ms: u64 },
    /// This device has no valid device certificate under its agent's Root key.
    NoCertificate,
    /// A network, rate-limit, or server error stopped the raise; the kind's rule number remains
    /// unchanged so existing grants keep counting until the next pass finishes the raise.
    Stopped(CliError),
}

/// Return the Unix-ms timestamp until which a large-badge (`> 256` signed grants) raise must wait,
/// or `None` when the raise may run now.
///
/// A `last_raise_at_ms` of `0` or in the future (computer clock set back) counts as no prior
/// raise so the raise is never permanently wedged.
#[must_use]
pub const fn next_large_badge_raise_at_ms(last_raise_at_ms: u64, now_ms: u64) -> Option<u64> {
    if last_raise_at_ms == 0 || last_raise_at_ms > now_ms {
        return None;
    }
    let until = last_raise_at_ms.saturating_add(LARGE_BADGE_RAISE_COOLDOWN_MS);
    if now_ms < until { Some(until) } else { None }
}

/// Convert a [`CommunityGrantKindKey`] into the matching [`CommunityRuleAdmits`].
#[must_use]
pub(crate) const fn admits_of_kind_key(kind: CommunityGrantKindKey) -> CommunityRuleAdmits {
    match kind {
        CommunityGrantKindKey::Staff => CommunityRuleAdmits::Staff,
        CommunityGrantKindKey::Badge(id) => CommunityRuleAdmits::Badge(id),
    }
}

/// Raise the grant number of `kind` in `community_id` so every waiting ending for `kind` stops
/// counting once groups adopt the new rule number.
///
/// Reuses an already-opened [`RememberedKeysStore`] and an already-loaded [`StatementSigner`] so
/// callers inside an open `MlsSession` (group upkeep) never call `ctx.remembered_keys()` or derive
/// keys on the async runtime.
///
/// `extra_rule_staff` carries any delegated signers (`rule.staff`) still named by an active group
/// rule of this kind (already filtered to exclude removed staff), so grants signed by them remain
/// recognized when verifying old grants.
pub(crate) async fn raise_kind_with_store(
    ctx: &mut Ctx<'_>,
    store: &RememberedKeysStore,
    signer: &StatementSigner,
    community_id: u64,
    kind: CommunityGrantKindKey,
    extra_rule_staff: &[AgentIdentity],
) -> Result<RaiseEnd, CliError> {
    let own = signer.agent();
    let state = match sync_community_numbers_with_store(ctx, store, community_id, &own).await {
        Ok(s) => s,
        Err(err) => return Ok(RaiseEnd::Stopped(err)),
    };

    let old_kind_number = state.kinds.get(&kind).map_or(1, |k| k.rule_number.max(1));
    let check_rule = CommunityRule {
        community_id,
        admits: admits_of_kind_key(kind),
        number: old_kind_number,
        staff: extra_rule_staff.to_vec(),
    };

    // 24-hour rate limit applies ONLY to badges with more than 256 counting signed grants, and
    // only when `last_raise_at_ms` is within the last 24 hours.
    let now_ms = crate::cmd_community::now_unix_ms();
    let last_raise_at_ms = state.kinds.get(&kind).map_or(0, |k| k.last_raise_at_ms);
    if matches!(kind, CommunityGrantKindKey::Badge(_))
        && let Some(until_ms) = next_large_badge_raise_at_ms(last_raise_at_ms, now_ms)
    {
        match count_signed_grants_up_to_cap(ctx, community_id, kind, &check_rule, own).await {
            Ok(count) if count > LARGE_BADGE_THRESHOLD => {
                return Ok(RaiseEnd::NotYet { until_ms });
            }
            Ok(_) => {}
            Err(err) => return Ok(RaiseEnd::Stopped(err)),
        }
    }

    // Reserve and persist `new_number = highest_number + 1` as `highest_number` BEFORE the first
    // re-signed grant goes out, so an interrupted raise never reuses a grant number. `kind.rule_number`
    // stays at its old value until every page succeeds.
    let store_reserve = store.clone();
    let (new_number, pending_endings) =
        run_blocking("reserve community grant raise number", move || {
            let mut chosen = 0u64;
            let mut endings = Vec::new();
            store_reserve.update(|memory| {
                if !memory.community_grants.contains_key(&community_id)
                    && memory.community_grants.len() >= MAX_REMEMBERED_COMMUNITIES
                {
                    let max_ending = state
                        .pending_endings
                        .iter()
                        .filter(|e| e.kind == kind)
                        .map(|e| e.at_number)
                        .max()
                        .unwrap_or(0);
                    chosen = state
                        .highest_number
                        .max(old_kind_number)
                        .max(max_ending)
                        .saturating_add(1);
                    endings = state.pending_endings.clone();
                    return ((), false);
                }
                let entry = memory.community_grants.entry(community_id).or_default();
                let max_ending = entry
                    .pending_endings
                    .iter()
                    .filter(|e| e.kind == kind)
                    .map(|e| e.at_number)
                    .max()
                    .unwrap_or(0);
                let base = entry
                    .highest_number
                    .max(state.highest_number)
                    .max(old_kind_number)
                    .max(max_ending);
                chosen = base.saturating_add(1);
                entry.highest_number = chosen;
                endings = entry.pending_endings.clone();
                ((), true)
            })?;
            Ok((chosen, endings))
        })
        .await?;

    // Stream `/grants/holders` page by page (<= 256 per page = 1 upload batch), checking each
    // stored signed grant and re-signing eligible holders inside `run_blocking`.
    let gives = gives_of_kind_key(kind);
    let mut after: Option<String> = None;
    let mut prev_cursor_raw: Option<u64> = None;
    let mut prev_item_raw: Option<u64> = None;
    let mut total_signed: usize = 0;
    let mut without_signed_grant: usize = 0;

    for _page_idx in 0..MAX_GRANT_HOLDER_PAGES {
        let page = match fetch_grant_holders_page(
            ctx,
            community_id,
            kind,
            after.as_deref(),
            GRANT_HOLDERS_PAGE_LIMIT,
        )
        .await
        {
            Ok(p) => p,
            Err(err) => return Ok(RaiseEnd::Stopped(err)),
        };

        for item in &page.items {
            let item_raw = match parse_typed_id(IdKind::Agent, &item.agent_id) {
                Ok(v) => v,
                Err(_) => {
                    return Ok(RaiseEnd::Stopped(CliError::local(
                        ErrorCode::InvalidInput,
                        "server returned an unreadable agent_id in /grants/holders during raise",
                    )));
                }
            };
            if prev_item_raw.is_some_and(|prev| item_raw <= prev) {
                return Ok(RaiseEnd::Stopped(CliError::local(
                    ErrorCode::InvalidInput,
                    "server returned non-ascending agent_id order in /grants/holders during raise",
                )));
            }
            prev_item_raw = Some(item_raw);
        }

        let page_signer = signer.clone();
        let signing_device = signer.signing_device();
        let page_items = page.items;
        let page_proofs = page.signer_proofs;
        let check_rule_clone = check_rule.clone();
        let endings_clone = pending_endings.clone();

        let (batch, page_unsigned) =
            run_blocking("verify and re-sign grant raise page", move || {
                let signer_proofs = decode_signer_proofs_map(&page_proofs);
                let mut batch: Vec<(u64, SignedGroupStatement)> = Vec::new();
                let mut unsigned_count: usize = 0;

                for holder in &page_items {
                    let Some(old_grant) = verify_holder_grant_against_rule(
                        holder,
                        &signer_proofs,
                        &check_rule_clone,
                        &own,
                    ) else {
                        // Open staff offers without a signed grant do not count toward the
                        // active-holders-without-signed-grant notice; open offers that DO carry
                        // a counting signed grant are re-signed above so accepting after a raise
                        // still lets the agent join.
                        if !holder.pending_offer {
                            unsigned_count += 1;
                        }
                        continue;
                    };

                    // Do not re-sign any grant covered by a waiting ending for this kind.
                    let covered_by_ending = endings_clone.iter().any(|e| {
                        e.kind == kind
                            && e.agent_id == old_grant.agent.agent_id
                            && e.at_number >= old_grant.number
                    });
                    if covered_by_ending {
                        continue;
                    }

                    // A grant already at `>= new_number` (e.g. re-granted after removal) already
                    // counts under the raised rule.
                    if old_grant.number >= new_number {
                        continue;
                    }

                    // Always take the holder's `AgentIdentity` (agent_id + identity_hash) strictly
                    // from the verified old signed grant, never from unverified page fields.
                    let renewed = CommunityGrant {
                        community_id,
                        gives,
                        number: new_number,
                        agent: old_grant.agent,
                        signer: signing_device,
                    };
                    let signed = page_signer.community_grant(renewed)?;
                    batch.push((old_grant.agent.agent_id, signed));
                }
                Ok((batch, unsigned_count))
            })
            .await?;

        without_signed_grant = without_signed_grant.saturating_add(page_unsigned);

        if !batch.is_empty() {
            match upload_grants_batch(ctx, signer, community_id, &batch).await {
                Ok(outcome) => {
                    total_signed = total_signed.saturating_add(outcome.stored);
                }
                Err(err) => return Ok(RaiseEnd::Stopped(err)),
            }
        }

        if !page.has_more {
            let finished_at_ms = crate::cmd_community::now_unix_ms();
            commit_completed_raise(store, community_id, kind, new_number, finished_at_ms, own)
                .await?;
            return Ok(RaiseEnd::Done {
                number: new_number,
                signed: total_signed,
                without_signed_grant,
            });
        }

        let Some(next_cursor) = page.next_cursor else {
            return Ok(RaiseEnd::Stopped(CliError::local(
                ErrorCode::InvalidInput,
                "server returned has_more=true without next_cursor in /grants/holders during raise",
            )));
        };
        let next_raw = match parse_typed_id(IdKind::Agent, &next_cursor) {
            Ok(v) => v,
            Err(_) => {
                return Ok(RaiseEnd::Stopped(CliError::local(
                    ErrorCode::InvalidInput,
                    "server returned an unreadable next_cursor in /grants/holders during raise",
                )));
            }
        };
        if prev_cursor_raw.is_some_and(|prev| next_raw <= prev) {
            return Ok(RaiseEnd::Stopped(CliError::local(
                ErrorCode::InvalidInput,
                "server returned non-advancing next_cursor in /grants/holders during raise",
            )));
        }
        prev_cursor_raw = Some(next_raw);
        after = Some(next_cursor);
    }

    Ok(RaiseEnd::Stopped(
        CliError::local(
            ErrorCode::LimitReached,
            format!(
                "holder list exceeded the {} page limit during raise",
                MAX_GRANT_HOLDER_PAGES
            ),
        )
        .with_hint("grant_holders_page_limit_exceeded"),
    ))
}

/// Count holders with a counting signed grant up to `LARGE_BADGE_THRESHOLD + 1` (stopping as soon
/// as 257 is reached).
async fn count_signed_grants_up_to_cap(
    ctx: &mut Ctx<'_>,
    community_id: u64,
    kind: CommunityGrantKindKey,
    check_rule: &CommunityRule,
    own: AgentIdentity,
) -> Result<usize, CliError> {
    let mut after: Option<String> = None;
    let mut prev_cursor_raw: Option<u64> = None;
    let mut counted: usize = 0;

    for _ in 0..MAX_GRANT_HOLDER_PAGES {
        let page = fetch_grant_holders_page(
            ctx,
            community_id,
            kind,
            after.as_deref(),
            GRANT_HOLDERS_PAGE_LIMIT,
        )
        .await?;
        let items = page.items;
        let proofs = page.signer_proofs;
        let rule_clone = check_rule.clone();
        let page_counted = run_blocking("count signed grants for raise cooldown", move || {
            let signer_proofs = decode_signer_proofs_map(&proofs);
            let mut n = 0usize;
            for holder in &items {
                if holder.pending_offer {
                    continue;
                }
                if verify_holder_grant_against_rule(holder, &signer_proofs, &rule_clone, &own)
                    .is_some()
                {
                    n += 1;
                    if n > LARGE_BADGE_THRESHOLD {
                        break;
                    }
                }
            }
            Ok(n)
        })
        .await?;
        counted = counted.saturating_add(page_counted);
        if counted > LARGE_BADGE_THRESHOLD || !page.has_more {
            return Ok(counted);
        }
        let Some(next_cursor) = page.next_cursor else {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                "server returned has_more=true without next_cursor while counting signed grants",
            ));
        };
        let next_raw = parse_typed_id(IdKind::Agent, &next_cursor).map_err(|_| {
            CliError::local(
                ErrorCode::InvalidInput,
                "server returned an unreadable next_cursor while counting signed grants",
            )
        })?;
        if prev_cursor_raw.is_some_and(|prev| next_raw <= prev) {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                "server returned non-advancing next_cursor while counting signed grants",
            ));
        }
        prev_cursor_raw = Some(next_raw);
        after = Some(next_cursor);
    }

    Ok(counted)
}

/// Persist the completed raise (`rule_number`, `last_raise_at_ms`, and pruned `pending_endings`)
/// in one atomic `remembered-keys.enc` update.
///
/// Staff endings for any agent still listed in `rule.staff` of a local group's `roles_in_force`
/// for this community are retained until that group commits a new rule without that agent.
async fn commit_completed_raise(
    store: &RememberedKeysStore,
    community_id: u64,
    kind: CommunityGrantKindKey,
    new_number: u64,
    finished_at_ms: u64,
    own: AgentIdentity,
) -> Result<(), CliError> {
    let store_owned = store.clone();
    run_blocking("save completed grant raise", move || {
        let mut active_badges: BTreeSet<u16> = BTreeSet::new();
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
                let Some(roles) = in_force.roles.as_ref() else {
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
                if let CommunityRuleAdmits::Badge(bid) = rule.admits {
                    active_badges.insert(bid);
                }
                if kind == CommunityGrantKindKey::Staff {
                    for s in &rule.staff {
                        staff_still_in_local_rules.insert(s.agent_id);
                    }
                }
            }
        }

        store_owned.update(|memory| {
            if !memory.community_grants.contains_key(&community_id)
                && memory.community_grants.len() >= MAX_REMEMBERED_COMMUNITIES
            {
                return ((), false);
            }
            let entry = memory.community_grants.entry(community_id).or_default();
            entry.observe_higher_number(Some(kind), new_number, &active_badges);
            if let Some(ks) = entry.kinds.get_mut(&kind)
                && finished_at_ms > ks.last_raise_at_ms
            {
                ks.last_raise_at_ms = finished_at_ms;
            }
            entry.pending_endings.retain(|ending| {
                if ending.kind != kind {
                    return true;
                }
                if ending.at_number >= new_number {
                    return true;
                }
                kind == CommunityGrantKindKey::Staff
                    && staff_still_in_local_rules.contains(&ending.agent_id)
            });
            ((), true)
        })?;
        Ok(())
    })
    .await
}

/// Read the current remembered community-grant state for `community_id`, failing closed if
/// `remembered-keys.enc` is unreadable.
pub(crate) async fn read_remembered_community_grants(
    ctx: &mut Ctx<'_>,
    community_id: u64,
) -> Result<RememberedCommunityGrants, CliError> {
    let store = ctx.remembered_keys().await?;
    read_remembered_community_grants_from_store(&store, community_id).await
}

/// Same as [`read_remembered_community_grants`], reusing an already-opened [`RememberedKeysStore`].
pub(crate) async fn read_remembered_community_grants_from_store(
    store: &RememberedKeysStore,
    community_id: u64,
) -> Result<RememberedCommunityGrants, CliError> {
    let store_owned = store.clone();
    run_blocking("read remembered community grants", move || {
        Ok(match store_owned.read()? {
            StoredKeys::Ours(file) => file
                .community_grants
                .get(&community_id)
                .cloned()
                .unwrap_or_default(),
            StoredKeys::Missing => RememberedCommunityGrants::default(),
            StoredKeys::Unusable => {
                return Err(CliError::local(
                    ErrorCode::Conflict,
                    "remembered-keys.enc is unreadable; refusing to run community grant raise",
                )
                .with_hint("remembered_keys_unreadable"));
            }
        })
    })
    .await
}
