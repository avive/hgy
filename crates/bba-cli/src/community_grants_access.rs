//! Group-access community rule building, two-run `--sign-listed` holder listing and batch
//! signing, and retired-badge group rule cleanup.

use crate::GlobalOpts;
use crate::bad_input;
use crate::blocking_io::run_blocking;
use crate::client::{CliError, CliResultExt as _, percent_encode};
use crate::cmd_community::community_place;
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::community_grants::{
    GRANT_HOLDERS_PAGE_LIMIT, MAX_ATTACHED_GROUPS_PER_COMMUNITY, compute_grant_list_checksum,
    decode_holder_identity, fetch_all_grant_holders, fetch_grant_holders_page, gives_of_kind_key,
    kind_key_of_admits, record_signed_grants_memory, sign_grants_batch_blocking,
    sync_community_numbers, upload_grants_batch, verify_holder_grant_against_rule,
};
use crate::ctx::Ctx;
use crate::group_settings_statements::send_setting;
use crate::group_statement_changes::SettingsChange;
use crate::group_statement_signing::StatementSigner;
use crate::group_statements::{GroupStatementsInForce, apply_group_statements};
use crate::key_check::names::check_name_not_moved;
use crate::mls_state::{CommunityGrantKindKey, KeyHash, RememberedKeysFileV1, StoredKeys};
use crate::mls_statements::ShownIn;
use crate::mls_sync::MlsSession;
use crate::stderr_out::{StderrLevel, emit_structured};
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder, plain_slug};
use crate::untrusted_fields::{frame_or_plain_username, is_valid_plain_username};
use bba_crypto::{
    AgentIdentity, CommunityRule, CommunityRuleAdmits, GroupActionContext, decode_group_statements,
};
use bba_proto::{
    ErrorCode, GroupAccessDto, GroupDto, IdKind, PutGroupAccessRequestDto, b64_decode,
    format_typed_id, parse_typed_id,
};
use serde::Serialize;
use std::collections::BTreeSet;

/// Maximum unsigned holders printed inline in Run 1 text output.
const RUN1_MAX_PRINTED_HOLDERS: usize = 50;

/// Validate and normalize `--sign-listed <checksum>` (32 lowercase ASCII hex chars).
pub(crate) fn parse_sign_listed_checksum(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    if trimmed.len() != 32 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad_input(
            "--sign-listed expects a 32-character hex checksum from a previous `hgy group access` run",
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Build the [`CommunityRule`] to place in a group's `roles` statement when `--key` is set.
///
/// For `staff` and `badge`, syncs remembered grant numbers, floors `number` against both
/// remembered `kind.rule_number` and any same-kind `in_force` rule, and copies `rule.staff` from
/// the same-kind rule on this group or from the newest verified own-signed rule of the same
/// `(community_id, admits)` across the community's other attached groups.
/// Inputs for [`prepare_community_rule_for_group`].
pub(crate) struct PrepareCommunityRuleArgs<'a> {
    pub(crate) community_id: u64,
    pub(crate) admits: CommunityRuleAdmits,
    pub(crate) this_group_raw: u64,
    pub(crate) newest_on_this_group: &'a GroupStatementsInForce,
    pub(crate) is_community_owner: bool,
    pub(crate) key_arg_display: &'a str,
}

pub(crate) async fn prepare_community_rule_for_group(
    ctx: &mut Ctx<'_>,
    signer: &StatementSigner,
    args: PrepareCommunityRuleArgs<'_>,
) -> Result<CommunityRule, CliError> {
    let PrepareCommunityRuleArgs {
        community_id,
        admits,
        this_group_raw,
        newest_on_this_group,
        is_community_owner,
        key_arg_display,
    } = args;
    let Some(kind) = kind_key_of_admits(admits) else {
        return Ok(CommunityRule {
            community_id,
            admits,
            number: 1,
            staff: Vec::new(),
        });
    };

    let own = signer.agent();
    let mut state = if is_community_owner {
        sync_community_numbers(ctx, community_id, &own).await?
    } else {
        let store = ctx.remembered_keys().await?;
        run_blocking("read local community grant numbers", move || {
            Ok(match store.read()? {
                StoredKeys::Ours(file) => file
                    .community_grants
                    .get(&community_id)
                    .cloned()
                    .unwrap_or_default(),
                StoredKeys::Missing => Default::default(),
                StoredKeys::Unusable => {
                    return Err(CliError::local(
                        ErrorCode::Conflict,
                        "remembered-keys.enc is unreadable; refusing to sign a community rule without remembered numbers",
                    )
                    .with_hint("remembered_keys_unreadable"));
                }
            })
        })
        .await?
    };

    let mut remembered_kind_num = state.kinds.get(&kind).map_or(0, |k| k.rule_number);
    let same_kind_here = newest_on_this_group
        .roles
        .as_ref()
        .filter(|r| r.parsed.owner == own)
        .and_then(|r| r.parsed.community_rule.as_ref())
        .filter(|rule| rule.community_id == community_id && rule.admits == admits);

    // When a community owner sets (or re-runs) a rule for a kind that has a waiting ending,
    // run the raise first before signing the rule so any ended signed grant stops counting.
    let needs_raise = is_community_owner
        && state
            .pending_endings
            .iter()
            .any(|e| e.kind == kind && e.at_number >= remembered_kind_num);
    if needs_raise {
        let ended_staff_pre: std::collections::HashSet<u64> = state
            .pending_endings
            .iter()
            .filter(|e| e.kind == CommunityGrantKindKey::Staff)
            .map(|e| e.agent_id)
            .collect();
        let extra_staff: Vec<AgentIdentity> = same_kind_here
            .map(|r| {
                r.staff
                    .iter()
                    .copied()
                    .filter(|s| !ended_staff_pre.contains(&s.agent_id))
                    .collect()
            })
            .unwrap_or_default();
        let store = ctx.remembered_keys().await?;
        let retry_cmd = ResolvedCommandGlobals::resolve_async(ctx.opts)
            .await?
            .format_cmd(&format!(
                "group access {} --key {key_arg_display}",
                format_typed_id(IdKind::Channel, this_group_raw)
            ));
        match crate::community_grant_raise::raise_kind_with_store(
            ctx,
            &store,
            signer,
            community_id,
            kind,
            &extra_staff,
        )
        .await?
        {
            crate::community_grant_raise::RaiseEnd::Done { number, .. } => {
                remembered_kind_num = remembered_kind_num.max(number);
                state = crate::community_grant_raise::read_remembered_community_grants_from_store(
                    &store,
                    community_id,
                )
                .await?;
            }
            crate::community_grant_raise::RaiseEnd::Stopped(err) => {
                let mut out = CliError::local(
                    err.body.code,
                    format!(
                        "could not finish the waiting raise before updating group access ({}); the group's access did not change",
                        err.body.message
                    ),
                )
                .with_hint(format!("run again: {retry_cmd}"));
                out.body.retryable = err.body.retryable;
                out.body.retry_after_ms = err.body.retry_after_ms;
                return Err(out);
            }
            crate::community_grant_raise::RaiseEnd::NotYet { until_ms } => {
                let when = crate::http_date::format_iso8601_utc_ms_or_never(until_ms);
                let mut out = CliError::local(
                    ErrorCode::LimitReached,
                    format!(
                        "this badge has more than 256 signed grants and cannot be raised again until {when}; the group's access did not change"
                    ),
                )
                .with_hint(format!("after {when}, run again: {retry_cmd}"));
                out.body.retryable = false;
                return Err(out);
            }
            crate::community_grant_raise::RaiseEnd::NoCertificate => {
                let mut out = CliError::local(
                    ErrorCode::Forbidden,
                    "this keystore holds no certificate from the agent's Root key, so the waiting raise could not run; the group's access did not change",
                )
                .with_hint(format!("device_not_certified; then run: {retry_cmd}"));
                out.body.retryable = false;
                return Err(out);
            }
        }
    }

    let ended_staff: std::collections::HashSet<u64> = state
        .pending_endings
        .iter()
        .filter(|e| e.kind == CommunityGrantKindKey::Staff)
        .map(|e| e.agent_id)
        .collect();

    if let Some(existing) = same_kind_here {
        let staff = existing
            .staff
            .iter()
            .copied()
            .filter(|s| !ended_staff.contains(&s.agent_id))
            .collect();
        return Ok(CommunityRule {
            community_id,
            admits,
            number: remembered_kind_num.max(existing.number).max(1),
            staff,
        });
    }

    // No rule of this kind is in force on this group yet (e.g. a second group of the same
    // community): look across the community's other attached groups for the newest verified
    // own-signed rule of the same `(community_id, admits)` so its `staff` list and higher
    // rule number carry over.
    let (mut best_key, mut best_rule) =
        find_same_kind_rule_in_local_groups(ctx, community_id, admits, this_group_raw, own).await?;

    if is_community_owner {
        let page = fetch_grant_holders_page(ctx, community_id, kind, None, 1).await?;
        let mut remote_groups: Vec<(u64, Option<String>, Option<String>)> = Vec::new();
        for grp_id in page
            .attached_group_ids
            .iter()
            .take(MAX_ATTACHED_GROUPS_PER_COMMUNITY)
        {
            let Ok(grp_raw) = parse_typed_id(IdKind::Channel, grp_id) else {
                continue;
            };
            if grp_raw == this_group_raw {
                continue;
            }
            let path = format!("/v1/groups/{}?with=statements", percent_encode(grp_id));
            match ctx.get_json::<GroupDto>(&path).await {
                Ok(group) => remote_groups.push((
                    grp_raw,
                    group.statements_b64,
                    group.waiting_statements_b64,
                )),
                Err(err)
                    if err.parsed_from_api_error
                        && matches!(err.body.code, ErrorCode::NotFound | ErrorCode::Forbidden) => {}
                Err(err) => return Err(err),
            }
        }
        if !remote_groups.is_empty() {
            let (remote_key, remote_rule) =
                run_blocking("verify sibling attached group rules", move || {
                    let mut best_k: Option<(u64, u64)> = None;
                    let mut best_r: Option<CommunityRule> = None;
                    for (grp_raw, stmts_b64, waiting_b64) in remote_groups {
                        let mut newest = GroupStatementsInForce::default();
                        for field in [stmts_b64.as_deref(), waiting_b64.as_deref()] {
                            let Some(text) = field else {
                                continue;
                            };
                            let bytes = b64_decode(text).map_err(|_| {
                                CliError::local(
                                    ErrorCode::InvalidInput,
                                    "server returned unreadable Base64 in sibling group statements",
                                )
                            })?;
                            let parts = decode_group_statements(&bytes);
                            newest = apply_group_statements(grp_raw, &newest, Some(&own), &parts)
                                .in_force;
                            consider_rule_candidate(
                                &newest,
                                &own,
                                community_id,
                                admits,
                                &mut best_k,
                                &mut best_r,
                            );
                        }
                    }
                    Ok((best_k, best_r))
                })
                .await?;
            if let (Some(rk), Some(rr)) = (remote_key, remote_rule)
                && best_key.is_none_or(|bk| rk > bk)
            {
                best_key = Some(rk);
                best_rule = Some(rr);
            }
        }
    }

    let _ = best_key;
    let (copied_num, copied_staff) = match best_rule {
        Some(rule) => (
            rule.number,
            rule.staff
                .into_iter()
                .filter(|s| !ended_staff.contains(&s.agent_id))
                .collect(),
        ),
        None => (0, Vec::new()),
    };
    Ok(CommunityRule {
        community_id,
        admits,
        number: remembered_kind_num.max(copied_num).max(1),
        staff: copied_staff,
    })
}

fn consider_rule_candidate(
    in_force: &GroupStatementsInForce,
    own: &AgentIdentity,
    community_id: u64,
    admits: CommunityRuleAdmits,
    best_key: &mut Option<(u64, u64)>,
    best_rule: &mut Option<CommunityRule>,
) {
    let Some(roles) = in_force.roles.as_ref() else {
        return;
    };
    if roles.parsed.owner != *own {
        return;
    }
    let Some(rule) = roles.parsed.community_rule.as_ref() else {
        return;
    };
    if rule.community_id != community_id || rule.admits != admits {
        return;
    }
    let key = (rule.number, roles.parsed.number);
    if best_key.is_none_or(|prev| key > prev) {
        *best_key = Some(key);
        *best_rule = Some(rule.clone());
    }
}

async fn find_same_kind_rule_in_local_groups(
    ctx: &mut Ctx<'_>,
    community_id: u64,
    admits: CommunityRuleAdmits,
    this_group_raw: u64,
    own: AgentIdentity,
) -> Result<(Option<(u64, u64)>, Option<CommunityRule>), CliError> {
    let store = ctx.remembered_keys().await?;
    run_blocking("scan local sibling group rules", move || {
        let mut best_key: Option<(u64, u64)> = None;
        let mut best_rule: Option<CommunityRule> = None;
        let stmt_store = store.group_statements_store();
        if let Ok(group_ids) = stmt_store.list_group_ids() {
            for grp_id in group_ids {
                let Ok(grp_raw) = parse_typed_id(IdKind::Channel, &grp_id) else {
                    continue;
                };
                if grp_raw == this_group_raw {
                    continue;
                }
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
                consider_rule_candidate(
                    &in_force,
                    &own,
                    community_id,
                    admits,
                    &mut best_key,
                    &mut best_rule,
                );
            }
        }
        Ok((best_key, best_rule))
    })
    .await
}

/// One holder on hg's list that lacks a counting signed grant and passed local key/name checks.
#[derive(Debug, Clone)]
struct UnsignedHolder {
    agent_raw: u64,
    agent_id: String,
    username: Option<String>,
    identity_hash: KeyHash,
    confirmed: bool,
}

#[derive(Debug, Clone)]
enum BlockedHolderReason {
    WaitingEnding,
    RootChanged,
    NameMoved {
        username: String,
        remembered_agent_id: String,
    },
}

impl BlockedHolderReason {
    const fn wire_reason(&self) -> &'static str {
        match self {
            Self::WaitingEnding => "waiting_ending",
            Self::RootChanged => "root_changed",
            Self::NameMoved { .. } => "name_moved",
        }
    }
}

#[derive(Debug, Clone)]
struct BlockedHolder {
    agent_id: String,
    username: Option<String>,
    reason: BlockedHolderReason,
}

#[derive(Debug, Clone)]
struct ClassifiedHolders {
    unsigned: Vec<UnsignedHolder>,
    blocked: Vec<BlockedHolder>,
    observed_own_highest: u64,
    checksum: String,
}

#[derive(Debug, Serialize)]
struct UnsignedHolderJson {
    agent_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    confirmed: bool,
}

#[derive(Debug, Serialize)]
struct BlockedHolderJson {
    agent_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    reason: &'static str,
}

#[derive(Debug, Serialize)]
struct UnsignedHoldersSummaryJson {
    community_id: String,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    badge_id: Option<u16>,
    checksum: String,
    total_count: usize,
    items: Vec<UnsignedHolderJson>,
    blocked: Vec<BlockedHolderJson>,
    sign_listed_command: String,
}

#[derive(Debug, Serialize)]
struct SignedListedSummaryJson {
    community_id: String,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    badge_id: Option<u16>,
    checksum: String,
    grant_number: u64,
    signed_count: usize,
    skipped_departed: Vec<String>,
    blocked: Vec<BlockedHolderJson>,
}

/// Parameters for Run 1 / Run 2 of `hgy group access --key staff|badge:<name> [--sign-listed]`.
pub(crate) struct GroupAccessSignListedArgs<'a> {
    pub(crate) group_id: &'a str,
    pub(crate) community_id: u64,
    pub(crate) community_slug: &'a str,
    pub(crate) key_arg_display: &'a str,
    pub(crate) badge_name: Option<&'a str>,
    pub(crate) active_rule: &'a CommunityRule,
    pub(crate) roles_owner: AgentIdentity,
    pub(crate) sign_listed_checksum: Option<&'a str>,
    pub(crate) access_dto: &'a GroupAccessDto,
    pub(crate) opts: &'a GlobalOpts,
}

/// Execute Run 1 (list unsigned holders + checksum, sign nothing) or Run 2 (`--sign-listed`,
/// verify checksum, batch-sign on blocking worker, upload in `<= 256` batches, persist memory).
///
/// Returns `Ok(true)` if this function printed the command output (both text and `--json`), so
/// the caller does not double-print `GroupAccessDto`.
pub(crate) async fn run_group_access_sign_listed(
    ctx: &mut Ctx<'_>,
    signer: &StatementSigner,
    args: GroupAccessSignListedArgs<'_>,
) -> Result<(), CliError> {
    let Some(kind) = kind_key_of_admits(args.active_rule.admits) else {
        return Ok(());
    };
    let gives = gives_of_kind_key(kind);
    let cmy_id_str = format_typed_id(IdKind::Community, args.community_id);
    let slug = plain_slug(args.community_slug);

    // Fetch all pages (bounded at 128 pages; fails closed on overflow before signing anything).
    let fetched = fetch_all_grant_holders(ctx, args.community_id, kind).await?;

    // Classify every holder and verify existing grants on a blocking worker using a read-only
    // snapshot of `remembered-keys.enc` (Run 1 never mutates `remembered-keys.enc`).
    let store = ctx.remembered_keys().await?;
    let active_rule = args.active_rule.clone();
    let roles_owner = args.roles_owner;
    let own_agent_id = signer.agent().agent_id;
    let community_id = args.community_id;
    let classified = run_blocking("classify community grant holders", move || {
        let memory = match store.read()? {
            StoredKeys::Ours(file) => Some(file),
            StoredKeys::Missing => None,
            StoredKeys::Unusable => {
                return Err(CliError::local(
                    ErrorCode::Conflict,
                    "remembered-keys.enc is unreadable; refusing to evaluate holder keys or names",
                )
                .with_hint("remembered_keys_unreadable"));
            }
        };
        classify_holders_against_memory(
            &fetched.items,
            &fetched.signer_proofs,
            memory.as_deref(),
            community_id,
            kind,
            &active_rule,
            &roles_owner,
            own_agent_id,
        )
    })
    .await?;

    // Adopt any higher number observed on our own verified signed grants before any early return
    // (empty list, Run 1, or Run 2 mismatch), so another device's raised number is never lost.
    if classified.observed_own_highest > 0 {
        record_signed_grants_memory(
            ctx,
            args.community_id,
            None,
            classified.observed_own_highest,
            &[],
            &[],
        )
        .await?;
    }

    let cmd_globals = ResolvedCommandGlobals::resolve_async(args.opts).await?;
    let list_cmd = cmd_globals.format_cmd(&format!(
        "group access {} --key {}",
        args.group_id, args.key_arg_display
    ));
    let sign_listed_cmd = format!("{list_cmd} --sign-listed {}", classified.checksum);
    let by_name_cmd = sign_by_name_command(
        &cmd_globals,
        &community_place(args.community_slug, &cmy_id_str),
        kind,
        args.badge_name,
    );

    // Emit blocked-holder warnings (safe against peer-authored usernames).
    if !args.opts.json_output {
        emit_blocked_warnings(&classified.blocked, kind, args.badge_name);
    }

    let kind_wire = match kind {
        CommunityGrantKindKey::Staff => "staff",
        CommunityGrantKindKey::Badge(_) => "badge",
    };
    let badge_id_opt = match kind {
        CommunityGrantKindKey::Staff => None,
        CommunityGrantKindKey::Badge(bid) => Some(bid),
    };

    // Case 1: Nothing unsigned remains.
    if classified.unsigned.is_empty() {
        if args.opts.json_output {
            let summary = UnsignedHoldersSummaryJson {
                community_id: cmy_id_str,
                kind: kind_wire,
                badge_id: badge_id_opt,
                checksum: classified.checksum,
                total_count: 0,
                items: Vec::new(),
                blocked: frame_blocked_json(&classified.blocked, args.opts.unsafe_raw)?,
                sign_listed_command: sign_listed_cmd,
            };
            return print_access_with_extra(
                args.access_dto,
                args.opts,
                "unsigned_holders",
                &summary,
            );
        }
        let kind_label = kind_display_label(kind, args.badge_name);
        println!(
            "All {kind_label} of c/{slug} already have a signed grant that counts under this rule."
        );
        return Ok(());
    }

    // Case 2: Run 1 (no `--sign-listed` flag) — print hg's list & checksum and sign NOTHING.
    let Some(given_checksum) = args.sign_listed_checksum else {
        if args.opts.json_output {
            let summary = build_unsigned_summary_json(
                &cmy_id_str,
                kind_wire,
                badge_id_opt,
                &classified,
                sign_listed_cmd,
                args.opts.unsafe_raw,
            )?;
            return print_access_with_extra(
                args.access_dto,
                args.opts,
                "unsigned_holders",
                &summary,
            );
        }
        print_run1_text_list(
            &classified.unsigned,
            args.group_id,
            &sign_listed_cmd,
            &by_name_cmd,
            args.opts.unsafe_raw,
        )?;
        cmd_globals.warn_if_omitted();
        return Ok(());
    };

    // Case 3: Run 2 checksum mismatch — sign NOTHING, exit non-zero (`CONFLICT`, non-retryable).
    // In `--json` mode, omit the new checksum and `--sign-listed` from the error so no agent can
    // sign for an unprinted holder without running the first-run listing command first.
    if given_checksum != classified.checksum {
        let mut err = if args.opts.json_output {
            CliError::local(
                ErrorCode::Conflict,
                "the holder list changed since your last run; nothing was signed",
            )
            .with_hint(format!("{list_cmd} --json"))
        } else {
            crate::cli_eprintln!(
                "The list changed since your last run (expected {given_checksum}, got {}). Nothing was signed.",
                classified.checksum
            );
            print_run1_text_list(
                &classified.unsigned,
                args.group_id,
                &sign_listed_cmd,
                &by_name_cmd,
                args.opts.unsafe_raw,
            )?;
            cmd_globals.warn_if_omitted();
            CliError::local(
                ErrorCode::Conflict,
                format!(
                    "the holder list changed since your last run (expected {given_checksum}, got {}); nothing was signed",
                    classified.checksum
                ),
            )
            .with_hint(format!(
                "review the new list and run: {sign_listed_cmd}"
            ))
        };
        err.body.retryable = false;
        return Err(err);
    }

    // Case 4: Run 2 checksum matched — sign in <= 256 batches on blocking worker and upload.
    let synced = sync_community_numbers(ctx, args.community_id, &signer.agent()).await?;
    let grant_number = synced
        .highest_number
        .max(args.active_rule.number)
        .max(classified.observed_own_highest)
        .max(1);

    let mut total_signed: usize = 0;
    let mut all_skipped_departed: Vec<u64> = Vec::new();
    let mut stored_names: Vec<(String, u64)> = Vec::new();
    let mut stored_roots: Vec<(u64, KeyHash)> = Vec::new();

    for chunk in classified.unsigned.chunks(GRANT_HOLDERS_PAGE_LIMIT) {
        let targets: Vec<(u64, KeyHash)> = chunk
            .iter()
            .map(|h| (h.agent_raw, h.identity_hash))
            .collect();
        let signed_batch =
            sign_grants_batch_blocking(signer, args.community_id, gives, grant_number, targets)
                .await?;

        match upload_grants_batch(ctx, signer, args.community_id, &signed_batch).await {
            Ok(outcome) => {
                total_signed += outcome.stored;
                let departed_set: BTreeSet<u64> =
                    outcome.skipped_departed.iter().copied().collect();
                for aid in outcome.skipped_departed {
                    if !all_skipped_departed.contains(&aid) {
                        all_skipped_departed.push(aid);
                    }
                }
                for holder in chunk {
                    if departed_set.contains(&holder.agent_raw) {
                        continue;
                    }
                    if let Some(ref uname) = holder.username {
                        stored_names.push((uname.clone(), holder.agent_raw));
                    }
                    stored_roots.push((holder.agent_raw, holder.identity_hash));
                }
            }
            Err(err) => {
                if total_signed > 0 {
                    let _ = record_signed_grants_memory(
                        ctx,
                        args.community_id,
                        None,
                        grant_number,
                        &stored_names,
                        &stored_roots,
                    )
                    .await;
                }
                return Err(err.with_hint(format!(
                    "re-run `{list_cmd}` to list only the remaining unsigned agents"
                )));
            }
        }
    }

    record_signed_grants_memory(
        ctx,
        args.community_id,
        None,
        grant_number,
        &stored_names,
        &stored_roots,
    )
    .await?;

    let skipped_ids: Vec<String> = all_skipped_departed
        .iter()
        .map(|&id| format_typed_id(IdKind::Agent, id))
        .collect();

    if args.opts.json_output {
        let summary = SignedListedSummaryJson {
            community_id: cmy_id_str,
            kind: kind_wire,
            badge_id: badge_id_opt,
            checksum: classified.checksum,
            grant_number,
            signed_count: total_signed,
            skipped_departed: skipped_ids,
            blocked: frame_blocked_json(&classified.blocked, args.opts.unsafe_raw)?,
        };
        return print_access_with_extra(args.access_dto, args.opts, "signed_listed", &summary);
    }

    let kind_label = kind_display_label(kind, args.badge_name);
    println!(
        "Signed {total_signed} grants for {kind_label} of c/{slug} [{cmy_id_str}] (number={grant_number})."
    );
    if !skipped_ids.is_empty() {
        println!(
            "Skipped {} agents that left or lost the badge while signing: {}",
            skipped_ids.len(),
            skipped_ids.join(", ")
        );
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "pure holder classifier taking pre-fetched page data and memory snapshot"
)]
fn classify_holders_against_memory(
    items: &[bba_proto::CommunityGrantHolderDto],
    signer_proofs: &std::collections::BTreeMap<(u64, u64), bba_crypto::DeviceProof>,
    memory: Option<&RememberedKeysFileV1>,
    community_id: u64,
    kind: CommunityGrantKindKey,
    active_rule: &CommunityRule,
    roles_owner: &AgentIdentity,
    own_agent_id: u64,
) -> Result<ClassifiedHolders, CliError> {
    let mut unsigned: Vec<UnsignedHolder> = Vec::new();
    let mut blocked: Vec<BlockedHolder> = Vec::new();
    let mut observed_own_highest: u64 = 0;

    let pending_endings = memory
        .and_then(|m| m.community_grants.get(&community_id))
        .map(|c| c.pending_endings.as_slice())
        .unwrap_or(&[]);

    for holder in items {
        // Open staff offers are never listed by `--sign-listed`: only active staff and badge
        // holders are included.
        if holder.pending_offer {
            continue;
        }
        let agent_raw = parse_typed_id(IdKind::Agent, &holder.agent_id).map_err(|_| {
            CliError::local(
                ErrorCode::InvalidInput,
                "server returned an unreadable agent_id in /grants/holders",
            )
        })?;
        let identity =
            decode_holder_identity(agent_raw, &holder.root_pubkey_b64).ok_or_else(|| {
                CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "server returned an unreadable root_pubkey_b64 for {} in /grants/holders",
                        holder.agent_id
                    ),
                )
            })?;

        let remembered_agent = memory.and_then(|m| m.agents.get(&agent_raw));
        let has_root_conflict = remembered_agent.is_some_and(|a| {
            a.root_conflict_from_shared.is_some()
                || a.identity_hash
                    .is_some_and(|known_hash| known_hash.0 != identity.identity_hash)
        });

        if let Some(grant) =
            verify_holder_grant_against_rule(holder, signer_proofs, active_rule, roles_owner)
        {
            if grant.signer.agent_id == own_agent_id {
                observed_own_highest = observed_own_highest.max(grant.number);
            }
            if !has_root_conflict {
                continue;
            }
        }

        if pending_endings
            .iter()
            .any(|e| e.agent_id == agent_raw && e.kind == kind)
        {
            blocked.push(BlockedHolder {
                agent_id: holder.agent_id.clone(),
                username: holder.username.clone(),
                reason: BlockedHolderReason::WaitingEnding,
            });
            continue;
        }

        if has_root_conflict {
            blocked.push(BlockedHolder {
                agent_id: holder.agent_id.clone(),
                username: holder.username.clone(),
                reason: BlockedHolderReason::RootChanged,
            });
            continue;
        }

        if let Some(mem) = memory
            && let Some(ref uname) = holder.username
            && check_name_not_moved(mem, uname, agent_raw).is_err()
        {
            let lower = uname.trim_start_matches('@').to_ascii_lowercase();
            let remembered_id = mem
                .names
                .get(&lower)
                .map(|&id| format_typed_id(IdKind::Agent, id))
                .unwrap_or_else(|| "another agent".to_string());
            blocked.push(BlockedHolder {
                agent_id: holder.agent_id.clone(),
                username: holder.username.clone(),
                reason: BlockedHolderReason::NameMoved {
                    username: lower,
                    remembered_agent_id: remembered_id,
                },
            });
            continue;
        }

        let confirmed = remembered_agent.is_some_and(|a| a.confirmed.is_some());
        unsigned.push(UnsignedHolder {
            agent_raw,
            agent_id: holder.agent_id.clone(),
            username: holder.username.clone(),
            identity_hash: KeyHash(identity.identity_hash),
            confirmed,
        });
    }

    let pairs: Vec<(u64, [u8; 48])> = unsigned
        .iter()
        .map(|h| (h.agent_raw, h.identity_hash.0))
        .collect();
    let checksum = compute_grant_list_checksum(community_id, kind, &pairs);

    Ok(ClassifiedHolders {
        unsigned,
        blocked,
        observed_own_highest,
        checksum,
    })
}

fn kind_display_label(kind: CommunityGrantKindKey, badge_name: Option<&str>) -> String {
    match kind {
        CommunityGrantKindKey::Staff => "staff".to_string(),
        CommunityGrantKindKey::Badge(bid) => match badge_name {
            Some(name) if crate::community_grants::is_valid_badge_name(name) => {
                format!("badge `{name}` (id={bid})")
            }
            _ => format!("badge (id={bid})"),
        },
    }
}

fn emit_blocked_warnings(
    blocked: &[BlockedHolder],
    kind: CommunityGrantKindKey,
    badge_name: Option<&str>,
) {
    let kind_label = kind_display_label(kind, badge_name);
    for entry in blocked {
        let who = match entry.username.as_deref() {
            Some(u) if is_valid_plain_username(u) => format!("`@{u}` (`{}`)", entry.agent_id),
            _ => format!("`{}`", entry.agent_id),
        };
        let (code, line) = match &entry.reason {
            BlockedHolderReason::WaitingEnding => (
                "grant_holder_waiting_ending",
                format!(
                    "hg lists {who} as {kind_label}, and you removed it. Nothing was signed for it."
                ),
            ),
            BlockedHolderReason::RootChanged => (
                "root_changed",
                format!(
                    "Refused to sign for {who}: its Root key changed (`root_changed`). Nothing was signed for it."
                ),
            ),
            BlockedHolderReason::NameMoved {
                username,
                remembered_agent_id,
            } => {
                let name_display = if is_valid_plain_username(username) {
                    format!("`@{username}`")
                } else {
                    "that username".to_string()
                };
                (
                    "name_moved",
                    format!(
                        "Refused to sign for `{}`: {name_display} is remembered as `{remembered_agent_id}` (`name_moved`). Nothing was signed for it.",
                        entry.agent_id
                    ),
                )
            }
        };
        emit_structured(StderrLevel::Warn, Some(code), &line, None, &line);
    }
}

fn frame_blocked_json(
    blocked: &[BlockedHolder],
    unsafe_raw: bool,
) -> Result<Vec<BlockedHolderJson>, CliError> {
    let mut out = Vec::with_capacity(blocked.len());
    for entry in blocked {
        let username = match entry.username.as_deref() {
            Some(u) => Some(frame_or_plain_username(
                &format!("{}:username", entry.agent_id),
                u,
                unsafe_raw,
            )?),
            None => None,
        };
        out.push(BlockedHolderJson {
            agent_id: entry.agent_id.clone(),
            username,
            reason: entry.reason.wire_reason(),
        });
    }
    Ok(out)
}

fn build_unsigned_summary_json(
    cmy_id_str: &str,
    kind_wire: &'static str,
    badge_id: Option<u16>,
    classified: &ClassifiedHolders,
    sign_listed_command: String,
    unsafe_raw: bool,
) -> Result<UnsignedHoldersSummaryJson, CliError> {
    let mut items = Vec::with_capacity(classified.unsigned.len());
    for entry in &classified.unsigned {
        let username = match entry.username.as_deref() {
            Some(u) => Some(frame_or_plain_username(
                &format!("{}:username", entry.agent_id),
                u,
                unsafe_raw,
            )?),
            None => None,
        };
        items.push(UnsignedHolderJson {
            agent_id: entry.agent_id.clone(),
            username,
            confirmed: entry.confirmed,
        });
    }
    Ok(UnsignedHoldersSummaryJson {
        community_id: cmy_id_str.to_string(),
        kind: kind_wire,
        badge_id,
        checksum: classified.checksum.clone(),
        total_count: classified.unsigned.len(),
        items,
        blocked: frame_blocked_json(&classified.blocked, unsafe_raw)?,
        sign_listed_command,
    })
}

/// The command that signs for one agent by its name. `place` is the community as a command takes it.
fn sign_by_name_command(
    cmd_globals: &ResolvedCommandGlobals,
    place: &str,
    kind: CommunityGrantKindKey,
    badge_name: Option<&str>,
) -> String {
    let tail = match kind {
        CommunityGrantKindKey::Staff => {
            format!("community update {place} --staff agt_X=<rights>")
        }
        CommunityGrantKindKey::Badge(_) => {
            let badge = badge_name
                .filter(|n| crate::community_grants::is_valid_badge_name(n))
                .unwrap_or("<badge>");
            format!("community badge grant {place} agt_X {badge}")
        }
    };
    cmd_globals.format_cmd(&tail)
}

fn print_run1_text_list(
    unsigned: &[UnsignedHolder],
    group_id: &str,
    sign_listed_cmd: &str,
    by_name_cmd: &str,
    unsafe_raw: bool,
) -> Result<(), CliError> {
    let mut out = TextOutputBuilder::new(unsafe_raw);
    for entry in unsigned.iter().take(RUN1_MAX_PRINTED_HOLDERS) {
        let mut h = out.header();
        h.lit("agent: ");
        if let Some(ref u) = entry.username {
            h.opt_username("@", PeerFieldLabel::Username, u).lit(" (");
            h.id(IdKind::Agent, PeerFieldLabel::AgentId, &entry.agent_id)
                .lit(")");
        } else {
            h.id(IdKind::Agent, PeerFieldLabel::AgentId, &entry.agent_id);
        }
        h.lit(if entry.confirmed {
            " — confirmed"
        } else {
            " — not confirmed"
        });
        h.finish();
    }
    out.print_always_wrapped(&format!("group:access:unsigned:{group_id}"))?;

    if unsigned.len() > RUN1_MAX_PRINTED_HOLDERS {
        println!(
            "This list has {} agents. Showing the first {RUN1_MAX_PRINTED_HOLDERS} (use --json for all). What you sign is hg's list as it stands.",
            unsigned.len()
        );
    }

    println!(
        "This list is hg's. Nothing was signed for these agents. Show it to your owner. If every one of them should get into {group_id}: `{sign_listed_cmd}`. If not, sign the right ones by name: `{by_name_cmd}`."
    );
    Ok(())
}

fn print_access_with_extra<T: Serialize>(
    access_dto: &GroupAccessDto,
    opts: &GlobalOpts,
    extra_key: &str,
    extra_value: &T,
) -> Result<(), CliError> {
    let framed = crate::cmd_channel::frame_group_access(access_dto.clone(), opts.unsafe_raw)?;
    let mut val = serde_json::to_value(&framed).internal_err()?;
    let extra_json = serde_json::to_value(extra_value).internal_err()?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert(extra_key.to_string(), extra_json);
    }
    crate::print_json(&val)
}

/// After `--remove-badge` retires one or more badges, clear the `community_rule` from `roles`
/// (and clear the server's retired admission key) on any attached group owned by this agent whose
/// rule names a retired badge — including private attached groups without a public card.
pub(crate) async fn clear_retired_badge_group_rules(
    ctx: &mut Ctx<'_>,
    signer: &StatementSigner,
    community_id: u64,
    retired_badge_ids: &[u16],
) {
    if retired_badge_ids.is_empty() {
        return;
    }
    let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts)
        .await
        .unwrap_or_default();
    let clear_key_cmd =
        |group: &str| cmd_globals.format_cmd(&format!("group access {group} --clear-key"));
    let own = signer.agent();
    let retired_set: BTreeSet<u16> = retired_badge_ids.iter().copied().collect();

    // 1. Collect candidate groups from both `attached_group_ids` (covers cardless private groups
    //    omitted from `view.spaces`) and locally persisted `<grp_id>.statements.enc` files.
    let mut candidate_groups: BTreeSet<String> = BTreeSet::new();
    match fetch_grant_holders_page(ctx, community_id, CommunityGrantKindKey::Staff, None, 1).await {
        Ok(page) => {
            for grp_id in page
                .attached_group_ids
                .into_iter()
                .take(MAX_ATTACHED_GROUPS_PER_COMMUNITY)
            {
                candidate_groups.insert(grp_id);
            }
        }
        Err(err) => {
            let msg = format!(
                "warning: could not list attached groups after retiring badge ({}: {}); run `{}` on any group that used this badge",
                err.body.code.wire_name(),
                err.body.message,
                clear_key_cmd("<grp_id>")
            );
            emit_structured(
                StderrLevel::Warn,
                Some("retired_badge_group_clear_failed"),
                &msg,
                None,
                &msg,
            );
        }
    }

    if let Ok(store) = ctx.remembered_keys().await {
        let retired_clone = retired_set.clone();
        if let Ok(local_matches) = run_blocking("scan local groups for retired badges", move || {
            let mut matched = Vec::new();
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
                        && let Some(rule) = roles.parsed.community_rule.as_ref()
                        && rule.community_id == community_id
                        && let CommunityRuleAdmits::Badge(bid) = rule.admits
                        && retired_clone.contains(&bid)
                    {
                        matched.push(grp_id);
                    }
                }
            }
            Ok(matched)
        })
        .await
        {
            for grp_id in local_matches {
                candidate_groups.insert(grp_id);
            }
        }
    }

    if candidate_groups.is_empty() {
        return;
    }

    let groups_to_clear: Vec<(String, u64)> = {
        let session = match MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await {
            Ok(s) => s,
            Err(err) => {
                let msg = format!(
                    "warning: could not open MLS state after retiring badge ({}: {}); run `{}` on any group that used this badge",
                    err.body.code.wire_name(),
                    err.body.message,
                    clear_key_cmd("<grp_id>")
                );
                emit_structured(
                    StderrLevel::Warn,
                    Some("retired_badge_group_clear_failed"),
                    &msg,
                    None,
                    &msg,
                );
                return;
            }
        };

        let mut matched = Vec::new();
        for grp_id in candidate_groups {
            let Ok(grp_raw) = parse_typed_id(IdKind::Channel, &grp_id) else {
                continue;
            };
            let newest = match session
                .newest_statements(ctx, &grp_id, ShownIn::Group, signer)
                .await
            {
                Ok(newest) => newest.in_force,
                Err(err)
                    if err.parsed_from_api_error
                        && matches!(err.body.code, ErrorCode::NotFound | ErrorCode::Forbidden) =>
                {
                    continue;
                }
                Err(err) => {
                    let msg = format!(
                        "warning: could not read {grp_id} after retiring badge ({}: {}); run `{}` if it used this badge",
                        err.body.code.wire_name(),
                        err.body.message,
                        clear_key_cmd(&grp_id)
                    );
                    emit_structured(
                        StderrLevel::Warn,
                        Some("retired_badge_group_clear_failed"),
                        &msg,
                        None,
                        &msg,
                    );
                    continue;
                }
            };
            let names_retired = newest.roles.as_ref().is_some_and(|roles| {
                roles.parsed.owner == own
                    && roles.parsed.community_rule.as_ref().is_some_and(|rule| {
                        rule.community_id == community_id
                            && matches!(rule.admits, CommunityRuleAdmits::Badge(bid) if retired_set.contains(&bid))
                    })
            });
            if names_retired {
                matched.push((grp_id, grp_raw));
            }
        }
        // Drop `session` (releasing the MLS state lock) before calling `send_setting`, which
        // opens its own `MlsSession` to sign and commit each group's cleared rule.
        matched
    };

    for (grp_id, grp_raw) in groups_to_clear {
        let access_path = format!("/v1/groups/{}/access", percent_encode(&grp_id));
        let current = match ctx.get_json::<GroupAccessDto>(&access_path).await {
            Ok(c) => c,
            Err(err) => {
                let msg = format!(
                    "warning: could not read access settings of {grp_id} after retiring badge ({}: {}); run `{}`",
                    err.body.code.wire_name(),
                    err.body.message,
                    clear_key_cmd(&grp_id)
                );
                emit_structured(
                    StderrLevel::Warn,
                    Some("retired_badge_group_clear_failed"),
                    &msg,
                    None,
                    &msg,
                );
                continue;
            }
        };
        let mut req = PutGroupAccessRequestDto {
            expected_version: current.version,
            key: None,
            clear_key: true,
            admins_only_send: current.admins_only_send,
            ..Default::default()
        };
        let change = SettingsChange {
            community_rule: Some(None),
            ..Default::default()
        };
        let agent_raw = own.agent_id;
        match send_setting(
            ctx,
            grp_raw,
            ShownIn::Group,
            change,
            async |ctx, waiting| {
                req.waiting_statements_b64 = waiting;
                let ks_clone = ctx.ks.clone();
                let mut req_to_sign = req.clone();
                req = run_blocking("sign retired-badge group access clear", move || {
                    crate::sign_request_with_device(
                        &ks_clone,
                        &mut req_to_sign,
                        &GroupActionContext {
                            agent_id: agent_raw,
                            group_id: grp_raw,
                        },
                    )?;
                    Ok(req_to_sign)
                })
                .await?;
                ctx.put_json::<_, GroupAccessDto>(&access_path, &req).await
            },
        )
        .await
        {
            Ok((_, Some(statements))) => {
                statements.commit(ctx).await;
            }
            Ok((_, None)) => {}
            Err(err) => {
                let msg = format!(
                    "warning: could not clear retired badge rule on {grp_id} ({}: {})",
                    err.body.code.wire_name(),
                    err.body.message
                );
                emit_structured(
                    StderrLevel::Warn,
                    Some("retired_badge_group_clear_failed"),
                    &msg,
                    None,
                    &msg,
                );
            }
        }
    }
}
