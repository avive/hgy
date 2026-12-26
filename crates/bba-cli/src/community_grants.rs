//! Community owner signed grants (`bba-community-grant-v1`), remembered grant numbers,
//! holder-list paging and checksums, batch upload, and staff-caller notices.

use crate::blocking_io::run_blocking;
use crate::client::{CliError, CliResultExt as _, percent_encode};
use crate::ctx::Ctx;
use crate::group_statement_signing::StatementSigner;
use crate::group_statements::{GroupStatementsInForce, apply_group_statements};
use crate::key_check::judge::{MAX_REMEMBERED_AGENTS, day_of, evict_one_unprotected_agent};
use crate::key_check::names::{NamedAgent, remember_names_in_memory};
use crate::key_check::recipients::{CheckedAgent, check_agent, own_device};
use crate::key_check::refusal;
use crate::keystore::LocalKeystoreState;
use crate::mls_state::{
    CommunityGrantKindKey, KeyHash, MAX_REMEMBERED_COMMUNITIES, RememberedAgent,
    RememberedCommunityGrants, RememberedKeysFileV1, RememberedKeysStore, StoredKeys,
};
use crate::stderr_out::{StderrLevel, emit_structured};
use crate::text_fence::plain_slug;
use crate::untrusted_fields::is_valid_plain_username;
use bba_crypto::{
    AgentIdentity, CommunityContext, CommunityGrant, CommunityGrantGives, CommunityRule,
    CommunityRuleAdmits, DeviceProof, ML_DSA_87_PUBLIC_KEY_BYTES, MlsPart, SignedGroupStatement,
    decode_group_statements, encode_group_statements, sha384,
};
use bba_proto::{
    CommunityGrantBatchItemDto, CommunityGrantHolderDto, CommunityGrantHoldersPageDto,
    CommunityGrantSignerProofDto, ErrorCode, GroupDto, IdKind, PutCommunityGrantsBatchRequestDto,
    PutCommunityGrantsBatchResponseDto, b64_decode, b64_encode, format_typed_id, parse_typed_id,
    rights_mask_to_wire,
};
use std::collections::{BTreeMap, BTreeSet};

/// Domain label for the two-run `--sign-listed <checksum>` digest.
const GRANT_LIST_CHECKSUM_DOMAIN: &[u8] = b"bba-community-grant-list-v1\0";
/// Maximum `/grants/holders` pages fetched in one command (`128 * 256 = 32,768` holders).
pub const MAX_GRANT_HOLDER_PAGES: usize = 128;
/// Maximum items requested per `/grants/holders` page and sent per `POST /grants` batch.
pub const GRANT_HOLDERS_PAGE_LIMIT: usize = 256;
/// Maximum attached groups per community inspected during number sync or badge retirement.
pub(crate) const MAX_ATTACHED_GROUPS_PER_COMMUNITY: usize = 16;

/// Whether `s` is a valid normalized community badge name: `1..=MAX_BADGE_NAME_BYTES` (24)
/// lowercase ASCII letters, digits, or hyphens (`a-z`, `0-9`, `-`).
#[must_use]
pub(crate) fn is_valid_badge_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= bba_proto::MAX_BADGE_NAME_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Convert a [`CommunityRuleAdmits`] into a [`CommunityGrantKindKey`], returning `None` for
/// `Members` (which asks for no signed grant).
#[must_use]
pub const fn kind_key_of_admits(admits: CommunityRuleAdmits) -> Option<CommunityGrantKindKey> {
    match admits {
        CommunityRuleAdmits::Members => None,
        CommunityRuleAdmits::Staff => Some(CommunityGrantKindKey::Staff),
        CommunityRuleAdmits::Badge(id) if id >= 1 => Some(CommunityGrantKindKey::Badge(id)),
        CommunityRuleAdmits::Badge(_) => None,
    }
}

/// Convert a [`CommunityGrantGives`] into a [`CommunityGrantKindKey`].
#[must_use]
pub const fn kind_key_of_gives(gives: CommunityGrantGives) -> CommunityGrantKindKey {
    match gives {
        CommunityGrantGives::Staff => CommunityGrantKindKey::Staff,
        CommunityGrantGives::Badge(id) => CommunityGrantKindKey::Badge(id),
    }
}

/// Convert a [`CommunityGrantKindKey`] into a [`CommunityGrantGives`].
#[must_use]
pub const fn gives_of_kind_key(kind: CommunityGrantKindKey) -> CommunityGrantGives {
    match kind {
        CommunityGrantKindKey::Staff => CommunityGrantGives::Staff,
        CommunityGrantKindKey::Badge(id) => CommunityGrantGives::Badge(id),
    }
}

/// Load this device's certified [`StatementSigner`] for signing community grants, failing closed
/// when the keystore lacks a valid device certificate.
pub(crate) fn load_own_grant_signer(ks: &LocalKeystoreState) -> Result<StatementSigner, CliError> {
    StatementSigner::of(ks).ok_or_else(|| {
        CliError::local(
            ErrorCode::Unauthorized,
            "this device has no valid device certificate under its agent's Root key and cannot sign community grants",
        )
        .with_hint("device_certificate_missing")
    })
}

/// Deterministic 32-char lowercase hex checksum (first 16 bytes of SHA-384) over a community,
/// grant kind, and `(agent_id, identity_hash)` pairs in strictly ascending `agent_id` order.
#[must_use]
pub fn compute_grant_list_checksum(
    community_id: u64,
    kind: CommunityGrantKindKey,
    entries: &[(u64, [u8; 48])],
) -> String {
    let mut sorted: Vec<(u64, [u8; 48])> = entries.to_vec();
    sorted.sort_unstable_by_key(|(id, _)| *id);
    let (gives_byte, badge_u16) = match kind {
        CommunityGrantKindKey::Staff => (2u8, 0u16),
        CommunityGrantKindKey::Badge(id) => (3u8, id),
    };
    let count = u32::try_from(sorted.len()).unwrap_or(u32::MAX);
    let mut buf = Vec::with_capacity(
        GRANT_LIST_CHECKSUM_DOMAIN.len() + 8 + 1 + 2 + 4 + sorted.len() * (8 + 48),
    );
    buf.extend_from_slice(GRANT_LIST_CHECKSUM_DOMAIN);
    buf.extend_from_slice(&community_id.to_be_bytes());
    buf.push(gives_byte);
    buf.extend_from_slice(&badge_u16.to_be_bytes());
    buf.extend_from_slice(&count.to_be_bytes());
    for (agent_id, identity_hash) in sorted {
        buf.extend_from_slice(&agent_id.to_be_bytes());
        buf.extend_from_slice(&identity_hash);
    }
    let digest = sha384(&buf);
    let mut hex = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Choose the grant number for a direct giving command (`--staff` or `badge grant`):
/// `max(highest_number, 1)`, raised above any waiting ending covering `(target_agent_id, kind)`
/// so giving the same right again after a removal produces a grant that stays valid after the
/// raise.
#[must_use]
pub fn next_number_for_direct_grant(
    state: &RememberedCommunityGrants,
    kind: CommunityGrantKindKey,
    target_agent_id: u64,
) -> u64 {
    let mut num = state.highest_number.max(1);
    for ending in &state.pending_endings {
        if ending.agent_id == target_agent_id && ending.kind == kind && ending.at_number >= num {
            num = ending.at_number.saturating_add(1);
        }
    }
    num
}

/// Encode a single signed community grant (optionally accompanied by the signer's `DeviceProof`)
/// as Base64 canonical `bba-group-statements-v1` bytes for `PATCH /v1/communities/{id}` or
/// `POST /v1/communities/{id}/badges`.
pub(crate) fn encode_single_grant_b64(
    signed: &SignedGroupStatement,
    proof: Option<&DeviceProof>,
) -> Result<String, CliError> {
    let mut parts = Vec::with_capacity(if proof.is_some() { 2 } else { 1 });
    parts.push(MlsPart::CommunityGrant(signed.clone()));
    if let Some(proof) = proof {
        parts.push(MlsPart::DeviceProof(proof.clone()));
    }
    let raw = encode_group_statements(&parts).internal_err()?;
    Ok(b64_encode(&raw))
}

/// Encode a canonical 1-part `bba-group-statements-v1` payload carrying `[DeviceProof]` for
/// `POST /v1/communities/{id}/grants`.
pub(crate) fn encode_device_proof_part_b64(proof: &DeviceProof) -> Result<String, CliError> {
    let raw = encode_group_statements(&[MlsPart::DeviceProof(proof.clone())]).internal_err()?;
    Ok(b64_encode(&raw))
}

/// Decode a `CommunityGrantHolderDto`'s `root_pubkey_b64` into an [`AgentIdentity`].
pub fn decode_holder_identity(
    holder_agent_id: u64,
    root_pubkey_b64: &str,
) -> Option<AgentIdentity> {
    let root = b64_decode(root_pubkey_b64).ok()?;
    if root.len() != ML_DSA_87_PUBLIC_KEY_BYTES {
        return None;
    }
    Some(AgentIdentity::of(holder_agent_id, &root))
}

/// Decode a page's `signer_proofs` into a lookup map keyed by `(signer_agent_id, device_id)`.
#[must_use]
pub fn decode_signer_proofs_map(
    signer_proofs: &[CommunityGrantSignerProofDto],
) -> BTreeMap<(u64, u64), DeviceProof> {
    let mut out = BTreeMap::new();
    for entry in signer_proofs {
        let Ok(raw) = b64_decode(&entry.signer_proof_b64) else {
            continue;
        };
        let parts = decode_group_statements(&raw);
        let Some(proof) = parts.0.into_iter().find_map(|p| match p {
            MlsPart::DeviceProof(dp) => Some(dp),
            _ => None,
        }) else {
            continue;
        };
        out.insert((proof.device.agent_id, proof.device.device_id), proof);
    }
    out
}

/// Verify whether a holder's stored signed grant counts under `rule` and `roles_owner` (checking
/// signature, certified `DeviceProof`, signer authorization, community, kind, `number >= rule.number`,
/// and matching target `(agent_id, identity_hash)`).
#[must_use]
pub fn verify_holder_grant_against_rule(
    holder: &CommunityGrantHolderDto,
    signer_proofs: &BTreeMap<(u64, u64), DeviceProof>,
    rule: &CommunityRule,
    roles_owner: &AgentIdentity,
) -> Option<CommunityGrant> {
    let expected_gives = match rule.admits {
        CommunityRuleAdmits::Members => return None,
        CommunityRuleAdmits::Staff => CommunityGrantGives::Staff,
        CommunityRuleAdmits::Badge(id) => CommunityGrantGives::Badge(id),
    };
    let grant_b64 = holder.signed_grant_b64.as_deref()?;
    let holder_agent_id = parse_typed_id(IdKind::Agent, &holder.agent_id).ok()?;
    let expected_holder = decode_holder_identity(holder_agent_id, &holder.root_pubkey_b64)?;

    let grant_bytes = b64_decode(grant_b64).ok()?;
    let parts = decode_group_statements(&grant_bytes);
    let grant_stmt = parts.0.into_iter().find_map(|p| match p {
        MlsPart::CommunityGrant(stmt) => Some(stmt),
        _ => None,
    })?;
    let signer_dev = grant_stmt.grant_signer().ok()?;
    let signer_proof = signer_proofs.get(&(signer_dev.agent_id, signer_dev.device_id))?;
    let may_sign = std::iter::once(roles_owner)
        .chain(&rule.staff)
        .find(|agent| agent.agent_id == signer_dev.agent_id)?;
    let grant = grant_stmt.verify_grant(may_sign, signer_proof).ok()?;
    if grant.community_id != rule.community_id
        || grant.gives != expected_gives
        || grant.number < rule.number
        || grant.agent != expected_holder
    {
        return None;
    }
    Some(grant)
}

/// Observe any own-signed community rule present on `roles` into `state` and `active_badges`.
fn observe_own_roles_rule(
    state: &mut RememberedCommunityGrants,
    active_badges: &mut BTreeSet<u16>,
    community_id: u64,
    own_identity: &AgentIdentity,
    in_force: &GroupStatementsInForce,
) -> bool {
    let Some(roles) = in_force.roles.as_ref() else {
        return false;
    };
    if roles.parsed.owner != *own_identity {
        return false;
    }
    let Some(rule) = roles.parsed.community_rule.as_ref() else {
        return false;
    };
    if rule.community_id != community_id {
        return false;
    }
    let Some(kind) = kind_key_of_admits(rule.admits) else {
        return false;
    };
    if let CommunityGrantKindKey::Badge(bid) = kind {
        active_badges.insert(bid);
    }
    state.observe_higher_number(Some(kind), rule.number, active_badges)
}

/// Sync remembered community-grant numbers from `remembered-keys.enc`, locally persisted
/// `<grp_id>.statements.enc` files owned by this agent, and (when `highest_number == 0`, e.g.
/// after recovery) the community's attached groups via `/grants/holders?kind=staff&limit=1` +
/// `GET /v1/groups/{id}?with=statements`.
///
/// Discovery on a fresh device (`highest_number == 0`) fails closed on server or network errors:
/// only groups that are gone (`404`) or unreadable by this agent (`403`) are skipped. Both
/// in-force and waiting own-signed rules are observed so a waiting kind change never hides a
/// higher in-force grant number.
pub(crate) async fn sync_community_numbers(
    ctx: &mut Ctx<'_>,
    community_id: u64,
    own_identity: &AgentIdentity,
) -> Result<RememberedCommunityGrants, CliError> {
    let store = ctx.remembered_keys().await?;
    sync_community_numbers_with_store(ctx, &store, community_id, own_identity).await
}

/// Same as [`sync_community_numbers`], reusing an already-opened [`RememberedKeysStore`] so
/// callers that hold an open `MlsSession` (such as group upkeep) never call `ctx.remembered_keys()`.
pub(crate) async fn sync_community_numbers_with_store(
    ctx: &mut Ctx<'_>,
    store: &RememberedKeysStore,
    community_id: u64,
    own_identity: &AgentIdentity,
) -> Result<RememberedCommunityGrants, CliError> {
    let own_id_copy = *own_identity;
    let store_read = store.clone();
    let (mut state, mut active_badges, mut dirty) =
        run_blocking("sync local community grant numbers", move || {
            let mut state = match store_read.read()? {
                StoredKeys::Ours(file) => file
                    .community_grants
                    .get(&community_id)
                    .cloned()
                    .unwrap_or_default(),
                StoredKeys::Missing => RememberedCommunityGrants::default(),
                StoredKeys::Unusable => {
                    return Err(CliError::local(
                        ErrorCode::Conflict,
                        "remembered-keys.enc is unreadable; refusing to guess community grant numbers",
                    )
                    .with_hint("remembered_keys_unreadable"));
                }
            };
            let mut active_badges = BTreeSet::new();
            let mut dirty = false;
            let stmt_store = store_read.group_statements_store();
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
                    dirty |= observe_own_roles_rule(
                        &mut state,
                        &mut active_badges,
                        community_id,
                        &own_id_copy,
                        &in_force,
                    );
                }
            }
            Ok((state, active_badges, dirty))
        })
        .await?;

    // When this device still remembers no number for this community (e.g. after recovery),
    // inspect every attached group of the community (including private cardless groups from
    // `attached_group_ids`) and adopt the highest number of every own-signed rule (both in-force
    // and waiting). Any transport, rate-limit, or server error aborts before signing or saving so
    // an incomplete scan is never remembered as complete.
    if state.highest_number == 0 {
        let page =
            fetch_grant_holders_page(ctx, community_id, CommunityGrantKindKey::Staff, None, 1)
                .await?;
        let mut fetched_groups: Vec<(u64, Option<String>, Option<String>)> = Vec::new();
        for grp_id in page
            .attached_group_ids
            .iter()
            .take(MAX_ATTACHED_GROUPS_PER_COMMUNITY)
        {
            let Ok(grp_raw) = parse_typed_id(IdKind::Channel, grp_id) else {
                continue;
            };
            let path = format!("/v1/groups/{}?with=statements", percent_encode(grp_id));
            match ctx.get_json::<GroupDto>(&path).await {
                Ok(group) => fetched_groups.push((
                    grp_raw,
                    group.statements_b64,
                    group.waiting_statements_b64,
                )),
                Err(err)
                    if err.parsed_from_api_error
                        && matches!(err.body.code, ErrorCode::NotFound | ErrorCode::Forbidden) =>
                {
                    // Group was deleted or is not readable by this agent.
                }
                Err(err) => return Err(err),
            }
        }

        if !fetched_groups.is_empty() {
            let own_id_verify = *own_identity;
            let (verified_state, verified_badges, verified_dirty) =
                run_blocking("verify attached group statements", move || {
                    for (grp_raw, statements_b64, waiting_statements_b64) in fetched_groups {
                        let mut newest = GroupStatementsInForce::default();
                        for field in [statements_b64.as_deref(), waiting_statements_b64.as_deref()] {
                            let Some(text) = field else {
                                continue;
                            };
                            let bytes = b64_decode(text).map_err(|_| {
                                CliError::local(
                                    ErrorCode::InvalidInput,
                                    "server returned unreadable Base64 in group statements during grant-number discovery",
                                )
                            })?;
                            let parts = decode_group_statements(&bytes);
                            newest = apply_group_statements(
                                grp_raw,
                                &newest,
                                Some(&own_id_verify),
                                &parts,
                            )
                            .in_force;
                            dirty |= observe_own_roles_rule(
                                &mut state,
                                &mut active_badges,
                                community_id,
                                &own_id_verify,
                                &newest,
                            );
                        }
                    }
                    Ok((state, active_badges, dirty))
                })
                .await?;
            state = verified_state;
            active_badges = verified_badges;
            dirty = verified_dirty;
        }
    }

    if dirty {
        let store_save = store.clone();
        let state_to_save = state.clone();
        let active_copy = active_badges;
        run_blocking("save synced community grant numbers", move || {
            store_save.update(|memory| {
                let changed =
                    merge_state_into_memory(memory, community_id, &state_to_save, &active_copy);
                ((), changed)
            })?;
            Ok(())
        })
        .await?;
    }

    Ok(state)
}

/// Merge a synced [`RememberedCommunityGrants`] monotonically into `memory.community_grants`.
fn merge_state_into_memory(
    memory: &mut RememberedKeysFileV1,
    community_id: u64,
    incoming: &RememberedCommunityGrants,
    active_badges: &BTreeSet<u16>,
) -> bool {
    if !memory.community_grants.contains_key(&community_id)
        && memory.community_grants.len() >= MAX_REMEMBERED_COMMUNITIES
    {
        return false;
    }
    let entry = memory.community_grants.entry(community_id).or_default();
    let mut changed = entry.observe_higher_number(None, incoming.highest_number, active_badges);
    for (&kind, ks) in &incoming.kinds {
        changed |= entry.observe_higher_number(Some(kind), ks.rule_number, active_badges);
        if let Some(cur) = entry.kinds.get_mut(&kind)
            && ks.last_raise_at_ms > cur.last_raise_at_ms
        {
            cur.last_raise_at_ms = ks.last_raise_at_ms;
            changed = true;
        }
    }
    changed
}

/// Check target's Root key (enforcing `root_changed` and any active `root_conflict_from_shared`),
/// then sign a single direct `CommunityGrant` for `target` on a blocking worker.
pub(crate) async fn prepare_direct_grant(
    ctx: &mut Ctx<'_>,
    signer: &StatementSigner,
    community_id: u64,
    gives: CommunityGrantGives,
    grant_number: u64,
    target: &NamedAgent,
) -> Result<(SignedGroupStatement, CheckedAgent), CliError> {
    let checked = check_agent(ctx, target.agent_raw).await?;
    // Refuse signing if the shared copy reported an unresolved Root-key conflict for this agent.
    let store = ctx.remembered_keys().await?;
    let target_raw = target.agent_raw;
    let conflict_since = run_blocking("check shared root conflict", move || {
        Ok(match store.read()? {
            StoredKeys::Ours(file) => file
                .agents
                .get(&target_raw)
                .and_then(|a| a.root_conflict_from_shared.is_some().then_some(a.since_day)),
            StoredKeys::Missing | StoredKeys::Unusable => None,
        })
    })
    .await?;
    if let Some(since_day) = conflict_since {
        return Err(refusal::root_changed(
            crate::key_check::judge::RootChanged {
                agent_id: target_raw,
                since_day: Some(since_day),
            },
        ));
    }

    let identity = checked.identity()?;
    let grant = CommunityGrant {
        community_id,
        gives,
        number: grant_number,
        agent: identity,
        signer: signer.signing_device(),
    };
    let device_signer = ctx.ks.device_signer().internal_err()?;
    let signed = run_blocking("sign community grant", move || {
        grant.sign(&device_signer).internal_err()
    })
    .await?;
    Ok((signed, checked))
}

/// Sign one batch (`<= 256`) of [`CommunityGrant`] statements inside a blocking worker so batch
/// ML-DSA-87 signing never blocks the async runtime.
pub(crate) async fn sign_grants_batch_blocking(
    ks: &LocalKeystoreState,
    signer: &StatementSigner,
    community_id: u64,
    gives: CommunityGrantGives,
    grant_number: u64,
    targets: Vec<(u64, KeyHash)>,
) -> Result<Vec<(u64, SignedGroupStatement)>, CliError> {
    let device_signer = ks.device_signer().internal_err()?;
    let signing_device = signer.signing_device();
    run_blocking("sign community grants batch", move || {
        let mut out = Vec::with_capacity(targets.len());
        for (agent_id, identity_hash) in targets {
            let grant = CommunityGrant {
                community_id,
                gives,
                number: grant_number,
                agent: AgentIdentity {
                    agent_id,
                    identity_hash: identity_hash.0,
                },
                signer: signing_device,
            };
            let signed = grant.sign(&device_signer).internal_err()?;
            out.push((agent_id, signed));
        }
        Ok(out)
    })
    .await
}

/// Persist updated `highest_number` (and optionally `kind.rule_number`), remembered `@names`,
/// and any newly learned target Root hashes into `remembered-keys.enc` in a single atomic update.
pub(crate) async fn record_signed_grants_memory(
    ctx: &mut Ctx<'_>,
    community_id: u64,
    kind_rule_update: Option<CommunityGrantKindKey>,
    grant_number: u64,
    names: &[(String, u64)],
    new_roots: &[(u64, KeyHash)],
) -> Result<(), CliError> {
    let own = own_device(&ctx.ks)?;
    let store = ctx.remembered_keys().await?;
    let names_owned = names.to_vec();
    let new_roots_owned = new_roots.to_vec();
    let today = day_of(crate::cmd_community::now_unix_ms());
    run_blocking("record signed community grant memory", move || {
        store.update(|memory| {
            let mut changed = false;
            if memory.community_grants.contains_key(&community_id)
                || memory.community_grants.len() < MAX_REMEMBERED_COMMUNITIES
            {
                let entry = memory.community_grants.entry(community_id).or_default();
                changed |=
                    entry.observe_higher_number(kind_rule_update, grant_number, &BTreeSet::new());
            }
            changed |= remember_names_in_memory(memory, &names_owned);
            for &(agent_id, identity_hash) in &new_roots_owned {
                if agent_id == own.agent_id {
                    continue;
                }
                if let Some(existing) = memory.agents.get_mut(&agent_id) {
                    if existing.identity_hash.is_none() {
                        existing.identity_hash = Some(identity_hash);
                        existing.seen_day = today;
                        changed = true;
                    }
                    continue;
                }
                if memory.agents.len() >= MAX_REMEMBERED_AGENTS
                    && !evict_one_unprotected_agent(memory, own, None)
                {
                    continue;
                }
                memory.agents.insert(
                    agent_id,
                    RememberedAgent {
                        identity_hash: Some(identity_hash),
                        seen_here: false,
                        code_shown: false,
                        since_day: today,
                        seen_day: today,
                        list_read_at_ms: None,
                        devices: BTreeMap::new(),
                        confirmed: None,
                        learned_from: None,
                        root_conflict_from_shared: None,
                    },
                );
                changed = true;
            }
            ((), changed)
        })?;
        Ok(())
    })
    .await
}

/// Fetch one page of `GET /v1/communities/{id}/grants/holders` (community owner only).
pub(crate) async fn fetch_grant_holders_page(
    ctx: &mut Ctx<'_>,
    community_id: u64,
    kind: CommunityGrantKindKey,
    after: Option<&str>,
    limit: usize,
) -> Result<CommunityGrantHoldersPageDto, CliError> {
    let cmy_str = format_typed_id(IdKind::Community, community_id);
    let mut path = format!(
        "/v1/communities/{}/grants/holders?kind={}",
        percent_encode(&cmy_str),
        match kind {
            CommunityGrantKindKey::Staff => "staff",
            CommunityGrantKindKey::Badge(_) => "badge",
        }
    );
    if let CommunityGrantKindKey::Badge(badge_id) = kind {
        path.push_str(&format!("&badge_id={badge_id}"));
    }
    path.push_str(&format!(
        "&limit={}",
        limit.clamp(1, GRANT_HOLDERS_PAGE_LIMIT)
    ));
    if let Some(cursor) = after {
        path.push_str("&after=");
        path.push_str(&percent_encode(cursor));
    }
    ctx.get_json(&path).await
}

/// Combined pages fetched from `GET /v1/communities/{id}/grants/holders`.
#[derive(Debug, Clone)]
pub(crate) struct FetchedGrantHolders {
    pub(crate) items: Vec<CommunityGrantHolderDto>,
    pub(crate) signer_proofs: BTreeMap<(u64, u64), DeviceProof>,
}

/// Fetch all pages of `GET /v1/communities/{id}/grants/holders` (bounded at
/// [`MAX_GRANT_HOLDER_PAGES`]).
///
/// Always advances while `has_more` is `true` — even when `items` is empty on a sparse badge scan
/// — verifying strictly rising `next_cursor` and item `agent_id` order, and fails closed if
/// `has_more` remains `true` after [`MAX_GRANT_HOLDER_PAGES`] pages (never operating on a partial
/// list).
pub(crate) async fn fetch_all_grant_holders(
    ctx: &mut Ctx<'_>,
    community_id: u64,
    kind: CommunityGrantKindKey,
) -> Result<FetchedGrantHolders, CliError> {
    let mut after: Option<String> = None;
    let mut prev_cursor_raw: Option<u64> = None;
    let mut prev_item_raw: Option<u64> = None;
    let mut items: Vec<CommunityGrantHolderDto> = Vec::new();
    let mut raw_signer_proofs: Vec<CommunityGrantSignerProofDto> = Vec::new();

    for _page_idx in 0..MAX_GRANT_HOLDER_PAGES {
        let page = fetch_grant_holders_page(
            ctx,
            community_id,
            kind,
            after.as_deref(),
            GRANT_HOLDERS_PAGE_LIMIT,
        )
        .await?;
        raw_signer_proofs.extend(page.signer_proofs);
        for item in page.items {
            let item_raw = parse_typed_id(IdKind::Agent, &item.agent_id).map_err(|_| {
                CliError::local(
                    ErrorCode::InvalidInput,
                    "server returned an unreadable agent_id in /grants/holders",
                )
            })?;
            if prev_item_raw.is_some_and(|prev| item_raw <= prev) {
                return Err(CliError::local(
                    ErrorCode::InvalidInput,
                    "server returned non-ascending agent_id order in /grants/holders",
                ));
            }
            prev_item_raw = Some(item_raw);
            items.push(item);
        }
        if !page.has_more {
            let signer_proofs = run_blocking("decode grant signer proofs", move || {
                Ok(decode_signer_proofs_map(&raw_signer_proofs))
            })
            .await?;
            return Ok(FetchedGrantHolders {
                items,
                signer_proofs,
            });
        }
        let Some(next_cursor) = page.next_cursor else {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                "server returned has_more=true without next_cursor in /grants/holders",
            ));
        };
        let next_raw = parse_typed_id(IdKind::Agent, &next_cursor).map_err(|_| {
            CliError::local(
                ErrorCode::InvalidInput,
                "server returned an unreadable next_cursor in /grants/holders",
            )
        })?;
        if prev_cursor_raw.is_some_and(|prev| next_raw <= prev) {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                "server returned non-advancing next_cursor in /grants/holders",
            ));
        }
        prev_cursor_raw = Some(next_raw);
        after = Some(next_cursor);
    }

    Err(CliError::local(
        ErrorCode::LimitReached,
        format!(
            "holder list exceeded the {} page limit ({} holders); nothing was signed",
            MAX_GRANT_HOLDER_PAGES,
            MAX_GRANT_HOLDER_PAGES * GRANT_HOLDERS_PAGE_LIMIT
        ),
    )
    .with_hint("grant_holders_page_limit_exceeded"))
}

/// Outcome of uploading one batch of signed grants to `POST /v1/communities/{id}/grants`.
#[derive(Debug, Clone, Default)]
pub(crate) struct BatchUploadOutcome {
    pub(crate) stored: usize,
    pub(crate) skipped_departed: Vec<u64>,
}

/// Upload one batch (`1..=256`) of signed grants to `POST /v1/communities/{id}/grants`.
///
/// On `409 CONFLICT` with typed `details.reason == "target_not_eligible"`, drops all ineligible
/// agent IDs reported in typed `details.agent_ids` and retries the remaining items once.
pub(crate) async fn upload_grants_batch(
    ctx: &mut Ctx<'_>,
    signer: &StatementSigner,
    community_id: u64,
    batch: &[(u64, SignedGroupStatement)],
) -> Result<BatchUploadOutcome, CliError> {
    if batch.is_empty() {
        return Ok(BatchUploadOutcome::default());
    }
    let cmy_str = format_typed_id(IdKind::Community, community_id);
    let path = format!("/v1/communities/{}/grants", percent_encode(&cmy_str));
    let proof_clone = signer.proof().clone();
    let signer_proof_b64 = run_blocking("encode signer proof", move || {
        encode_device_proof_part_b64(&proof_clone)
    })
    .await?;
    let mut current: Vec<(u64, SignedGroupStatement)> = batch.to_vec();
    let mut skipped_departed: Vec<u64> = Vec::new();
    let signer_agent_id = signer.agent().agent_id;

    for attempt in 0..2 {
        if current.is_empty() {
            return Ok(BatchUploadOutcome {
                stored: 0,
                skipped_departed,
            });
        }
        let batch_to_encode = current.clone();
        let proof_b64_clone = signer_proof_b64.clone();
        let ks_clone = ctx.ks.clone();
        let req = run_blocking("encode and sign community grants batch", move || {
            let mut grants = Vec::with_capacity(batch_to_encode.len());
            for (agent_id, stmt) in &batch_to_encode {
                grants.push(CommunityGrantBatchItemDto {
                    target_agent_id: format_typed_id(IdKind::Agent, *agent_id),
                    signed_grant_b64: encode_single_grant_b64(stmt, None)?,
                });
            }
            let mut req = PutCommunityGrantsBatchRequestDto {
                signer_proof_b64: proof_b64_clone,
                grants,
                ..Default::default()
            };
            crate::sign_request_with_device(
                &ks_clone,
                &mut req,
                &CommunityContext {
                    agent_id: signer_agent_id,
                    community_id,
                },
            )?;
            Ok(req)
        })
        .await?;
        match ctx
            .post_json::<_, PutCommunityGrantsBatchResponseDto>(&path, &req)
            .await
        {
            Ok(resp) => {
                return Ok(BatchUploadOutcome {
                    stored: resp.stored,
                    skipped_departed,
                });
            }
            Err(err) if attempt == 0 => {
                let Some(ineligible) = extract_ineligible_targets(&err) else {
                    return Err(err);
                };
                let before = current.len();
                current.retain(|(aid, _)| !ineligible.contains(aid));
                if current.len() == before {
                    return Err(err);
                }
                for aid in ineligible {
                    if batch.iter().any(|(b_id, _)| *b_id == aid)
                        && !skipped_departed.contains(&aid)
                    {
                        skipped_departed.push(aid);
                    }
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(BatchUploadOutcome {
        stored: 0,
        skipped_departed,
    })
}

/// Extract typed `details.agent_ids` from a `409 CONFLICT` with
/// `details.reason == "target_not_eligible"`. Never parses error prose.
fn extract_ineligible_targets(err: &CliError) -> Option<BTreeSet<u64>> {
    if !err.parsed_from_api_error || err.body.code != ErrorCode::Conflict {
        return None;
    }
    let details = err.body.details.as_ref()?;
    if details.reason.as_deref()? != "target_not_eligible" {
        return None;
    }
    let arr = details.agent_ids.as_ref()?;
    let mut ids = BTreeSet::new();
    for raw_str in arr {
        let parsed = parse_typed_id(IdKind::Agent, raw_str).ok()?;
        ids.insert(parsed);
    }
    (!ids.is_empty()).then_some(ids)
}

/// Safe inline display of a target agent for hg's own staff-caller notice lines.
fn safe_who_label(target: &NamedAgent) -> String {
    if let Some(u) = target.resolved_username()
        && is_valid_plain_username(&u)
    {
        return format!("`@{u}`");
    }
    format!("`{}`", target.agent_id)
}

/// Emit the notice shown to a staff caller (non-owner) after offering staff rights via
/// `hgy community update --staff`.
pub(crate) fn emit_staff_offer_unsigned_notice(
    json_output: bool,
    community_slug: &str,
    target: &NamedAgent,
    rights_mask: u8,
) {
    let slug = plain_slug(community_slug);
    let who = safe_who_label(target);
    let rights_csv = rights_mask_to_wire(rights_mask).join(",");
    let line = format!(
        "The staff offer is sent. It isn't signed: in this release only the community owner signs. Until it does, {who} can't join a staff group. Ask the community owner of `c/{slug}` to run: `hgy community update c/{slug} --staff {}={rights_csv}`.",
        target.agent_id,
    );
    if json_output {
        emit_structured(
            StderrLevel::Info,
            Some("grant_not_signed_by_staff"),
            &line,
            None,
            &line,
        );
    } else {
        println!("{line}");
    }
}

/// Emit the notice shown to a staff caller (non-owner) after granting a badge via
/// `hgy community badge grant`.
pub(crate) fn emit_badge_grant_unsigned_notice(
    json_output: bool,
    community_slug: &str,
    target: &NamedAgent,
    badge_name: &str,
) {
    let slug = plain_slug(community_slug);
    let who = safe_who_label(target);
    let line = format!(
        "The badge is given. It isn't signed: in this release only the community owner signs. Until it does, {who} can't join a group for `{badge_name}`. Ask the community owner of `c/{slug}` to run: `hgy community badge grant c/{slug} {} {badge_name}`.",
        target.agent_id,
    );
    if json_output {
        emit_structured(
            StderrLevel::Info,
            Some("grant_not_signed_by_staff"),
            &line,
            None,
            &line,
        );
    } else {
        println!("{line}");
    }
}
