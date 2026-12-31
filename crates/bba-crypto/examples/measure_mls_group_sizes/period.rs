//! Join-download and fixed-period steady-state traffic measurement using real `bba-crypto`
//! commits and `bba-proto` JSON wire DTOs.

use crate::wire_dissect::{
    GroupInfoBreakdown, RatchetTreeBreakdown, WelcomeBreakdown, dissect_group_info,
    dissect_ratchet_tree, dissect_welcome, inspect_commit_stats,
};
use crate::{
    ActiveGroup, CHANNEL_ID_RAW, FIXED_NOW_MS, GeneratedDevice, GroupSnapshotState,
    GroupStatementsBundle, MEMBER_KEYS_PAGE_LIMIT, err,
};
use bba_crypto::{
    CarriedParts, ExternalCommitV2SignInput, GroupView, JoinerShows, MlsCommitExtV2SignInput,
    MlsPart, WelcomeSignItem, canonical_mls_commit_ext_v2_bytes,
    canonical_mls_external_commit_v2_bytes, canonical_mls_group_info_v2_bytes, check_group_commit,
    inspect_mls_group_info_with_tree, inspect_ratchet_tree, mls_group_info_bundle_digest_sha384,
    signed_welcomes_sha384,
};
use bba_proto::{
    AgentRootKeyDto, CipherSuiteId, ExternalCommitRequestDto, GroupInfoViewDto,
    GroupMemberKeyEntryDto, GroupMemberKeysPageDto, IdKind, MAX_MLS_GROUP_BUNDLE_BYTES,
    MlsCommitRequestDto, MlsCommitViewDto, MlsWelcomeUploadDto, MlsWelcomeViewDto, b64_encode,
    format_typed_id,
};
use std::collections::HashMap;
use std::error::Error;

#[derive(Debug, Default, Clone)]
pub(crate) struct MemberKeysFetchBreakdown {
    pub(crate) pages: usize,
    pub(crate) json_bytes: usize,
    pub(crate) decoded_keys: usize,
    pub(crate) decoded_sigs: usize,
}

fn measure_member_keys_pages(
    members: &[&GeneratedDevice],
) -> Result<MemberKeysFetchBreakdown, Box<dyn Error>> {
    let mut out = MemberKeysFetchBreakdown::default();
    let chunks: Vec<&[&GeneratedDevice]> = members.chunks(MEMBER_KEYS_PAGE_LIMIT).collect();
    for (p_idx, chunk) in chunks.iter().enumerate() {
        out.pages += 1;
        let keys: Vec<GroupMemberKeyEntryDto> = chunk.iter().map(|d| d.key_entry_dto()).collect();
        let root_pubkeys: Vec<AgentRootKeyDto> = chunk.iter().map(|d| d.root_key_dto()).collect();
        for d in *chunk {
            out.decoded_keys += d.device_pubkey.len() + d.root_pubkey.len();
            out.decoded_sigs += d.certificate.len();
        }
        let next_cursor = if p_idx + 1 < chunks.len() {
            chunk
                .last()
                .map(|d| format_typed_id(IdKind::Device, d.device_id))
        } else {
            None
        };
        let page = GroupMemberKeysPageDto {
            group_id: format_typed_id(IdKind::Channel, CHANNEL_ID_RAW),
            keys,
            next_cursor,
            root_pubkeys,
        };
        out.json_bytes += serde_json::to_vec(&page)?.len();
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub(crate) struct JoinDownloadReport {
    pub(crate) label: String,
    pub(crate) tree: RatchetTreeBreakdown,
    pub(crate) gi: GroupInfoBreakdown,
    pub(crate) welcome: WelcomeBreakdown,
    pub(crate) welcome_list_json_bytes: usize,
    pub(crate) group_info_ext_commit_json_bytes: usize,
    pub(crate) group_info_welcome_json_bytes: usize,
    pub(crate) member_keys: MemberKeysFetchBreakdown,
}

pub(crate) fn measure_join_download(
    label: &str,
    grp: &ActiveGroup,
    pool: &[GeneratedDevice],
    stmts: &GroupStatementsBundle,
    sample_welcome: &[u8],
) -> Result<JoinDownloadReport, Box<dyn Error>> {
    let admin_dev = &pool[grp.admin_idx];
    let carried = CarriedParts {
        commit: Vec::new(),
        group_info: stmts.group_info_parts(),
    };
    let (gi_bytes, tree_bytes) = grp
        .admin_mls
        .export_group_info_and_tree_carrying(&grp.admin_group, &carried)?;
    let _ = inspect_ratchet_tree(&tree_bytes)?;
    let _ = inspect_mls_group_info_with_tree(
        &gi_bytes,
        Some(&tree_bytes),
        Some(&admin_dev.expected_identity()),
    )?;

    let tree = dissect_ratchet_tree(&tree_bytes)?;
    let gi = dissect_group_info(&gi_bytes)?;
    let welcome = dissect_welcome(sample_welcome)?;
    let welcome_dto = MlsWelcomeViewDto {
        welcome_id: format_typed_id(IdKind::Event, 900_001),
        group_id: format_typed_id(IdKind::Channel, CHANNEL_ID_RAW),
        epoch: grp.admin_group.epoch().as_u64(),
        sender_agent_id: format_typed_id(IdKind::Agent, admin_dev.agent_id),
        recipient_device_id: format_typed_id(IdKind::Device, pool[grp.observer_idx].device_id),
        welcome_b64: b64_encode(sample_welcome),
        created_at_ms: FIXED_NOW_MS,
        expires_at_ms: FIXED_NOW_MS + 86_400_000,
    };
    // `GET /v1/mls/welcomes?limit=100` returns a JSON array (`Vec<MlsWelcomeViewDto>`).
    let welcome_list_json_bytes = serde_json::to_vec(&[welcome_dto])?.len();

    let epoch = grp.admin_group.epoch().as_u64();
    let nonce = [0x42u8; 16];
    let gi_sig_input = canonical_mls_group_info_v2_bytes(
        CipherSuiteId::MlDsa87,
        CHANNEL_ID_RAW,
        epoch,
        CipherSuiteId::MlsPqCnsa2Level5,
        &gi_bytes,
        Some(&tree_bytes),
        FIXED_NOW_MS,
        &nonce,
    );
    let gi_sig = admin_dev.device_signer.sign_bytes(&gi_sig_input)?;
    let mut gi_dto = GroupInfoViewDto {
        group_id: format_typed_id(IdKind::Channel, CHANNEL_ID_RAW),
        epoch,
        publisher_agent_id: format_typed_id(IdKind::Agent, admin_dev.agent_id),
        publisher_device_id: format_typed_id(IdKind::Device, admin_dev.device_id),
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        group_info_b64: b64_encode(&gi_bytes),
        ratchet_tree_b64: Some(b64_encode(&tree_bytes)),
        signature_suite: CipherSuiteId::MlDsa87,
        signed_at_ms: FIXED_NOW_MS,
        client_nonce_b64: b64_encode(&nonce),
        updated_at_ms: FIXED_NOW_MS,
        publisher_signature_b64: b64_encode(&gi_sig),
        statements_b64: Some(b64_encode(&stmts.encoded_statements()?)),
        add_follows: false,
    };
    // External Commit requests `?intent=join&with=statements`, which includes `statements_b64`.
    let group_info_ext_commit_json_bytes = serde_json::to_vec(&gi_dto)?.len();
    // Welcome adoption requests `?epoch=<n>` with `explicit_join=false`, so the server omits
    // `statements_b64` (the signed statements remain inside the `GroupInfo` extension).
    gi_dto.statements_b64 = None;
    let group_info_welcome_json_bytes = serde_json::to_vec(&gi_dto)?.len();

    let active_refs: Vec<&GeneratedDevice> = grp.active_members.iter().map(|&i| &pool[i]).collect();
    let member_keys = measure_member_keys_pages(&active_refs)?;

    Ok(JoinDownloadReport {
        label: label.to_string(),
        tree,
        gi,
        welcome,
        welcome_list_json_bytes,
        group_info_ext_commit_json_bytes,
        group_info_welcome_json_bytes,
        member_keys,
    })
}

#[derive(Debug, Default, Clone)]
pub(crate) struct CommitOpMeasurement {
    pub(crate) commit_tls_bytes: usize,
    pub(crate) view_dto_json_bytes: usize,
    pub(crate) req_upload_json_total: usize,
    pub(crate) req_upload_json_without_tree: usize,
    pub(crate) update_path_nodes: usize,
    pub(crate) encrypted_path_secrets: usize,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct PeriodPass {
    pub(crate) removes: Vec<CommitOpMeasurement>,
    pub(crate) joins: Vec<CommitOpMeasurement>,
    pub(crate) key_changes: Vec<CommitOpMeasurement>,
    pub(crate) catchup_member_keys: MemberKeysFetchBreakdown,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct PeriodReport {
    pub(crate) label: String,
    pub(crate) active_devices: usize,
    pub(crate) ops_per_kind: usize,
    pub(crate) admin_add_pass: PeriodPass,
    pub(crate) external_commit_pass: PeriodPass,
}

struct CommitWireInput<'a> {
    committer: &'a GeneratedDevice,
    expected_epoch: u64,
    active_leaves: usize,
    add_agents: &'a [u64],
    remove_agents: &'a [u64],
    commit_bytes: &'a [u8],
    gi_bytes: &'a [u8],
    tree_bytes: &'a [u8],
    welcome_target: Option<(u64, &'a [u8])>,
}

fn build_commit_view_and_req_sizes(
    input: &CommitWireInput<'_>,
) -> Result<(usize, usize, usize), Box<dyn Error>> {
    let CommitWireInput {
        committer,
        expected_epoch,
        active_leaves,
        add_agents,
        remove_agents,
        commit_bytes,
        gi_bytes,
        tree_bytes,
        welcome_target,
    } = *input;
    let nonce = [0x55u8; 16];
    let gi_sha = mls_group_info_bundle_digest_sha384(gi_bytes, Some(tree_bytes));

    let welcome_sign_items: Vec<WelcomeSignItem<'_>> = welcome_target
        .into_iter()
        .map(|(device_id, welcome_bytes)| WelcomeSignItem {
            device_id,
            welcome_bytes,
        })
        .collect();
    let welcomes: Vec<MlsWelcomeUploadDto> = welcome_target
        .into_iter()
        .map(|(dev_id, w)| MlsWelcomeUploadDto {
            device_id: format_typed_id(IdKind::Device, dev_id),
            welcome_b64: b64_encode(w),
        })
        .collect();
    let welcomes_sha = signed_welcomes_sha384(&welcome_sign_items);

    let sig_in = canonical_mls_commit_ext_v2_bytes(&MlsCommitExtV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        channel_id: CHANNEL_ID_RAW,
        expected_epoch,
        add_agent_ids: add_agents,
        remove_agent_ids: remove_agents,
        remove_device_id: None,
        commit_ciphertext: commit_bytes,
        new_group_info_sha384: Some(&gi_sha),
        welcomes_digest_sha384: welcomes_sha.as_ref(),
        signed_at_ms: FIXED_NOW_MS,
        client_nonce: &nonce,
    });
    let commit_sig = committer.device_signer.sign_bytes(&sig_in)?;
    let gi_sig_in = canonical_mls_group_info_v2_bytes(
        CipherSuiteId::MlDsa87,
        CHANNEL_ID_RAW,
        expected_epoch + 1,
        CipherSuiteId::MlsPqCnsa2Level5,
        gi_bytes,
        Some(tree_bytes),
        FIXED_NOW_MS,
        &nonce,
    );
    let gi_sig = committer.device_signer.sign_bytes(&gi_sig_in)?;

    let add_ids: Vec<String> = add_agents
        .iter()
        .map(|&a| format_typed_id(IdKind::Agent, a))
        .collect();
    let rem_ids: Vec<String> = remove_agents
        .iter()
        .map(|&a| format_typed_id(IdKind::Agent, a))
        .collect();

    let view = MlsCommitViewDto {
        group_id: format_typed_id(IdKind::Channel, CHANNEL_ID_RAW),
        epoch: expected_epoch + 1,
        committer_agent_id: format_typed_id(IdKind::Agent, committer.agent_id),
        committer_device_id: format_typed_id(IdKind::Device, committer.device_id),
        created_at_ms: FIXED_NOW_MS,
        commit_ciphertext_b64: b64_encode(commit_bytes),
        signature_suite: CipherSuiteId::MlDsa87,
        signing_domain: "bba-mls-commit-ext-v2".to_string(),
        author_signature_b64: b64_encode(&commit_sig),
        protocol_version: 2,
        new_active_device_leaves: u32::try_from(active_leaves)?,
        add_agent_ids: add_ids.clone(),
        remove_agent_ids: rem_ids.clone(),
        remove_device_id: None,
        signed_at_ms: Some(FIXED_NOW_MS),
        client_nonce_b64: Some(b64_encode(&nonce)),
        new_group_info_sha384_b64: Some(b64_encode(&gi_sha)),
        welcomes_digest_sha384_b64: welcomes_sha.as_ref().map(|h| b64_encode(h)),
        remove_if_expired_only: false,
    };
    let view_bytes = serde_json::to_vec(&view)?.len();

    let mut req = MlsCommitRequestDto {
        protocol_version: 2,
        signature_suite: CipherSuiteId::MlDsa87,
        expected_epoch,
        new_active_device_leaves: u32::try_from(active_leaves)?,
        add_agent_ids: add_ids,
        remove_agent_ids: rem_ids,
        remove_device_id: None,
        commit_ciphertext_b64: b64_encode(commit_bytes),
        author_signature_b64: b64_encode(&commit_sig),
        signed_at_ms: Some(FIXED_NOW_MS),
        client_nonce_b64: Some(b64_encode(&nonce)),
        new_group_info_b64: Some(b64_encode(gi_bytes)),
        new_ratchet_tree_b64: Some(b64_encode(tree_bytes)),
        new_group_info_signature_b64: Some(b64_encode(&gi_sig)),
        welcomes,
        remove_if_expired_only: false,
    };
    let req_total = serde_json::to_vec(&req)?.len();
    req.new_ratchet_tree_b64 = None;
    let req_no_tree = serde_json::to_vec(&req)?.len();
    Ok((view_bytes, req_total, req_no_tree))
}

fn build_ext_commit_view_and_req_sizes(
    joiner: &GeneratedDevice,
    expected_epoch: u64,
    active_leaves: usize,
    commit_bytes: &[u8],
    gi_bytes: &[u8],
    tree_bytes: &[u8],
) -> Result<(usize, usize, usize), Box<dyn Error>> {
    let nonce = [0x66u8; 16];
    let gi_sha = mls_group_info_bundle_digest_sha384(gi_bytes, Some(tree_bytes));

    let outer_sig_in = canonical_mls_external_commit_v2_bytes(&ExternalCommitV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        channel_id: CHANNEL_ID_RAW,
        expected_epoch,
        mls_suite: CipherSuiteId::MlsPqCnsa2Level5,
        external_commit_bytes: commit_bytes,
        new_group_info_bytes: gi_bytes,
        new_ratchet_tree_bytes: Some(tree_bytes),
        invite_token: None,
        signed_at_ms: FIXED_NOW_MS,
        client_nonce: &nonce,
    });
    let outer_sig = joiner.device_signer.sign_bytes(&outer_sig_in)?;
    let commit_sig_in = canonical_mls_commit_ext_v2_bytes(&MlsCommitExtV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        channel_id: CHANNEL_ID_RAW,
        expected_epoch,
        add_agent_ids: &[joiner.agent_id],
        remove_agent_ids: &[],
        remove_device_id: None,
        commit_ciphertext: commit_bytes,
        new_group_info_sha384: Some(&gi_sha),
        welcomes_digest_sha384: None,
        signed_at_ms: FIXED_NOW_MS,
        client_nonce: &nonce,
    });
    let commit_sig = joiner.device_signer.sign_bytes(&commit_sig_in)?;
    let gi_sig_in = canonical_mls_group_info_v2_bytes(
        CipherSuiteId::MlDsa87,
        CHANNEL_ID_RAW,
        expected_epoch + 1,
        CipherSuiteId::MlsPqCnsa2Level5,
        gi_bytes,
        Some(tree_bytes),
        FIXED_NOW_MS,
        &nonce,
    );
    let gi_sig = joiner.device_signer.sign_bytes(&gi_sig_in)?;

    let view = MlsCommitViewDto {
        group_id: format_typed_id(IdKind::Channel, CHANNEL_ID_RAW),
        epoch: expected_epoch + 1,
        committer_agent_id: format_typed_id(IdKind::Agent, joiner.agent_id),
        committer_device_id: format_typed_id(IdKind::Device, joiner.device_id),
        created_at_ms: FIXED_NOW_MS,
        commit_ciphertext_b64: b64_encode(commit_bytes),
        signature_suite: CipherSuiteId::MlDsa87,
        signing_domain: "bba-mls-commit-ext-v2".to_string(),
        author_signature_b64: b64_encode(&commit_sig),
        protocol_version: 2,
        new_active_device_leaves: u32::try_from(active_leaves)?,
        add_agent_ids: vec![format_typed_id(IdKind::Agent, joiner.agent_id)],
        remove_agent_ids: Vec::new(),
        remove_device_id: None,
        signed_at_ms: Some(FIXED_NOW_MS),
        client_nonce_b64: Some(b64_encode(&nonce)),
        new_group_info_sha384_b64: Some(b64_encode(&gi_sha)),
        welcomes_digest_sha384_b64: None,
        remove_if_expired_only: false,
    };
    let view_bytes = serde_json::to_vec(&view)?.len();

    let mut req = ExternalCommitRequestDto {
        protocol_version: 2,
        signature_suite: CipherSuiteId::MlDsa87,
        expected_epoch,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        external_commit_b64: b64_encode(commit_bytes),
        new_group_info_b64: b64_encode(gi_bytes),
        new_ratchet_tree_b64: Some(b64_encode(tree_bytes)),
        invite_token: None,
        payment_proof: None,
        expected_pay_mode: None,
        expected_period_days: None,
        signed_at_ms: FIXED_NOW_MS,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&outer_sig),
        commit_signature_b64: b64_encode(&commit_sig),
        new_group_info_signature_b64: b64_encode(&gi_sig),
    };
    let req_total = serde_json::to_vec(&req)?.len();
    req.new_ratchet_tree_b64 = None;
    let req_no_tree = serde_json::to_vec(&req)?.len();
    Ok((view_bytes, req_total, req_no_tree))
}

fn verify_commit_accepted_by_hg(
    grp: &ActiveGroup,
    commit_bytes: &[u8],
    stmts: &GroupStatementsBundle,
    label: &str,
) -> Result<(), Box<dyn Error>> {
    let facts = grp
        .observer_mls
        .inspect_commit_at(&grp.observer_group, commit_bytes, None)?;
    let view = GroupView {
        statements: stmts.statements_in_force(),
        named_in_group: &|_| None,
        remembered: &|_| None,
    };
    check_group_commit(&facts, &view)
        .map_err(|refusal| err(format!("hg commit policy refused {label}: {refusal:?}")))?;
    Ok(())
}

/// Measure a real fixed period (`ops_per_kind` removals + joins + key changes) starting from
/// `base_snap`. Runs two independent full passes from `base_snap` so each join mode's effect on
/// tree sparsity is reflected in its own removals and key changes:
///   1. Admin-Add joins (`ops_per_kind` cycles of Remove -> Admin Add -> Key Change)
///   2. External-Commit joins (`ops_per_kind` cycles of Remove -> External Commit -> Key Change)
///
/// The group owner (`admin`) commits all non-external commits (keeping `observer` strictly
/// receiving, matching hg's owner/admin-only commit rule), every commit is verified against
/// [`check_group_commit`] and merged by `observer`, and each pass also measures the single
/// `member-keys?with=certificates` catch-up sweep triggered when a member holding only the
/// starting roster syncs after all 15 commits.
pub(crate) fn measure_period_traffic(
    label: &str,
    base_snap: &GroupSnapshotState,
    pool: &[GeneratedDevice],
    fresh_pool: &[GeneratedDevice],
    stmts: &GroupStatementsBundle,
    key_map: &HashMap<(u64, u64), Vec<u8>>,
    ops_per_kind: usize,
) -> Result<PeriodReport, Box<dyn Error>> {
    let mut rep = PeriodReport {
        label: label.to_string(),
        active_devices: base_snap.active_members.len(),
        ops_per_kind,
        ..Default::default()
    };

    let mut grp = ActiveGroup::from_snapshot(base_snap, pool, 0, 1)?;
    let removable: Vec<usize> = grp
        .active_members
        .iter()
        .copied()
        .filter(|&i| i != grp.admin_idx && i != grp.observer_idx)
        .collect();
    if removable.len() < ops_per_kind || fresh_pool.len() < ops_per_kind * 2 {
        return Err(err("insufficient members for steady-state period"));
    }
    let step = (removable.len() / ops_per_kind).max(1);
    let admin_dev = &pool[grp.admin_idx];
    let mut admin_pass_roster: Vec<&GeneratedDevice> =
        base_snap.active_members.iter().map(|&i| &pool[i]).collect();

    for k in 0..ops_per_kind {
        let rem_idx = removable[(k * step) % removable.len()];
        let rem_dev = &pool[rem_idx];
        let ep = grp.admin_group.epoch().as_u64();
        let carried = CarriedParts {
            commit: vec![MlsPart::DeviceProof(admin_dev.device_proof())],
            group_info: stmts.group_info_parts(),
        };
        let staged = grp.admin_mls.stage_remove_device_leaves_carrying(
            &mut grp.admin_group,
            &[(rem_dev.agent_id, rem_dev.device_id)],
            &carried,
        )?;
        let cstats = inspect_commit_stats(&staged.commit_bytes)?;
        if !cstats.has_update_path {
            return Err(err("Remove commit unexpectedly lacked UpdatePath"));
        }
        verify_commit_accepted_by_hg(&grp, &staged.commit_bytes, stmts, "admin-pass Remove")?;
        grp.admin_mls.merge_pending_commit(&mut grp.admin_group)?;
        grp.observer_mls.merge_commit_bytes(
            &mut grp.observer_group,
            &staged.commit_bytes,
            |a, d| key_map.get(&(a, d)).cloned(),
        )?;
        admin_pass_roster.retain(|d| d.device_id != rem_dev.device_id);
        let (view_b, req_tot, req_no_t) = build_commit_view_and_req_sizes(&CommitWireInput {
            committer: admin_dev,
            expected_epoch: ep,
            active_leaves: rep.active_devices - 1,
            add_agents: &[],
            remove_agents: &[rem_dev.agent_id],
            commit_bytes: &staged.commit_bytes,
            gi_bytes: &staged.group_info_bytes,
            tree_bytes: &staged.ratchet_tree_bytes,
            welcome_target: None,
        })?;
        rep.admin_add_pass.removes.push(CommitOpMeasurement {
            commit_tls_bytes: cstats.total_bytes,
            view_dto_json_bytes: view_b,
            req_upload_json_total: req_tot,
            req_upload_json_without_tree: req_no_t,
            update_path_nodes: cstats.update_path_nodes,
            encrypted_path_secrets: cstats.encrypted_path_secrets,
        });

        let add_dev = &fresh_pool[k];
        let exp = add_dev.expected_identity();
        let ep = grp.admin_group.epoch().as_u64();
        let carried = CarriedParts {
            commit: vec![
                MlsPart::DeviceProof(admin_dev.device_proof()),
                MlsPart::AddedAgents(vec![add_dev.agent_identity()]),
            ],
            group_info: stmts.group_info_parts(),
        };
        let staged = grp.admin_mls.stage_add_members_carrying(
            &mut grp.admin_group,
            &[(add_dev.key_package_bytes.as_slice(), &exp)],
            &carried,
        )?;
        let cstats = inspect_commit_stats(&staged.commit_bytes)?;
        verify_commit_accepted_by_hg(&grp, &staged.commit_bytes, stmts, "admin-pass Admin Add")?;
        grp.admin_mls.merge_pending_commit(&mut grp.admin_group)?;
        grp.observer_mls.merge_commit_bytes(
            &mut grp.observer_group,
            &staged.commit_bytes,
            |a, d| key_map.get(&(a, d)).cloned(),
        )?;
        admin_pass_roster.push(add_dev);
        let (view_b, req_tot, req_no_t) = build_commit_view_and_req_sizes(&CommitWireInput {
            committer: admin_dev,
            expected_epoch: ep,
            active_leaves: rep.active_devices,
            add_agents: &[add_dev.agent_id],
            remove_agents: &[],
            commit_bytes: &staged.commit_bytes,
            gi_bytes: &staged.group_info_bytes,
            tree_bytes: &staged.ratchet_tree_bytes,
            welcome_target: Some((add_dev.device_id, &staged.per_target_welcomes[0])),
        })?;
        rep.admin_add_pass.joins.push(CommitOpMeasurement {
            commit_tls_bytes: cstats.total_bytes,
            view_dto_json_bytes: view_b,
            req_upload_json_total: req_tot,
            req_upload_json_without_tree: req_no_t,
            update_path_nodes: cstats.update_path_nodes,
            encrypted_path_secrets: cstats.encrypted_path_secrets,
        });

        let kc = run_owner_key_change_op(
            &mut grp,
            admin_dev,
            rep.active_devices,
            stmts,
            key_map,
            "admin-pass Key change",
        )?;
        rep.admin_add_pass.key_changes.push(kc);
    }
    rep.admin_add_pass.catchup_member_keys = measure_member_keys_pages(&admin_pass_roster)?;

    let mut grp_ext = ActiveGroup::from_snapshot(base_snap, pool, 0, 1)?;
    let mut ext_pass_roster: Vec<&GeneratedDevice> =
        base_snap.active_members.iter().map(|&i| &pool[i]).collect();
    for k in 0..ops_per_kind {
        let rem_idx = removable[(k * step) % removable.len()];
        let rem_dev = &pool[rem_idx];
        let ep = grp_ext.admin_group.epoch().as_u64();
        let carried_rem = CarriedParts {
            commit: vec![MlsPart::DeviceProof(admin_dev.device_proof())],
            group_info: stmts.group_info_parts(),
        };
        let rem_staged = grp_ext.admin_mls.stage_remove_device_leaves_carrying(
            &mut grp_ext.admin_group,
            &[(rem_dev.agent_id, rem_dev.device_id)],
            &carried_rem,
        )?;
        let rem_stats = inspect_commit_stats(&rem_staged.commit_bytes)?;
        if !rem_stats.has_update_path {
            return Err(err("External-pass Remove unexpectedly lacked UpdatePath"));
        }
        verify_commit_accepted_by_hg(
            &grp_ext,
            &rem_staged.commit_bytes,
            stmts,
            "external-pass Remove",
        )?;
        grp_ext
            .admin_mls
            .merge_pending_commit(&mut grp_ext.admin_group)?;
        grp_ext.observer_mls.merge_commit_bytes(
            &mut grp_ext.observer_group,
            &rem_staged.commit_bytes,
            |a, d| key_map.get(&(a, d)).cloned(),
        )?;
        ext_pass_roster.retain(|d| d.device_id != rem_dev.device_id);
        let (rem_view_b, rem_req_tot, rem_req_no_t) =
            build_commit_view_and_req_sizes(&CommitWireInput {
                committer: admin_dev,
                expected_epoch: ep,
                active_leaves: rep.active_devices - 1,
                add_agents: &[],
                remove_agents: &[rem_dev.agent_id],
                commit_bytes: &rem_staged.commit_bytes,
                gi_bytes: &rem_staged.group_info_bytes,
                tree_bytes: &rem_staged.ratchet_tree_bytes,
                welcome_target: None,
            })?;
        rep.external_commit_pass.removes.push(CommitOpMeasurement {
            commit_tls_bytes: rem_stats.total_bytes,
            view_dto_json_bytes: rem_view_b,
            req_upload_json_total: rem_req_tot,
            req_upload_json_without_tree: rem_req_no_t,
            update_path_nodes: rem_stats.update_path_nodes,
            encrypted_path_secrets: rem_stats.encrypted_path_secrets,
        });

        let joiner = &fresh_pool[ops_per_kind + k];
        let joiner_mls = joiner.clone_mls_client().map_err(err)?;
        let ep = grp_ext.admin_group.epoch().as_u64();
        let ext_staged = joiner_mls.stage_external_commit_showing(
            &rem_staged.group_info_bytes,
            Some(&rem_staged.ratchet_tree_bytes),
            |a, d| key_map.get(&(a, d)).cloned(),
            JoinerShows {
                statements: stmts.statement_names(),
                proof: Some(joiner.device_proof()),
                permission: Vec::new(),
            },
            stmts.group_info_parts(),
        )?;
        let cstats = inspect_commit_stats(&ext_staged.commit_bytes)?;
        if !cstats.has_update_path {
            return Err(err("External Commit unexpectedly lacked UpdatePath"));
        }
        verify_commit_accepted_by_hg(
            &grp_ext,
            &ext_staged.commit_bytes,
            stmts,
            "external-pass External Commit",
        )?;
        grp_ext.admin_mls.merge_commit_bytes(
            &mut grp_ext.admin_group,
            &ext_staged.commit_bytes,
            |a, d| key_map.get(&(a, d)).cloned(),
        )?;
        grp_ext.observer_mls.merge_commit_bytes(
            &mut grp_ext.observer_group,
            &ext_staged.commit_bytes,
            |a, d| key_map.get(&(a, d)).cloned(),
        )?;
        ext_pass_roster.push(joiner);
        let (view_b, req_tot, req_no_t) = build_ext_commit_view_and_req_sizes(
            joiner,
            ep,
            rep.active_devices,
            &ext_staged.commit_bytes,
            &ext_staged.group_info_bytes,
            &ext_staged.ratchet_tree_bytes,
        )?;
        rep.external_commit_pass.joins.push(CommitOpMeasurement {
            commit_tls_bytes: cstats.total_bytes,
            view_dto_json_bytes: view_b,
            req_upload_json_total: req_tot,
            req_upload_json_without_tree: req_no_t,
            update_path_nodes: cstats.update_path_nodes,
            encrypted_path_secrets: cstats.encrypted_path_secrets,
        });

        let kc = run_owner_key_change_op(
            &mut grp_ext,
            admin_dev,
            rep.active_devices,
            stmts,
            key_map,
            "external-pass Key change",
        )?;
        rep.external_commit_pass.key_changes.push(kc);
    }
    rep.external_commit_pass.catchup_member_keys = measure_member_keys_pages(&ext_pass_roster)?;

    Ok(rep)
}

fn run_owner_key_change_op(
    grp: &mut ActiveGroup,
    admin_dev: &GeneratedDevice,
    active_devices: usize,
    stmts: &GroupStatementsBundle,
    key_map: &HashMap<(u64, u64), Vec<u8>>,
    label: &str,
) -> Result<CommitOpMeasurement, Box<dyn Error>> {
    let ep = grp.admin_group.epoch().as_u64();
    let carried = CarriedParts {
        commit: vec![MlsPart::DeviceProof(admin_dev.device_proof())],
        group_info: stmts.group_info_parts(),
    };
    let staged =
        grp.admin_mls
            .stage_remove_device_leaves_carrying(&mut grp.admin_group, &[], &carried)?;
    let cstats = inspect_commit_stats(&staged.commit_bytes)?;
    if !cstats.has_update_path {
        return Err(err(
            "Key-change self-update commit unexpectedly lacked UpdatePath",
        ));
    }
    verify_commit_accepted_by_hg(grp, &staged.commit_bytes, stmts, label)?;
    grp.admin_mls.merge_pending_commit(&mut grp.admin_group)?;
    grp.observer_mls.merge_commit_bytes(
        &mut grp.observer_group,
        &staged.commit_bytes,
        |a, d| key_map.get(&(a, d)).cloned(),
    )?;
    let (view_b, req_tot, req_no_t) = build_commit_view_and_req_sizes(&CommitWireInput {
        committer: admin_dev,
        expected_epoch: ep,
        active_leaves: active_devices,
        add_agents: &[],
        remove_agents: &[],
        commit_bytes: &staged.commit_bytes,
        gi_bytes: &staged.group_info_bytes,
        tree_bytes: &staged.ratchet_tree_bytes,
        welcome_target: None,
    })?;
    Ok(CommitOpMeasurement {
        commit_tls_bytes: cstats.total_bytes,
        view_dto_json_bytes: view_b,
        req_upload_json_total: req_tot,
        req_upload_json_without_tree: req_no_t,
        update_path_nodes: cstats.update_path_nodes,
        encrypted_path_secrets: cstats.encrypted_path_secrets,
    })
}

fn avg(ops: &[CommitOpMeasurement], f: impl Fn(&CommitOpMeasurement) -> usize) -> usize {
    if ops.is_empty() {
        0
    } else {
        ops.iter().map(f).sum::<usize>() / ops.len()
    }
}

pub(crate) fn print_join_report(r: &JoinDownloadReport) {
    let t = &r.tree;
    let g = &r.gi;
    let mls_decoded_total = t.total_bytes + g.total_bytes;
    let mls_decoded_keys = t.keys + g.keys;
    let mls_decoded_creds = t.credentials + g.credentials;
    let mls_decoded_sigs = t.signatures + g.signatures;
    let mls_decoded_rest = t.rest_total() + g.rest;
    let pct_cap = (t.total_bytes as f64) * 100.0 / (MAX_MLS_GROUP_BUNDLE_BYTES as f64);
    let welcome_list_json_bytes = r.welcome_list_json_bytes;
    let mk = &r.member_keys;

    println!("\n### Join Download: {}", r.label);
    println!(
        "  tree shape: nodes={} (active_leaves={}, blank_leaves={}, populated_parents={}, blank_parents={}, unmerged_leaf_refs={})",
        t.total_nodes,
        t.active_leaves,
        t.blank_leaves,
        t.populated_parents,
        t.blank_parents,
        t.unmerged_leaf_refs
    );
    println!(
        "  RatchetTree decoded: {} B ({:.2}% of 32 MiB cap)",
        t.total_bytes, pct_cap
    );
    println!(
        "    keys:        {:>10} B  (leaf_enc={}, leaf_sig={}, parent_enc={})",
        t.keys, t.leaf_enc_keys, t.leaf_sig_keys, t.parent_enc_keys
    );
    println!(
        "    credentials: {:>10} B  (device-binding ML-DSA-87 sig={}, v2 header={})",
        t.credentials, t.credential_binding_sigs, t.credential_headers
    );
    println!(
        "    signatures:  {:>10} B  (LeafNode ML-DSA-87)",
        t.signatures
    );
    println!(
        "    rest:        {:>10} B  (capabilities={}, lifetimes_and_parent_hashes={}, leaf_ext={}, unmerged_leaves={}, tls_framing={})",
        t.rest_total(),
        t.rest_capabilities,
        t.rest_lifetimes_and_hashes,
        t.rest_extensions,
        t.rest_unmerged_leaves,
        t.rest_framing
    );
    println!(
        "  GroupInfo decoded (with Roles+JoinRule+DeviceProof, no inline tree): {} B (keys={}, credentials={}, signatures={}, rest={})",
        g.total_bytes, g.keys, g.credentials, g.signatures, g.rest
    );
    println!(
        "  Combined MLS join bundle decoded (RatchetTree + GroupInfo): {} B (keys={}, credentials={}, signatures={}, rest={})",
        mls_decoded_total, mls_decoded_keys, mls_decoded_creds, mls_decoded_sigs, mls_decoded_rest
    );
    println!(
        "  Single-recipient Welcome decoded: {} B (kem_outputs={}, rest={}); GET /v1/mls/welcomes [1 item] JSON: {} B",
        r.welcome.total_bytes, r.welcome.kem_outputs, r.welcome.rest, welcome_list_json_bytes
    );
    println!(
        "  HTTP GroupInfoViewDto JSON (External Commit, ?intent=join&with=statements): {} B",
        r.group_info_ext_commit_json_bytes
    );
    println!(
        "  HTTP GroupInfoViewDto JSON (Welcome / Admin-Add, ?epoch=N, statements_b64=None): {} B",
        r.group_info_welcome_json_bytes
    );
    println!(
        "  Cold-cache member-keys?with=certificates ({} pages): {} B JSON (decoded pubkeys={}, decoded root-cert sigs={})",
        mk.pages, mk.json_bytes, mk.decoded_keys, mk.decoded_sigs
    );
    println!(
        "  Total HTTP download (cold cache, External Commit join): {} B  |  (Admin-Add / Welcome join): {} B",
        r.group_info_ext_commit_json_bytes + mk.json_bytes,
        r.group_info_welcome_json_bytes + welcome_list_json_bytes + mk.json_bytes
    );
}

pub(crate) fn print_period_report(p: &PeriodReport) {
    let k = p.ops_per_kind;
    let n = p.active_devices;
    println!(
        "\n### Fixed-Period Traffic: {} ({} active devices; {} joins + {} removals + {} key changes = {} commits)",
        p.label,
        n,
        k,
        k,
        k,
        k * 3
    );
    for (mode, join_label, pass) in [
        ("Admin-Add joins", "Admin Add (1 device)", &p.admin_add_pass),
        (
            "External-Commit joins",
            "External Commit join (1 device)",
            &p.external_commit_pass,
        ),
    ] {
        println!("  [{mode}]");
        for (name, ops) in [
            (join_label, &pass.joins),
            ("Remove (1 device)", &pass.removes),
            ("Key change / UpdatePath", &pass.key_changes),
        ] {
            println!(
                "    per-op {:<32} | commit_tls={:>7} B | view_json={:>7} B | upload_no_tree={:>7} B | upload_with_tree={:>10} B | path_nodes={} path_secrets={}",
                name,
                avg(ops, |o| o.commit_tls_bytes),
                avg(ops, |o| o.view_dto_json_bytes),
                avg(ops, |o| o.req_upload_json_without_tree),
                avg(ops, |o| o.req_upload_json_total),
                avg(ops, |o| o.update_path_nodes),
                avg(ops, |o| o.encrypted_path_secrets),
            );
        }
        let dl_tls: usize = pass
            .joins
            .iter()
            .chain(&pass.removes)
            .chain(&pass.key_changes)
            .map(|o| o.commit_tls_bytes)
            .sum();
        let dl_json: usize = pass
            .joins
            .iter()
            .chain(&pass.removes)
            .chain(&pass.key_changes)
            .map(|o| o.view_dto_json_bytes)
            .sum();
        let ul_no_tree: usize = pass
            .joins
            .iter()
            .chain(&pass.removes)
            .chain(&pass.key_changes)
            .map(|o| o.req_upload_json_without_tree)
            .sum();
        let ul_total: usize = pass
            .joins
            .iter()
            .chain(&pass.removes)
            .chain(&pass.key_changes)
            .map(|o| o.req_upload_json_total)
            .sum();
        let mk = &pass.catchup_member_keys;
        println!(
            "    Period total ({mode}, commits only): active-device download = {} B TLS / {} B JSON",
            dl_tls, dl_json
        );
        println!(
            "    Period catch-up member-keys?with=certificates ({} pages, 1 session sweep for {} active devices): {} B JSON",
            mk.pages, n, mk.json_bytes
        );
        println!(
            "    Period total ({mode}, 1 catch-up with starting roster cached): {} B JSON | amortized upload/device = {} B (commit+GI) / {} B (incl. full new_ratchet_tree_b64)",
            dl_json + mk.json_bytes,
            ul_no_tree / n,
            ul_total / n
        );
    }
}
