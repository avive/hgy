//! Dense-tree builder for the PQ-MLS size measurement example, using [`FastSetupProvider`] for
//! ephemeral in-memory setup and then handing ownership over to live production `MlsAgentClient`
//! (`BbaMlsProvider`) instances before any measurement runs.

use crate::setup_storage::FastSetupProvider;
use crate::{ActiveGroup, GeneratedDevice, GroupStatementsBundle, err};
use bba_crypto::{
    BBA_PQ_MLS_CIPHERSUITE, CarriedParts, GROUP_STATEMENTS_EXTENSION_TYPE, MlsGroup, MlsPart,
};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::{
    BasicCredential, CredentialWithKey, Extension, KeyPackage, LeafNodeParameters,
    MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn,
    PURE_PLAINTEXT_WIRE_FORMAT_POLICY, ProcessedMessageContent, ProtocolMessage, ProtocolVersion,
    RatchetTreeIn, StagedWelcome, UnknownExtension,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use std::collections::HashMap;
use std::error::Error;
use std::time::Instant;

/// Batch size tuned so each batch has at most one parallel updater per CPU core (capped at 12
/// updaters = 24 leaves) for parallel `StagedWelcome` and `process_message` waves.
fn setup_batch_size() -> usize {
    let cores = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(8)
        .min(12);
    (cores * 2).max(2)
}

fn setup_mem_identity(
    dev: &GeneratedDevice,
) -> Result<(FastSetupProvider, SignatureKeyPair, CredentialWithKey), String> {
    let prov = FastSetupProvider::new()?;
    let sig_keys = SignatureKeyPair::tls_deserialize_exact(&dev.core_snapshot.sig_keys_bytes)
        .map_err(|e| format!("deserialize sig_keys: {e:?}"))?;
    sig_keys
        .store(prov.storage())
        .map_err(|e| format!("store sig_keys: {e:?}"))?;
    let mls_pk = sig_keys.to_public_vec();
    let cred = BasicCredential::new(dev.core_snapshot.credential_identity_bytes.clone());
    let cwk = CredentialWithKey {
        credential: cred.into(),
        signature_key: mls_pk.into(),
    };
    Ok((prov, sig_keys, cwk))
}

fn process_mem_commit(
    prov: &FastSetupProvider,
    group: &mut MlsGroup,
    commit_bytes: &[u8],
) -> Result<(), String> {
    let msg_in = MlsMessageIn::tls_deserialize_exact(commit_bytes)
        .map_err(|e| format!("deserialize setup commit: {e:?}"))?;
    let proto: ProtocolMessage = msg_in
        .try_into_protocol_message()
        .map_err(|e| format!("setup commit into protocol message: {e:?}"))?;
    let processed = group
        .process_message(prov, proto)
        .map_err(|e| format!("setup process_message: {e:?}"))?;
    match processed.into_content() {
        ProcessedMessageContent::StagedCommitMessage(staged) => {
            group
                .merge_staged_commit(prov, *staged)
                .map_err(|e| format!("setup merge_staged_commit: {e:?}"))?;
            Ok(())
        }
        other => Err(format!("expected StagedCommitMessage, got {other:?}")),
    }
}

/// Build a dense `target_n`-device group (0 blank leaves, every interior parent node populated,
/// 0 unmerged leaves) using real `openmls` + `libcrux` (`MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87`)
/// with `MlsDeviceBindingCredential` v2 leaves, then hand ownership over to live production
/// `MlsAgentClient` (`BbaMlsProvider`) instances for `admin` (leaf 0) and `observer` (leaf 1).
pub(crate) fn build_dense_group(
    pool: &[GeneratedDevice],
    sample_joiner: &GeneratedDevice,
    target_n: usize,
    stmts: &GroupStatementsBundle,
    key_map: &HashMap<(u64, u64), Vec<u8>>,
) -> Result<(ActiveGroup, Vec<u8>), Box<dyn Error>> {
    if target_n < 2 || !target_n.is_multiple_of(2) {
        return Err(err("target_n must be an even integer >= 2"));
    }
    let (mut admin_prov, admin_sig, admin_cwk) = setup_mem_identity(&pool[0]).map_err(err)?;
    let create_cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(BBA_PQ_MLS_CIPHERSUITE)
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(false)
        .max_past_epochs(0)
        .build();
    let mut mem_admin_group = MlsGroup::new(
        &admin_prov,
        &admin_sig.signer(admin_prov.crypto()),
        &create_cfg,
        admin_cwk,
    )
    .map_err(|e| err(format!("setup MlsGroup::new: {e:?}")))?;
    let join_cfg = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(false)
        .max_past_epochs(0)
        .build();

    let batch_size = setup_batch_size();
    let mut next_idx = 1usize;
    let mut t_prep = 0.0f64;
    let mut t_add = 0.0f64;
    let mut t_welcome = 0.0f64;
    let mut t_update = 0.0f64;
    let mut t_proc_all = 0.0f64;
    while next_idx < target_n {
        let max_batch = if next_idx == 1 {
            (batch_size - 1).min(target_n - next_idx)
        } else {
            batch_size.min(target_n - next_idx)
        };
        let batch_end = next_idx + max_batch;

        let t0 = Instant::now();
        struct PreparedBatchMember {
            kp: KeyPackage,
            updater: Option<(usize, FastSetupProvider, SignatureKeyPair)>,
        }
        let prepared: Vec<Result<PreparedBatchMember, String>> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(batch_end - next_idx);
            for (pool_idx, dev) in pool.iter().enumerate().take(batch_end).skip(next_idx) {
                let needs_updater = pool_idx.is_multiple_of(2);
                handles.push(scope.spawn(move || {
                    if needs_updater {
                        let (prov, sig_keys, cwk) = setup_mem_identity(dev)?;
                        let bundle = KeyPackage::builder()
                            .build(
                                BBA_PQ_MLS_CIPHERSUITE,
                                &prov,
                                &sig_keys.signer(prov.crypto()),
                                cwk,
                            )
                            .map_err(|e| format!("setup build kp: {e:?}"))?;
                        Ok(PreparedBatchMember {
                            kp: bundle.key_package().clone(),
                            updater: Some((pool_idx, prov, sig_keys)),
                        })
                    } else {
                        let msg_in = MlsMessageIn::tls_deserialize_exact(&dev.key_package_bytes)
                            .map_err(|e| format!("deserialize kp: {e:?}"))?;
                        let kp_in = match msg_in.extract() {
                            MlsMessageBodyIn::KeyPackage(kp) => kp,
                            other => return Err(format!("expected KeyPackage, got {other:?}")),
                        };
                        let prov = FastSetupProvider::new()?;
                        let kp = kp_in
                            .validate(prov.crypto(), ProtocolVersion::Mls10)
                            .map_err(|e| format!("validate kp: {e:?}"))?;
                        Ok(PreparedBatchMember { kp, updater: None })
                    }
                }));
            }
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err("batch prep worker panicked".to_string()))
                })
                .collect()
        });

        let mut batch_kps = Vec::with_capacity(batch_end - next_idx);
        let mut raw_updaters: Vec<(usize, FastSetupProvider, SignatureKeyPair)> = Vec::new();
        for item in prepared {
            let item = item.map_err(err)?;
            batch_kps.push(item.kp);
            if let Some(u) = item.updater {
                raw_updaters.push(u);
            }
        }

        t_prep += t0.elapsed().as_secs_f64();
        let t0 = Instant::now();
        let (_commit, welcome_out, _gi) = mem_admin_group
            .add_members(
                &admin_prov,
                &admin_sig.signer(admin_prov.crypto()),
                &batch_kps,
            )
            .map_err(|e| err(format!("setup add_members: {e:?}")))?;
        mem_admin_group
            .merge_pending_commit(&admin_prov)
            .map_err(|e| err(format!("setup merge add_members: {e:?}")))?;
        t_add += t0.elapsed().as_secs_f64();

        let t0 = Instant::now();
        let welcome_bytes = welcome_out
            .tls_serialize_detached()
            .map_err(|e| err(format!("serialize setup welcome: {e:?}")))?;
        let ratchet_tree_in: RatchetTreeIn = mem_admin_group.export_ratchet_tree().into();

        let joined: Vec<Result<(FastSetupProvider, SignatureKeyPair, MlsGroup), String>> =
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(raw_updaters.len());
                let w_bytes = welcome_bytes.as_slice();
                let tree_ref = &ratchet_tree_in;
                let jcfg = &join_cfg;
                for (pool_idx, prov, sig_keys) in raw_updaters {
                    handles.push(scope.spawn(move || {
                        let msg_in = MlsMessageIn::tls_deserialize_exact(w_bytes)
                            .map_err(|e| format!("deserialize setup welcome: {e:?}"))?;
                        let welcome = match msg_in.extract() {
                            MlsMessageBodyIn::Welcome(w) => w,
                            other => return Err(format!("expected Welcome, got {other:?}")),
                        };
                        let staged = StagedWelcome::new_from_welcome(
                            &prov,
                            jcfg,
                            welcome,
                            Some(tree_ref.clone()),
                        )
                        .map_err(|e| format!("setup StagedWelcome leaf {pool_idx}: {e:?}"))?;
                        let grp = staged
                            .into_group(&prov)
                            .map_err(|e| format!("setup into_group leaf {pool_idx}: {e:?}"))?;
                        Ok((prov, sig_keys, grp))
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| Err("setup welcome worker panicked".to_string()))
                    })
                    .collect()
            });

        let mut batch_updaters: Vec<(FastSetupProvider, SignatureKeyPair, MlsGroup)> =
            Vec::with_capacity(joined.len());
        for res in joined {
            batch_updaters.push(res.map_err(err)?);
        }
        t_welcome += t0.elapsed().as_secs_f64();

        if next_idx == 1 {
            let bundle = mem_admin_group
                .self_update(
                    &admin_prov,
                    &admin_sig.signer(admin_prov.crypto()),
                    LeafNodeParameters::default(),
                )
                .map_err(|e| err(format!("setup admin self_update: {e:?}")))?;
            let commit_bytes = bundle
                .commit()
                .tls_serialize_detached()
                .map_err(|e| err(format!("serialize setup admin commit: {e:?}")))?;
            mem_admin_group
                .merge_pending_commit(&admin_prov)
                .map_err(|e| err(format!("merge setup admin self_update: {e:?}")))?;
            let results: Vec<Result<(), String>> = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(batch_updaters.len());
                let c_ref = commit_bytes.as_slice();
                for (u_prov, _, u_grp) in &mut batch_updaters {
                    handles.push(scope.spawn(move || process_mem_commit(u_prov, u_grp, c_ref)));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| Err("setup admin-commit worker panicked".into()))
                    })
                    .collect()
            });
            for res in results {
                res.map_err(err)?;
            }
        }

        for pos in 0..batch_updaters.len() {
            let (head, tail) = batch_updaters.split_at_mut(pos + 1);
            let t0 = Instant::now();
            let (u_prov, u_sig, u_grp) = &mut head[pos];
            // This updater is never reused after producing its UpdatePath commit, so we do not
            // need to merge the pending commit on its throwaway group state.
            let bundle = u_grp
                .self_update(
                    u_prov,
                    &u_sig.signer(u_prov.crypto()),
                    LeafNodeParameters::default(),
                )
                .map_err(|e| err(format!("setup updater self_update: {e:?}")))?;
            let commit_bytes = bundle
                .commit()
                .tls_serialize_detached()
                .map_err(|e| err(format!("serialize setup updater commit: {e:?}")))?;
            t_update += t0.elapsed().as_secs_f64();

            // Admin and all remaining updaters in this batch advance over `commit_bytes` in
            // parallel on disjoint `&mut` states (zero locks).
            let t0 = Instant::now();
            let results: Vec<Result<(), String>> = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(1 + tail.len());
                let c_ref = commit_bytes.as_slice();
                let a_prov = &mut admin_prov;
                let a_grp = &mut mem_admin_group;
                handles.push(scope.spawn(move || process_mem_commit(a_prov, a_grp, c_ref)));
                for (later_prov, _, later_grp) in tail.iter_mut() {
                    handles.push(
                        scope.spawn(move || process_mem_commit(later_prov, later_grp, c_ref)),
                    );
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| Err("setup commit worker panicked".into()))
                    })
                    .collect()
            });
            for res in results {
                res.map_err(err)?;
            }
            t_proc_all += t0.elapsed().as_secs_f64();
        }

        next_idx = batch_end;
    }
    let t_handoff = Instant::now();
    eprintln!(
        "[dense N={target_n}] prep={t_prep:.2}s add={t_add:.2}s welcome={t_welcome:.2}s update={t_update:.2}s proc_parallel={t_proc_all:.2}s"
    );

    let gi_ext = vec![Extension::Unknown(
        GROUP_STATEMENTS_EXTENSION_TYPE,
        UnknownExtension(stmts.encoded_statements()?),
    )];
    let setup_gi = mem_admin_group
        .export_group_info_with_additional_extensions(
            admin_prov.crypto(),
            &admin_sig.signer(admin_prov.crypto()),
            false,
            gi_ext,
        )
        .map_err(|e| err(format!("export setup GroupInfo: {e:?}")))?;
    let setup_gi_bytes = setup_gi
        .tls_serialize_detached()
        .map_err(|e| err(format!("serialize setup GroupInfo: {e:?}")))?;
    let setup_tree_bytes = mem_admin_group
        .export_ratchet_tree()
        .tls_serialize_detached()
        .map_err(|e| err(format!("serialize setup RatchetTree: {e:?}")))?;
    let group_id = mem_admin_group.group_id().as_slice().to_vec();

    let admin_dev = &pool[0];
    let mut admin_mls = admin_dev.clone_mls_client().map_err(err)?;
    let admin_carried = CarriedParts {
        commit: vec![MlsPart::DeviceProof(admin_dev.device_proof())],
        group_info: stmts.group_info_parts(),
    };
    let admin_ext = admin_mls.stage_external_commit_carrying(
        &setup_gi_bytes,
        Some(&setup_tree_bytes),
        |a, d| key_map.get(&(a, d)).cloned(),
        &admin_carried,
    )?;
    let admin_gi_bytes = admin_ext.group_info_bytes.clone();
    let admin_tree_bytes = admin_ext.ratchet_tree_bytes.clone();
    let mut admin_group = admin_mls.promote_staged_external_commit(admin_ext)?;

    let obs_dev = &pool[1];
    let mut observer_mls = obs_dev.clone_mls_client().map_err(err)?;
    let obs_carried = CarriedParts {
        commit: vec![MlsPart::DeviceProof(obs_dev.device_proof())],
        group_info: stmts.group_info_parts(),
    };
    let obs_ext = observer_mls.stage_external_commit_carrying(
        &admin_gi_bytes,
        Some(&admin_tree_bytes),
        |a, d| key_map.get(&(a, d)).cloned(),
        &obs_carried,
    )?;
    let obs_commit_bytes = obs_ext.commit_bytes.clone();
    let observer_group = observer_mls.promote_staged_external_commit(obs_ext)?;
    admin_mls.merge_commit_bytes(&mut admin_group, &obs_commit_bytes, |a, d| {
        key_map.get(&(a, d)).cloned()
    })?;

    let sample_exp = sample_joiner.expected_identity();
    let sample_carried = CarriedParts {
        commit: vec![
            MlsPart::DeviceProof(admin_dev.device_proof()),
            MlsPart::AddedAgents(vec![sample_joiner.agent_identity()]),
        ],
        group_info: stmts.group_info_parts(),
    };
    let sample_add = admin_mls.stage_add_members_carrying(
        &mut admin_group,
        &[(sample_joiner.key_package_bytes.as_slice(), &sample_exp)],
        &sample_carried,
    )?;
    let sample_welcome = sample_add
        .per_target_welcomes
        .into_iter()
        .next()
        .ok_or_else(|| err("missing sample single-recipient Welcome"))?;
    admin_mls.clear_pending_commit(&mut admin_group)?;

    eprintln!(
        "[dense N={target_n}] handoff={:.2}s",
        t_handoff.elapsed().as_secs_f64()
    );
    Ok((
        ActiveGroup {
            admin_idx: 0,
            observer_idx: 1,
            admin_mls,
            admin_group,
            observer_mls,
            observer_group,
            group_id,
            active_members: (0..target_n).collect(),
        },
        sample_welcome,
    ))
}
