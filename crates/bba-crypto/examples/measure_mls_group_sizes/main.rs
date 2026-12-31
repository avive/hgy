//! Measures real RFC 9420 PQ-MLS join downloads and steady-state per-device commit traffic using
//! the exact `bba-crypto` / `openmls` stack shipped in `hgy` (`MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87`).
//!
//! Uses only freshly generated ephemeral devices (1 device per synthetic agent; zero live groups).
//!
//! Examples:
//!   cargo run --release --manifest-path open/Cargo.toml -p bba-crypto --example measure_mls_group_sizes -- --sizes 20,200
//!   cargo run --release --manifest-path open/Cargo.toml -p bba-crypto --example measure_mls_group_sizes -- --sizes 2000

mod period;
mod setup_provider;
mod setup_storage;
mod wire_dissect;

use bba_crypto::{
    AgentIdentity, BBA_PQ_MLS_CIPHERSUITE, CarriedParts, DeviceKeyHashes, DeviceProof,
    ExpectedMlsDeviceIdentity, GroupJoinRule, GroupRoles, GroupStatementNames, JoinSetting,
    MAX_MLS_TREE_ACTIVE_LEAVES, MlsAgentClient, MlsGroup, MlsPart, PROTOCOL_VERSION,
    PersistedMlsClientSnapshot, RootIdentity, SignedGroupStatement, SigningDevice,
    StatementsInForce, encode_group_statements, sha384,
};
use bba_proto::{
    AgentRootKeyDto, CipherSuiteId, DeviceCertificateViewDto, GroupMemberKeyEntryDto, IdKind,
    MAX_MLS_GROUP_BUNDLE_BYTES, MAX_WELCOMES_PER_COMMIT, b64_encode, format_typed_id,
};
use period::{
    measure_join_download, measure_period_traffic, print_join_report, print_period_report,
};
use setup_provider::build_dense_group;
use std::collections::HashMap;
use std::error::Error;
use std::fmt;
use std::time::Instant;

pub(crate) const CHANNEL_ID_RAW: u64 = 700_001;
pub(crate) const FIXED_NOW_MS: u64 = 1_798_600_000_000;
pub(crate) const MEMBER_KEYS_PAGE_LIMIT: usize = 200;
const ADD_BATCH_SIZE: usize = MAX_WELCOMES_PER_COMMIT;

#[derive(Debug)]
struct MeasureError(String);

impl fmt::Display for MeasureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for MeasureError {}

pub(crate) fn err(msg: impl Into<String>) -> Box<dyn Error> {
    Box::new(MeasureError(msg.into()))
}

pub(crate) struct GeneratedDevice {
    pub(crate) agent_id: u64,
    pub(crate) device_id: u64,
    pub(crate) root_pubkey: Vec<u8>,
    pub(crate) device_signer: RootIdentity,
    pub(crate) device_pubkey: Vec<u8>,
    pub(crate) hpke_pubkey_sha384: [u8; 48],
    pub(crate) certificate: Vec<u8>,
    pub(crate) core_snapshot: PersistedMlsClientSnapshot,
    pub(crate) key_package_bytes: Vec<u8>,
}

impl GeneratedDevice {
    fn generate(agent_id: u64, device_id: u64) -> Result<Self, String> {
        let root_id = RootIdentity::generate().map_err(|e| format!("root keygen: {e}"))?;
        let device_signer = RootIdentity::generate().map_err(|e| format!("device keygen: {e}"))?;
        let device_pubkey = device_signer.public_key_bytes().to_vec();
        let root_pubkey = root_id.public_key_bytes().to_vec();
        // Synthetic 32-byte HPKE public-key digest for the device certificate (same fixed 48-byte
        // SHA-384 size as a real X-Wing / ML-KEM-1024 public key hash).
        let hpke_pubkey_sha384 = sha384(&device_id.to_be_bytes());
        let hashes = DeviceKeyHashes {
            signing_pubkey_sha384: sha384(&device_pubkey),
            hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
            hpke_pubkey_sha384,
        };
        let certificate = root_id
            .certify_device_keys(&hashes)
            .map_err(|e| format!("certify device: {e}"))?;
        let mls = MlsAgentClient::new_bound(agent_id, device_id, &device_signer)
            .map_err(|e| format!("new_bound: {e}"))?;
        let key_package_bytes = mls
            .create_key_package_bytes(false)
            .map_err(|e| format!("create_key_package_bytes: {e}"))?;
        let core_snapshot = mls
            .export_client_core_snapshot()
            .map_err(|e| format!("export_client_core_snapshot: {e}"))?;
        Ok(Self {
            agent_id,
            device_id,
            root_pubkey,
            device_signer,
            device_pubkey,
            hpke_pubkey_sha384,
            certificate,
            core_snapshot,
            key_package_bytes,
        })
    }

    pub(crate) fn clone_mls_client(&self) -> Result<MlsAgentClient, String> {
        MlsAgentClient::from_bound_snapshot(
            self.agent_id,
            self.device_id,
            &self.device_signer,
            &self.core_snapshot,
        )
        .map_err(|e| format!("from_bound_snapshot: {e}"))
    }

    pub(crate) fn expected_identity(&self) -> ExpectedMlsDeviceIdentity {
        ExpectedMlsDeviceIdentity {
            agent_id: self.agent_id,
            device_id: self.device_id,
            device_signing_pubkey: self.device_pubkey.clone(),
        }
    }

    pub(crate) fn agent_identity(&self) -> AgentIdentity {
        AgentIdentity::of(self.agent_id, &self.root_pubkey)
    }

    pub(crate) fn device_proof(&self) -> DeviceProof {
        DeviceProof {
            device: SigningDevice {
                agent_id: self.agent_id,
                device_id: self.device_id,
            },
            signing_pubkey: self.device_pubkey.clone(),
            hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
            hpke_pubkey_sha384: self.hpke_pubkey_sha384,
            root_pubkey: self.root_pubkey.clone(),
            protocol_version: PROTOCOL_VERSION,
            signature_suite: CipherSuiteId::MlDsa87,
            certificate: self.certificate.clone(),
        }
    }

    pub(crate) fn key_entry_dto(&self) -> GroupMemberKeyEntryDto {
        GroupMemberKeyEntryDto {
            agent_id: format_typed_id(IdKind::Agent, self.agent_id),
            device_id: format_typed_id(IdKind::Device, self.device_id),
            signing_pubkey_b64: b64_encode(&self.device_pubkey),
            revoked: false,
            revoked_at_ms: None,
            certificate: Some(DeviceCertificateViewDto {
                protocol_version: PROTOCOL_VERSION,
                signature_suite: CipherSuiteId::MlDsa87,
                signature_b64: b64_encode(&self.certificate),
                hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
                hpke_pubkey_sha384: hex_lower(&self.hpke_pubkey_sha384),
            }),
            revocation: None,
        }
    }

    pub(crate) fn root_key_dto(&self) -> AgentRootKeyDto {
        AgentRootKeyDto {
            agent_id: format_typed_id(IdKind::Agent, self.agent_id),
            root_pubkey_b64: b64_encode(&self.root_pubkey),
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn generate_devices_parallel(
    start_id: u64,
    count: usize,
) -> Result<Vec<GeneratedDevice>, Box<dyn Error>> {
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
        .min(count.max(1));
    let chunk_size = count.div_ceil(threads);
    let results: Vec<Result<Vec<GeneratedDevice>, String>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(threads);
        for t in 0..threads {
            let begin = t * chunk_size;
            if begin >= count {
                break;
            }
            let end = (begin + chunk_size).min(count);
            handles.push(scope.spawn(move || {
                let mut local = Vec::with_capacity(end - begin);
                for offset in begin..end {
                    let id = start_id + offset as u64;
                    local.push(GeneratedDevice::generate(id, id)?);
                }
                Ok(local)
            }));
        }
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("device generation worker panicked".to_string()))
            })
            .collect()
    });
    let mut all = Vec::with_capacity(count);
    for chunk in results {
        all.extend(chunk.map_err(err)?);
    }
    Ok(all)
}

pub(crate) struct GroupStatementsBundle {
    roles_value: GroupRoles,
    roles: SignedGroupStatement,
    join_rule_value: GroupJoinRule,
    join_rule: SignedGroupStatement,
    owner_proof: DeviceProof,
}

impl GroupStatementsBundle {
    fn new(owner: &GeneratedDevice) -> Result<Self, Box<dyn Error>> {
        let roles_value = GroupRoles {
            group_id: CHANNEL_ID_RAW,
            number: 1,
            owner: owner.agent_identity(),
            signer_device_id: owner.device_id,
            admins: Vec::new(),
            community_rule: None,
        };
        let roles = roles_value.sign(&owner.device_signer)?;
        let join_rule_value = GroupJoinRule {
            group_id: CHANNEL_ID_RAW,
            number: 1,
            signer: SigningDevice {
                agent_id: owner.agent_id,
                device_id: owner.device_id,
            },
            setting: JoinSetting::Open,
            links: Vec::new(),
        };
        let join_rule = join_rule_value.sign(&owner.device_signer)?;
        Ok(Self {
            roles_value,
            roles,
            join_rule_value,
            join_rule,
            owner_proof: owner.device_proof(),
        })
    }

    pub(crate) fn statements_in_force(&self) -> StatementsInForce<'_> {
        StatementsInForce {
            roles: (&self.roles_value, &self.roles),
            join_rule: Some((&self.join_rule_value, &self.join_rule)),
        }
    }

    pub(crate) fn group_info_parts(&self) -> Vec<MlsPart> {
        vec![
            MlsPart::Roles(self.roles.clone()),
            MlsPart::JoinRule(self.join_rule.clone()),
            MlsPart::DeviceProof(self.owner_proof.clone()),
        ]
    }

    pub(crate) fn statement_names(&self) -> GroupStatementNames {
        self.statements_in_force().names()
    }

    pub(crate) fn encoded_statements(&self) -> Result<Vec<u8>, Box<dyn Error>> {
        Ok(encode_group_statements(&self.group_info_parts())?)
    }
}

pub(crate) struct GroupSnapshotState {
    admin_snap: PersistedMlsClientSnapshot,
    observer_snap: PersistedMlsClientSnapshot,
    group_id: Vec<u8>,
    pub(crate) active_members: Vec<usize>,
}

pub(crate) struct ActiveGroup {
    pub(crate) admin_idx: usize,
    pub(crate) observer_idx: usize,
    pub(crate) admin_mls: MlsAgentClient,
    pub(crate) admin_group: MlsGroup,
    pub(crate) observer_mls: MlsAgentClient,
    pub(crate) observer_group: MlsGroup,
    pub(crate) group_id: Vec<u8>,
    pub(crate) active_members: Vec<usize>,
}

impl ActiveGroup {
    fn snapshot(&self) -> Result<GroupSnapshotState, Box<dyn Error>> {
        Ok(GroupSnapshotState {
            admin_snap: self
                .admin_mls
                .export_single_group_snapshot(&self.group_id)?,
            observer_snap: self
                .observer_mls
                .export_single_group_snapshot(&self.group_id)?,
            group_id: self.group_id.clone(),
            active_members: self.active_members.clone(),
        })
    }

    pub(crate) fn from_snapshot(
        snap: &GroupSnapshotState,
        pool: &[GeneratedDevice],
        admin_idx: usize,
        observer_idx: usize,
    ) -> Result<Self, Box<dyn Error>> {
        let admin_dev = &pool[admin_idx];
        let obs_dev = &pool[observer_idx];
        let admin_mls = MlsAgentClient::from_bound_snapshot(
            admin_dev.agent_id,
            admin_dev.device_id,
            &admin_dev.device_signer,
            &snap.admin_snap,
        )?;
        let admin_group = admin_mls
            .load_group(&snap.group_id)?
            .ok_or_else(|| err("missing admin group in snapshot"))?;
        let observer_mls = MlsAgentClient::from_bound_snapshot(
            obs_dev.agent_id,
            obs_dev.device_id,
            &obs_dev.device_signer,
            &snap.observer_snap,
        )?;
        let observer_group = observer_mls
            .load_group(&snap.group_id)?
            .ok_or_else(|| err("missing observer group in snapshot"))?;
        Ok(Self {
            admin_idx,
            observer_idx,
            admin_mls,
            admin_group,
            observer_mls,
            observer_group,
            group_id: snap.group_id.clone(),
            active_members: snap.active_members.clone(),
        })
    }
}

fn build_device_key_map(pool: &[GeneratedDevice]) -> HashMap<(u64, u64), Vec<u8>> {
    pool.iter()
        .map(|d| ((d.agent_id, d.device_id), d.device_pubkey.clone()))
        .collect()
}

fn remove_pool_members(
    grp: &mut ActiveGroup,
    pool: &[GeneratedDevice],
    remove_indices: &[usize],
    stmts: &GroupStatementsBundle,
    key_map: &HashMap<(u64, u64), Vec<u8>>,
) -> Result<(), Box<dyn Error>> {
    let admin_dev = &pool[grp.admin_idx];
    let targets: Vec<(u64, u64)> = remove_indices
        .iter()
        .map(|&i| (pool[i].agent_id, pool[i].device_id))
        .collect();
    let carried = CarriedParts {
        commit: vec![MlsPart::DeviceProof(admin_dev.device_proof())],
        group_info: stmts.group_info_parts(),
    };
    let staged = grp.admin_mls.stage_remove_device_leaves_carrying(
        &mut grp.admin_group,
        &targets,
        &carried,
    )?;
    grp.admin_mls.merge_pending_commit(&mut grp.admin_group)?;
    grp.observer_mls.merge_commit_bytes(
        &mut grp.observer_group,
        &staged.commit_bytes,
        |a, d| key_map.get(&(a, d)).cloned(),
    )?;
    grp.active_members
        .retain(|idx| !remove_indices.contains(idx));
    Ok(())
}

fn add_pool_members_batched(
    grp: &mut ActiveGroup,
    pool: &[GeneratedDevice],
    add_indices: &[usize],
    stmts: &GroupStatementsBundle,
    key_map: &HashMap<(u64, u64), Vec<u8>>,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let admin_dev = &pool[grp.admin_idx];
    let mut last_welcome = Vec::new();
    for chunk in add_indices.chunks(ADD_BATCH_SIZE) {
        let expected_list: Vec<ExpectedMlsDeviceIdentity> =
            chunk.iter().map(|&i| pool[i].expected_identity()).collect();
        let targets: Vec<(&[u8], &ExpectedMlsDeviceIdentity)> = chunk
            .iter()
            .enumerate()
            .map(|(j, &i)| (pool[i].key_package_bytes.as_slice(), &expected_list[j]))
            .collect();
        let added_agents: Vec<AgentIdentity> =
            chunk.iter().map(|&i| pool[i].agent_identity()).collect();
        let carried = CarriedParts {
            commit: vec![
                MlsPart::DeviceProof(admin_dev.device_proof()),
                MlsPart::AddedAgents(added_agents),
            ],
            group_info: stmts.group_info_parts(),
        };
        let staged =
            grp.admin_mls
                .stage_add_members_carrying(&mut grp.admin_group, &targets, &carried)?;
        grp.admin_mls.merge_pending_commit(&mut grp.admin_group)?;
        grp.observer_mls.merge_commit_bytes(
            &mut grp.observer_group,
            &staged.commit_bytes,
            |a, d| key_map.get(&(a, d)).cloned(),
        )?;
        if let Some(w) = staged.per_target_welcomes.last() {
            last_welcome = w.clone();
        }
        grp.active_members.extend_from_slice(chunk);
    }
    Ok(last_welcome)
}

fn run_size(size: usize, ops_per_kind: usize) -> Result<(), Box<dyn Error>> {
    let t0 = Instant::now();
    eprintln!("[size={size}] generating devices...");
    let spare_for_churn = (size / 4).max(ops_per_kind * 4) + ops_per_kind * 4;
    let max_pool_for_half_empty = if size * 2 <= MAX_MLS_TREE_ACTIVE_LEAVES {
        size * 2
    } else {
        size
    };
    let base_pool_len = max_pool_for_half_empty + spare_for_churn;
    let pool = generate_devices_parallel(100_000, base_pool_len)?;
    let fresh_pool = generate_devices_parallel(900_000, ops_per_kind * 2)?;
    let mut key_map = build_device_key_map(&pool);
    key_map.extend(build_device_key_map(&fresh_pool));
    let stmts = GroupStatementsBundle::new(&pool[0])?;

    eprintln!(
        "[size={size}] generated {} devices in {:.2}s; building dense tree...",
        pool.len() + fresh_pool.len(),
        t0.elapsed().as_secs_f64()
    );
    let t_dense = Instant::now();
    let (dense_grp, dense_welcome) =
        build_dense_group(&pool, &fresh_pool[0], size, &stmts, &key_map)?;
    let dense_snap = dense_grp.snapshot()?;
    let dense_join = measure_join_download(
        &format!("N={size} dense (all parents populated)"),
        &dense_grp,
        &pool,
        &stmts,
        &dense_welcome,
    )?;
    if dense_join.tree.blank_leaves != 0 || dense_join.tree.unmerged_leaf_refs != 0 {
        return Err(err(format!(
            "dense tree N={size} expected 0 blank leaves and 0 unmerged leaves, got blank_leaves={} unmerged={}",
            dense_join.tree.blank_leaves, dense_join.tree.unmerged_leaf_refs
        )));
    }
    print_join_report(&dense_join);
    eprintln!(
        "[size={size}] dense tree built & measured in {:.2}s; running dense period...",
        t_dense.elapsed().as_secs_f64()
    );

    let dense_period = measure_period_traffic(
        &format!("N={size} dense"),
        &dense_snap,
        &pool,
        &fresh_pool,
        &stmts,
        &key_map,
        ops_per_kind,
    )?;
    print_period_report(&dense_period);

    let churn_count = (size / 4).max(2);
    let mut psparse_grp = ActiveGroup::from_snapshot(&dense_snap, &pool, 0, 1)?;
    let rem_indices: Vec<usize> = (0..churn_count)
        .map(|k| 2 + k * 4)
        .filter(|&i| i < size)
        .collect();
    let add_start = max_pool_for_half_empty;
    let add_indices: Vec<usize> = (add_start..(add_start + rem_indices.len())).collect();
    remove_pool_members(&mut psparse_grp, &pool, &rem_indices, &stmts, &key_map)?;
    let psparse_welcome =
        add_pool_members_batched(&mut psparse_grp, &pool, &add_indices, &stmts, &key_map)?;
    let psparse_snap = psparse_grp.snapshot()?;
    let psparse_join = measure_join_download(
        &format!(
            "N={size} parent-sparse ({} removed + {} added, blanked parents & unmerged leaves)",
            rem_indices.len(),
            add_indices.len()
        ),
        &psparse_grp,
        &pool,
        &stmts,
        &psparse_welcome,
    )?;
    print_join_report(&psparse_join);
    let psparse_period = measure_period_traffic(
        &format!("N={size} parent-sparse"),
        &psparse_snap,
        &pool,
        &fresh_pool,
        &stmts,
        &key_map,
        ops_per_kind,
    )?;
    print_period_report(&psparse_period);

    if size * 2 <= MAX_MLS_TREE_ACTIVE_LEAVES {
        let wide_n = size * 2;
        let (mut wide_grp, wide_welcome) =
            build_dense_group(&pool, &fresh_pool[0], wide_n, &stmts, &key_map)?;
        let mut to_remove: Vec<usize> = (2..wide_n).step_by(2).collect();
        to_remove.push(3);
        remove_pool_members(&mut wide_grp, &pool, &to_remove, &stmts, &key_map)?;
        let wide_snap = wide_grp.snapshot()?;
        let wide_join = measure_join_download(
            &format!(
                "N={size} half-empty sparse ({size} active in {wide_n} leaf slots, 50% blank leaves)"
            ),
            &wide_grp,
            &pool,
            &stmts,
            &wide_welcome,
        )?;
        print_join_report(&wide_join);
        let wide_period = measure_period_traffic(
            &format!("N={size} half-empty ({size}/{wide_n} slots)"),
            &wide_snap,
            &pool,
            &fresh_pool,
            &stmts,
            &key_map,
            ops_per_kind,
        )?;
        print_period_report(&wide_period);
    } else {
        let mut half_grp = ActiveGroup::from_snapshot(&dense_snap, &pool, 0, 1)?;
        let mut to_remove: Vec<usize> = (2..size).step_by(2).collect();
        to_remove.push(3);
        remove_pool_members(&mut half_grp, &pool, &to_remove, &stmts, &key_map)?;
        let half_snap = half_grp.snapshot()?;
        let half_n = half_grp.active_members.len();
        let half_join = measure_join_download(
            &format!(
                "N={half_n} half-empty sparse ({half_n} active in {size} leaf slots, 50% blank leaves)"
            ),
            &half_grp,
            &pool,
            &stmts,
            &dense_welcome,
        )?;
        print_join_report(&half_join);
        let half_period = measure_period_traffic(
            &format!("N={half_n} half-empty ({half_n}/{size} slots)"),
            &half_snap,
            &pool,
            &fresh_pool,
            &stmts,
            &key_map,
            ops_per_kind,
        )?;
        print_period_report(&half_period);
    }

    eprintln!(
        "[size={size}] finished in {:.2}s",
        t0.elapsed().as_secs_f64()
    );
    Ok(())
}

fn parse_args() -> Result<(Vec<usize>, usize), Box<dyn Error>> {
    let mut sizes = vec![20usize, 200usize];
    let mut ops_per_kind = 5usize;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--sizes" => {
                let raw = args
                    .next()
                    .ok_or_else(|| err("--sizes requires a comma-separated list, e.g. 20,200"))?;
                sizes.clear();
                for part in raw.split(',') {
                    let n: usize = part
                        .trim()
                        .parse()
                        .map_err(|_| err(format!("invalid size: {part}")))?;
                    if !(2..=MAX_MLS_TREE_ACTIVE_LEAVES).contains(&n) || !n.is_multiple_of(2) {
                        return Err(err(format!(
                            "size must be an even integer in 2..={MAX_MLS_TREE_ACTIVE_LEAVES}, got {n}"
                        )));
                    }
                    sizes.push(n);
                }
            }
            "--period-ops" => {
                let raw = args
                    .next()
                    .ok_or_else(|| err("--period-ops requires a positive integer"))?;
                ops_per_kind = raw
                    .parse()
                    .map_err(|_| err(format!("invalid --period-ops: {raw}")))?;
                if ops_per_kind == 0 {
                    return Err(err("--period-ops must be >= 1"));
                }
            }
            other => return Err(err(format!("unknown argument: {other}"))),
        }
    }
    for &n in &sizes {
        let min_size = if n * 2 > MAX_MLS_TREE_ACTIVE_LEAVES {
            (ops_per_kind + 2).saturating_mul(2).max(8)
        } else {
            (ops_per_kind + 2).max(8)
        };
        if n < min_size {
            return Err(err(format!(
                "size {n} is too small for --period-ops {ops_per_kind} (need at least {min_size})"
            )));
        }
    }
    Ok((sizes, ops_per_kind))
}

fn main() -> Result<(), Box<dyn Error>> {
    let (sizes, ops_per_kind) = parse_args()?;
    println!("=== PQ-MLS Group Join & Steady-State Size Measurement ===");
    println!("bba-crypto / hgy version : {}", env!("CARGO_PKG_VERSION"));
    println!("ciphersuite              : {BBA_PQ_MLS_CIPHERSUITE:?} (0x0201)");
    println!("openmls / libcrux        : openmls 0.10.0-rc.1, openmls_libcrux_crypto 0.5.0-rc.1");
    println!(
        "caps                     : MAX_MLS_TREE_ACTIVE_LEAVES={MAX_MLS_TREE_ACTIVE_LEAVES}, MAX_MLS_GROUP_BUNDLE_BYTES={MAX_MLS_GROUP_BUNDLE_BYTES} (32 MiB)"
    );
    println!("sizes={sizes:?}, period_ops={ops_per_kind} (joins + removals + key changes each)");

    for size in sizes {
        run_size(size, ops_per_kind)?;
    }
    Ok(())
}
