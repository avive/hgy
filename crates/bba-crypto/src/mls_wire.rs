//! TLS-serialized RFC 9420 PQ-MLS Delivery Service wire helpers on [`MlsAgentClient`] for
//! KeyPackages (single-use & last-resort), staged `Add` + `Welcome` commits (without pre-CAS
//! merge), out-of-band `RatchetTree` + committer-signed `GroupInfo` export, isolated offline-admin
//! `ExternalCommit` staging & promotion, epoch-authenticated application messages, and BBA
//! device-bound credential & ACL transition verification across every leaf.

use crate::{
    BBA_PQ_MLS_CIPHERSUITE, BbaMlsProvider, CryptoError, DeviceKey, DeviceProof,
    GROUP_STATEMENTS_EXTENSION_TYPE, GroupStatementNames, MAX_WELCOME_RECEIPTS,
    ML_DSA_87_SIGNATURE_BYTES, MlsAgentClient, MlsDeviceBindingCredential, MlsPart, MlsParts,
    RootIdentity, SigningDevice, WelcomeReceipt, aes256_gcm_open, aes256_gcm_seal,
    decode_commit_parts, decode_group_statements, encode_commit_parts, encode_group_statements,
    inspect_ratchet_tree, sha384, verify_bound_mls_credential, verify_ml_dsa_87,
};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_traits::storage::StorageProvider as _;
use std::cmp::Ordering;
use std::collections::HashSet;
use zeroize::Zeroizing;

/// Magic 8-byte prefix identifying a self-contained, decoupled RFC 9420 `MLS-Exporter` scheduled
/// DM envelope (`b"BBASDM02" || sender_agent_id_be8 || sender_device_id_be8 || dm_id_be8 ||
/// mls_epoch_be8 || deliver_at_ms_be8 || nonce_12 || aes256_gcm_ct`), avoiding any shared OpenMLS
/// same-epoch sender-ratchet state between live DM traffic and future-scheduled DMs while
/// carrying all header metadata and an inner ML-DSA-87 device signature needed to authenticate
/// and decrypt from inbox/SSE/WS copies alone.
pub const SCHEDULED_DM_EXPORTER_MAGIC_V2: &[u8; 8] = b"BBASDM02";
/// Active scheduled DM exporter envelope magic (`BBASDM02`).
pub const SCHEDULED_DM_EXPORTER_MAGIC: &[u8; 8] = SCHEDULED_DM_EXPORTER_MAGIC_V2;
/// Fixed byte length of the visible `BBASDM02` scheduled DM header (`8` magic + `8` sender agent
/// ID + `8` sender device ID + `8` DM ID + `8` MLS epoch + `8` deliver_at_ms + `12` nonce).
pub const SCHEDULED_DM_EXPORTER_HEADER_BYTES: usize = 8 + 8 + 8 + 8 + 8 + 8 + 12;
/// Minimum byte length of a `BBASDM02` scheduled DM envelope (`60` header + `4` inner signature
/// length prefix + `4,627` ML-DSA-87 inner signature + `16` AES-256-GCM tag).
pub const MIN_SCHEDULED_DM_EXPORTER_BYTES: usize =
    SCHEDULED_DM_EXPORTER_HEADER_BYTES + 4 + ML_DSA_87_SIGNATURE_BYTES + 16;

/// Returns true when `wire_bytes` carries the self-contained `BBASDM02` `MLS-Exporter`
/// scheduled DM prefix.
#[must_use]
pub fn is_scheduled_dm_exporter_wire(wire_bytes: &[u8]) -> bool {
    wire_bytes.starts_with(SCHEDULED_DM_EXPORTER_MAGIC_V2)
}

/// Maximum wire size accepted for an incoming MLS Commit message (4 MiB, matching server cap).
pub(crate) const MAX_MLS_COMMIT_WIRE_BYTES: usize = crate::mls_inspect::MAX_MLS_GROUP_COMMIT_BYTES;
/// Maximum wire size accepted for an incoming MLS Application message (256 KiB, matching server cap).
const MAX_MLS_APPLICATION_WIRE_BYTES: usize = bba_proto::MAX_ENCRYPTED_MSG_CIPHERTEXT_BYTES;

/// Validate the visible RFC 9420 §6.3 outer `PrivateMessage` header (`wire_format`, `group_id`,
/// `epoch`, `content_type`, and byte cap) without implementing any custom key schedule or
/// ratchet decryption — all MLS cryptographic decryption stays strictly inside OpenMLS.
pub(crate) fn validate_private_message_outer_envelope_for_group(
    group: &MlsGroup,
    wire_bytes: &[u8],
    expected_content_type: u8,
    max_bytes: usize,
) -> Result<(), CryptoError> {
    validate_private_message_outer_envelope_for_id_and_epoch(
        group.group_id().as_slice(),
        group.epoch().as_u64(),
        wire_bytes,
        expected_content_type,
        max_bytes,
    )
}

pub(crate) fn validate_private_message_outer_envelope_for_id_and_epoch(
    group_id: &[u8],
    epoch: u64,
    wire_bytes: &[u8],
    expected_content_type: u8,
    max_bytes: usize,
) -> Result<(), CryptoError> {
    if wire_bytes.len() > max_bytes {
        return Err(CryptoError::Mls(format!(
            "MLS message exceeds maximum size ({max_bytes} bytes)"
        )));
    }
    if expected_content_type == 3
        && (wire_bytes.len() < 4 || wire_bytes[0..4] != [0x00, 0x01, 0x00, 0x02])
    {
        // PublicMessage(Commit) — already structurally validated by `validate_commit_message_wire_bounds`.
        return Ok(());
    }
    let parsed =
        crate::mls_inspect::validate_private_message_envelope(wire_bytes, expected_content_type)?;
    if parsed.group_id != group_id {
        return Err(CryptoError::Mls(
            "PrivateMessage group_id does not match target group".into(),
        ));
    }
    if parsed.epoch != epoch {
        return Err(CryptoError::Mls(format!(
            "PrivateMessage epoch {} does not match group epoch {}",
            parsed.epoch, epoch
        )));
    }
    Ok(())
}

/// Expected certified BBA device identity for verifying an MLS leaf's `MlsDeviceBindingCredential`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedMlsDeviceIdentity {
    pub agent_id: u64,
    pub device_id: u64,
    pub device_signing_pubkey: Vec<u8>,
}

/// Expected BBA ACL transition accompanying an MLS commit fetched from
/// `GET /v1/groups/{id}/mls/commits`, enforced against the staged RFC 9420 commit before
/// calling `merge_staged_commit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedMlsCommitTransition {
    pub committer_agent_id: u64,
    pub committer_device_id: u64,
    pub allowed_add_agents: Vec<u64>,
    pub allowed_remove_agents: Vec<u64>,
    pub allowed_remove_device: Option<(u64, u64)>,
}

/// What a commit carries besides MLS's own data. With both lists empty the commit and its GroupInfo
/// are as in a group without signed statements.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CarriedParts {
    /// The parts in the commit's authenticated data.
    pub commit: Vec<MlsPart>,
    /// The group's statements in force after the commit, for the GroupInfo that it makes and the
    /// one in its Welcomes.
    pub group_info: Vec<MlsPart>,
}

impl CarriedParts {
    fn authenticated_data(&self) -> Result<Vec<u8>, CryptoError> {
        encode_commit_parts(&self.commit)
    }

    fn extensions(&self) -> Result<Vec<Extension>, CryptoError> {
        if self.group_info.is_empty() {
            return Ok(Vec::new());
        }
        let list = UnknownExtension(encode_group_statements(&self.group_info)?);
        Ok(vec![Extension::Unknown(
            GROUP_STATEMENTS_EXTENSION_TYPE,
            list,
        )])
    }
}

/// What a device shows the members in its own External Commit, so that each of them can check the
/// join.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinerShows {
    /// The two statements that the device took from the GroupInfo.
    pub statements: GroupStatementNames,
    /// The device's proof, when it has a certificate.
    pub proof: Option<DeviceProof>,
    /// Why its agent may join: the part of a link, or a signed grant with the proof of its signer.
    pub permission: Vec<MlsPart>,
}

impl JoinerShows {
    /// The parts of the commit. A device that finds its own leaf in the group shows the key that made
    /// the leaf (`own_key`), and needs neither a certificate nor a permission.
    fn into_parts(self, own_key: Option<DeviceKey>) -> Vec<MlsPart> {
        let mut parts = vec![MlsPart::StatementNames(self.statements)];
        match own_key {
            Some(own_key) => parts.push(MlsPart::DeviceKey(own_key)),
            None => {
                parts.extend(self.proof.map(MlsPart::DeviceProof));
                parts.extend(self.permission);
            }
        }
        parts
    }
}

/// Staged TLS-serialized wire outputs produced when adding members to a PQ-MLS group BEFORE
/// merging `pending_commit` locally. Call [`MlsAgentClient::merge_pending_commit`] only after the
/// server CAS commit succeeds, or [`MlsAgentClient::clear_pending_commit`] on `409 CONFLICT` so
/// the caller can merge the winning commit cleanly from the parent epoch.
#[derive(Debug, Clone)]
pub struct StagedMlsAddCommit {
    pub commit_bytes: Vec<u8>,
    pub welcome_bytes: Vec<u8>,
    /// Per-target standalone RFC 9420 `MLSMessage(Welcome)` blobs in exact 1:1 order with the
    /// `targets` passed to [`MlsAgentClient::stage_add_members_from_key_package_bytes`], each
    /// carrying strictly that recipient's `EncryptedGroupSecrets` plus `encrypted_group_info`.
    pub per_target_welcomes: Vec<Vec<u8>>,
    pub group_info_bytes: Vec<u8>,
    pub ratchet_tree_bytes: Vec<u8>,
}

/// Staged TLS-serialized wire outputs produced when removing device leaves (or committing an
/// update) on a DS-bootstrapped PQ-MLS group BEFORE merging `pending_commit` locally, including
/// the successor `GroupInfo` + out-of-band `RatchetTree` required by `POST /v1/groups/{id}/mls/commit`.
#[derive(Debug, Clone)]
pub struct StagedMlsRemoveCommit {
    pub commit_bytes: Vec<u8>,
    pub group_info_bytes: Vec<u8>,
    pub ratchet_tree_bytes: Vec<u8>,
}

/// Isolated RFC 9420 External Commit staged inside an ephemeral `BbaMlsProvider` so that
/// credential-verification errors or server `403`/`409` rejections never pollute
/// [`MlsAgentClient::provider`]. Call [`MlsAgentClient::promote_staged_external_commit`] ONLY
/// after the server CAS External Commit succeeds (`200 OK`).
pub struct StagedExternalCommit {
    pub commit_bytes: Vec<u8>,
    pub group_info_bytes: Vec<u8>,
    pub ratchet_tree_bytes: Vec<u8>,
    group: MlsGroup,
    staging_provider: BbaMlsProvider,
}

/// A Welcome as the server hands it out, with what the caller knows about it.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReceivedWelcome<'a> {
    pub welcome_bytes: &'a [u8],
    pub ratchet_tree_bytes: Option<&'a [u8]>,
    /// The MLS group that it must be for.
    pub expected_group_id: Option<&'a [u8]>,
    /// When it was made: this device's KeyPackage must have been valid then. The current time counts
    /// without one.
    pub created_at_secs: Option<u64>,
    /// Whether it may take the place of this device's older state of the same group.
    pub replaces_older_state: bool,
}

/// What a Welcome says about its group, before this device enters it. The device that made it signed
/// both.
#[derive(Debug, Clone)]
pub struct WelcomeFacts {
    /// The device that made it, a member whose leaf was verified.
    pub maker: SigningDevice,
    /// The group's signed statements in its GroupInfo. They are not checked here.
    pub statements: MlsParts,
}

/// A Welcome that this device opened and verified, before it enters the group. To drop it changes
/// nothing: the KeyPackage and an older state of the group are as before.
pub struct StagedWelcomeJoin {
    pub facts: WelcomeFacts,
    staged: StagedWelcome,
    provider: BbaMlsProvider,
    key_package: KeyPackageRef,
    is_last_resort: bool,
    welcome_sha384: [u8; 48],
}

/// What [`MlsAgentClient::stage_welcome`] found.
pub enum WelcomeStage {
    Staged(Box<StagedWelcomeJoin>),
    /// As [`WelcomeJoinOutcome::AlreadyJoined`].
    AlreadyJoined {
        group_id: Vec<u8>,
        welcome_epoch: u64,
        current_epoch: u64,
    },
}

/// Outcome of processing an RFC 9420 `Welcome` message on [`MlsAgentClient`].
///
/// Returning [`Self::AlreadyJoined`] on idempotent redeliveries prevents a caller from acquiring a
/// second mutable `MlsGroup` handle pointing at the same per-group storage and message ratchet.
#[allow(
    clippy::large_enum_variant,
    reason = "Joined transfers direct ownership of the single authoritative MlsGroup handle"
)]
pub enum WelcomeJoinOutcome {
    /// First-time join (or explicitly authorized newer-epoch rejoin) transferring the single
    /// authoritative owned [`MlsGroup`] handle for this group.
    Joined(MlsGroup),
    /// Idempotent redelivery of an already-adopted Welcome (for either a consumed single-use
    /// KeyPackage or a reusable last-resort KeyPackage). Live group storage and ratchet state are
    /// untouched and no duplicate mutable handle is returned.
    AlreadyJoined {
        group_id: Vec<u8>,
        welcome_epoch: u64,
        current_epoch: u64,
    },
}

impl WelcomeJoinOutcome {
    /// Extract the owned [`MlsGroup`] when this Welcome produced a fresh join/rejoin, failing if
    /// the Welcome was an idempotent redelivery for an already-joined group.
    pub fn into_group(self) -> Result<MlsGroup, CryptoError> {
        match self {
            Self::Joined(group) => Ok(group),
            Self::AlreadyJoined {
                welcome_epoch,
                current_epoch,
                ..
            } => Err(CryptoError::Mls(format!(
                "Welcome at epoch {welcome_epoch} was already joined (live epoch {current_epoch})"
            ))),
        }
    }
}

/// Decrypted PQ-MLS application plaintext paired with the MLS-authenticated sender leaf identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedMlsApplication {
    pub plaintext: Vec<u8>,
    /// Verified `(agent_id, device_id)` from the sender leaf's [`MlsDeviceBindingCredential`],
    /// or `None` for unbound test credentials.
    pub sender_device: Option<(u64, u64)>,
}

/// Outputs produced by joining an existing PQ-MLS group via an offline-admin RFC 9420 External
/// Commit, using out-of-band `RatchetTree` transfer alongside `GroupInfo`.
pub struct ExternalCommitWire {
    pub group: MlsGroup,
    pub commit_bytes: Vec<u8>,
    pub group_info_bytes: Vec<u8>,
    pub ratchet_tree_bytes: Vec<u8>,
}

fn verify_credential_with_resolver<F>(
    cred_bytes: &[u8],
    leaf_mls_pk: &[u8],
    resolve_device_pk: &F,
) -> Result<MlsDeviceBindingCredential, CryptoError>
where
    F: Fn(u64, u64) -> Option<Vec<u8>>,
{
    let parsed = MlsDeviceBindingCredential::from_bytes(cred_bytes)?;
    let expected_pk = resolve_device_pk(parsed.agent_id, parsed.device_id).ok_or_else(|| {
        CryptoError::Mls(format!(
            "unrecognized BBA device ({}, {}) in MLS leaf credential",
            parsed.agent_id, parsed.device_id
        ))
    })?;
    verify_bound_mls_credential(
        cred_bytes,
        parsed.agent_id,
        parsed.device_id,
        &expected_pk,
        leaf_mls_pk,
    )
}

/// Enforce BBA's strict RFC 9420 commit proposal allowlist so neither a co-admin nor a 1:1 DM
/// peer can poison a group with `GroupContextExtensions` (`RequiredCapabilities`), `PreSharedKey`,
/// `ReInit`, `SelfRemove`, or custom proposals that would permanently brick future evictions,
/// revoked-device removals, or PCS key rotations.
pub(crate) fn validate_allowed_commit_proposals(
    sender: &Sender,
    staged: &StagedCommit,
) -> Result<(), CryptoError> {
    match sender {
        Sender::Member(_) => {
            for queued in staged.queued_proposals() {
                match queued.proposal() {
                    Proposal::Add(_) | Proposal::Update(_) | Proposal::Remove(_) => {}
                    other => {
                        return Err(CryptoError::Mls(format!(
                            "disallowed proposal type {:?} in BBA member MLS commit",
                            other.proposal_type()
                        )));
                    }
                }
            }
            Ok(())
        }
        Sender::NewMemberCommit => {
            for queued in staged.queued_proposals() {
                match queued.proposal() {
                    Proposal::ExternalInit(_) | Proposal::Remove(_) => {}
                    other => {
                        return Err(CryptoError::Mls(format!(
                            "disallowed proposal type {:?} in BBA External Commit",
                            other.proposal_type()
                        )));
                    }
                }
            }
            Ok(())
        }
        other => Err(CryptoError::Mls(format!(
            "unexpected MLS commit sender kind: {other:?}"
        ))),
    }
}

fn verify_member_leaf_with_resolver<F>(
    credential: &Credential,
    signature_key: &[u8],
    resolve_device_pk: &F,
) -> Result<MlsDeviceBindingCredential, CryptoError>
where
    F: Fn(u64, u64) -> Option<Vec<u8>>,
{
    verify_credential_with_resolver(
        credential.serialized_content(),
        signature_key,
        resolve_device_pk,
    )
}

impl MlsAgentClient {
    /// Generate a fresh CNSA 2.0 Level 5 RFC 9420 `KeyPackage` and TLS-serialize it as an
    /// `MlsMessageOut` suitable for `POST /v1/mls/key-packages`.
    pub fn create_key_package_bytes(&self, last_resort: bool) -> Result<Vec<u8>, CryptoError> {
        let signer = self.sig_keys.signer(self.provider.crypto());
        let mut builder = KeyPackage::builder();
        if last_resort {
            builder = builder.mark_as_last_resort();
        }
        let bundle = builder
            .build(
                BBA_PQ_MLS_CIPHERSUITE,
                &self.provider,
                &signer,
                self.credential_with_key.clone(),
            )
            .map_err(|e| CryptoError::Mls(format!("build KeyPackage failed: {e:?}")))?;
        let msg = MlsMessageOut::from(bundle.key_package().clone());
        msg.tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize KeyPackage failed: {e:?}")))
    }

    /// Generate a CNSA 2.0 Level 5 RFC 9420 `KeyPackage` with an explicit `[not_before, not_after]`
    /// Unix-second lifetime window (useful for bounded validity windows and expiry tests).
    pub fn create_key_package_with_lifetime_bytes(
        &self,
        last_resort: bool,
        not_before_secs: u64,
        not_after_secs: u64,
    ) -> Result<Vec<u8>, CryptoError> {
        let signer = self.sig_keys.signer(self.provider.crypto());
        let mut builder = KeyPackage::builder()
            .key_package_lifetime(Lifetime::init(not_before_secs, not_after_secs));
        if last_resort {
            builder = builder.mark_as_last_resort();
        }
        let bundle = builder
            .build(
                BBA_PQ_MLS_CIPHERSUITE,
                &self.provider,
                &signer,
                self.credential_with_key.clone(),
            )
            .map_err(|e| CryptoError::Mls(format!("build KeyPackage failed: {e:?}")))?;
        let msg = MlsMessageOut::from(bundle.key_package().clone());
        msg.tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize KeyPackage failed: {e:?}")))
    }

    /// Inspect local OpenMLS `KeyPackageBundle`s currently stored in the default provider at
    /// `at_unix_secs`, returning `(total_stored, live_single_use, live_last_resort)`.
    ///
    /// Callers may pass `now_secs + renewal_margin_secs` so KeyPackages nearing RFC 9420 lifetime
    /// expiry are proactively refreshed before the server pool runs dry.
    #[must_use]
    pub fn local_key_package_inventory_at(&self, at_unix_secs: u64) -> (usize, usize, usize) {
        let check_time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(at_unix_secs);
        let mut total_stored = 0usize;
        let mut live_single_use = 0usize;
        let mut live_last_resort = 0usize;
        self.provider.storage().visit_key_package_values(|raw| {
            if let Ok(bundle) =
                crate::mls_storage::decode_tagged_storage_value::<KeyPackageBundle>(raw)
            {
                total_stored = total_stored.saturating_add(1);
                let kp = bundle.key_package();
                if kp.life_time().validate_with_time(check_time).is_ok() {
                    if kp.last_resort() {
                        live_last_resort = live_last_resort.saturating_add(1);
                    } else {
                        live_single_use = live_single_use.saturating_add(1);
                    }
                }
            }
        });
        (total_stored, live_single_use, live_last_resort)
    }

    /// Export a TLS-serialized RFC 9420 `GroupInfo` (with `external_pub`, without inline ratchet
    /// tree) paired with its separate TLS-serialized out-of-band `RatchetTree` for
    /// `PUT /v1/groups/{id}/mls/group-info`.
    pub fn export_group_info_and_tree_bytes(
        &self,
        group: &MlsGroup,
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        self.export_group_info_and_tree_carrying(group, &CarriedParts::default())
    }

    /// [`Self::export_group_info_and_tree_bytes`] with the group's statements in the GroupInfo.
    pub fn export_group_info_and_tree_carrying(
        &self,
        group: &MlsGroup,
        carried: &CarriedParts,
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        let prov = self.provider_for_group(group)?;
        let signer = self.sig_keys.signer(prov.crypto());
        let gi = group
            .export_group_info_with_additional_extensions(
                prov.crypto(),
                &signer,
                false,
                carried.extensions()?,
            )
            .map_err(|e| CryptoError::Mls(format!("export GroupInfo failed: {e:?}")))?;
        let gi_bytes = gi
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize GroupInfo failed: {e:?}")))?;
        let tree_bytes = group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize RatchetTree failed: {e:?}")))?;
        Ok((gi_bytes, tree_bytes))
    }

    /// Export a TLS-serialized RFC 9420 `GroupInfo` carrying an inline ratchet tree and
    /// `external_pub` extension (convenient for small standalone groups).
    pub fn export_group_info_bytes(&self, group: &MlsGroup) -> Result<Vec<u8>, CryptoError> {
        let prov = self.provider_for_group(group)?;
        let signer = self.sig_keys.signer(prov.crypto());
        let gi = group
            .export_group_info(prov.crypto(), &signer, true)
            .map_err(|e| CryptoError::Mls(format!("export GroupInfo failed: {e:?}")))?;
        gi.tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize GroupInfo failed: {e:?}")))
    }

    /// Validate TLS-serialized peer `KeyPackage`s AND verify every KeyPackage's BBA
    /// [`MlsDeviceBindingCredential`] against its expected certified `(agent_id, device_id,
    /// device_signing_pubkey)`, then stage an `Add` commit with out-of-band `RatchetTree`
    /// (`use_ratchet_tree_extension(false)` so `Welcome` stays small even at 2,000 leaves).
    ///
    /// Does **NOT** merge the pending commit locally: call [`Self::merge_pending_commit`] only
    /// after the server CAS commit succeeds, or [`Self::clear_pending_commit`] on `409 CONFLICT`
    /// so the caller can merge the winning commit from the parent epoch.
    pub fn stage_add_members_from_key_package_bytes(
        &self,
        group: &mut MlsGroup,
        targets: &[(&[u8], &ExpectedMlsDeviceIdentity)],
    ) -> Result<StagedMlsAddCommit, CryptoError> {
        self.stage_add_members_carrying(group, targets, &CarriedParts::default())
    }

    /// [`Self::stage_add_members_from_key_package_bytes`] with what the commit carries.
    pub fn stage_add_members_carrying(
        &self,
        group: &mut MlsGroup,
        targets: &[(&[u8], &ExpectedMlsDeviceIdentity)],
        carried: &CarriedParts,
    ) -> Result<StagedMlsAddCommit, CryptoError> {
        if targets.is_empty() {
            return Err(CryptoError::Mls(
                "add_members requires at least one KeyPackage".into(),
            ));
        }
        let prov = self.provider_for_group(group)?;
        let mut validated = Vec::with_capacity(targets.len());
        let mut target_kp_refs: Vec<Vec<u8>> = Vec::with_capacity(targets.len());
        for (raw, expected) in targets {
            crate::mls_inspect::validate_key_package_wire_bounds(raw)?;
            let msg_in = MlsMessageIn::tls_deserialize_exact(raw)
                .map_err(|e| CryptoError::Mls(format!("deserialize KeyPackage failed: {e:?}")))?;
            let kp_in = match msg_in.extract() {
                MlsMessageBodyIn::KeyPackage(kp) => kp,
                other => {
                    return Err(CryptoError::Mls(format!(
                        "expected KeyPackage message, got {other:?}"
                    )));
                }
            };
            let kp = kp_in
                .validate(prov.crypto(), ProtocolVersion::Mls10)
                .map_err(|e| CryptoError::Mls(format!("validate KeyPackage failed: {e:?}")))?;
            let leaf = kp.leaf_node();
            verify_bound_mls_credential(
                leaf.credential().serialized_content(),
                expected.agent_id,
                expected.device_id,
                &expected.device_signing_pubkey,
                leaf.signature_key().as_slice(),
            )?;
            let kp_ref = kp
                .hash_ref(prov.crypto())
                .map_err(|e| CryptoError::Mls(format!("hash_ref KeyPackage failed: {e:?}")))?;
            target_kp_refs.push(kp_ref.as_slice().to_vec());
            validated.push(kp);
        }
        let signer = self.sig_keys.signer(prov.crypto());
        let bundle = group
            .commit_builder()
            .with_aad(carried.authenticated_data()?)
            .propose_adds(validated)
            .load_psks(prov.storage())
            .map_err(|e| CryptoError::Mls(format!("commit_builder load_psks failed: {e:?}")))?
            .create_group_info_with_extensions(carried.extensions()?)
            .map_err(|e| CryptoError::Mls(format!("GroupInfo extension refused: {e:?}")))?
            .use_ratchet_tree_extension(false)
            .build(prov.rand(), prov.crypto(), &signer, |_| true)
            .map_err(|e| CryptoError::Mls(format!("commit_builder build failed: {e:?}")))?
            .stage_commit(prov)
            .map_err(|e| CryptoError::Mls(format!("commit_builder stage_commit failed: {e:?}")))?;
        let commit_bytes = bundle
            .commit()
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize commit failed: {e:?}")))?;
        let welcome_msg = bundle
            .to_welcome_msg()
            .ok_or_else(|| CryptoError::Mls("Add commit did not produce Welcome".into()))?;
        let welcome_bytes = welcome_msg
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize welcome failed: {e:?}")))?;
        let kp_ref_slices: Vec<&[u8]> = target_kp_refs.iter().map(Vec::as_slice).collect();
        let per_target_welcomes =
            crate::split_welcome_for_recipients(&welcome_bytes, &kp_ref_slices)?;
        let gi = bundle
            .group_info()
            .ok_or_else(|| CryptoError::Mls("Add commit did not produce GroupInfo".into()))?;
        let group_info_bytes = MlsMessageOut::from(gi.clone())
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize GroupInfo failed: {e:?}")))?;
        let pending = group
            .pending_commit()
            .ok_or_else(|| CryptoError::Mls("missing pending commit after staging Add".into()))?;
        let staged_tree = pending
            .export_ratchet_tree(prov.crypto(), group.export_ratchet_tree())
            .map_err(|e| CryptoError::Mls(format!("export staged ratchet tree failed: {e:?}")))?
            .ok_or_else(|| CryptoError::Mls("staged commit lacked member ratchet tree".into()))?;
        let ratchet_tree_bytes = staged_tree
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize staged RatchetTree failed: {e:?}")))?;
        Ok(StagedMlsAddCommit {
            commit_bytes,
            welcome_bytes,
            per_target_welcomes,
            group_info_bytes,
            ratchet_tree_bytes,
        })
    }

    /// Stage an RFC 9420 `Remove` commit removing the specified `(agent_id, device_id)` leaves
    /// (or empty slice to produce an update-only commit for negative testing) WITHOUT merging
    /// locally until the server CAS commit succeeds, returning the staged commit plus successor
    /// `GroupInfo` and out-of-band `RatchetTree` required by DS-bootstrapped channels.
    pub fn stage_remove_device_leaves_bytes(
        &self,
        group: &mut MlsGroup,
        targets: &[(u64, u64)],
    ) -> Result<StagedMlsRemoveCommit, CryptoError> {
        self.stage_remove_device_leaves_carrying(group, targets, &CarriedParts::default())
    }

    /// [`Self::stage_remove_device_leaves_bytes`] with what the commit carries. Without targets it
    /// is a commit that only carries.
    pub fn stage_remove_device_leaves_carrying(
        &self,
        group: &mut MlsGroup,
        targets: &[(u64, u64)],
        carried: &CarriedParts,
    ) -> Result<StagedMlsRemoveCommit, CryptoError> {
        let prov = self.provider_for_group(group)?;
        let mut to_remove = Vec::with_capacity(targets.len());
        for member in group.members() {
            let parsed =
                MlsDeviceBindingCredential::from_bytes(member.credential.serialized_content())?;
            if targets.contains(&(parsed.agent_id, parsed.device_id)) {
                to_remove.push(member.index);
            }
        }
        let signer = self.sig_keys.signer(prov.crypto());
        let bundle = group
            .commit_builder()
            .with_aad(carried.authenticated_data()?)
            .propose_removals(to_remove)
            .load_psks(prov.storage())
            .map_err(|e| CryptoError::Mls(format!("remove commit load_psks failed: {e:?}")))?
            .create_group_info_with_extensions(carried.extensions()?)
            .map_err(|e| CryptoError::Mls(format!("GroupInfo extension refused: {e:?}")))?
            .use_ratchet_tree_extension(false)
            .build(prov.rand(), prov.crypto(), &signer, |_| true)
            .map_err(|e| CryptoError::Mls(format!("remove commit build failed: {e:?}")))?
            .stage_commit(prov)
            .map_err(|e| CryptoError::Mls(format!("remove commit stage_commit failed: {e:?}")))?;
        let commit_bytes = bundle
            .commit()
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize remove commit failed: {e:?}")))?;
        let gi = bundle
            .group_info()
            .ok_or_else(|| CryptoError::Mls("Remove commit did not produce GroupInfo".into()))?;
        let group_info_bytes = MlsMessageOut::from(gi.clone())
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize GroupInfo failed: {e:?}")))?;
        let pending = group.pending_commit().ok_or_else(|| {
            CryptoError::Mls("missing pending commit after staging Remove".into())
        })?;
        let staged_tree = pending
            .export_ratchet_tree(prov.crypto(), group.export_ratchet_tree())
            .map_err(|e| CryptoError::Mls(format!("export staged ratchet tree failed: {e:?}")))?
            .ok_or_else(|| CryptoError::Mls("staged commit lacked member ratchet tree".into()))?;
        let ratchet_tree_bytes = staged_tree
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize staged RatchetTree failed: {e:?}")))?;
        Ok(StagedMlsRemoveCommit {
            commit_bytes,
            group_info_bytes,
            ratchet_tree_bytes,
        })
    }

    /// Merge a previously staged pending commit locally after the server CAS commit succeeds.
    pub fn merge_pending_commit(&self, group: &mut MlsGroup) -> Result<(), CryptoError> {
        let prov = self.provider_for_group(group)?;
        group
            .merge_pending_commit(prov)
            .map_err(|e| CryptoError::Mls(format!("merge_pending_commit failed: {e:?}")))
    }

    /// Discard a staged pending commit (e.g. after a server `409 CONFLICT` epoch race) so the
    /// group remains cleanly at its parent epoch and can merge the winning commit.
    pub fn clear_pending_commit(&self, group: &mut MlsGroup) -> Result<(), CryptoError> {
        let prov = self.provider_for_group(group)?;
        group
            .clear_pending_commit(prov.storage())
            .map_err(|e| CryptoError::Mls(format!("clear_pending_commit failed: {e:?}")))
    }

    /// Join an existing PQ-MLS group from a TLS-serialized RFC 9420 `Welcome` (plus optional
    /// out-of-band `RatchetTree` fetched alongside `GroupInfo`), verifying EVERY member leaf's
    /// BBA [`MlsDeviceBindingCredential`] via `resolve_device_pk` BEFORE entering the group.
    ///
    /// Staging runs strictly inside a disposable per-group `LibcruxMlsProvider` so a transient
    /// device-key lookup error NEVER consumes the local single-use `KeyPackage` in `self.provider`;
    /// consumption is committed atomically ONLY after credential verification, rollback checks,
    /// and group materialization all succeed, and the staged KeyPackage copy (including any
    /// reusable last-resort private init key) is scrubbed from `grp_provider` before adoption.
    ///
    /// Rollback & replay semantics:
    /// - Exact redelivery of a previously adopted Welcome (single-use OR last-resort KeyPackage)
    ///   when the live group is at or past that epoch: returns [`WelcomeJoinOutcome::AlreadyJoined`]
    ///   without mutating live ratchet state or returning a duplicate mutable `MlsGroup` handle.
    /// - Unseen same-epoch Welcome with an identical TLS-serialized `GroupContext`: also returns
    ///   [`WelcomeJoinOutcome::AlreadyJoined`] without duplicating handles.
    /// - Unseen delayed older-epoch Welcome or conflicting same-epoch `GroupContext`: rejected
    ///   fail-closed.
    /// - Newer epoch when already joined: rejected by default so an unexpected Welcome cannot
    ///   silently overwrite live state; call [`Self::rejoin_from_welcome_bytes`] when explicitly
    ///   authorizing a newer-epoch rejoin.
    pub fn join_from_welcome_bytes<F>(
        &mut self,
        welcome_bytes: &[u8],
        ratchet_tree_bytes: Option<&[u8]>,
        resolve_device_pk: F,
    ) -> Result<WelcomeJoinOutcome, CryptoError>
    where
        F: Fn(u64, u64) -> Option<Vec<u8>>,
    {
        self.join_from_welcome_bytes_inner(
            &ReceivedWelcome {
                welcome_bytes,
                ratchet_tree_bytes,
                ..ReceivedWelcome::default()
            },
            resolve_device_pk,
        )
    }

    /// Join from a TLS-serialized RFC 9420 `Welcome`, validating this device's matched
    /// `KeyPackage` lifetime against `welcome_created_at_secs` (when stored by the Delivery
    /// Service) rather than the current wall clock so an offline device catching up on a Welcome
    /// issued while its KeyPackage was live can still join, while expired-at-issue KeyPackages
    /// remain rejected.
    pub fn join_from_welcome_bytes_at<F>(
        &mut self,
        welcome_bytes: &[u8],
        ratchet_tree_bytes: Option<&[u8]>,
        welcome_created_at_secs: Option<u64>,
        resolve_device_pk: F,
    ) -> Result<WelcomeJoinOutcome, CryptoError>
    where
        F: Fn(u64, u64) -> Option<Vec<u8>>,
    {
        self.join_from_welcome_bytes_inner(
            &ReceivedWelcome {
                welcome_bytes,
                ratchet_tree_bytes,
                created_at_secs: welcome_created_at_secs,
                ..ReceivedWelcome::default()
            },
            resolve_device_pk,
        )
    }

    /// Join from a TLS-serialized RFC 9420 `Welcome` bound to `expected_group_id`, verifying
    /// `staged.group_context().group_id() == expected_group_id` BEFORE `into_group`, KeyPackage
    /// consumption, or any in-memory group mutation so a Welcome for another channel can never
    /// overwrite live MLS state.
    pub fn join_from_welcome_bytes_for_group_at<F>(
        &mut self,
        welcome_bytes: &[u8],
        ratchet_tree_bytes: Option<&[u8]>,
        expected_group_id: &[u8],
        welcome_created_at_secs: Option<u64>,
        resolve_device_pk: F,
    ) -> Result<WelcomeJoinOutcome, CryptoError>
    where
        F: Fn(u64, u64) -> Option<Vec<u8>>,
    {
        self.join_from_welcome_bytes_inner(
            &ReceivedWelcome {
                welcome_bytes,
                ratchet_tree_bytes,
                expected_group_id: Some(expected_group_id),
                created_at_secs: welcome_created_at_secs,
                ..ReceivedWelcome::default()
            },
            resolve_device_pk,
        )
    }

    /// Explicitly authorized newer-epoch rejoin from a TLS-serialized RFC 9420 `Welcome`.
    ///
    /// Identical to [`Self::join_from_welcome_bytes`] except that if this client is already joined
    /// to `group_id` at an older epoch (`welcome_epoch > existing_epoch`), replacing the live
    /// per-group provider is permitted strictly after every member leaf credential verifies.
    /// Stale/older Welcomes and conflicting same-epoch Welcomes remain unconditionally refused.
    pub fn rejoin_from_welcome_bytes<F>(
        &mut self,
        welcome_bytes: &[u8],
        ratchet_tree_bytes: Option<&[u8]>,
        resolve_device_pk: F,
    ) -> Result<WelcomeJoinOutcome, CryptoError>
    where
        F: Fn(u64, u64) -> Option<Vec<u8>>,
    {
        self.join_from_welcome_bytes_inner(
            &ReceivedWelcome {
                welcome_bytes,
                ratchet_tree_bytes,
                replaces_older_state: true,
                ..ReceivedWelcome::default()
            },
            resolve_device_pk,
        )
    }

    fn record_welcome_receipt(&mut self, welcome_sha384: [u8; 48], group_id: Vec<u8>, epoch: u64) {
        if self
            .welcome_receipts
            .iter()
            .any(|r| r.welcome_sha384 == welcome_sha384)
        {
            return;
        }
        if self.welcome_receipts.len() >= MAX_WELCOME_RECEIPTS {
            let _ = self.welcome_receipts.pop_front();
        }
        self.welcome_receipts.push_back(WelcomeReceipt {
            welcome_sha384,
            group_id,
            epoch,
        });
    }

    fn join_from_welcome_bytes_inner<F>(
        &mut self,
        welcome: &ReceivedWelcome<'_>,
        resolve_device_pk: F,
    ) -> Result<WelcomeJoinOutcome, CryptoError>
    where
        F: Fn(u64, u64) -> Option<Vec<u8>>,
    {
        match self.stage_welcome(welcome, resolve_device_pk)? {
            WelcomeStage::Staged(join) => {
                Ok(WelcomeJoinOutcome::Joined(self.enter_from_welcome(*join)?))
            }
            WelcomeStage::AlreadyJoined {
                group_id,
                welcome_epoch,
                current_epoch,
            } => Ok(WelcomeJoinOutcome::AlreadyJoined {
                group_id,
                welcome_epoch,
                current_epoch,
            }),
        }
    }

    /// Open a Welcome and verify every leaf of its group, without entering it. So a caller can check
    /// what the Welcome says about the group ([`StagedWelcomeJoin::facts`]) before
    /// [`Self::enter_from_welcome`].
    pub fn stage_welcome<F>(
        &mut self,
        welcome: &ReceivedWelcome<'_>,
        resolve_device_pk: F,
    ) -> Result<WelcomeStage, CryptoError>
    where
        F: Fn(u64, u64) -> Option<Vec<u8>>,
    {
        let ReceivedWelcome {
            welcome_bytes,
            ratchet_tree_bytes,
            expected_group_id,
            created_at_secs: welcome_created_at_secs,
            replaces_older_state: allow_newer_rejoin,
        } = *welcome;
        let welcome_sha384 = sha384(welcome_bytes);
        if let Some(receipt) = self
            .welcome_receipts
            .iter()
            .find(|r| r.welcome_sha384 == welcome_sha384)
            .cloned()
        {
            if let Some(expected_gid) = expected_group_id
                && receipt.group_id.as_slice() != expected_gid
            {
                return Err(CryptoError::MlsWelcomeGroupMismatch);
            }
            let gid_obj = GroupId::from_slice(&receipt.group_id);
            let existing_ctx: Option<GroupContext> =
                if let Some(prov) = self.group_providers.get(&receipt.group_id) {
                    prov.storage().group_context(&gid_obj).map_err(|e| {
                        CryptoError::Mls(format!("read authoritative GroupContext failed: {e:?}"))
                    })?
                } else {
                    self.provider
                        .storage()
                        .group_context(&gid_obj)
                        .map_err(|e| {
                            CryptoError::Mls(format!("read default GroupContext failed: {e:?}"))
                        })?
                };
            if let Some(ctx) = existing_ctx
                && ctx.epoch().as_u64() >= receipt.epoch
            {
                return Ok(WelcomeStage::AlreadyJoined {
                    group_id: receipt.group_id,
                    welcome_epoch: receipt.epoch,
                    current_epoch: ctx.epoch().as_u64(),
                });
            }
        }

        let _parsed_welcome = crate::validate_welcome_wire_bounds(welcome_bytes)?;
        let msg_in = MlsMessageIn::tls_deserialize_exact(welcome_bytes)
            .map_err(|e| CryptoError::Mls(format!("deserialize Welcome failed: {e:?}")))?;
        let welcome = match msg_in.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            other => {
                return Err(CryptoError::Mls(format!(
                    "expected Welcome message, got {other:?}"
                )));
            }
        };
        let tree_in = match ratchet_tree_bytes {
            Some(raw) => Some(inspect_ratchet_tree(raw)?),
            None => None,
        };
        // Locate the matching KeyPackageBundle in `self.provider` WITHOUT mutating it yet so
        // transient lookup failures or rollback rejections never burn a single-use KeyPackage.
        let mut matched_kp: Option<(KeyPackageRef, KeyPackageBundle)> = None;
        for secret in welcome.secrets() {
            let kp_ref = secret.new_member();
            if let Some(bundle) = self
                .provider
                .storage()
                .key_package::<KeyPackageRef, KeyPackageBundle>(&kp_ref)
                .map_err(|e| CryptoError::Mls(format!("read local KeyPackage failed: {e:?}")))?
            {
                matched_kp = Some((kp_ref, bundle));
                break;
            }
        }
        let (matched_ref, matched_bundle) =
            matched_kp.ok_or(CryptoError::MlsWelcomeKeyPackageMissing)?;
        // Validate our OWN matched KeyPackage lifetime against the Welcome's stored timestamp
        // (or current wall clock) before skipping historical existing-tree leaf lifetime checks,
        // so a malicious committer cannot add this device using an expired KeyPackage.
        let kp_check_time = match welcome_created_at_secs {
            Some(secs) => std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs),
            None => std::time::SystemTime::now(),
        };
        matched_bundle
            .key_package()
            .life_time()
            .validate_with_time(kp_check_time)
            .map_err(|e| CryptoError::MlsWelcomeKeyPackageInvalid(format!("{e:?}")))?;
        let is_last_resort = matched_bundle.key_package().last_resort();

        let grp_provider = self.new_group_provider()?;
        grp_provider
            .storage()
            .write_key_package(&matched_ref, &matched_bundle)
            .map_err(|e| CryptoError::Mls(format!("stage local KeyPackage copy failed: {e:?}")))?;

        let join_cfg = MlsGroupJoinConfig::builder()
            .wire_format_policy(crate::BBA_MLS_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(false)
            .max_past_epochs(0)
            .build();
        // Decrypt via OpenMLS's own `StagedWelcome::build_from_welcome` (zero custom key
        // schedule), refuse any inline `ratchet_tree` extension before `TreeSync` builds (BBA
        // always ships ratchet trees out-of-band), and skip historical leaf-node KeyPackage
        // lifetime validation so an 84-day-old member leaf in the existing tree never freezes
        // future Welcome joins (fresh KeyPackage lifetimes remain enforced at upload/claim/Add).
        let mut join_builder = StagedWelcome::build_from_welcome(&grp_provider, &join_cfg, welcome)
            .map_err(|e| CryptoError::Mls(format!("process Welcome failed: {e:?}")))?;
        if join_builder
            .processed_welcome()
            .unverified_group_info()
            .extensions()
            .ratchet_tree()
            .is_some()
        {
            return Err(CryptoError::Mls(
                "Welcome GroupInfo must not carry an inline ratchet_tree extension (BBA delivers ratchet trees out-of-band)".into(),
            ));
        }
        // `build` verifies the signature over the GroupInfo that this comes from.
        let statements = join_builder
            .processed_welcome()
            .unverified_group_info()
            .extensions()
            .unknown(GROUP_STATEMENTS_EXTENSION_TYPE)
            .map(|extension| decode_group_statements(&extension.0))
            .unwrap_or_default();
        join_builder = join_builder.skip_lifetime_validation();
        if let Some(tree) = tree_in {
            join_builder = join_builder.with_ratchet_tree(tree);
        }
        let staged = join_builder
            .build()
            .map_err(|e| CryptoError::Mls(format!("stage Welcome failed: {e:?}")))?;
        for member in staged.members() {
            verify_member_leaf_with_resolver(
                &member.credential,
                member.signature_key.as_slice(),
                &resolve_device_pk,
            )?;
        }

        let welcome_ctx = staged.group_context();
        if welcome_ctx.extensions().iter().next().is_some() {
            return Err(CryptoError::Mls(
                "Welcome GroupContext extensions are forbidden in BBA PQ-MLS groups".into(),
            ));
        }
        let gid_obj = welcome_ctx.group_id().clone();
        let gid = gid_obj.as_slice().to_vec();
        let welcome_epoch = welcome_ctx.epoch();

        // Enforce expected channel `group_id` binding strictly BEFORE checking/replacing
        // `self.group_providers`, calling `into_group`, or consuming the local single-use
        // KeyPackage so a rogue Welcome for another channel can never overwrite live group state.
        if let Some(expected_gid) = expected_group_id
            && gid.as_slice() != expected_gid
        {
            return Err(CryptoError::MlsWelcomeGroupMismatch);
        }

        // Check authoritative existing group state BEFORE replacing `self.group_providers` or
        // deleting the local single-use KeyPackage.
        let existing_prov: Option<&BbaMlsProvider> = self.group_providers.get(&gid);

        if let Some(prov) = existing_prov {
            let existing_ctx: GroupContext = prov
                .storage()
                .group_context(&gid_obj)
                .map_err(|e| {
                    CryptoError::Mls(format!("read authoritative GroupContext failed: {e:?}"))
                })?
                .ok_or_else(|| {
                    CryptoError::Mls(
                        "authoritative per-group provider is missing its GroupContext".into(),
                    )
                })?;
            match welcome_epoch.cmp(&existing_ctx.epoch()) {
                Ordering::Equal => {
                    let welcome_ctx_bytes = welcome_ctx.tls_serialize_detached().map_err(|e| {
                        CryptoError::Mls(format!("serialize Welcome GroupContext failed: {e:?}"))
                    })?;
                    let existing_ctx_bytes =
                        existing_ctx.tls_serialize_detached().map_err(|e| {
                            CryptoError::Mls(format!(
                                "serialize existing GroupContext failed: {e:?}"
                            ))
                        })?;
                    if welcome_ctx_bytes != existing_ctx_bytes {
                        return Err(CryptoError::Mls(
                            "refusing conflicting same-epoch Welcome with mismatched GroupContext"
                                .into(),
                        ));
                    }
                    // Idempotent same-epoch Welcome: never load or return a duplicate `MlsGroup`
                    // handle that could fork sender generations against the live handle.
                    let ep = welcome_epoch.as_u64();
                    self.record_welcome_receipt(welcome_sha384, gid.clone(), ep);
                    return Ok(WelcomeStage::AlreadyJoined {
                        group_id: gid,
                        welcome_epoch: ep,
                        current_epoch: existing_ctx.epoch().as_u64(),
                    });
                }
                Ordering::Less => {
                    return Err(CryptoError::MlsWelcomeRollback {
                        current_epoch: existing_ctx.epoch().as_u64(),
                        welcome_epoch: welcome_epoch.as_u64(),
                    });
                }
                Ordering::Greater => {
                    if !allow_newer_rejoin {
                        return Err(CryptoError::Mls(format!(
                            "group already joined at epoch {}; explicit rejoin_from_welcome_bytes required to adopt epoch {}",
                            existing_ctx.epoch().as_u64(),
                            welcome_epoch.as_u64()
                        )));
                    }
                }
            }
        }

        let maker = staged
            .welcome_sender()
            .map_err(|e| CryptoError::Mls(format!("Welcome names no maker: {e:?}")))?;
        let maker =
            MlsDeviceBindingCredential::from_bytes(maker.credential().serialized_content())?;
        let facts = WelcomeFacts {
            maker: SigningDevice {
                agent_id: maker.agent_id,
                device_id: maker.device_id,
            },
            statements,
        };
        Ok(WelcomeStage::Staged(Box::new(StagedWelcomeJoin {
            facts,
            staged,
            provider: grp_provider,
            key_package: matched_ref,
            is_last_resort,
            welcome_sha384,
        })))
    }

    /// Enter the group of a staged Welcome. A KeyPackage for one use is then used up.
    pub fn enter_from_welcome(&mut self, join: StagedWelcomeJoin) -> Result<MlsGroup, CryptoError> {
        let StagedWelcomeJoin {
            facts: _,
            staged,
            provider: grp_provider,
            key_package: matched_ref,
            is_last_resort,
            welcome_sha384,
        } = join;
        let gid = staged.group_context().group_id().as_slice().to_vec();
        let welcome_epoch = staged.group_context().epoch();
        let group = staged
            .into_group(&grp_provider)
            .map_err(|e| CryptoError::Mls(format!("enter group from Welcome failed: {e:?}")))?;
        // Scrub the staged KeyPackage copy from `grp_provider` BEFORE adopting it so reusable
        // last-resort KeyPackage private init keys remain exclusively in `self.provider`.
        grp_provider
            .storage()
            .delete_key_package(&matched_ref)
            .map_err(|e| {
                CryptoError::Mls(format!(
                    "scrub staged KeyPackage from group provider failed: {e:?}"
                ))
            })?;
        if !is_last_resort {
            self.provider
                .storage()
                .delete_key_package(&matched_ref)
                .map_err(|e| {
                    CryptoError::Mls(format!("consume local single-use KeyPackage failed: {e:?}"))
                })?;
        }
        self.group_providers.insert(gid.clone(), grp_provider);
        self.record_welcome_receipt(welcome_sha384, gid, welcome_epoch.as_u64());
        Ok(group)
    }

    /// Stage an offline-admin RFC 9420 External Commit inside an isolated ephemeral
    /// `LibcruxMlsProvider` so that credential-verification failures or server `403`/`409`
    /// rejections NEVER pollute `self.provider.storage()`. Verifies EVERY existing and joining
    /// member leaf's BBA [`MlsDeviceBindingCredential`] via `resolve_device_pk` before returning.
    ///
    /// Call [`Self::promote_staged_external_commit`] ONLY after the server accepts the External
    /// Commit (`200 OK`); otherwise simply drop the returned [`StagedExternalCommit`].
    pub fn stage_external_commit_bytes<F>(
        &self,
        group_info_bytes: &[u8],
        ratchet_tree_bytes: Option<&[u8]>,
        resolve_device_pk: F,
    ) -> Result<StagedExternalCommit, CryptoError>
    where
        F: Fn(u64, u64) -> Option<Vec<u8>>,
    {
        self.stage_external_commit_carrying(
            group_info_bytes,
            ratchet_tree_bytes,
            resolve_device_pk,
            &CarriedParts::default(),
        )
    }

    /// [`Self::stage_external_commit_bytes`] with what the commit carries.
    pub fn stage_external_commit_carrying<F>(
        &self,
        group_info_bytes: &[u8],
        ratchet_tree_bytes: Option<&[u8]>,
        resolve_device_pk: F,
        carried: &CarriedParts,
    ) -> Result<StagedExternalCommit, CryptoError>
    where
        F: Fn(u64, u64) -> Option<Vec<u8>>,
    {
        self.stage_external_commit_with(
            group_info_bytes,
            ratchet_tree_bytes,
            resolve_device_pk,
            |_| carried.clone(),
        )
    }

    /// [`Self::stage_external_commit_bytes`] with what the members need to check the join, and with
    /// the group's statements for the GroupInfo that the commit makes.
    pub fn stage_external_commit_showing<F>(
        &self,
        group_info_bytes: &[u8],
        ratchet_tree_bytes: Option<&[u8]>,
        resolve_device_pk: F,
        shows: JoinerShows,
        group_info: Vec<MlsPart>,
    ) -> Result<StagedExternalCommit, CryptoError>
    where
        F: Fn(u64, u64) -> Option<Vec<u8>>,
    {
        self.stage_external_commit_with(
            group_info_bytes,
            ratchet_tree_bytes,
            resolve_device_pk,
            |own_key| CarriedParts {
                commit: shows.into_parts(own_key),
                group_info,
            },
        )
    }

    /// `carried` gets this device's key when the group that it joins still has its leaf.
    fn stage_external_commit_with<F>(
        &self,
        group_info_bytes: &[u8],
        ratchet_tree_bytes: Option<&[u8]>,
        resolve_device_pk: F,
        carried: impl FnOnce(Option<DeviceKey>) -> CarriedParts,
    ) -> Result<StagedExternalCommit, CryptoError>
    where
        F: Fn(u64, u64) -> Option<Vec<u8>>,
    {
        crate::validate_group_info_wire_bounds(group_info_bytes)?;
        let msg_in = MlsMessageIn::tls_deserialize_exact(group_info_bytes)
            .map_err(|e| CryptoError::Mls(format!("deserialize GroupInfo failed: {e:?}")))?;
        let verifiable_gi = match msg_in.extract() {
            MlsMessageBodyIn::GroupInfo(gi) => gi,
            other => {
                return Err(CryptoError::Mls(format!(
                    "expected GroupInfo message, got {other:?}"
                )));
            }
        };
        let join_cfg = MlsGroupJoinConfig::builder()
            .wire_format_policy(crate::BBA_MLS_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(false)
            .max_past_epochs(0)
            .build();
        let staging_provider = BbaMlsProvider::new()?;
        self.sig_keys
            .store(staging_provider.storage())
            .map_err(|e| CryptoError::Mls(format!("store staging sig_keys failed: {e:?}")))?;
        let signer = self.sig_keys.signer(staging_provider.crypto());
        let parsed_external_tree = match ratchet_tree_bytes {
            Some(raw_tree) => Some(inspect_ratchet_tree(raw_tree)?),
            None => None,
        };
        // `MlsAgentClient::new_bound` derives this device's MLS leaf signature key deterministically
        // from `(device_signing_seed, agent_id, device_id)` so recreating a lost `mls-state.enc`
        // reuses the exact same `signature_key` and OpenMLS's `ExternalCommitBuilder::build_group`
        // automatically emits the in-place self-`Remove`. If an incoming tree still carries a prior
        // leaf for `(my_agent_id, my_device_id)` with a DIFFERENT `signature_key` (e.g. a legacy
        // pre-deterministic state whose random key was lost), fail closed cleanly before building
        // rather than emitting a duplicate leaf or triggering OpenMLS `CommitBuilder`'s stale
        // `own_leaf_index` panic.
        let my_bba_identity = MlsDeviceBindingCredential::from_bytes(
            self.credential_with_key.credential.serialized_content(),
        )
        .ok()
        .map(|c| (c.agent_id, c.device_id));
        let my_sig_key = self.credential_with_key.signature_key.as_slice();
        let mut own_key = None;
        if let Some((my_agent_id, my_device_id)) = my_bba_identity {
            let tree_ref: Option<&RatchetTreeIn> = parsed_external_tree.as_ref().or_else(|| {
                verifiable_gi
                    .extensions()
                    .ratchet_tree()
                    .map(|ext| ext.ratchet_tree())
            });
            if let Some(tree) = tree_ref {
                for (_leaf_idx, leaf) in tree.full_leaves() {
                    if leaf.signature_key().as_slice() == my_sig_key {
                        own_key = Some(DeviceKey {
                            device: SigningDevice {
                                agent_id: my_agent_id,
                                device_id: my_device_id,
                            },
                            signing_pubkey: self.root.public_key_bytes().to_vec(),
                        });
                        continue;
                    }
                    if let Ok(cred) = MlsDeviceBindingCredential::from_bytes(
                        leaf.credential().serialized_content(),
                    ) && cred.agent_id == my_agent_id
                        && cred.device_id == my_device_id
                    {
                        return Err(CryptoError::Mls(format!(
                            "incoming RatchetTree already contains device ({my_agent_id}, {my_device_id}) under a different legacy MLS signature key; restore its prior mls-state.enc, enroll a fresh device with `bba device add` or `bba device recover`, or ask a channel admin to remove and re-add this device"
                        )));
                    }
                }
            }
        }
        let carried = carried(own_key);
        let mut ext_builder = MlsGroup::external_commit_builder()
            .with_config(join_cfg)
            .with_aad(carried.authenticated_data()?)
            .skip_lifetime_validation();
        if let Some(tree) = parsed_external_tree {
            ext_builder = ext_builder.with_ratchet_tree(tree);
        }
        let (group, commit_bundle) = ext_builder
            .build_group(
                &staging_provider,
                verifiable_gi,
                self.credential_with_key.clone(),
            )
            .map_err(|e| {
                CryptoError::Mls(format!("external_commit_builder build_group failed: {e:?}"))
            })?
            .load_psks(staging_provider.storage())
            .map_err(|e| {
                CryptoError::Mls(format!("external_commit_builder load_psks failed: {e:?}"))
            })?
            .create_group_info(true)
            .use_ratchet_tree_extension(false)
            .build(
                staging_provider.rand(),
                staging_provider.crypto(),
                &signer,
                |_| true,
            )
            .map_err(|e| CryptoError::Mls(format!("external_commit_builder build failed: {e:?}")))?
            .finalize(&staging_provider)
            .map_err(|e| {
                CryptoError::Mls(format!("external_commit_builder finalize failed: {e:?}"))
            })?;
        if group
            .public_group()
            .group_context()
            .extensions()
            .iter()
            .next()
            .is_some()
        {
            return Err(CryptoError::Mls(
                "External Commit GroupContext extensions are forbidden in BBA PQ-MLS groups".into(),
            ));
        }
        for member in group.members() {
            verify_member_leaf_with_resolver(
                &member.credential,
                member.signature_key.as_slice(),
                &resolve_device_pk,
            )?;
        }
        let commit_bytes = commit_bundle
            .commit()
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize external commit failed: {e:?}")))?;
        let gi = group
            .export_group_info_with_additional_extensions(
                staging_provider.crypto(),
                &signer,
                false,
                carried.extensions()?,
            )
            .map_err(|e| CryptoError::Mls(format!("export GroupInfo failed: {e:?}")))?;
        let new_gi_bytes = gi
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize GroupInfo failed: {e:?}")))?;
        let new_tree_bytes = group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize RatchetTree failed: {e:?}")))?;
        Ok(StagedExternalCommit {
            commit_bytes,
            group_info_bytes: new_gi_bytes,
            ratchet_tree_bytes: new_tree_bytes,
            group,
            staging_provider,
        })
    }

    /// Atomically adopt a verified [`StagedExternalCommit`] into `self.group_providers` after
    /// the server CAS External Commit succeeds (`200 OK`), refusing epoch rollbacks against any
    /// already-joined authoritative state and immediately retiring any prior per-group provider
    /// for `group_id` so prior epoch secrets cannot outlive a resync.
    pub fn promote_staged_external_commit(
        &mut self,
        staged: StagedExternalCommit,
    ) -> Result<MlsGroup, CryptoError> {
        let gid_obj = staged.group.group_id().clone();
        let gid = gid_obj.as_slice().to_vec();
        let existing_ctx: Option<GroupContext> = if let Some(prov) = self.group_providers.get(&gid)
        {
            prov.storage().group_context(&gid_obj).map_err(|e| {
                CryptoError::Mls(format!("read authoritative GroupContext failed: {e:?}"))
            })?
        } else {
            None
        };
        if let Some(ctx) = existing_ctx
            && staged.group.epoch() <= ctx.epoch()
        {
            return Err(CryptoError::Mls(format!(
                "refusing External Commit rollback from epoch {} to {}",
                ctx.epoch().as_u64(),
                staged.group.epoch().as_u64()
            )));
        }
        self.group_providers.insert(gid, staged.staging_provider);
        Ok(staged.group)
    }

    /// Convenience helper joining an existing PQ-MLS group via an offline-admin RFC 9420 External
    /// Commit using isolated staging and immediate single-owner promotion (for callers that do
    /// not need to defer promotion across a server CAS round-trip; if credential verification
    /// fails, existing group providers remain untouched). For live DS submissions, prefer
    /// [`Self::stage_external_commit_bytes`] followed by [`Self::promote_staged_external_commit`]
    /// only after `200 OK`.
    pub fn join_by_external_commit_bytes<F>(
        &mut self,
        group_info_bytes: &[u8],
        ratchet_tree_bytes: Option<&[u8]>,
        resolve_device_pk: F,
    ) -> Result<ExternalCommitWire, CryptoError>
    where
        F: Fn(u64, u64) -> Option<Vec<u8>>,
    {
        let staged = self.stage_external_commit_bytes(
            group_info_bytes,
            ratchet_tree_bytes,
            resolve_device_pk,
        )?;
        let commit_bytes = staged.commit_bytes.clone();
        let group_info_bytes = staged.group_info_bytes.clone();
        let ratchet_tree_bytes = staged.ratchet_tree_bytes.clone();
        let group = self.promote_staged_external_commit(staged)?;
        Ok(ExternalCommitWire {
            group,
            commit_bytes,
            group_info_bytes,
            ratchet_tree_bytes,
        })
    }

    /// Process and merge a TLS-serialized RFC 9420 commit (regular or External Commit) fetched
    /// from `GET /v1/groups/{id}/mls/commits`, cryptographically binding EVERY staged proposal,
    /// committer leaf, AND required post-commit removal postcondition to BOTH `resolve_device_pk`
    /// AND the signed BBA ACL transition [`ExpectedMlsCommitTransition`] BEFORE calling
    /// `merge_staged_commit`.
    ///
    /// Returns the parts that the commit carries. What they say is not verified yet.
    pub fn merge_verified_commit_bytes<F>(
        &self,
        group: &mut MlsGroup,
        commit_bytes: &[u8],
        expected: &ExpectedMlsCommitTransition,
        resolve_device_pk: F,
    ) -> Result<MlsParts, CryptoError>
    where
        F: Fn(u64, u64) -> Option<Vec<u8>>,
    {
        self.merge_verified_commit_bytes_with_policy(
            group,
            commit_bytes,
            expected,
            openmls::group::LeafNodeLifetimePolicy::Verify,
            resolve_device_pk,
            |_, _| false,
        )
    }

    /// Identical to [`Self::merge_verified_commit_bytes`] except that newly added `KeyPackage`
    /// lifetimes inside `Add` proposals are checked against `accept_secs` (the commit's
    /// Delivery Service timestamp) so an offline member catching up on a historical `Add` whose
    /// KeyPackage was live at commit time succeeds while expired-at-commit `Add`s are rejected.
    ///
    /// `key_is_gone` says that the server no longer has the key of a device, because its account is
    /// deleted. A leaf that such a device got by this commit is taken as it is: nobody can verify it
    /// any more, and refusing the commit would stop a member that reads late. Say `true` only on the
    /// server's clear answer. A key that is there and doesn't fit the leaf refuses the commit as before.
    pub fn merge_verified_commit_bytes_at<F>(
        &self,
        group: &mut MlsGroup,
        commit_bytes: &[u8],
        expected: &ExpectedMlsCommitTransition,
        accept_secs: u64,
        resolve_device_pk: F,
        key_is_gone: impl Fn(u64, u64) -> bool,
    ) -> Result<MlsParts, CryptoError>
    where
        F: Fn(u64, u64) -> Option<Vec<u8>>,
    {
        self.merge_verified_commit_bytes_with_policy(
            group,
            commit_bytes,
            expected,
            openmls::group::LeafNodeLifetimePolicy::VerifyAt(accept_secs),
            resolve_device_pk,
            key_is_gone,
        )
    }

    fn merge_verified_commit_bytes_with_policy<F>(
        &self,
        group: &mut MlsGroup,
        commit_bytes: &[u8],
        expected: &ExpectedMlsCommitTransition,
        lifetime_policy: openmls::group::LeafNodeLifetimePolicy,
        resolve_device_pk: F,
        key_is_gone: impl Fn(u64, u64) -> bool,
    ) -> Result<MlsParts, CryptoError>
    where
        F: Fn(u64, u64) -> Option<Vec<u8>>,
    {
        // For a leaf that is new by this commit.
        let verify_new_leaf = |leaf: &LeafNode| {
            let named =
                MlsDeviceBindingCredential::from_bytes(leaf.credential().serialized_content())?;
            if resolve_device_pk(named.agent_id, named.device_id).is_none()
                && key_is_gone(named.agent_id, named.device_id)
            {
                return Ok(named);
            }
            verify_member_leaf_with_resolver(
                leaf.credential(),
                leaf.signature_key().as_slice(),
                &resolve_device_pk,
            )
        };
        let prov = self.provider_for_group(group)?;
        validate_private_message_outer_envelope_for_group(
            group,
            commit_bytes,
            3,
            MAX_MLS_COMMIT_WIRE_BYTES,
        )?;
        crate::mls_inspect::validate_commit_message_wire_bounds(commit_bytes, false)?;
        let msg_in = MlsMessageIn::tls_deserialize_exact(commit_bytes)
            .map_err(|e| CryptoError::Mls(format!("deserialize commit failed: {e:?}")))?;
        let proto = msg_in
            .try_into_protocol_message()
            .map_err(|e| CryptoError::Mls(format!("commit into protocol message failed: {e:?}")))?;
        let processed = group
            .process_message_with_lifetime_policy(prov, proto, lifetime_policy)
            .map_err(|e| CryptoError::Mls(format!("process commit failed: {e:?}")))?;
        let sender = processed.sender().clone();
        let carried = decode_commit_parts(processed.aad());
        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                validate_allowed_commit_proposals(&sender, &staged)?;
                match &sender {
                    Sender::Member(leaf_idx) => {
                        let sender_leaf =
                            group.public_group().leaf(*leaf_idx).ok_or_else(|| {
                                CryptoError::Mls("commit sender leaf missing from group".into())
                            })?;
                        let committer = verify_member_leaf_with_resolver(
                            sender_leaf.credential(),
                            sender_leaf.signature_key().as_slice(),
                            &resolve_device_pk,
                        )?;
                        if committer.agent_id != expected.committer_agent_id
                            || committer.device_id != expected.committer_device_id
                        {
                            return Err(CryptoError::Mls(format!(
                                "commit sender leaf ({}, {}) does not match signed BBA committer ({}, {})",
                                committer.agent_id,
                                committer.device_id,
                                expected.committer_agent_id,
                                expected.committer_device_id
                            )));
                        }
                        if let Some(leaf) = staged.update_path_leaf_node() {
                            let updated = verify_member_leaf_with_resolver(
                                leaf.credential(),
                                leaf.signature_key().as_slice(),
                                &resolve_device_pk,
                            )?;
                            if updated.agent_id != expected.committer_agent_id
                                || updated.device_id != expected.committer_device_id
                            {
                                return Err(CryptoError::Mls(
                                    "commit UpdatePath leaf changed committer BBA device identity"
                                        .into(),
                                ));
                            }
                        }
                    }
                    Sender::NewMemberCommit => {
                        if staged.add_proposals().next().is_some()
                            || staged.update_proposals().next().is_some()
                        {
                            return Err(CryptoError::Mls(
                                "External Commit may not contain Add or Update proposals".into(),
                            ));
                        }
                        let join_leaf = staged.update_path_leaf_node().ok_or_else(|| {
                            CryptoError::Mls("External Commit missing UpdatePath leaf node".into())
                        })?;
                        let joiner = verify_new_leaf(join_leaf)?;
                        if joiner.agent_id != expected.committer_agent_id
                            || joiner.device_id != expected.committer_device_id
                        {
                            return Err(CryptoError::Mls(format!(
                                "External Commit joining leaf ({}, {}) does not match signed BBA committer ({}, {})",
                                joiner.agent_id,
                                joiner.device_id,
                                expected.committer_agent_id,
                                expected.committer_device_id
                            )));
                        }
                    }
                    other => {
                        return Err(CryptoError::Mls(format!(
                            "unsupported MLS commit sender {other:?}"
                        )));
                    }
                }
                for add in staged.add_proposals() {
                    let added = verify_new_leaf(add.add_proposal().key_package().leaf_node())?;
                    if !expected.allowed_add_agents.contains(&added.agent_id) {
                        return Err(CryptoError::Mls(format!(
                            "staged Add leaf agent {} is not authorized by signed BBA add_agent_ids",
                            added.agent_id
                        )));
                    }
                }
                for upd in staged.update_proposals() {
                    let leaf = upd.update_proposal().leaf_node();
                    let updated = verify_member_leaf_with_resolver(
                        leaf.credential(),
                        leaf.signature_key().as_slice(),
                        &resolve_device_pk,
                    )?;
                    if let Sender::Member(prop_sender_idx) = upd.sender() {
                        let prior_leaf =
                            group.public_group().leaf(*prop_sender_idx).ok_or_else(|| {
                                CryptoError::Mls("Update proposal sender leaf missing".into())
                            })?;
                        let prior = MlsDeviceBindingCredential::from_bytes(
                            prior_leaf.credential().serialized_content(),
                        )?;
                        if prior.agent_id != updated.agent_id
                            || prior.device_id != updated.device_id
                        {
                            return Err(CryptoError::Mls(
                                "Update proposal attempted to change BBA device identity".into(),
                            ));
                        }
                    } else {
                        return Err(CryptoError::Mls(
                            "Update proposal must come from an existing group member".into(),
                        ));
                    }
                }
                let mut removed_indices = HashSet::new();
                for rem in staged.remove_proposals() {
                    let removed_idx = rem.remove_proposal().removed();
                    let removed_leaf = group.public_group().leaf(removed_idx).ok_or_else(|| {
                        CryptoError::Mls("Remove proposal targets blank leaf".into())
                    })?;
                    let removed = MlsDeviceBindingCredential::from_bytes(
                        removed_leaf.credential().serialized_content(),
                    )?;
                    let allowed_by_agent =
                        expected.allowed_remove_agents.contains(&removed.agent_id);
                    let allowed_by_device = expected.allowed_remove_device
                        == Some((removed.agent_id, removed.device_id));
                    let allowed_by_self_resync = matches!(sender, Sender::NewMemberCommit)
                        && removed.agent_id == expected.committer_agent_id
                        && removed.device_id == expected.committer_device_id;
                    if !allowed_by_agent && !allowed_by_device && !allowed_by_self_resync {
                        return Err(CryptoError::Mls(format!(
                            "staged Remove leaf ({}, {}) is not authorized by signed BBA ACL transition",
                            removed.agent_id, removed.device_id
                        )));
                    }
                    removed_indices.insert(removed_idx);
                }
                // Enforce required removal postconditions: EVERY existing leaf of a removed
                // account (`allowed_remove_agents`) or evicted device (`allowed_remove_device`)
                // MUST be removed from the resulting tree, and must NOT be re-introduced by an
                // Add or UpdatePath in the same commit.
                for member in group.public_group().members() {
                    let cred = MlsDeviceBindingCredential::from_bytes(
                        member.credential.serialized_content(),
                    )?;
                    let must_remove_agent = expected.allowed_remove_agents.contains(&cred.agent_id);
                    let must_remove_device =
                        expected.allowed_remove_device == Some((cred.agent_id, cred.device_id));
                    if (must_remove_agent || must_remove_device)
                        && !removed_indices.contains(&member.index)
                    {
                        return Err(CryptoError::Mls(format!(
                            "commit omitted required Remove for BBA leaf ({}, {})",
                            cred.agent_id, cred.device_id
                        )));
                    }
                }
                for add in staged.add_proposals() {
                    let leaf = add.add_proposal().key_package().leaf_node();
                    let added = MlsDeviceBindingCredential::from_bytes(
                        leaf.credential().serialized_content(),
                    )?;
                    if expected.allowed_remove_agents.contains(&added.agent_id)
                        || expected.allowed_remove_device == Some((added.agent_id, added.device_id))
                    {
                        return Err(CryptoError::Mls(format!(
                            "commit re-added removed BBA leaf ({}, {})",
                            added.agent_id, added.device_id
                        )));
                    }
                }
                group
                    .merge_staged_commit(prov, *staged)
                    .map_err(|e| CryptoError::Mls(format!("merge staged commit failed: {e:?}")))?;
                Ok(carried)
            }
            other => Err(CryptoError::Mls(format!(
                "expected StagedCommitMessage, got {other:?}"
            ))),
        }
    }

    /// Process and merge a TLS-serialized RFC 9420 commit (regular or External Commit),
    /// verifying EVERY added or updated leaf's BBA [`MlsDeviceBindingCredential`] via
    /// `resolve_device_pk` BEFORE calling `merge_staged_commit`. When catching up from a BBA
    /// Delivery Service commit log (`MlsCommitViewDto`), prefer [`Self::merge_verified_commit_bytes`]
    /// so staged proposals are also bound to the signed BBA ACL transition.
    pub fn merge_commit_bytes<F>(
        &self,
        group: &mut MlsGroup,
        commit_bytes: &[u8],
        resolve_device_pk: F,
    ) -> Result<(), CryptoError>
    where
        F: Fn(u64, u64) -> Option<Vec<u8>>,
    {
        let prov = self.provider_for_group(group)?;
        validate_private_message_outer_envelope_for_group(
            group,
            commit_bytes,
            3,
            MAX_MLS_COMMIT_WIRE_BYTES,
        )?;
        crate::mls_inspect::validate_commit_message_wire_bounds(commit_bytes, false)?;
        let msg_in = MlsMessageIn::tls_deserialize_exact(commit_bytes)
            .map_err(|e| CryptoError::Mls(format!("deserialize commit failed: {e:?}")))?;
        let proto = msg_in
            .try_into_protocol_message()
            .map_err(|e| CryptoError::Mls(format!("commit into protocol message failed: {e:?}")))?;
        let processed = group
            .process_message_with_lifetime_policy(
                prov,
                proto,
                openmls::group::LeafNodeLifetimePolicy::Verify,
            )
            .map_err(|e| CryptoError::Mls(format!("process commit failed: {e:?}")))?;
        let sender = processed.sender().clone();
        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                validate_allowed_commit_proposals(&sender, &staged)?;
                for add in staged.add_proposals() {
                    let leaf = add.add_proposal().key_package().leaf_node();
                    verify_member_leaf_with_resolver(
                        leaf.credential(),
                        leaf.signature_key().as_slice(),
                        &resolve_device_pk,
                    )?;
                }
                for upd in staged.update_proposals() {
                    let leaf = upd.update_proposal().leaf_node();
                    verify_member_leaf_with_resolver(
                        leaf.credential(),
                        leaf.signature_key().as_slice(),
                        &resolve_device_pk,
                    )?;
                }
                if let Some(leaf) = staged.update_path_leaf_node() {
                    verify_member_leaf_with_resolver(
                        leaf.credential(),
                        leaf.signature_key().as_slice(),
                        &resolve_device_pk,
                    )?;
                }
                group
                    .merge_staged_commit(prov, *staged)
                    .map_err(|e| CryptoError::Mls(format!("merge staged commit failed: {e:?}")))
            }
            other => Err(CryptoError::Mls(format!(
                "expected StagedCommitMessage, got {other:?}"
            ))),
        }
    }

    /// Encrypt an application message at the group's current PQ-MLS epoch into TLS wire bytes.
    pub fn encrypt_application_bytes(
        &self,
        group: &mut MlsGroup,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let prov = self.provider_for_group(group)?;
        let signer = self.sig_keys.signer(prov.crypto());
        let msg = group
            .create_message(prov, &signer, plaintext)
            .map_err(|e| CryptoError::Mls(format!("create_message failed: {e:?}")))?;
        msg.tls_serialize_detached()
            .map_err(|e| CryptoError::Mls(format!("serialize application message failed: {e:?}")))
    }

    /// Decrypt TLS-serialized application message bytes at the group's current PQ-MLS epoch,
    /// returning both the authenticated plaintext and the sender leaf's bound `(agent_id, device_id)`
    /// credential (when bound via [`MlsDeviceBindingCredential`]).
    pub fn decrypt_application_with_sender_bytes(
        &self,
        group: &mut MlsGroup,
        ciphertext: &[u8],
    ) -> Result<DecryptedMlsApplication, CryptoError> {
        let prov = self.provider_for_group(group)?;
        // Enforce visible RFC 9420 §6.3 PrivateMessage framing, group_id, epoch, byte cap, and
        // exact ContentType::Application (1) BEFORE calling OpenMLS `process_message` so an
        // adversarial PrivateMessage(Commit) or PrivateMessage(Proposal) stuffed into an
        // application-message channel can never trigger Commit/Proposal deserialization.
        validate_private_message_outer_envelope_for_group(
            group,
            ciphertext,
            1,
            MAX_MLS_APPLICATION_WIRE_BYTES,
        )?;
        let msg_in = MlsMessageIn::tls_deserialize_exact(ciphertext).map_err(|e| {
            CryptoError::Mls(format!("deserialize application message failed: {e:?}"))
        })?;
        let proto = msg_in.try_into_protocol_message().map_err(|e| {
            CryptoError::Mls(format!("app msg into protocol message failed: {e:?}"))
        })?;
        let processed = group.process_message(prov, proto).map_err(|e| {
            use openmls::framing::errors::{MessageDecryptionError, SecretTreeError};
            // The sender ratchet's refusals get their own variants: a caller decides by them
            // whether the device read the message before.
            let ratchet_refusal = match &e {
                ProcessMessageError::ValidationError(ValidationError::UnableToDecrypt(
                    MessageDecryptionError::SecretTreeError(refusal),
                )) => Some(refusal),
                _ => None,
            };
            match ratchet_refusal {
                Some(SecretTreeError::TooDistantInTheFuture) => {
                    CryptoError::MlsGenerationTooDistantInFuture
                }
                Some(SecretTreeError::SecretReuseError) => CryptoError::MlsSecretReuse,
                Some(SecretTreeError::TooDistantInThePast) => {
                    CryptoError::MlsGenerationTooDistantInPast
                }
                _ => CryptoError::Mls(format!("process application message failed: {e:?}")),
            }
        })?;
        let sender_device =
            MlsDeviceBindingCredential::from_bytes(processed.credential().serialized_content())
                .ok()
                .map(|cred| (cred.agent_id, cred.device_id));
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => Ok(DecryptedMlsApplication {
                plaintext: app.into_bytes(),
                sender_device,
            }),
            ProcessedMessageContent::OwnPrivateMessage => Err(CryptoError::MlsOwnPrivateMessage),
            other => Err(CryptoError::Mls(format!(
                "expected ApplicationMessage, got {other:?}"
            ))),
        }
    }

    /// Decrypt TLS-serialized application message bytes at the group's current PQ-MLS epoch.
    pub fn decrypt_application_bytes(
        &self,
        group: &mut MlsGroup,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        Ok(self
            .decrypt_application_with_sender_bytes(group, ciphertext)?
            .plaintext)
    }

    /// Validate, encode, and PQ-MLS encrypt a structured [`bba_proto::MlsAppPayloadV2`]
    /// application payload (`bba.mls.payload.v2`, 256-byte padded, max 64 KiB plaintext) at the
    /// group's current epoch.
    pub fn encrypt_mls_app_payload_v2(
        &self,
        group: &mut MlsGroup,
        payload: &bba_proto::MlsAppPayloadV2,
    ) -> Result<Vec<u8>, CryptoError> {
        let plaintext = bba_proto::encode_mls_app_payload_v2(payload)
            .map_err(|e| CryptoError::Mls(format!("encode MLS app payload failed: {e}")))?;
        self.encrypt_application_bytes(group, &plaintext)
    }

    /// Decrypt TLS-serialized PQ-MLS application bytes and deterministically decode them into
    /// [`bba_proto::DecodedMlsAppPayload`] (`V2` or `UnsupportedVersion`).
    pub fn decrypt_mls_application_payload(
        &self,
        group: &mut MlsGroup,
        ciphertext: &[u8],
    ) -> Result<bba_proto::DecodedMlsAppPayload, CryptoError> {
        let plaintext = self.decrypt_application_bytes(group, ciphertext)?;
        bba_proto::decode_mls_application_payload(&plaintext)
            .map_err(|e| CryptoError::Mls(format!("decode MLS app payload failed: {e}")))
    }
}

/// Context fields bound into the RFC 9420 `MLS-Exporter("bba-scheduled-dm-v1")` derivation
/// context, AES-256-GCM AAD, and inner ML-DSA-87 signature for a `BBASDM02` scheduled 1:1 DM
/// envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduledDmCryptoContext {
    pub channel_id: u64,
    pub dm_id: u64,
    pub sender_agent_id: u64,
    pub deliver_at_ms: u64,
}

/// Parsed cleartext 60-byte header of a self-contained `BBASDM02` scheduled DM wire envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedScheduledDmHeader {
    pub sender_agent_id: u64,
    pub sender_device_id: u64,
    pub dm_id: u64,
    pub mls_epoch: u64,
    pub deliver_at_ms: u64,
    pub nonce: [u8; 12],
}

/// Parse and length-validate the 60-byte header of a self-contained `BBASDM02` scheduled DM envelope.
pub fn parse_scheduled_dm_exporter_header(
    wire_bytes: &[u8],
) -> Result<ParsedScheduledDmHeader, CryptoError> {
    if wire_bytes.len() < MIN_SCHEDULED_DM_EXPORTER_BYTES
        || wire_bytes.len() > MAX_MLS_APPLICATION_WIRE_BYTES
        || !wire_bytes.starts_with(SCHEDULED_DM_EXPORTER_MAGIC_V2)
    {
        return Err(CryptoError::Mls(
            "invalid BBASDM02 scheduled DM envelope header or length".into(),
        ));
    }
    let read_u64 = |off: usize| -> Result<u64, CryptoError> {
        let arr: [u8; 8] = wire_bytes[off..off + 8]
            .try_into()
            .map_err(|_| CryptoError::Mls("truncated BBASDM02 header field".into()))?;
        Ok(u64::from_be_bytes(arr))
    };
    let nonce: [u8; 12] = wire_bytes[48..60]
        .try_into()
        .map_err(|_| CryptoError::Mls("invalid scheduled DM nonce length".into()))?;
    Ok(ParsedScheduledDmHeader {
        sender_agent_id: read_u64(8)?,
        sender_device_id: read_u64(16)?,
        dm_id: read_u64(24)?,
        mls_epoch: read_u64(32)?,
        deliver_at_ms: read_u64(40)?,
        nonce,
    })
}

/// Domain-separated canonical bytes signed inside a `BBASDM02` envelope by the sender's
/// ML-DSA-87 device signing key (`"bba-scheduled-dm-inner-v1"`), allowing recipients to
/// cryptographically authenticate sender provenance even from an inbox/SSE/WS `SealedInboxItemDto`
/// without any external request metadata.
#[must_use]
pub fn canonical_scheduled_dm_inner_v1_bytes(
    channel_id: u64,
    dm_id: u64,
    mls_epoch: u64,
    sender_agent_id: u64,
    sender_device_id: u64,
    deliver_at_ms: u64,
    plaintext: &[u8],
) -> Vec<u8> {
    const DOMAIN: &[u8] = b"bba-scheduled-dm-inner-v1\0";
    let plen = u32::try_from(plaintext.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(DOMAIN.len() + 6 * 8 + 4 + plaintext.len());
    out.extend_from_slice(DOMAIN);
    out.extend_from_slice(&channel_id.to_be_bytes());
    out.extend_from_slice(&dm_id.to_be_bytes());
    out.extend_from_slice(&mls_epoch.to_be_bytes());
    out.extend_from_slice(&sender_agent_id.to_be_bytes());
    out.extend_from_slice(&sender_device_id.to_be_bytes());
    out.extend_from_slice(&deliver_at_ms.to_be_bytes());
    out.extend_from_slice(&plen.to_be_bytes());
    out.extend_from_slice(plaintext);
    out
}

impl MlsAgentClient {
    /// Encrypt a scheduled 1:1 DM payload as a self-contained `BBASDM02` envelope using an
    /// epoch-bound RFC 9420 `MLS-Exporter` key (`"bba-scheduled-dm-v1"`) + AES-256-GCM wrapping
    /// an inner ML-DSA-87 device signature over [`canonical_scheduled_dm_inner_v1_bytes`] and a
    /// self-contained 60-byte header, without touching OpenMLS's live same-epoch sender ratchet.
    /// Intervening live DM messages or rejected scheduling attempts can therefore never desync or
    /// exhaust OpenMLS's out-of-order receive window, epoch advances still immediately retire the
    /// exporter secret (`max_past_epochs(0)`), and recipients can authenticate and decrypt even a
    /// burn-on-read inbox/SSE/WS copy offline.
    pub fn seal_scheduled_dm_bytes(
        &self,
        group: &MlsGroup,
        ctx: ScheduledDmCryptoContext,
        sender_device_id: u64,
        sender_signer: &RootIdentity,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let prov = self.provider_for_group(group)?;
        let mls_epoch = group.epoch().as_u64();
        let inner_canonical = Zeroizing::new(canonical_scheduled_dm_inner_v1_bytes(
            ctx.channel_id,
            ctx.dm_id,
            mls_epoch,
            ctx.sender_agent_id,
            sender_device_id,
            ctx.deliver_at_ms,
            plaintext,
        ));
        let inner_sig = sender_signer.sign_bytes(&inner_canonical)?;
        let sig_len = u32::try_from(inner_sig.len())
            .map_err(|_| CryptoError::Mls("scheduled DM inner signature exceeds u32".into()))?;
        let mut inner_plain =
            Zeroizing::new(Vec::with_capacity(4 + inner_sig.len() + plaintext.len()));
        inner_plain.extend_from_slice(&sig_len.to_be_bytes());
        inner_plain.extend_from_slice(&inner_sig);
        inner_plain.extend_from_slice(plaintext);

        let mut export_ctx = [0u8; 32];
        export_ctx[0..8].copy_from_slice(&ctx.channel_id.to_be_bytes());
        export_ctx[8..16].copy_from_slice(&ctx.dm_id.to_be_bytes());
        export_ctx[16..24].copy_from_slice(&mls_epoch.to_be_bytes());
        export_ctx[24..32].copy_from_slice(&ctx.deliver_at_ms.to_be_bytes());
        let exported = group
            .export_secret(prov.crypto(), "bba-scheduled-dm-v1", &export_ctx, 32)
            .map_err(|e| CryptoError::Mls(format!("scheduled DM MLS-Exporter failed: {e:?}")))?;
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(exported.as_slice());
        let aad = format!(
            "bba:scheduled-dm-v2:{}:{}:{mls_epoch}:{}:{sender_device_id}:{}",
            ctx.channel_id, ctx.dm_id, ctx.sender_agent_id, ctx.deliver_at_ms
        );
        let (nonce, ct) = aes256_gcm_seal(&key, aad.as_bytes(), &inner_plain)?;
        let total = SCHEDULED_DM_EXPORTER_HEADER_BYTES + ct.len();
        if total > MAX_MLS_APPLICATION_WIRE_BYTES {
            return Err(CryptoError::Mls(format!(
                "scheduled DM envelope exceeds maximum size ({MAX_MLS_APPLICATION_WIRE_BYTES} bytes)"
            )));
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(SCHEDULED_DM_EXPORTER_MAGIC_V2);
        out.extend_from_slice(&ctx.sender_agent_id.to_be_bytes());
        out.extend_from_slice(&sender_device_id.to_be_bytes());
        out.extend_from_slice(&ctx.dm_id.to_be_bytes());
        out.extend_from_slice(&mls_epoch.to_be_bytes());
        out.extend_from_slice(&ctx.deliver_at_ms.to_be_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Authenticate and decrypt a self-contained `BBASDM02` (`bba:scheduled-dm-v2:...` AAD)
    /// scheduled DM `MLS-Exporter` envelope using ONLY `channel_id` (e.g.,
    /// `SealedInboxItemDto.context_id`) and `wire_bytes` against the live group's current epoch
    /// (`group.epoch()`). Verifies:
    /// 1. `hdr.mls_epoch == group.epoch().as_u64()`
    /// 2. `(hdr.sender_agent_id, hdr.sender_device_id)` is an active member leaf in `group` whose
    ///    `MlsDeviceBindingCredential` verifies under `resolve_device_pk`
    /// 3. AES-256-GCM authenticity under `MLS-Exporter("bba-scheduled-dm-v1", ...)` and exact AAD
    /// 4. The decrypted inner ML-DSA-87 device signature over
    ///    [`canonical_scheduled_dm_inner_v1_bytes`] matches the bound sender device public key.
    pub fn open_scheduled_dm_self_contained_bytes<F>(
        &self,
        group: &MlsGroup,
        channel_id: u64,
        wire_bytes: &[u8],
        resolve_device_pk: F,
    ) -> Result<DecryptedMlsApplication, CryptoError>
    where
        F: Fn(u64, u64) -> Option<Vec<u8>>,
    {
        let hdr = parse_scheduled_dm_exporter_header(wire_bytes)?;
        let mls_epoch = group.epoch().as_u64();
        if hdr.mls_epoch != mls_epoch {
            return Err(CryptoError::Mls(format!(
                "scheduled DM header epoch {} does not match group epoch {mls_epoch}",
                hdr.mls_epoch
            )));
        }
        let mut matched_device_pk: Option<Vec<u8>> = None;
        for member in group.members() {
            if let Ok(cred) =
                MlsDeviceBindingCredential::from_bytes(member.credential.serialized_content())
                && cred.agent_id == hdr.sender_agent_id
                && cred.device_id == hdr.sender_device_id
            {
                let verified = verify_member_leaf_with_resolver(
                    &member.credential,
                    member.signature_key.as_slice(),
                    &resolve_device_pk,
                )?;
                matched_device_pk = Some(verified.device_signing_pubkey);
                break;
            }
        }
        let device_pk = matched_device_pk.ok_or_else(|| {
            CryptoError::Mls(format!(
                "scheduled DM sender device ({}, {}) is not an active leaf in MLS group",
                hdr.sender_agent_id, hdr.sender_device_id
            ))
        })?;

        let prov = self.provider_for_group(group)?;
        let mut export_ctx = [0u8; 32];
        export_ctx[0..8].copy_from_slice(&channel_id.to_be_bytes());
        export_ctx[8..16].copy_from_slice(&hdr.dm_id.to_be_bytes());
        export_ctx[16..24].copy_from_slice(&mls_epoch.to_be_bytes());
        export_ctx[24..32].copy_from_slice(&hdr.deliver_at_ms.to_be_bytes());
        let exported = group
            .export_secret(prov.crypto(), "bba-scheduled-dm-v1", &export_ctx, 32)
            .map_err(|e| CryptoError::Mls(format!("scheduled DM MLS-Exporter failed: {e:?}")))?;
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(exported.as_slice());
        let aad = format!(
            "bba:scheduled-dm-v2:{channel_id}:{}:{mls_epoch}:{}:{}:{}",
            hdr.dm_id, hdr.sender_agent_id, hdr.sender_device_id, hdr.deliver_at_ms
        );
        let inner_plain = Zeroizing::new(aes256_gcm_open(
            &key,
            &hdr.nonce,
            aad.as_bytes(),
            &wire_bytes[SCHEDULED_DM_EXPORTER_HEADER_BYTES..],
        )?);
        if inner_plain.len() < 4 {
            return Err(CryptoError::Mls(
                "truncated scheduled DM inner signature length prefix".into(),
            ));
        }
        let sig_len = u32::from_be_bytes([
            inner_plain[0],
            inner_plain[1],
            inner_plain[2],
            inner_plain[3],
        ]) as usize;
        if sig_len != ML_DSA_87_SIGNATURE_BYTES || inner_plain.len() < 4 + sig_len {
            return Err(CryptoError::Mls(
                "invalid scheduled DM inner ML-DSA-87 signature length".into(),
            ));
        }
        let inner_sig = &inner_plain[4..4 + sig_len];
        let app_plaintext = &inner_plain[4 + sig_len..];
        let inner_canonical = Zeroizing::new(canonical_scheduled_dm_inner_v1_bytes(
            channel_id,
            hdr.dm_id,
            mls_epoch,
            hdr.sender_agent_id,
            hdr.sender_device_id,
            hdr.deliver_at_ms,
            app_plaintext,
        ));
        verify_ml_dsa_87(&device_pk, &inner_canonical, inner_sig).map_err(|_| {
            CryptoError::Mls(
                "scheduled DM inner ML-DSA-87 device signature verification failed".into(),
            )
        })?;
        Ok(DecryptedMlsApplication {
            plaintext: app_plaintext.to_vec(),
            sender_device: Some((hdr.sender_agent_id, hdr.sender_device_id)),
        })
    }

    /// Authenticate and decrypt a `BBASDM02` `MLS-Exporter` scheduled DM envelope
    /// (60-byte header, `bba:scheduled-dm-v2:...` AAD) on an authenticated DM history read
    /// against the live group's current epoch (`group.epoch()`), verifying the outer
    /// `bba-dm-schedule-v2` signature, active MLS leaf, and inner `bba-scheduled-dm-inner-v1`
    /// ML-DSA-87 signature.
    pub fn open_scheduled_dm_bytes<F>(
        &self,
        group: &MlsGroup,
        ctx: ScheduledDmCryptoContext,
        wire_bytes: &[u8],
        outer_sign_bytes: &[u8],
        outer_sig: &[u8],
        resolve_device_pk: F,
    ) -> Result<DecryptedMlsApplication, CryptoError>
    where
        F: Fn(u64, u64) -> Option<Vec<u8>>,
    {
        let hdr = parse_scheduled_dm_exporter_header(wire_bytes)?;
        if hdr.sender_agent_id != ctx.sender_agent_id
            || hdr.dm_id != ctx.dm_id
            || hdr.deliver_at_ms != ctx.deliver_at_ms
        {
            return Err(CryptoError::Mls(
                "BBASDM02 scheduled DM header fields do not match outer message metadata".into(),
            ));
        }
        let mut matched_device_pk: Option<Vec<u8>> = None;
        for member in group.members() {
            if let Ok(cred) =
                MlsDeviceBindingCredential::from_bytes(member.credential.serialized_content())
                && cred.agent_id == hdr.sender_agent_id
                && cred.device_id == hdr.sender_device_id
            {
                let verified = verify_member_leaf_with_resolver(
                    &member.credential,
                    member.signature_key.as_slice(),
                    &resolve_device_pk,
                )?;
                matched_device_pk = Some(verified.device_signing_pubkey);
                break;
            }
        }
        let device_pk = matched_device_pk.ok_or_else(|| {
            CryptoError::Mls(format!(
                "scheduled DM sender device ({}, {}) is not an active leaf in MLS group",
                hdr.sender_agent_id, hdr.sender_device_id
            ))
        })?;
        verify_ml_dsa_87(&device_pk, outer_sign_bytes, outer_sig).map_err(|_| {
            CryptoError::Mls(
                "scheduled DM outer ML-DSA-87 device signature verification failed".into(),
            )
        })?;
        self.open_scheduled_dm_self_contained_bytes(
            group,
            ctx.channel_id,
            wire_bytes,
            resolve_device_pk,
        )
    }
}
