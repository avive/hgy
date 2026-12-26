//! Pure offline evaluation of signed group statements (`bba-group-roles-v1`,
//! `bba-group-join-rule-v1`) and the single member-commit staging entry point that attaches this
//! device's [`DeviceProof`] to every commit a member makes.
//!
//! Nothing in this module performs network or disk IO: statement verification decides strictly
//! from the carried [`MlsParts`], this device's current verified state, and the group owner this
//! device already knows.

use crate::keystore::LocalKeystoreState;
use bba_crypto::{
    AgentIdentity, CarriedParts, CryptoError, DeviceProof, ExpectedMlsDeviceIdentity,
    GroupJoinRule, GroupRoles, MlsAgentClient, MlsGroup, MlsPart, MlsParts, SignedGroupStatement,
    SigningDevice, StagedMlsAddCommit, StagedMlsRemoveCommit, decode_group_statements,
    encode_group_statements, sha384,
};
use bba_proto::{IdKind, WIRE_RIGHT_MANAGE_SPACES, b64_decode, parse_typed_id};

/// Verified roles statement currently in force for one group, together with its raw signed bytes
/// and signer proof so it can be re-embedded into GroupInfo `0xF134` without server queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGroupRoles {
    pub parsed: GroupRoles,
    pub signed: SignedGroupStatement,
    pub signer_proof: DeviceProof,
}

/// Verified join rule currently in force for one group, together with its raw signed bytes and
/// signer proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGroupJoinRule {
    pub parsed: GroupJoinRule,
    pub signed: SignedGroupStatement,
    pub signer_proof: DeviceProof,
}

/// The verified statements currently in force for one group.
///
/// `join_rule` holds only an active join rule whose signer currently holds the group owner role
/// or `manage_spaces` in `roles`. When updated `roles` remove that signer's right without a
/// replacement join rule, `join_rule` is cleared (`None`, meaning `invite_only` with no links)
/// while `last_accepted_join_rule_number` retains the highest accepted join-rule number so older
/// or equal numbers stay refused across save and reload.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupStatementsInForce {
    pub roles: Option<VerifiedGroupRoles>,
    pub join_rule: Option<VerifiedGroupJoinRule>,
    pub last_accepted_join_rule_number: u64,
}

impl GroupStatementsInForce {
    /// The join rule that currently takes effect when judged against `roles` in force.
    ///
    /// When the join rule's signer no longer holds the group owner role or `manage_spaces` in
    /// `roles` (including matching identity hash), returns `None`, which means `invite_only`
    /// with no active direct-join links until a new join rule is committed.
    #[must_use]
    pub fn effective_join_rule(&self) -> Option<&GroupJoinRule> {
        let roles = self.roles.as_ref()?;
        let join_rule = self.join_rule.as_ref()?;
        let holder = roles
            .parsed
            .holder_of(join_rule.parsed.signer.agent_id, WIRE_RIGHT_MANAGE_SPACES)?;
        if *holder != join_rule.signer_proof.claimed_agent() {
            return None;
        }
        Some(&join_rule.parsed)
    }

    /// Highest accepted join-rule number seen for this group (`0` if none has been accepted).
    #[must_use]
    pub fn highest_join_rule_number(&self) -> u64 {
        self.last_accepted_join_rule_number
            .max(self.join_rule.as_ref().map_or(0, |j| j.parsed.number))
    }

    /// View of these verified statements for [`bba_crypto::StatementsInForce::names`] and
    /// [`bba_crypto::check_group_commit`], when a roles statement is in force.
    #[must_use]
    pub fn as_statements_in_force(&self) -> Option<bba_crypto::StatementsInForce<'_>> {
        let roles = self.roles.as_ref()?;
        let join_rule = self
            .effective_join_rule()
            .and(self.join_rule.as_ref())
            .map(|jr| (&jr.parsed, &jr.signed));
        Some(bba_crypto::StatementsInForce {
            roles: (&roles.parsed, &roles.signed),
            join_rule,
        })
    }

    /// Build the [`MlsPart`] list for GroupInfo extension `0xF134` (deduplicating the signer
    /// `DeviceProof` when both statements were signed by the same device).
    ///
    /// Omits any join rule whose signer no longer holds `manage_spaces` in `roles`, so persisted
    /// files and GroupInfos never carry an unverifiable inactive join rule.
    #[must_use]
    pub fn group_info_parts(&self) -> Vec<MlsPart> {
        let mut parts = Vec::new();
        if let Some(roles) = &self.roles {
            parts.push(MlsPart::Roles(roles.signed.clone()));
            parts.push(MlsPart::DeviceProof(roles.signer_proof.clone()));
        }
        if self.effective_join_rule().is_some()
            && let Some(join_rule) = &self.join_rule
        {
            parts.push(MlsPart::JoinRule(join_rule.signed.clone()));
            let same_device = self
                .roles
                .as_ref()
                .is_some_and(|r| r.signer_proof.device == join_rule.signer_proof.device);
            if !same_device {
                parts.push(MlsPart::DeviceProof(join_rule.signer_proof.clone()));
            }
        }
        parts
    }

    /// Encode the active in-force statements in canonical `bba-group-statements-v1` format for
    /// `<grp_id>.statements.enc` (empty when neither statement is active).
    pub fn encode_for_storage(&self) -> Result<Vec<u8>, CryptoError> {
        let parts = self.group_info_parts();
        if parts.is_empty() {
            return Ok(Vec::new());
        }
        encode_group_statements(&parts)
    }

    /// Decode and verify persisted `bba-group-statements-v1` bytes from `<grp_id>.statements.enc`,
    /// restoring `last_accepted_join_rule_number` so inactive-rule fallback preserves the sequence
    /// watermark across save and reload.
    pub fn decode_verified(
        group_id: u64,
        known_owner: Option<&AgentIdentity>,
        bytes: &[u8],
        last_accepted_join_rule_number: u64,
    ) -> Result<Self, CryptoError> {
        if bytes.is_empty() {
            return Ok(Self {
                roles: None,
                join_rule: None,
                last_accepted_join_rule_number,
            });
        }
        let parts = decode_group_statements(bytes);
        if parts.0.is_empty() {
            return Err(CryptoError::GroupStatement(
                "persisted group statements payload is malformed",
            ));
        }
        let outcome = apply_group_statements(group_id, &Self::default(), known_owner, &parts);
        if outcome.roles_rejected.is_some() || outcome.join_rule_rejected.is_some() {
            return Err(CryptoError::GroupStatement(
                "persisted group statements failed verification",
            ));
        }
        if outcome.in_force.roles.is_none() && outcome.in_force.join_rule.is_none() {
            return Err(CryptoError::GroupStatement(
                "persisted group statements payload contained no statements",
            ));
        }
        let mut in_force = outcome.in_force;
        in_force.last_accepted_join_rule_number = in_force
            .highest_join_rule_number()
            .max(last_accepted_join_rule_number);
        Ok(in_force)
    }
}

/// Reason a carried statement did not replace the statement in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatementRejection {
    MissingSignerProof,
    InvalidSignatureOrFormat(String),
    WrongGroupOwner {
        expected: AgentIdentity,
        actual: AgentIdentity,
    },
    NumberNotHigher {
        current: u64,
        received: u64,
    },
    NoRolesInForceForJoinRule,
    UnauthorizedJoinRuleSigner,
}

/// Pure result of evaluating statements carried in a commit or GroupInfo against current state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyStatementsOutcome {
    pub in_force: GroupStatementsInForce,
    pub roles_updated: bool,
    pub join_rule_updated: bool,
    pub roles_rejected: Option<StatementRejection>,
    pub join_rule_rejected: Option<StatementRejection>,
}

/// Evaluate statements carried in `parts` against `current` and the group owner this device
/// already knows (`known_owner`), offline and without asking any server.
///
/// Rules:
/// 1. `roles` is evaluated before `join_rule`, so a commit carrying both updates `roles` first and
///    then checks `join_rule` against the resulting `roles`.
/// 2. `verify_roles` alone accepts whatever owner a statement names; this function compares
///    `roles.owner` (agent ID and identity hash) against both `current.roles.owner` (when in
///    force) and `known_owner` (when known), refusing any mismatch.
/// 3. Statement numbers must rise strictly (`received > current`).
/// 4. Any rejected statement leaves its slot in `in_force` unchanged and reports the reason.
#[must_use]
pub fn apply_group_statements(
    group_id: u64,
    current: &GroupStatementsInForce,
    known_owner: Option<&AgentIdentity>,
    parts: &MlsParts,
) -> ApplyStatementsOutcome {
    let mut in_force = current.clone();
    in_force.last_accepted_join_rule_number = in_force.highest_join_rule_number();
    let mut roles_updated = false;
    let mut join_rule_updated = false;
    let mut roles_rejected = None;
    let mut join_rule_rejected = None;

    // 1. Evaluate roles first.
    if let Some(signed_roles) = parts.roles() {
        match evaluate_roles(group_id, current, known_owner, signed_roles, parts) {
            Ok(verified) => {
                in_force.roles = Some(verified);
                roles_updated = true;
                // If the signer of the previously active join rule lost `manage_spaces` under the
                // new roles, clear the inactive join rule (falling back to `invite_only`) while
                // keeping `last_accepted_join_rule_number` so older numbers stay refused on reload.
                if in_force.effective_join_rule().is_none() {
                    in_force.join_rule = None;
                }
            }
            Err(reason) => {
                roles_rejected = Some(reason);
            }
        }
    }

    // 2. Evaluate join rule against the resulting roles in force.
    if let Some(signed_join_rule) = parts.join_rule() {
        match evaluate_join_rule(&in_force, signed_join_rule, parts) {
            Ok(verified) => {
                in_force.last_accepted_join_rule_number = in_force
                    .last_accepted_join_rule_number
                    .max(verified.parsed.number);
                in_force.join_rule = Some(verified);
                join_rule_updated = true;
            }
            Err(reason) => {
                join_rule_rejected = Some(reason);
            }
        }
    }

    ApplyStatementsOutcome {
        in_force,
        roles_updated,
        join_rule_updated,
        roles_rejected,
        join_rule_rejected,
    }
}

fn evaluate_roles(
    group_id: u64,
    current: &GroupStatementsInForce,
    known_owner: Option<&AgentIdentity>,
    signed: &SignedGroupStatement,
    parts: &MlsParts,
) -> Result<VerifiedGroupRoles, StatementRejection> {
    let signer_device = signed
        .roles_signer()
        .map_err(|e| StatementRejection::InvalidSignatureOrFormat(e.to_string()))?;
    let proof = parts
        .proof_of(signer_device)
        .ok_or(StatementRejection::MissingSignerProof)?;
    let parsed = signed
        .verify_roles(group_id, proof)
        .map_err(|e| StatementRejection::InvalidSignatureOrFormat(e.to_string()))?;

    // Pin against the group owner already in force (if any) and the remembered group owner (if
    // provided), because `verify_roles` accepts whatever owner the statement itself names.
    if let Some(cur) = &current.roles
        && parsed.owner != cur.parsed.owner
    {
        return Err(StatementRejection::WrongGroupOwner {
            expected: cur.parsed.owner,
            actual: parsed.owner,
        });
    }
    if let Some(expected_owner) = known_owner
        && parsed.owner != *expected_owner
    {
        return Err(StatementRejection::WrongGroupOwner {
            expected: *expected_owner,
            actual: parsed.owner,
        });
    }

    if let Some(cur) = &current.roles
        && parsed.number <= cur.parsed.number
    {
        return Err(StatementRejection::NumberNotHigher {
            current: cur.parsed.number,
            received: parsed.number,
        });
    }

    Ok(VerifiedGroupRoles {
        parsed,
        signed: signed.clone(),
        signer_proof: proof.clone(),
    })
}

fn evaluate_join_rule(
    in_force: &GroupStatementsInForce,
    signed: &SignedGroupStatement,
    parts: &MlsParts,
) -> Result<VerifiedGroupJoinRule, StatementRejection> {
    let roles = in_force
        .roles
        .as_ref()
        .ok_or(StatementRejection::NoRolesInForceForJoinRule)?;
    let signer_device = signed
        .join_rule_signer()
        .map_err(|e| StatementRejection::InvalidSignatureOrFormat(e.to_string()))?;
    if roles
        .parsed
        .holder_of(signer_device.agent_id, WIRE_RIGHT_MANAGE_SPACES)
        .is_none()
    {
        return Err(StatementRejection::UnauthorizedJoinRuleSigner);
    }
    let proof = parts
        .proof_of(signer_device)
        .ok_or(StatementRejection::MissingSignerProof)?;
    let parsed = signed
        .verify_join_rule(&roles.parsed, proof)
        .map_err(|e| StatementRejection::InvalidSignatureOrFormat(e.to_string()))?;

    let prev_number = in_force.highest_join_rule_number();
    if prev_number > 0 && parsed.number <= prev_number {
        return Err(StatementRejection::NumberNotHigher {
            current: prev_number,
            received: parsed.number,
        });
    }

    Ok(VerifiedGroupJoinRule {
        parsed,
        signed: signed.clone(),
        signer_proof: proof.clone(),
    })
}

/// Build this device's verified [`DeviceProof`] from the local keystore, or `None` when this
/// device has no valid local certificate or Root public key.
#[must_use]
pub fn local_device_proof(ks: &LocalKeystoreState) -> Option<DeviceProof> {
    let agent_id = parse_typed_id(IdKind::Agent, ks.agent_id.as_deref()?).ok()?;
    let device_id = parse_typed_id(IdKind::Device, ks.device_id.as_deref()?).ok()?;
    let root_pubkey = ks.root_pubkey()?;
    let kept = ks.device_certificate()?;
    let certificate = b64_decode(&kept.certificate.signature_b64).ok()?;
    let signer = ks.device_signer().ok()?;
    let proof = DeviceProof {
        device: SigningDevice {
            agent_id,
            device_id,
        },
        signing_pubkey: signer.public_key_bytes().to_vec(),
        hpke_suite: ks.device.hpke_suite,
        hpke_pubkey_sha384: sha384(&ks.device.hpke_public_key),
        root_pubkey,
        protocol_version: kept.certificate.protocol_version,
        signature_suite: kept.certificate.signature_suite,
        certificate,
    };
    proof.verify(&proof.claimed_agent()).ok()?;
    Some(proof)
}

/// Build [`CarriedParts`] for any member commit staged by `hgy`, automatically attaching this
/// device's [`DeviceProof`] (when certified) once so no caller can omit the committer's proof.
#[must_use]
pub fn build_member_commit_carried_parts(
    ks: &LocalKeystoreState,
    extra_commit_parts: Vec<MlsPart>,
    group_info_parts: Vec<MlsPart>,
) -> CarriedParts {
    let mut commit = Vec::with_capacity(extra_commit_parts.len() + 1);
    if let Some(proof) = local_device_proof(ks) {
        let already_present = extra_commit_parts
            .iter()
            .any(|part| matches!(part, MlsPart::DeviceProof(p) if p.device == proof.device));
        if !already_present {
            commit.push(MlsPart::DeviceProof(proof));
        }
    }
    commit.extend(extra_commit_parts);
    CarriedParts {
        commit,
        group_info: group_info_parts,
    }
}

/// Single member-Add commit staging entry point: attaches this device's committer proof and any
/// extra commit/GroupInfo parts before staging the RFC 9420 Add commit.
pub fn stage_member_add_commit(
    mls: &MlsAgentClient,
    ks: &LocalKeystoreState,
    group: &mut MlsGroup,
    targets: &[(&[u8], &ExpectedMlsDeviceIdentity)],
    extra_commit_parts: Vec<MlsPart>,
    group_info_parts: Vec<MlsPart>,
) -> Result<StagedMlsAddCommit, CryptoError> {
    let carried = build_member_commit_carried_parts(ks, extra_commit_parts, group_info_parts);
    mls.stage_add_members_carrying(group, targets, &carried)
}

/// Single member-Remove (or statement-only update when `targets` is empty) commit staging entry
/// point: attaches this device's committer proof and any extra commit/GroupInfo parts before
/// staging the RFC 9420 Remove/update commit.
pub fn stage_member_remove_or_update_commit(
    mls: &MlsAgentClient,
    ks: &LocalKeystoreState,
    group: &mut MlsGroup,
    targets: &[(u64, u64)],
    extra_commit_parts: Vec<MlsPart>,
    group_info_parts: Vec<MlsPart>,
) -> Result<StagedMlsRemoveCommit, CryptoError> {
    let carried = build_member_commit_carried_parts(ks, extra_commit_parts, group_info_parts);
    mls.stage_remove_device_leaves_carrying(group, targets, &carried)
}
