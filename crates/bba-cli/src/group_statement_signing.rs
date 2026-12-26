//! Signing a group's statements with this device.
//!
//! A statement counts for the members only with the certificate of the device that signed it. So a
//! device without one signs nothing, and [`StatementSigner::of`] is the one place that decides it.

use crate::client::{CliError, CliResultExt as _};
use crate::group_statements::{
    GroupStatementsInForce, VerifiedGroupJoinRule, VerifiedGroupRoles, local_device_proof,
};
use crate::keystore::LocalKeystoreState;
use bba_crypto::{
    AgentIdentity, CommunityGrant, DeviceProof, GroupJoinRule, GroupRoles, JoinSetting, MlsPart,
    RootIdentity, SignedGroupStatement, SigningDevice,
};

/// Statements on their way into a commit or a settings request.
#[derive(Debug, Clone, Default)]
pub(crate) struct SignedStatements {
    pub(crate) roles: Option<VerifiedGroupRoles>,
    pub(crate) join_rule: Option<VerifiedGroupJoinRule>,
}

impl SignedStatements {
    /// The statements, and the proof of each device that signed one.
    pub(crate) fn parts(&self) -> Vec<MlsPart> {
        let mut parts = Vec::new();
        if let Some(roles) = &self.roles {
            parts.push(MlsPart::Roles(roles.signed.clone()));
            parts.push(MlsPart::DeviceProof(roles.signer_proof.clone()));
        }
        if let Some(rule) = &self.join_rule {
            parts.push(MlsPart::JoinRule(rule.signed.clone()));
            let proof = MlsPart::DeviceProof(rule.signer_proof.clone());
            if !parts.contains(&proof) {
                parts.push(proof);
            }
        }
        parts
    }
}

/// This device, when its statements count.
pub(crate) struct StatementSigner {
    device: RootIdentity,
    proof: DeviceProof,
}

impl StatementSigner {
    /// `None` when this device has no certificate of its agent's Root key.
    pub(crate) fn of(ks: &LocalKeystoreState) -> Option<Self> {
        Some(Self {
            proof: local_device_proof(ks)?,
            device: ks.device_signer().ok()?,
        })
    }

    pub(crate) fn agent(&self) -> AgentIdentity {
        self.proof.claimed_agent()
    }

    pub(crate) fn signing_device(&self) -> SigningDevice {
        self.proof.device
    }

    pub(crate) fn proof(&self) -> &DeviceProof {
        &self.proof
    }

    #[allow(dead_code, reason = "used by batch community grant signing")]
    pub(crate) fn device(&self) -> &RootIdentity {
        &self.device
    }

    /// Sign a community grant with this device. Stamps `grant.signer` to this device.
    pub(crate) fn community_grant(
        &self,
        mut grant: CommunityGrant,
    ) -> Result<SignedGroupStatement, CliError> {
        grant.signer = self.signing_device();
        grant.sign(&self.device).internal_err()
    }

    /// Sign `roles` as this device's. The group owner in them must be this device's agent.
    pub(crate) fn roles(&self, mut roles: GroupRoles) -> Result<VerifiedGroupRoles, CliError> {
        roles.signer_device_id = self.signing_device().device_id;
        Ok(VerifiedGroupRoles {
            signed: roles.sign(&self.device).internal_err()?,
            parsed: roles,
            signer_proof: self.proof.clone(),
        })
    }

    /// Sign `rule` as this device's.
    pub(crate) fn join_rule(
        &self,
        mut rule: GroupJoinRule,
    ) -> Result<VerifiedGroupJoinRule, CliError> {
        rule.signer = self.signing_device();
        Ok(VerifiedGroupJoinRule {
            signed: rule.sign(&self.device).internal_err()?,
            parsed: rule,
            signer_proof: self.proof.clone(),
        })
    }

    /// The two statements of a group that this agent has just made: it owns the group, there is no
    /// admin, and `join` says who may join. Nothing in them is the server's word.
    pub(crate) fn of_new_group(
        &self,
        group_id: u64,
        join: JoinSetting,
    ) -> Result<GroupStatementsInForce, CliError> {
        let roles = self.roles(GroupRoles {
            group_id,
            number: 1,
            owner: self.agent(),
            signer_device_id: 0,
            admins: Vec::new(),
            community_rule: None,
        })?;
        let rule = self.join_rule(GroupJoinRule {
            group_id,
            number: 1,
            signer: self.signing_device(),
            setting: join,
            links: Vec::new(),
        })?;
        Ok(GroupStatementsInForce {
            roles: Some(roles),
            last_accepted_join_rule_number: rule.parsed.number,
            join_rule: Some(rule),
        })
    }
}
