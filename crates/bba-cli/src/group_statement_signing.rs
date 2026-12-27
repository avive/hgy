//! Signing a group's statements with this device.
//!
//! A statement counts for the members only with the certificate of the device that signed it.
//! [`StatementSigner::of`] is the one place that decides whether this device can sign. A command
//! that makes a group or changes a signed setting asks [`StatementSigner::required`] before it sends
//! anything, so no such setting goes unsigned.

use crate::blocking_io::run_blocking;
use crate::client::{CliError, CliResultExt as _};
use crate::group_statements::{
    GroupStatementsInForce, VerifiedGroupJoinRule, VerifiedGroupRoles, local_device_proof,
};
use crate::keystore::LocalKeystoreState;
use bba_crypto::{
    AgentIdentity, DeviceProof, GroupJoinRule, GroupRoles, JoinSetting, MlsPart, RootIdentity,
    SignedOwnerDeletion, SigningDevice,
};
use bba_proto::ErrorCode;
use std::sync::Arc;

/// Statements on their way into a commit or a settings request.
#[derive(Debug, Clone, Default)]
pub(crate) struct SignedStatements {
    pub(crate) roles: Option<VerifiedGroupRoles>,
    pub(crate) join_rule: Option<VerifiedGroupJoinRule>,
}

impl SignedStatements {
    /// The statements, and what a reader needs to check them.
    pub(crate) fn parts(&self) -> Vec<MlsPart> {
        let mut parts = self
            .roles
            .as_ref()
            .map(VerifiedGroupRoles::parts)
            .unwrap_or_default();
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
#[derive(Clone)]
pub(crate) struct StatementSigner {
    device: Arc<RootIdentity>,
    proof: DeviceProof,
}

impl StatementSigner {
    /// `None` when this device has no certificate of its agent's Root key.
    pub(crate) fn of(ks: &LocalKeystoreState) -> Option<Self> {
        Some(Self {
            proof: local_device_proof(ks)?,
            device: Arc::new(ks.device_signer().ok()?),
        })
    }

    /// [`Self::of`] in a blocking worker: it derives the device's key and checks the certificate.
    pub(crate) async fn of_in_worker(ks: &LocalKeystoreState) -> Result<Option<Self>, CliError> {
        let ks = ks.clone();
        run_blocking("load this device's signer", move || Ok(Self::of(&ks))).await
    }

    /// [`Self::of_in_worker`] for a command that can't go on without a signature that counts. Nothing
    /// is changed on the server before it.
    pub(crate) async fn required(ks: &LocalKeystoreState) -> Result<Self, CliError> {
        Self::of_in_worker(ks).await?.ok_or_else(|| {
            CliError::local(
                ErrorCode::Forbidden,
                "this keystore holds no certificate from the agent's Root key, and the members of a group follow only what a device with one has signed. Run the whole `hgy device bind` command that `hgy device add` printed for this device: it brings the certificate.",
            )
            .with_hint("device_not_certified")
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

    /// Sign `roles` as this device's. The group owner in them must be this device's agent.
    /// `owner_deletion` is the one of the group owner before, when the group had another one. Call
    /// inside a blocking worker.
    pub(crate) fn roles(
        &self,
        mut roles: GroupRoles,
        owner_deletion: Option<SignedOwnerDeletion>,
    ) -> Result<VerifiedGroupRoles, CliError> {
        roles.signer_device_id = self.signing_device().device_id;
        Ok(VerifiedGroupRoles {
            signed: roles.sign(&self.device).internal_err()?,
            parsed: roles,
            signer_proof: self.proof.clone(),
            owner_deletion,
        })
    }

    /// Sign `rule` as this device's. Call inside a blocking worker.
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

    /// Sign `grant` as this device's. Call inside a blocking worker.
    pub(crate) fn community_grant(
        &self,
        mut grant: bba_crypto::CommunityGrant,
    ) -> Result<bba_crypto::SignedGroupStatement, CliError> {
        grant.signer = self.signing_device();
        grant.sign(&self.device).internal_err()
    }

    /// The two statements of a group that this agent has just made: it owns the group, there is no
    /// admin, and `join` says who may join. Nothing in them is the server's word. Call inside a
    /// blocking worker.
    pub(crate) fn of_new_group(
        &self,
        group_id: u64,
        join: JoinSetting,
    ) -> Result<GroupStatementsInForce, CliError> {
        let roles = GroupRoles {
            group_id,
            number: 1,
            owner: self.agent(),
            signer_device_id: 0,
            admins: Vec::new(),
            community_rule: None,
        };
        let roles = self.roles(roles, None)?;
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
