//! What a commit does to a group, read without applying it.
//!
//! A member decides about a commit before it merges it, and sometimes needs the keys of the devices
//! in it first. Both work on a copy of the group, so a commit that is refused, or a key that can't be
//! fetched now, leaves the group as it was.

use crate::mls_wire::{
    MAX_MLS_COMMIT_WIRE_BYTES, validate_allowed_commit_proposals,
    validate_private_message_outer_envelope_for_id_and_epoch,
};
use crate::{
    BbaMlsProvider, CryptoError, MlsAgentClient, MlsDeviceBindingCredential, MlsParts,
    PersistedMlsGroupSnapshot, SigningDevice, decode_commit_parts, verify_bound_mls_credential,
};
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::*;
use std::collections::HashSet;

/// One device's leaf in a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitLeaf {
    /// The device that the leaf names. It is a claim until [`Self::is_signed_by`] holds for a key that
    /// the reader trusts for this device.
    pub device: SigningDevice,
    credential: Vec<u8>,
    mls_signature_pubkey: Vec<u8>,
}

impl CommitLeaf {
    fn read(leaf: &LeafNode) -> Result<Self, CryptoError> {
        let credential = leaf.credential().serialized_content().to_vec();
        Ok(Self {
            device: device_of(&credential)?,
            credential,
            mls_signature_pubkey: leaf.signature_key().as_slice().to_vec(),
        })
    }

    /// Whether the device with this signing key made the leaf.
    #[must_use]
    pub fn is_signed_by(&self, device_signing_pubkey: &[u8]) -> bool {
        verify_bound_mls_credential(
            &self.credential,
            self.device.agent_id,
            self.device.device_id,
            device_signing_pubkey,
            &self.mls_signature_pubkey,
        )
        .is_ok()
    }
}

/// What a commit does, and what it carries. MLS has checked the commit itself. Who the devices are,
/// and what the parts say, is not verified yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitFacts {
    /// Whether the committing device joins by this commit (an External Commit). Otherwise it is a
    /// member.
    pub external: bool,
    pub parts: MlsParts,
    /// The leaf of the device that commits: the one that a member had before the commit, or the new
    /// one of a device that joins.
    pub committer: CommitLeaf,
    /// The leaves that the commit adds, without the one of a device that joins by itself.
    pub added: Vec<CommitLeaf>,
    pub removed: Vec<CommitLeaf>,
    /// Other members whose leaves the commit renews.
    pub updated: Vec<SigningDevice>,
    /// Every device that has a leaf before the commit.
    pub devices_before: Vec<SigningDevice>,
}

impl CommitFacts {
    /// Read the facts of a commit that MLS has processed. `before` is the group before the commit.
    pub(crate) fn read(
        before: &PublicGroup,
        sender: &Sender,
        staged: &StagedCommit,
        parts: MlsParts,
    ) -> Result<Self, CryptoError> {
        let leaf_at = |index| {
            before
                .leaf(index)
                .ok_or_else(|| CryptoError::Mls("a commit names a leaf that is blank".into()))
                .and_then(CommitLeaf::read)
        };
        let (external, committer) = match sender {
            Sender::Member(index) => (false, leaf_at(*index)?),
            _ => {
                let joining = staged.update_path_leaf_node().ok_or_else(|| {
                    CryptoError::Mls("External Commit missing UpdatePath leaf node".into())
                })?;
                (true, CommitLeaf::read(joining)?)
            }
        };
        let added = staged
            .add_proposals()
            .map(|add| CommitLeaf::read(add.add_proposal().key_package().leaf_node()))
            .collect::<Result<_, _>>()?;
        let removed = staged
            .remove_proposals()
            .map(|remove| leaf_at(remove.remove_proposal().removed()))
            .collect::<Result<_, _>>()?;
        let updated = staged
            .update_proposals()
            .map(|update| {
                let leaf = update.update_proposal().leaf_node();
                device_of(leaf.credential().serialized_content())
            })
            .collect::<Result<_, _>>()?;
        let devices_before = before
            .members()
            .map(|member| device_of(member.credential.serialized_content()))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            external,
            parts,
            committer,
            added,
            removed,
            updated,
            devices_before,
        })
    }

    /// The devices whose keys a reader needs to merge the commit, each once: first the committer and
    /// the renewed ones, then the added ones.
    #[must_use]
    pub fn devices_to_check(&self) -> Vec<SigningDevice> {
        let mut seen = HashSet::new();
        std::iter::once(self.committer.device)
            .chain(self.updated.iter().copied())
            .chain(self.added.iter().map(|leaf| leaf.device))
            .filter(|device| seen.insert(*device))
            .collect()
    }
}

impl MlsAgentClient {
    /// Export the authoritative single-group snapshot for `group`, enforcing the same
    /// `provider_for_group` group-ID and epoch binding check as [`Self::inspect_commit_at`].
    pub fn export_authoritative_group_snapshot(
        &self,
        group: &MlsGroup,
    ) -> Result<PersistedMlsGroupSnapshot, CryptoError> {
        let prov = self.provider_for_group(group)?;
        Ok(PersistedMlsGroupSnapshot {
            group_id: group.group_id().as_slice().to_vec(),
            entries: prov.storage().export_entries()?,
        })
    }

    /// Read what a commit does to `group`, on a copy of the group's state. Key packages in the commit
    /// must have been valid at `accept_secs`, or without it now.
    pub fn inspect_commit_at(
        &self,
        group: &MlsGroup,
        commit_bytes: &[u8],
        accept_secs: Option<u64>,
    ) -> Result<CommitFacts, CryptoError> {
        let snapshot = self.export_authoritative_group_snapshot(group)?;
        Self::inspect_commit_from_snapshot_at(
            &snapshot,
            group.epoch().as_u64(),
            commit_bytes,
            accept_secs,
        )
    }

    /// Read what a commit does to an exported single-group snapshot at `expected_epoch`, on a
    /// staging copy of the group's state (for blocking workers so ratchet-tree loading and MLS
    /// commit processing stay off the async runtime). Key packages in the commit must have been
    /// valid at `accept_secs`, or without it now.
    pub fn inspect_commit_from_snapshot_at(
        snapshot: &PersistedMlsGroupSnapshot,
        expected_epoch: u64,
        commit_bytes: &[u8],
        accept_secs: Option<u64>,
    ) -> Result<CommitFacts, CryptoError> {
        validate_private_message_outer_envelope_for_id_and_epoch(
            &snapshot.group_id,
            expected_epoch,
            commit_bytes,
            3,
            MAX_MLS_COMMIT_WIRE_BYTES,
        )?;
        crate::mls_inspect::validate_commit_message_wire_bounds(commit_bytes, false)?;
        let staging_prov = BbaMlsProvider::from_entries(snapshot.entries.clone())?;
        let gid = GroupId::from_slice(&snapshot.group_id);
        let mut staging_group = MlsGroup::load(staging_prov.storage(), &gid)
            .map_err(|e| CryptoError::Mls(format!("load staging group failed: {e:?}")))?
            .ok_or_else(|| CryptoError::Mls("staging group missing from cloned provider".into()))?;
        let msg_in = MlsMessageIn::tls_deserialize_exact(commit_bytes)
            .map_err(|e| CryptoError::Mls(format!("deserialize commit failed: {e:?}")))?;
        let proto = msg_in
            .try_into_protocol_message()
            .map_err(|e| CryptoError::Mls(format!("commit into protocol message failed: {e:?}")))?;
        let lifetime_policy = match accept_secs {
            Some(ts) => openmls::group::LeafNodeLifetimePolicy::VerifyAt(ts),
            None => openmls::group::LeafNodeLifetimePolicy::Verify,
        };
        let processed = staging_group
            .process_message_with_lifetime_policy(&staging_prov, proto, lifetime_policy)
            .map_err(|e| CryptoError::Mls(format!("process commit failed: {e:?}")))?;
        let sender = processed.sender().clone();
        let parts = decode_commit_parts(processed.aad());
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            return Err(CryptoError::Mls(
                "expected StagedCommitMessage while inspecting commit".into(),
            ));
        };
        validate_allowed_commit_proposals(&sender, &staged)?;

        CommitFacts::read(staging_group.public_group(), &sender, &staged, parts)
    }
}

fn device_of(credential: &[u8]) -> Result<SigningDevice, CryptoError> {
    MlsDeviceBindingCredential::from_bytes(credential).map(|leaf| SigningDevice {
        agent_id: leaf.agent_id,
        device_id: leaf.device_id,
    })
}
