//! Group commits. A commit carries one signature over the commit itself and, when it has a new
//! group info, a second one over that group info, both with the commit's time and nonce.
//!
//! Two layers, because a commit is large. [`commit_part_bytes`] maps values that are already
//! decoded to the bytes of each signature. The implementation for the body decodes the body and
//! calls it. A caller that has decoded the body once, within a memory reserve, hands those
//! values to the first layer and does not decode again.

use super::{
    Envelope, EnvelopeVersions, MultiSignedRequest, OneOrMore, PartBytes, SigningInputError,
    SigningInputProblem, base64_bytes, decode_client_nonce, typed_id, typed_ids,
};
use crate::{
    MlsCommitExtV2SignInput, WelcomeSignItem, canonical_mls_commit_expiry_cleanup_v2_bytes,
    canonical_mls_commit_ext_v2_bytes, canonical_mls_group_info_v2_bytes,
    mls_group_info_bundle_digest_sha384, mls_welcomes_digest_sha384,
};
use bba_proto::{CipherSuiteId, IdKind, MlsCommitRequestDto, b64_encode};

/// The group in the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitContext {
    pub channel_id: u64,
}

/// A new group info and its ratchet tree, decoded.
#[derive(Debug, Clone, Copy)]
pub struct GroupInfoBundle<'a> {
    pub group_info: &'a [u8],
    pub ratchet_tree: Option<&'a [u8]>,
}

/// Every value of a commit that its signatures cover, decoded.
#[derive(Debug, Clone, Copy)]
pub struct CommitSignedValues<'a> {
    pub suite: CipherSuiteId,
    pub channel_id: u64,
    /// The epoch the commit builds on, as the body sends it. The group info is signed for the
    /// next one.
    pub expected_epoch: u64,
    pub add_agent_ids: &'a [u64],
    pub remove_agent_ids: &'a [u64],
    pub remove_device_id: Option<u64>,
    pub commit_ciphertext: &'a [u8],
    pub new_group_info: Option<GroupInfoBundle<'a>>,
    pub welcomes: &'a [WelcomeSignItem<'a>],
    pub remove_if_expired_only: bool,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8; 16],
}

/// The bytes of every signature of a commit, in the order the server checks them: the commit,
/// then the group info when the commit carries one.
#[must_use]
pub fn commit_part_bytes(values: &CommitSignedValues<'_>) -> OneOrMore<PartBytes> {
    let group_info_digest = values
        .new_group_info
        .map(|b| mls_group_info_bundle_digest_sha384(b.group_info, b.ratchet_tree));
    let welcomes_digest =
        (!values.welcomes.is_empty()).then(|| mls_welcomes_digest_sha384(values.welcomes));
    let commit_input = MlsCommitExtV2SignInput {
        suite: values.suite,
        channel_id: values.channel_id,
        expected_epoch: values.expected_epoch,
        add_agent_ids: values.add_agent_ids,
        remove_agent_ids: values.remove_agent_ids,
        remove_device_id: values.remove_device_id,
        commit_ciphertext: values.commit_ciphertext,
        new_group_info_sha384: group_info_digest.as_ref(),
        welcomes_digest_sha384: welcomes_digest.as_ref(),
        signed_at_ms: values.signed_at_ms,
        client_nonce: values.client_nonce,
    };
    // The flag chooses the label. Under the cleanup label it is always signed as true.
    let first = if values.remove_if_expired_only {
        PartBytes {
            label: "bba-mls-commit-expiry-cleanup-v2",
            bytes: canonical_mls_commit_expiry_cleanup_v2_bytes(&commit_input, true),
        }
    } else {
        PartBytes {
            label: "bba-mls-commit-ext-v2",
            bytes: canonical_mls_commit_ext_v2_bytes(&commit_input),
        }
    };
    // A commit's body has no `cipher_suite` field: its group info is signed for the one MLS
    // suite that hg's groups use.
    let rest = values
        .new_group_info
        .map(|b| PartBytes {
            label: "bba-mls-group-info-v2",
            bytes: canonical_mls_group_info_v2_bytes(
                values.suite,
                values.channel_id,
                values.expected_epoch.saturating_add(1),
                CipherSuiteId::MlsPqCnsa2Level5,
                b.group_info,
                b.ratchet_tree,
                values.signed_at_ms,
                values.client_nonce,
            ),
        })
        .into_iter()
        .collect();
    OneOrMore { first, rest }
}

fn missing(field: &'static str) -> SigningInputError {
    SigningInputError {
        field,
        problem: SigningInputProblem::Missing,
    }
}

impl MultiSignedRequest for MlsCommitRequestDto {
    type Context = CommitContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;

    fn envelope(&self) -> Envelope<'_> {
        Envelope {
            protocol_version: self.protocol_version,
            signature_suite: self.signature_suite,
            signed_at_ms: self.signed_at_ms,
            client_nonce_b64: self.client_nonce_b64.as_deref(),
        }
    }

    fn signing_bytes_of_parts(
        &self,
        ctx: &CommitContext,
    ) -> Result<OneOrMore<PartBytes>, SigningInputError> {
        let signed_at_ms = self.signed_at_ms.ok_or_else(|| missing("signed_at_ms"))?;
        let nonce_b64 = self
            .client_nonce_b64
            .as_deref()
            .ok_or_else(|| missing("client_nonce_b64"))?;
        let nonce = decode_client_nonce(nonce_b64)?;
        let add_agent_ids = typed_ids("add_agent_ids", IdKind::Agent, &self.add_agent_ids)?;
        let remove_agent_ids =
            typed_ids("remove_agent_ids", IdKind::Agent, &self.remove_agent_ids)?;
        let remove_device_id = self
            .remove_device_id
            .as_deref()
            .map(|id| typed_id("remove_device_id", IdKind::Device, id))
            .transpose()?;
        let commit_ciphertext = base64_bytes("commit_ciphertext_b64", &self.commit_ciphertext_b64)?;
        let group_info = self
            .new_group_info_b64
            .as_deref()
            .map(|gi| base64_bytes("new_group_info_b64", gi))
            .transpose()?;
        let ratchet_tree = self
            .new_ratchet_tree_b64
            .as_deref()
            .map(|tree| base64_bytes("new_ratchet_tree_b64", tree))
            .transpose()?;
        // A tree without its group info is covered by no signature, so it is not mapped.
        if group_info.is_none() && ratchet_tree.is_some() {
            return Err(missing("new_group_info_b64"));
        }
        let mut welcomes = Vec::with_capacity(self.welcomes.len());
        for w in &self.welcomes {
            welcomes.push((
                typed_id("welcomes.device_id", IdKind::Device, &w.device_id)?,
                base64_bytes("welcomes.welcome_b64", &w.welcome_b64)?,
            ));
        }
        let welcome_items: Vec<WelcomeSignItem<'_>> = welcomes
            .iter()
            .map(|(device_id, bytes)| WelcomeSignItem {
                device_id: *device_id,
                welcome_bytes: bytes,
            })
            .collect();
        Ok(commit_part_bytes(&CommitSignedValues {
            suite: self.signature_suite,
            channel_id: ctx.channel_id,
            expected_epoch: self.expected_epoch,
            add_agent_ids: &add_agent_ids,
            remove_agent_ids: &remove_agent_ids,
            remove_device_id,
            commit_ciphertext: &commit_ciphertext,
            new_group_info: group_info.as_deref().map(|gi| GroupInfoBundle {
                group_info: gi,
                ratchet_tree: ratchet_tree.as_deref(),
            }),
            welcomes: &welcome_items,
            remove_if_expired_only: self.remove_if_expired_only,
            signed_at_ms,
            client_nonce: &nonce,
        }))
    }

    fn signatures_b64(&self) -> Vec<&str> {
        std::iter::once(self.author_signature_b64.as_str())
            .chain(self.new_group_info_signature_b64.as_deref())
            .collect()
    }

    fn set_stamp(&mut self, signed_at_ms: u64, client_nonce: &[u8; 16]) {
        self.signed_at_ms = Some(signed_at_ms);
        self.client_nonce_b64 = Some(b64_encode(client_nonce));
    }

    fn set_signatures(&mut self, signatures: Vec<String>) -> Result<(), SigningInputError> {
        let wrong_count = SigningInputError {
            field: "signatures",
            problem: SigningInputProblem::SignatureCount,
        };
        if signatures.len() != 1 + usize::from(self.new_group_info_b64.is_some()) {
            return Err(wrong_count);
        }
        let mut signatures = signatures.into_iter();
        let Some(author) = signatures.next() else {
            return Err(wrong_count);
        };
        self.author_signature_b64 = author;
        self.new_group_info_signature_b64 = signatures.next();
        Ok(())
    }
}
