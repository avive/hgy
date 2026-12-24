//! The key packages of a device, a claim of an agent's key packages, the acknowledgement of a
//! welcome, a published group info, a commit and an external commit. The bytes of the last three
//! come from the types in [`super::decoded_parts`], which their routes also use after they
//! decoded the body once.

use super::decoded_parts::{
    CommitSignedValues, ExternalCommitSignedValues, GroupInfoBundle, GroupInfoSignedValues,
    SignedJoinPayment, SignedStamp, bytes_of_all_parts, signed_welcomes_sha384,
};
use super::{
    Envelope, EnvelopeVersions, MultiSignedRequest, OneOrMore, PartBytes, SignedRequest,
    SigningDevice, SigningInputError, SigningInputProblem, base64_bytes, decode_client_nonce,
    missing, required_stamp, typed_id, typed_ids,
};
use crate::{
    KeyPackageSignItem, WelcomeSignItem, canonical_mls_key_package_claim_v2_bytes,
    canonical_mls_key_packages_v2_bytes, canonical_mls_welcome_ack_v2_bytes,
};
use bba_proto::{
    AckMlsWelcomeRequestDto, ClaimKeyPackagesRequestDto, ExternalCommitRequestDto, IdKind,
    MlsCommitRequestDto, PutGroupInfoRequestDto, UploadKeyPackagesRequestDto, b64_encode,
};

/// The group in the path, for a body whose bytes do not hold the signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupTargetContext {
    pub channel_id: u64,
}

/// What the acknowledgement of a welcome signs beside its body: the agent and the device of the
/// session, and the welcome in the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WelcomeAckContext {
    pub agent_id: u64,
    pub device_id: u64,
    pub welcome_id: u64,
}

/// What an external commit signs beside its body: the group in the path, the agent of the
/// session, and the two values that the request may send in a header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExternalCommitContext {
    pub channel_id: u64,
    pub agent_id: u64,
    /// `X-BBA-Invite-Token`.
    pub header_invite_token: Option<String>,
    /// `PAYMENT-SIGNATURE`.
    pub header_payment_proof: Option<String>,
}

fn wrong_signature_count() -> SigningInputError {
    SigningInputError {
        field: "signatures",
        problem: SigningInputProblem::SignatureCount,
    }
}

fn trimmed(text: Option<&str>) -> Option<&str> {
    text.map(str::trim).filter(|text| !text.is_empty())
}

fn optional_base64(
    field: &'static str,
    text: Option<&str>,
) -> Result<Option<Vec<u8>>, SigningInputError> {
    text.map(|text| base64_bytes(field, text)).transpose()
}

impl SignedRequest for UploadKeyPackagesRequestDto {
    type Context = SigningDevice;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;

    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningDevice) -> Result<Vec<u8>, SigningInputError> {
        let mut decoded = Vec::with_capacity(self.key_packages.len());
        for item in &self.key_packages {
            decoded.push(base64_bytes(
                "key_packages.key_package_b64",
                &item.key_package_b64,
            )?);
        }
        let items: Vec<KeyPackageSignItem<'_>> = self
            .key_packages
            .iter()
            .zip(&decoded)
            .map(|(item, bytes)| KeyPackageSignItem {
                cipher_suite: item.cipher_suite,
                is_last_resort: item.is_last_resort,
                key_package_bytes: bytes,
            })
            .collect();
        Ok(canonical_mls_key_packages_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            ctx.device_id,
            &items,
            self.signed_at_ms,
            &decode_client_nonce(&self.client_nonce_b64)?,
        ))
    }
}

/// The signed bytes name the agent whose key packages are claimed and not the one that claims
/// them, so nothing comes from outside the body.
impl SignedRequest for ClaimKeyPackagesRequestDto {
    type Context = ();
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;

    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, (): &()) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_mls_key_package_claim_v2_bytes(
            self.signature_suite,
            typed_id("target_agent_id", IdKind::Agent, &self.target_agent_id)?,
            self.signed_at_ms,
            &decode_client_nonce(&self.client_nonce_b64)?,
        ))
    }
}

impl SignedRequest for AckMlsWelcomeRequestDto {
    type Context = WelcomeAckContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;

    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &WelcomeAckContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_mls_welcome_ack_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            ctx.device_id,
            ctx.welcome_id,
            self.signed_at_ms,
            &decode_client_nonce(&self.client_nonce_b64)?,
        ))
    }
}

impl SignedRequest for PutGroupInfoRequestDto {
    type Context = GroupTargetContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;

    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &GroupTargetContext) -> Result<Vec<u8>, SigningInputError> {
        let group_info = base64_bytes("group_info_b64", &self.group_info_b64)?;
        let ratchet_tree = optional_base64("ratchet_tree_b64", self.ratchet_tree_b64.as_deref())?;
        let parts = bytes_of_all_parts(&GroupInfoSignedValues {
            stamp: SignedStamp {
                suite: self.signature_suite,
                signed_at_ms: self.signed_at_ms,
                client_nonce: decode_client_nonce(&self.client_nonce_b64)?,
            },
            channel_id: ctx.channel_id,
            epoch: self.expected_epoch,
            mls_suite: self.cipher_suite,
            bundle: GroupInfoBundle::new(&group_info, ratchet_tree.as_deref()),
        });
        Ok(parts.first.bytes)
    }
}

impl MultiSignedRequest for MlsCommitRequestDto {
    type Context = GroupTargetContext;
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
        ctx: &GroupTargetContext,
    ) -> Result<OneOrMore<PartBytes>, SigningInputError> {
        let (signed_at_ms, client_nonce) =
            required_stamp(self.signed_at_ms, self.client_nonce_b64.as_deref())?;
        let add_agent_ids = typed_ids("add_agent_ids", IdKind::Agent, &self.add_agent_ids)?;
        let remove_agent_ids =
            typed_ids("remove_agent_ids", IdKind::Agent, &self.remove_agent_ids)?;
        let remove_device_id = self
            .remove_device_id
            .as_deref()
            .map(|id| typed_id("remove_device_id", IdKind::Device, id))
            .transpose()?;
        let commit = base64_bytes("commit_ciphertext_b64", &self.commit_ciphertext_b64)?;
        let group_info = optional_base64("new_group_info_b64", self.new_group_info_b64.as_deref())?;
        let ratchet_tree =
            optional_base64("new_ratchet_tree_b64", self.new_ratchet_tree_b64.as_deref())?;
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
        Ok(bytes_of_all_parts(&CommitSignedValues {
            stamp: SignedStamp {
                suite: self.signature_suite,
                signed_at_ms,
                client_nonce,
            },
            channel_id: ctx.channel_id,
            expected_epoch: self.expected_epoch,
            add_agent_ids: &add_agent_ids,
            remove_agent_ids: &remove_agent_ids,
            remove_device_id,
            commit: &commit,
            new_group_info: group_info
                .as_deref()
                .map(|gi| GroupInfoBundle::new(gi, ratchet_tree.as_deref())),
            welcomes_sha384: signed_welcomes_sha384(&welcome_items),
            remove_if_expired_only: self.remove_if_expired_only,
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
        if signatures.len() != 1 + usize::from(self.new_group_info_b64.is_some()) {
            return Err(wrong_signature_count());
        }
        let mut signatures = signatures.into_iter();
        let Some(author) = signatures.next() else {
            return Err(wrong_signature_count());
        };
        self.author_signature_b64 = author;
        self.new_group_info_signature_b64 = signatures.next();
        Ok(())
    }
}

impl MultiSignedRequest for ExternalCommitRequestDto {
    type Context = ExternalCommitContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;

    fn envelope(&self) -> Envelope<'_> {
        Envelope {
            protocol_version: self.protocol_version,
            signature_suite: self.signature_suite,
            signed_at_ms: Some(self.signed_at_ms),
            client_nonce_b64: Some(&self.client_nonce_b64),
        }
    }

    fn signing_bytes_of_parts(
        &self,
        ctx: &ExternalCommitContext,
    ) -> Result<OneOrMore<PartBytes>, SigningInputError> {
        let commit = base64_bytes("external_commit_b64", &self.external_commit_b64)?;
        let group_info = base64_bytes("new_group_info_b64", &self.new_group_info_b64)?;
        let ratchet_tree =
            optional_base64("new_ratchet_tree_b64", self.new_ratchet_tree_b64.as_deref())?;
        let payment = trimmed(self.payment_proof.as_deref())
            .or(trimmed(ctx.header_payment_proof.as_deref()))
            .map(|proof| SignedJoinPayment {
                proof,
                expected_pay_mode: self.expected_pay_mode,
                expected_period_days: self.expected_period_days,
            });
        // The quoted price terms are signed only with a proof, so without one they are not mapped.
        if payment.is_none()
            && (self.expected_pay_mode.is_some() || self.expected_period_days.is_some())
        {
            return Err(missing("payment_proof"));
        }
        Ok(bytes_of_all_parts(&ExternalCommitSignedValues {
            stamp: SignedStamp {
                suite: self.signature_suite,
                signed_at_ms: self.signed_at_ms,
                client_nonce: decode_client_nonce(&self.client_nonce_b64)?,
            },
            channel_id: ctx.channel_id,
            agent_id: ctx.agent_id,
            expected_epoch: self.expected_epoch,
            mls_suite: self.cipher_suite,
            commit: &commit,
            new_group_info: GroupInfoBundle::new(&group_info, ratchet_tree.as_deref()),
            invite_token: trimmed(ctx.header_invite_token.as_deref())
                .or(self.invite_token.as_deref()),
            payment,
        }))
    }

    fn signatures_b64(&self) -> Vec<&str> {
        vec![
            &self.signature_b64,
            &self.commit_signature_b64,
            &self.new_group_info_signature_b64,
        ]
    }

    fn set_stamp(&mut self, signed_at_ms: u64, client_nonce: &[u8; 16]) {
        self.signed_at_ms = signed_at_ms;
        self.client_nonce_b64 = b64_encode(client_nonce);
    }

    fn set_signatures(&mut self, signatures: Vec<String>) -> Result<(), SigningInputError> {
        let [request, commit, group_info] =
            <[String; 3]>::try_from(signatures).map_err(|_| wrong_signature_count())?;
        self.signature_b64 = request;
        self.commit_signature_b64 = commit;
        self.new_group_info_signature_b64 = group_info;
        Ok(())
    }
}
