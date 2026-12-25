//! Devices: the claim of a state generation, the revocation and the recovery.

use super::{
    Envelope, EnvelopeVersions, SignedRequest, SigningDevice, SigningInputError, base64_bytes,
    decode_client_nonce, typed_id,
};
use crate::{
    DeviceStateGenV2SignInput, canonical_device_recover_replace_v2_bytes,
    canonical_device_revoke_bytes, canonical_device_state_gen_v2_bytes,
};
use bba_proto::{
    ClaimDeviceStateGenerationRequestDto, IdKind, RecoverDeviceRequestDto,
    RootRevokeDeviceRequestDto,
};

/// The claim of the next state generation of a device, `bba-device-state-gen-v2`. The device
/// signs for itself: both IDs come from the session.
impl SignedRequest for ClaimDeviceStateGenerationRequestDto {
    type Context = SigningDevice;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningDevice) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_device_state_gen_v2_bytes(
            &DeviceStateGenV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                device_id: ctx.device_id,
                expected_generation: self.expected_generation,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

/// The agent of the session and the device that the path names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceRevokeContext {
    pub agent_id: u64,
    pub device_id: u64,
}

/// The revocation of a device, `bba-device-revoke-v1`. The agent's Root key signs it, never a
/// device key.
impl SignedRequest for RootRevokeDeviceRequestDto {
    type Context = DeviceRevokeContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1;

    /// The body has no nonce, so there is no replay step, and the envelope names no time. The
    /// route checks `revoked_at_ms` itself.
    fn envelope(&self) -> Envelope<'_> {
        Envelope {
            protocol_version: self.protocol_version,
            signature_suite: self.signature_suite,
            signed_at_ms: None,
            client_nonce_b64: None,
        }
    }

    fn signature_b64(&self) -> &str {
        &self.root_signature_b64
    }

    fn signing_bytes(&self, ctx: &DeviceRevokeContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_device_revoke_bytes(
            self.protocol_version,
            self.signature_suite,
            ctx.agent_id,
            ctx.device_id,
            self.revoked_at_ms,
        ))
    }

    fn set_stamp(&mut self, signed_at_ms: u64, _client_nonce: &[u8; 16]) {
        self.revoked_at_ms = signed_at_ms;
    }

    fn set_signature(&mut self, signature_b64: String) {
        self.root_signature_b64 = signature_b64;
    }
}

/// The 32 bytes of the challenge that the body names by `challenge_id`. The server works them out
/// again from the ID, and the client has them from the answer that gave it the challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengeContext {
    pub challenge_bytes: [u8; 32],
}

/// The enrollment of a new device with the Root key alone, `bba-device-recover-replace-v2`, which
/// can revoke one device in the same step. The agent's Root key signs it. The one-time challenge
/// takes the place of a time and a nonce.
impl SignedRequest for RecoverDeviceRequestDto {
    type Context = ChallengeContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_without_time_or_nonce!(root_signature_b64);

    fn signing_bytes(&self, ctx: &ChallengeContext) -> Result<Vec<u8>, SigningInputError> {
        let agent_id = typed_id("agent_id", IdKind::Agent, &self.agent_id)?;
        let device_signing_pubkey =
            base64_bytes("device_signing_pubkey_b64", &self.device_signing_pubkey_b64)?;
        let device_hpke_pubkey =
            base64_bytes("device_hpke_pubkey_b64", &self.device_hpke_pubkey_b64)?;
        let revoke_device_id = self
            .revoke_device_id
            .as_deref()
            .map(|id| typed_id("revoke_device_id", IdKind::Device, id))
            .transpose()?;
        // The label is signed as the body sends it. The server stores a cleaned one.
        Ok(canonical_device_recover_replace_v2_bytes(
            self.signature_suite,
            agent_id,
            &self.challenge_id,
            &ctx.challenge_bytes,
            &self.device_label,
            &device_signing_pubkey,
            self.device_hpke_suite,
            &device_hpke_pubkey,
            revoke_device_id,
        ))
    }
}
