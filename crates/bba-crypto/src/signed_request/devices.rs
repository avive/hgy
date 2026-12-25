//! Devices: the claim of a state generation.

use super::{
    Envelope, EnvelopeVersions, SignedRequest, SigningDevice, SigningInputError,
    decode_client_nonce,
};
use crate::{DeviceStateGenV2SignInput, canonical_device_state_gen_v2_bytes};
use bba_proto::ClaimDeviceStateGenerationRequestDto;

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
