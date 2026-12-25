//! Signup and login.

use super::{
    ChallengeContext, Envelope, EnvelopeVersions, SignedRequest, SigningInputError,
    SigningInputProblem, base64_bytes, typed_id,
};
use crate::{
    canonical_auth_challenge_bytes, canonical_device_bootstrap_bytes,
    canonical_signup_verify_bytes, canonical_signup_verify_confirmed_v2_bytes,
};
use bba_proto::{
    AuthSessionRequestDto, IdKind, SignupRequestDto, SignupVerifyDto,
    validate_and_canonicalize_email,
};

/// The signup request, `bba-device-bootstrap-v1`. The Root key in the body signs it: the caller
/// signs with the Root key and the server checks against `root_pubkey_b64`. No agent exists yet,
/// so nothing outside the body is signed.
impl SignedRequest for SignupRequestDto {
    type Context = ();
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1;

    fn envelope(&self) -> Envelope<'_> {
        Envelope {
            protocol_version: self.protocol_version,
            signature_suite: self.signature_suite,
            signed_at_ms: None,
            client_nonce_b64: None,
        }
    }

    fn signature_b64(&self) -> &str {
        &self.root_device_cert_signature_b64
    }

    fn signing_bytes(&self, _ctx: &()) -> Result<Vec<u8>, SigningInputError> {
        // The cleaned address is signed, not the body's text. The server stores a hash of the
        // same cleaned address.
        let email =
            validate_and_canonicalize_email(&self.email).map_err(|why| SigningInputError {
                field: "email",
                problem: SigningInputProblem::Invalid(why),
            })?;
        let device_signing_pubkey =
            base64_bytes("device_signing_pubkey_b64", &self.device_signing_pubkey_b64)?;
        let device_hpke_pubkey =
            base64_bytes("device_hpke_pubkey_b64", &self.device_hpke_pubkey_b64)?;
        Ok(canonical_device_bootstrap_bytes(
            self.protocol_version,
            self.signature_suite,
            &email,
            &self.device_label,
            &device_signing_pubkey,
            self.device_hpke_suite,
            &device_hpke_pubkey,
        ))
    }

    /// Version 1: the body has no time and no nonce.
    fn set_stamp(&mut self, _signed_at_ms: u64, _client_nonce: &[u8; 16]) {}

    fn set_signature(&mut self, signature_b64: String) {
        self.root_device_cert_signature_b64 = signature_b64;
    }
}

/// The end of a signup, signed by the first device's key. With the emailed code it is signed
/// under `bba-signup-verify-v1`, and without one, after the confirmation link, under
/// `bba-signup-verify-confirmed-v2`. No agent exists yet, so nothing outside the body is signed.
///
/// The body has no `Default`: its version goes with whether it carries a code, so each caller
/// writes both.
impl SignedRequest for SignupVerifyDto {
    type Context = ();
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1AndV2;
    envelope_without_time_or_nonce!(device_signature_b64);

    fn signing_bytes(&self, _ctx: &()) -> Result<Vec<u8>, SigningInputError> {
        Ok(match self.verification_code.as_deref() {
            Some(code) => canonical_signup_verify_bytes(
                self.protocol_version,
                self.signature_suite,
                &self.signup_token,
                code,
            ),
            None => {
                canonical_signup_verify_confirmed_v2_bytes(self.signature_suite, &self.signup_token)
            }
        })
    }
}

/// The exchange of a challenge for a session, `bba-auth-challenge-v1`, signed by the key of the
/// device that the body names. The one-time challenge takes the place of a time and a nonce.
impl SignedRequest for AuthSessionRequestDto {
    type Context = ChallengeContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V1;
    envelope_without_time_or_nonce!(device_signature_b64);

    fn signing_bytes(&self, ctx: &ChallengeContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_auth_challenge_bytes(
            self.protocol_version,
            self.signature_suite,
            typed_id("agent_id", IdKind::Agent, &self.agent_id)?,
            typed_id("device_id", IdKind::Device, &self.device_id)?,
            &self.challenge_id,
            &ctx.challenge_bytes,
        ))
    }
}
