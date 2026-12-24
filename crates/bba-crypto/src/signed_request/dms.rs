//! Direct messages: the request, the recipient's decision, the payment of a paid ask and its
//! refund, a message, a scheduled message and its cancellation, and the reply price.

use super::{
    Envelope, EnvelopeVersions, SignedRequest, SigningAgent, SigningInputError,
    SigningInputProblem, base64_bytes, decode_client_nonce, missing, typed_id,
};
use crate::{
    DmRequestV3SignInput, DmScheduleCancelV2SignInput, DmScheduleV2SignInput,
    ReplyPriceV2SignInput, SavedDeviceSealSignItem, canonical_channel_msg_v2_bytes,
    canonical_dm_action_v2_bytes, canonical_dm_refund_v2_bytes, canonical_dm_request_v3_bytes,
    canonical_dm_schedule_cancel_v2_bytes, canonical_dm_schedule_v2_bytes,
    canonical_dm_settle_v2_bytes, canonical_reply_price_v2_bytes,
};
use bba_proto::{
    CancelScheduledDmRequestDto, CipherSuiteId, CreateDmRequestDto, DmActionRequestDto,
    DmPaymentRequestDto, DmRequestAction, IdKind, ReplyPriceRequestDto,
    ScheduleDmMessageRequestDto, SendDmMessageRequestDto, b64_encode,
};

/// The DM in the path and the decision that the route stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmActionContext {
    pub dm_id: u64,
    pub action: DmRequestAction,
}

/// What a payment on a DM is for. Both routes take the same body, and each has its own label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmPayment {
    /// The sender pays an accepted paid ask.
    Settle,
    /// The recipient pays a settled paid ask back.
    Refund,
}

/// The DM in the path, the payment that the route stands for, and the payment proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmPaymentContext {
    pub dm_id: u64,
    pub payment: DmPayment,
    /// The proof from the `PAYMENT-SIGNATURE` header or from the body, without spaces around it.
    /// Empty when the request only asks for the price.
    pub payment_proof: String,
}

/// The encrypted group behind the DM in the path. The store holds it, and its ID is signed, not
/// the DM's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmMessageContext {
    pub channel_id: u64,
}

/// The sender and the DM in the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduleDmContext {
    pub agent_id: u64,
    pub dm_id: u64,
}

/// The sender, the DM and the scheduled message in the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CancelScheduledDmContext {
    pub agent_id: u64,
    pub dm_id: u64,
    pub scheduled_id: u64,
}

/// One device's copy of a DM request, decoded: the layout signs the bytes, not their base64.
struct DecodedSeal {
    device_id: u64,
    cipher_suite: CipherSuiteId,
    encapsulated_key: Vec<u8>,
    ciphertext: Vec<u8>,
}

impl SignedRequest for CreateDmRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let recipient = typed_id(
            "recipient_agent_id",
            IdKind::Agent,
            &self.recipient_agent_id,
        )?;
        let encapsulated_key = base64_bytes("encapsulated_key_b64", &self.encapsulated_key_b64)?;
        let ciphertext = base64_bytes("ciphertext_b64", &self.ciphertext_b64)?;
        let seals = self
            .device_seals
            .iter()
            .map(|seal| {
                Ok(DecodedSeal {
                    device_id: typed_id("device_seals.device_id", IdKind::Device, &seal.device_id)?,
                    cipher_suite: seal.cipher_suite,
                    encapsulated_key: base64_bytes(
                        "device_seals.encapsulated_key_b64",
                        &seal.encapsulated_key_b64,
                    )?,
                    ciphertext: base64_bytes("device_seals.ciphertext_b64", &seal.ciphertext_b64)?,
                })
            })
            .collect::<Result<Vec<_>, SigningInputError>>()?;
        let sign_seals: Vec<SavedDeviceSealSignItem<'_>> = seals
            .iter()
            .map(|seal| SavedDeviceSealSignItem {
                device_id: seal.device_id,
                cipher_suite: seal.cipher_suite,
                encapsulated_key: &seal.encapsulated_key,
                ciphertext: &seal.ciphertext,
            })
            .collect();
        // The two offer fields are one signed value: both or neither.
        let offered_reply = match (self.offered_reply_cents, self.offered_reply_within_hours) {
            (Some(cents), Some(hours)) => Some((cents, hours)),
            (None, None) => None,
            _ => {
                return Err(SigningInputError {
                    field: "offered_reply_cents",
                    problem: SigningInputProblem::Invalid(
                        "and offered_reply_within_hours must both be provided or both omitted",
                    ),
                });
            }
        };
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_dm_request_v3_bytes(&DmRequestV3SignInput {
            suite: self.signature_suite,
            sender_agent_id: ctx.agent_id,
            recipient_agent_id: recipient,
            cipher_suite: self.cipher_suite,
            encapsulated_key: &encapsulated_key,
            ciphertext: &ciphertext,
            device_seals: &sign_seals,
            offered_paid_ask_cents: self.offered_paid_ask_cents,
            // Signed as the body sends it. The route stores a cleaned form.
            offered_paid_ask_asset: self.offered_paid_ask_asset.as_deref(),
            auto_delete_ttl_ms: self.auto_delete_ttl_ms,
            silent: self.silent,
            offered_reply,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

/// Neither the signer nor the recipient is in these bytes: the DM's ID names both.
impl SignedRequest for DmActionRequestDto {
    type Context = DmActionContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &DmActionContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_dm_action_v2_bytes(
            self.signature_suite,
            ctx.dm_id,
            ctx.action,
            self.signed_at_ms,
            &nonce,
        ))
    }
}

impl SignedRequest for DmPaymentRequestDto {
    type Context = DmPaymentContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &DmPaymentContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        let layout = match ctx.payment {
            DmPayment::Settle => canonical_dm_settle_v2_bytes,
            DmPayment::Refund => canonical_dm_refund_v2_bytes,
        };
        Ok(layout(
            self.signature_suite,
            ctx.dm_id,
            &ctx.payment_proof,
            self.signed_at_ms,
            &nonce,
        ))
    }
}

/// A message in a DM is signed under the label of a group message, `bba-channel-msg-v2`.
impl SignedRequest for SendDmMessageRequestDto {
    type Context = DmMessageContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;

    fn envelope(&self) -> Envelope<'_> {
        Envelope {
            protocol_version: self.protocol_version,
            signature_suite: self.signature_suite,
            signed_at_ms: self.signed_at_ms,
            client_nonce_b64: self.client_nonce_b64.as_deref(),
        }
    }

    fn signature_b64(&self) -> &str {
        &self.author_signature_b64
    }

    fn signing_bytes(&self, ctx: &DmMessageContext) -> Result<Vec<u8>, SigningInputError> {
        let signed_at_ms = self.signed_at_ms.ok_or_else(|| missing("signed_at_ms"))?;
        let nonce_b64 = self
            .client_nonce_b64
            .as_deref()
            .ok_or_else(|| missing("client_nonce_b64"))?;
        let nonce = decode_client_nonce(nonce_b64)?;
        let ciphertext = base64_bytes("ciphertext_b64", &self.ciphertext_b64)?;
        Ok(canonical_channel_msg_v2_bytes(
            self.signature_suite,
            ctx.channel_id,
            self.mls_epoch,
            self.cipher_suite,
            &ciphertext,
            self.silent,
            self.expires_in_ms,
            self.delete_after_read_ms,
            signed_at_ms,
            &nonce,
        ))
    }

    fn set_stamp(&mut self, signed_at_ms: u64, client_nonce: &[u8; 16]) {
        self.signed_at_ms = Some(signed_at_ms);
        self.client_nonce_b64 = Some(b64_encode(client_nonce));
    }

    fn set_signature(&mut self, signature_b64: String) {
        self.author_signature_b64 = signature_b64;
    }
}

impl SignedRequest for ScheduleDmMessageRequestDto {
    type Context = ScheduleDmContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &ScheduleDmContext) -> Result<Vec<u8>, SigningInputError> {
        let ciphertext = base64_bytes("ciphertext_b64", &self.ciphertext_b64)?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_dm_schedule_v2_bytes(&DmScheduleV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            dm_id: ctx.dm_id,
            mls_epoch: self.mls_epoch,
            msg_suite: self.cipher_suite,
            ciphertext: &ciphertext,
            silent: self.silent,
            expires_in_ms: self.expires_in_ms,
            delete_after_read_ms: self.delete_after_read_ms,
            deliver_at_ms: self.deliver_at_ms,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for CancelScheduledDmRequestDto {
    type Context = CancelScheduledDmContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &CancelScheduledDmContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_dm_schedule_cancel_v2_bytes(
            &DmScheduleCancelV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                dm_id: ctx.dm_id,
                sched_id: ctx.scheduled_id,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

impl SignedRequest for ReplyPriceRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_reply_price_v2_bytes(&ReplyPriceV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            reply_price_cents: self.reply_price_cents,
            reply_within_hours: self.reply_within_hours,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}
