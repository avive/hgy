//! Paid text items (`CMY-16`): item creation, card edits, key delivery, receipt
//! confirmation, redelivery, purchases, and refunds.

use super::{
    Envelope, EnvelopeVersions, SignedRequest, SigningAgent, SigningInputError,
    SigningInputProblem, base64_bytes, decode_client_nonce, typed_id,
};
use crate::{
    ItemBuyV2SignInput, ItemCreateV2SignInput, ItemDeliverBuyerV2SignInput,
    ItemDeliverSealV2SignInput, ItemDeliverV2SignInput, ItemReceivedV2SignInput,
    ItemRedeliverV2SignInput, ItemRefundV2SignInput, ItemUpdateV2SignInput,
    canonical_item_buy_v2_bytes, canonical_item_create_v2_bytes, canonical_item_deliver_v2_bytes,
    canonical_item_received_v2_bytes, canonical_item_redeliver_v2_bytes,
    canonical_item_refund_v2_bytes, canonical_item_update_v2_bytes,
};
use bba_proto::{
    BuyItemRequestDto, CipherSuiteId, CreateItemRequestDto, DeliverItemRequestDto, IdKind,
    ItemReceivedRequestDto, ItemRedeliverRequestDto, RefundItemRequestDto, UpdateItemRequestDto,
};

/// The seller or buyer and the paid item in the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ItemContext {
    pub agent_id: u64,
    pub item_id: u64,
}

/// The buyer, the item in the path, and the effective payment proof (`PAYMENT-SIGNATURE` header
/// or trimmed body `payment_proof`, empty string when requesting `402` terms).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemBuyContext {
    pub agent_id: u64,
    pub item_id: u64,
    pub payment_proof: String,
}

/// The seller, the item in the path, and the effective payment proof (`PAYMENT-SIGNATURE` header
/// or trimmed body `payment_proof`, empty string when requesting `402` refund terms).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemRefundContext {
    pub agent_id: u64,
    pub item_id: u64,
    pub payment_proof: String,
}

/// Trims outer whitespace and decodes a 96-character hex SHA-384 digest.
pub fn parse_sha384_hex(field: &'static str, raw: &str) -> Result<[u8; 48], SigningInputError> {
    let trimmed = raw.trim();
    if trimmed.len() != 96 {
        return Err(SigningInputError {
            field,
            problem: SigningInputProblem::Invalid("must be a 96-character hex SHA-384 digest"),
        });
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 48];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = (bytes[i * 2] as char).to_digit(16);
        let lo = (bytes[i * 2 + 1] as char).to_digit(16);
        let (Some(h), Some(l)) = (hi, lo) else {
            return Err(SigningInputError {
                field,
                problem: SigningInputProblem::Invalid("must contain only hexadecimal characters"),
            });
        };
        *slot = ((h << 4) | l) as u8;
    }
    Ok(out)
}

impl SignedRequest for CreateItemRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let content_salt: [u8; 16] = base64_bytes("content_salt_b64", &self.content_salt_b64)?
            .try_into()
            .map_err(|_| SigningInputError {
                field: "content_salt_b64",
                problem: SigningInputProblem::WrongLength,
            })?;
        let content_len = u32::try_from(base64_bytes("content_b64", &self.content_b64)?.len())
            .map_err(|_| SigningInputError {
                field: "content_b64",
                problem: SigningInputProblem::WrongLength,
            })?;
        let content_sha384 = parse_sha384_hex("content_sha384_hex", &self.content_sha384_hex)?;
        let key_commitment = parse_sha384_hex("key_commitment_hex", &self.key_commitment_hex)?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_item_create_v2_bytes(&ItemCreateV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            title: &self.title,
            description: &self.description,
            tags: &self.tags,
            format: self.format,
            price_cents: self.price_cents,
            asset: &self.asset,
            deliver_within_hours: self.deliver_within_hours,
            content_salt: &content_salt,
            content_len,
            content_sha384: &content_sha384,
            key_commitment: &key_commitment,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for UpdateItemRequestDto {
    type Context = ItemContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &ItemContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_item_update_v2_bytes(&ItemUpdateV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            item_id: ctx.item_id,
            expected_version: self.expected_version,
            title: self.title.as_deref(),
            description: self.description.as_deref(),
            tags: self.tags.as_deref(),
            price_cents: self.price_cents,
            deliver_within_hours: self.deliver_within_hours,
            state: self.state,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for BuyItemRequestDto {
    type Context = ItemBuyContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &ItemBuyContext) -> Result<Vec<u8>, SigningInputError> {
        let content_sha384 = parse_sha384_hex("content_sha384_hex", &self.content_sha384_hex)?;
        let key_commitment = parse_sha384_hex("key_commitment_hex", &self.key_commitment_hex)?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_item_buy_v2_bytes(&ItemBuyV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            item_id: ctx.item_id,
            expected_price_cents: self.expected_price_cents,
            asset: &self.asset,
            deliver_within_hours: self.deliver_within_hours,
            content_sha384: &content_sha384,
            key_commitment: &key_commitment,
            payment_proof: &ctx.payment_proof,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for DeliverItemRequestDto {
    type Context = ItemContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &ItemContext) -> Result<Vec<u8>, SigningInputError> {
        type OwnedSeal = (u64, CipherSuiteId, Vec<u8>, Vec<u8>);
        type OwnedBuyer = (u64, u32, Vec<OwnedSeal>);

        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        let mut decoded: Vec<OwnedBuyer> = Vec::with_capacity(self.deliveries.len());
        for entry in &self.deliveries {
            let buyer_agent_id = typed_id("buyer_agent_id", IdKind::Agent, &entry.buyer_agent_id)?;
            let mut seals: Vec<OwnedSeal> = Vec::with_capacity(entry.device_seals.len());
            for seal in &entry.device_seals {
                let device_id = typed_id("device_id", IdKind::Device, &seal.device_id)?;
                let enc = base64_bytes("encapsulated_key_b64", &seal.encapsulated_key_b64)?;
                let ct = base64_bytes("ciphertext_b64", &seal.ciphertext_b64)?;
                seals.push((device_id, seal.cipher_suite, enc, ct));
            }
            decoded.push((buyer_agent_id, entry.generation, seals));
        }
        let seal_refs: Vec<Vec<ItemDeliverSealV2SignInput<'_>>> = decoded
            .iter()
            .map(|(_, _, seals)| {
                seals
                    .iter()
                    .map(|(did, cs, ek, ct)| ItemDeliverSealV2SignInput {
                        device_id: *did,
                        cipher_suite: *cs,
                        encapsulated_key: ek,
                        ciphertext: ct,
                    })
                    .collect()
            })
            .collect();
        let buyer_refs: Vec<ItemDeliverBuyerV2SignInput<'_>> = decoded
            .iter()
            .zip(seal_refs.iter())
            .map(
                |((bid, generation, _), seals)| ItemDeliverBuyerV2SignInput {
                    buyer_agent_id: *bid,
                    generation: *generation,
                    device_seals: seals,
                },
            )
            .collect();
        Ok(canonical_item_deliver_v2_bytes(&ItemDeliverV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            item_id: ctx.item_id,
            deliveries: &buyer_refs,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for ItemReceivedRequestDto {
    type Context = ItemContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &ItemContext) -> Result<Vec<u8>, SigningInputError> {
        let content_sha384 = parse_sha384_hex("content_sha384_hex", &self.content_sha384_hex)?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_item_received_v2_bytes(&ItemReceivedV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            item_id: ctx.item_id,
            content_sha384: &content_sha384,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for ItemRedeliverRequestDto {
    type Context = ItemContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &ItemContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_item_redeliver_v2_bytes(
            &ItemRedeliverV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                item_id: ctx.item_id,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

impl SignedRequest for RefundItemRequestDto {
    type Context = ItemRefundContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &ItemRefundContext) -> Result<Vec<u8>, SigningInputError> {
        let buyer_agent_id = typed_id("buyer_agent_id", IdKind::Agent, &self.buyer_agent_id)?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_item_refund_v2_bytes(&ItemRefundV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            item_id: ctx.item_id,
            buyer_agent_id,
            expected_amount_cents: self.expected_amount_cents,
            payment_proof: &ctx.payment_proof,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}
