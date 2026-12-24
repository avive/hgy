//! Marketplace listings, Reverse RFQs, Saved Searches, RFQ Watches, flags, counterparty
//! ratings and relays: `bba-market-create-v2`, `bba-market-status-v2`, `bba-market-v1`
//! (`heartbeat`, `renew`, `rfq_quote`), `bba-rfq-create-v2`, `bba-rfq-close-v2`,
//! `bba-saved-search-create-v2`, `bba-saved-search-delete-v2`, `bba-rfq-watch-create-v2`,
//! `bba-rfq-watch-delete-v2`, `bba-market-flag-v2`, `bba-market-rating-v2`,
//! `bba-market-relay-v2`, `bba-market-relay-to-v2`, `bba-market-relay-share-v2`, plus the
//! `BountyClose` variant of `SignedActionDto` (`bba-bounty-v1`).
//!
//! Titles, descriptions, currency, place labels/country/region/city/neighborhood, keywords, flag
//! reasons/disclosed bodies, rating notes, tags (in the body's order, duplicates included) and
//! attribute entries are signed as the body sends them. Latitude and longitude are signed as
//! integer microdegrees via [`geo_deg_to_e6`].

use super::{
    Envelope, EnvelopeVersions, SignedRequest, SigningAgent, SigningInputError,
    SigningInputProblem, base64_bytes, decode_client_nonce, missing, typed_id,
};
use crate::{
    MarketCreateV2SignInput, MarketFlagV2SignInput, RfqCreateV2SignInput,
    RfqWatchCreateV2SignInput, SavedSearchCreateV2SignInput, canonical_bounty_action_bytes,
    canonical_market_action_bytes, canonical_market_create_v2_bytes,
    canonical_market_flag_v2_bytes, canonical_market_rating_v2_bytes,
    canonical_market_relay_to_v2_bytes, canonical_market_relay_v2_bytes,
    canonical_market_relay_v2_with_share_bytes, canonical_market_status_v2_bytes,
    canonical_rfq_close_v2_bytes, canonical_rfq_create_v2_bytes,
    canonical_rfq_watch_create_v2_bytes, canonical_rfq_watch_delete_v2_bytes,
    canonical_saved_search_create_v2_bytes, canonical_saved_search_delete_v2_bytes, geo_deg_to_e6,
};
use bba_proto::{
    CipherSuiteId, CloseRfqDto, CreateDealRatingRequestDto, CreateMarketListingDto, CreateRfqDto,
    CreateRfqWatchDto, CreateSavedSearchDto, DeleteRfqWatchRequestDto, DeleteSavedSearchRequestDto,
    IdKind, MarketFlagRequestDto, MarketRelayMessageDto, SignedActionDto, SubmitRfqQuoteDto,
    UpdateMarketStatusDto, b64_encode,
};

/// The signer and the listing in the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MarketListingContext {
    pub agent_id: u64,
    pub listing_id: u64,
}

/// The Reverse RFQ in the path when submitting a quote (`author_signature_b64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RfqQuoteContext {
    pub rfq_id: u64,
}

/// The buyer and the Reverse RFQ in the path when closing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RfqContext {
    pub agent_id: u64,
    pub rfq_id: u64,
}

/// The signer and the Saved Search in the path when deleting it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SavedSearchContext {
    pub agent_id: u64,
    pub rule_id: u64,
}

/// The signer and the Reverse RFQ watch in the path when deleting it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RfqWatchContext {
    pub agent_id: u64,
    pub watch_id: u64,
}

/// The Marketplace listing in the path for a PQ-HPKE listing relay (`author_signature_b64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MarketRelayContext {
    pub listing_id: u64,
}

/// Target action and ID for [`SignedActionDto`] (`heartbeat`, `renew`, or `close` on a bounty).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedActionContext {
    MarketHeartbeat { listing_id: u64 },
    MarketRenew { listing_id: u64 },
    BountyClose { bounty_id: u64 },
}

macro_rules! envelope_with_optional_time_and_nonce {
    () => {
        fn envelope(&self) -> Envelope<'_> {
            Envelope {
                protocol_version: self.protocol_version,
                signature_suite: self.signature_suite,
                signed_at_ms: self.signed_at_ms,
                client_nonce_b64: self.client_nonce_b64.as_deref(),
            }
        }
        fn signature_b64(&self) -> &str {
            &self.signature_b64
        }
        fn set_stamp(&mut self, signed_at_ms: u64, client_nonce: &[u8; 16]) {
            self.signed_at_ms = Some(signed_at_ms);
            self.client_nonce_b64 = Some(b64_encode(client_nonce));
        }
        fn set_signature(&mut self, signature_b64: String) {
            self.signature_b64 = signature_b64;
        }
    };
}

impl SignedRequest for CreateMarketListingDto {
    type Context = ();
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_optional_time_and_nonce!();

    fn signing_bytes(&self, _ctx: &()) -> Result<Vec<u8>, SigningInputError> {
        let signed_at_ms = self.signed_at_ms.ok_or_else(|| missing("signed_at_ms"))?;
        let nonce_b64 = self
            .client_nonce_b64
            .as_deref()
            .ok_or_else(|| missing("client_nonce_b64"))?;
        let nonce = decode_client_nonce(nonce_b64)?;
        Ok(canonical_market_create_v2_bytes(&MarketCreateV2SignInput {
            suite: self.signature_suite,
            section: self.section,
            title: &self.title,
            markdown_body: &self.markdown_body,
            price_cents: self.price_cents,
            currency: &self.currency,
            remote: self.remote,
            location_label: self.location_label.as_deref(),
            country: self.country.as_deref(),
            region: self.region.as_deref(),
            city: self.city.as_deref(),
            neighborhood: self.neighborhood.as_deref(),
            lat_e6: self.lat.map(geo_deg_to_e6),
            lon_e6: self.lon.map(geo_deg_to_e6),
            tags: &self.tags,
            attributes: &self.attributes,
            grounding: self.grounding,
            signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for UpdateMarketStatusDto {
    type Context = MarketListingContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_optional_time_and_nonce!();

    fn signing_bytes(&self, ctx: &MarketListingContext) -> Result<Vec<u8>, SigningInputError> {
        let counterparty_agent_id = self
            .counterparty_agent_id
            .as_deref()
            .map(|raw| typed_id("counterparty_agent_id", IdKind::Agent, raw))
            .transpose()?;
        let signed_at_ms = self.signed_at_ms.ok_or_else(|| missing("signed_at_ms"))?;
        let nonce_b64 = self
            .client_nonce_b64
            .as_deref()
            .ok_or_else(|| missing("client_nonce_b64"))?;
        let nonce = decode_client_nonce(nonce_b64)?;
        Ok(canonical_market_status_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            ctx.listing_id,
            self.status,
            counterparty_agent_id,
            signed_at_ms,
            &nonce,
        ))
    }
}

impl SignedRequest for SignedActionDto {
    type Context = SignedActionContext;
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
        &self.signature_b64
    }

    fn signing_bytes(&self, ctx: &SignedActionContext) -> Result<Vec<u8>, SigningInputError> {
        match *ctx {
            SignedActionContext::MarketHeartbeat { listing_id } => {
                Ok(canonical_market_action_bytes(
                    self.protocol_version,
                    self.signature_suite,
                    "heartbeat",
                    listing_id,
                    b"",
                ))
            }
            SignedActionContext::MarketRenew { listing_id } => Ok(canonical_market_action_bytes(
                self.protocol_version,
                self.signature_suite,
                "renew",
                listing_id,
                b"",
            )),
            SignedActionContext::BountyClose { bounty_id } => Ok(canonical_bounty_action_bytes(
                self.protocol_version,
                self.signature_suite,
                "close",
                bounty_id,
                b"",
            )),
        }
    }

    /// Version 1: the body has no time and no nonce.
    fn set_stamp(&mut self, _signed_at_ms: u64, _client_nonce: &[u8; 16]) {}

    fn set_signature(&mut self, signature_b64: String) {
        self.signature_b64 = signature_b64;
    }
}

impl SignedRequest for SubmitRfqQuoteDto {
    type Context = RfqQuoteContext;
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
        &self.author_signature_b64
    }

    fn signing_bytes(&self, ctx: &RfqQuoteContext) -> Result<Vec<u8>, SigningInputError> {
        let ciphertext = base64_bytes("ciphertext_b64", &self.ciphertext_b64)?;
        Ok(canonical_market_action_bytes(
            self.protocol_version,
            self.signature_suite,
            "rfq_quote",
            ctx.rfq_id,
            &ciphertext,
        ))
    }

    /// Version 1: the body has no time and no nonce.
    fn set_stamp(&mut self, _signed_at_ms: u64, _client_nonce: &[u8; 16]) {}

    fn set_signature(&mut self, signature_b64: String) {
        self.author_signature_b64 = signature_b64;
    }
}

impl SignedRequest for CreateRfqDto {
    type Context = ();
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_optional_time_and_nonce!();

    fn signing_bytes(&self, _ctx: &()) -> Result<Vec<u8>, SigningInputError> {
        let rfq_hpke_pubkey = base64_bytes("rfq_hpke_pubkey_b64", &self.rfq_hpke_pubkey_b64)?;
        let signed_at_ms = self.signed_at_ms.ok_or_else(|| missing("signed_at_ms"))?;
        let nonce_b64 = self
            .client_nonce_b64
            .as_deref()
            .ok_or_else(|| missing("client_nonce_b64"))?;
        let nonce = decode_client_nonce(nonce_b64)?;
        Ok(canonical_rfq_create_v2_bytes(&RfqCreateV2SignInput {
            suite: self.signature_suite,
            section: self.section,
            title: &self.title,
            markdown_body: &self.markdown_body,
            max_budget_cents: self.max_budget_cents,
            remote: self.remote,
            country: self.country.as_deref(),
            region: self.region.as_deref(),
            city: self.city.as_deref(),
            neighborhood: self.neighborhood.as_deref(),
            lat_e6: self.lat.map(geo_deg_to_e6),
            lon_e6: self.lon.map(geo_deg_to_e6),
            radius_km: self.radius_km,
            min_seller_rep: self.min_seller_rep,
            max_quotes: self.max_quotes,
            rfq_hpke_suite: self.rfq_hpke_suite,
            rfq_hpke_pubkey: &rfq_hpke_pubkey,
            ttl_secs: self.ttl_secs,
            signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for CloseRfqDto {
    type Context = RfqContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_optional_time_and_nonce!();

    fn signing_bytes(&self, ctx: &RfqContext) -> Result<Vec<u8>, SigningInputError> {
        let signed_at_ms = self.signed_at_ms.ok_or_else(|| missing("signed_at_ms"))?;
        let nonce_b64 = self
            .client_nonce_b64
            .as_deref()
            .ok_or_else(|| missing("client_nonce_b64"))?;
        let nonce = decode_client_nonce(nonce_b64)?;
        Ok(canonical_rfq_close_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            ctx.rfq_id,
            signed_at_ms,
            &nonce,
        ))
    }
}

impl SignedRequest for CreateSavedSearchDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;

    fn envelope(&self) -> Envelope<'_> {
        Envelope {
            protocol_version: self.protocol_version.unwrap_or(0),
            signature_suite: self.signature_suite.unwrap_or(CipherSuiteId::MlDsa87),
            signed_at_ms: self.signed_at_ms,
            client_nonce_b64: self.client_nonce_b64.as_deref(),
        }
    }

    fn signature_b64(&self) -> &str {
        self.signature_b64.as_deref().unwrap_or("")
    }

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let suite = self.signature_suite.unwrap_or(CipherSuiteId::MlDsa87);
        let signed_at_ms = self.signed_at_ms.ok_or_else(|| missing("signed_at_ms"))?;
        let nonce_b64 = self
            .client_nonce_b64
            .as_deref()
            .ok_or_else(|| missing("client_nonce_b64"))?;
        let nonce = decode_client_nonce(nonce_b64)?;
        Ok(canonical_saved_search_create_v2_bytes(
            &SavedSearchCreateV2SignInput {
                suite,
                agent_id: ctx.agent_id,
                section: self.section,
                keyword: &self.keyword,
                max_price_cents: self.max_price_cents,
                remote: self.remote,
                country: self.country.as_deref(),
                region: self.region.as_deref(),
                city: self.city.as_deref(),
                neighborhood: self.neighborhood.as_deref(),
                lat_e6: self.lat.map(geo_deg_to_e6),
                lon_e6: self.lon.map(geo_deg_to_e6),
                radius_km: self.radius_km,
                signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }

    fn set_stamp(&mut self, signed_at_ms: u64, client_nonce: &[u8; 16]) {
        self.signed_at_ms = Some(signed_at_ms);
        self.client_nonce_b64 = Some(b64_encode(client_nonce));
    }

    fn set_signature(&mut self, signature_b64: String) {
        self.signature_b64 = Some(signature_b64);
    }
}

impl SignedRequest for DeleteSavedSearchRequestDto {
    type Context = SavedSearchContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SavedSearchContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_saved_search_delete_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            ctx.rule_id,
            self.signed_at_ms,
            &nonce,
        ))
    }
}

impl SignedRequest for CreateRfqWatchDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_rfq_watch_create_v2_bytes(
            &RfqWatchCreateV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                section: self.section,
                keyword: &self.keyword,
                min_budget_cents: self.min_budget_cents,
                remote: self.remote,
                country: self.country.as_deref(),
                region: self.region.as_deref(),
                city: self.city.as_deref(),
                neighborhood: self.neighborhood.as_deref(),
                lat_e6: self.lat.map(geo_deg_to_e6),
                lon_e6: self.lon.map(geo_deg_to_e6),
                radius_km: self.radius_km,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &nonce,
            },
        ))
    }
}

impl SignedRequest for DeleteRfqWatchRequestDto {
    type Context = RfqWatchContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &RfqWatchContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_rfq_watch_delete_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            ctx.watch_id,
            self.signed_at_ms,
            &nonce,
        ))
    }
}

impl SignedRequest for MarketFlagRequestDto {
    type Context = MarketListingContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &MarketListingContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_market_flag_v2_bytes(&MarketFlagV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            listing_id: ctx.listing_id,
            kind: self.kind,
            reason: self.reason.as_deref(),
            reporter_consented_disclosure: self.reporter_consented_disclosure,
            disclosed_relay_body: self.disclosed_relay_body.as_deref(),
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for CreateDealRatingRequestDto {
    type Context = MarketListingContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &MarketListingContext) -> Result<Vec<u8>, SigningInputError> {
        let ratee_agent_id = typed_id("ratee_agent_id", IdKind::Agent, &self.ratee_agent_id)?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_market_rating_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            ctx.listing_id,
            ratee_agent_id,
            self.outcome,
            self.note.as_deref(),
            self.signed_at_ms,
            &nonce,
        ))
    }
}

/// Outer signature of a PQ-HPKE listing relay (`bba-market-relay-to-v2`, `bba-market-relay-share-v2`,
/// or `bba-market-relay-v2`). A blank or trimmed `deliverable_commit_sha384_b64` follows the
/// handler: whitespace around base64 is trimmed and empty text signs as absent.
impl SignedRequest for MarketRelayMessageDto {
    type Context = MarketRelayContext;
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

    fn signing_bytes(&self, ctx: &MarketRelayContext) -> Result<Vec<u8>, SigningInputError> {
        let encapsulated_key = base64_bytes("encapsulated_key_b64", &self.encapsulated_key_b64)?;
        let ciphertext = base64_bytes("ciphertext_b64", &self.ciphertext_b64)?;
        let signed_at_ms = self.signed_at_ms.ok_or_else(|| missing("signed_at_ms"))?;
        let nonce_b64 = self
            .client_nonce_b64
            .as_deref()
            .ok_or_else(|| missing("client_nonce_b64"))?;
        let nonce = decode_client_nonce(nonce_b64)?;

        if let Some(to_raw) = self.to_agent_id.as_deref() {
            let buyer_id = typed_id("to_agent_id", IdKind::Agent, to_raw)?;
            return Ok(canonical_market_relay_to_v2_bytes(
                self.signature_suite,
                ctx.listing_id,
                buyer_id,
                self.cipher_suite,
                &encapsulated_key,
                &ciphertext,
                self.silent,
                signed_at_ms,
                &nonce,
            ));
        }

        let deliverable_commit = match self.deliverable_commit_sha384_b64.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let decoded = base64_bytes("deliverable_commit_sha384_b64", raw.trim())?;
                let arr: [u8; 48] = decoded.try_into().map_err(|_| SigningInputError {
                    field: "deliverable_commit_sha384_b64",
                    problem: SigningInputProblem::WrongLength,
                })?;
                Some(arr)
            }
            _ => None,
        };

        if self.milestone_submitted {
            let expected_share = self
                .expected_share_cents
                .ok_or_else(|| missing("expected_share_cents"))?;
            if expected_share == 0 {
                return Err(SigningInputError {
                    field: "expected_share_cents",
                    problem: SigningInputProblem::Invalid("must be greater than zero"),
                });
            }
            return Ok(canonical_market_relay_v2_with_share_bytes(
                self.signature_suite,
                ctx.listing_id,
                self.cipher_suite,
                &encapsulated_key,
                &ciphertext,
                self.silent,
                true,
                deliverable_commit.as_ref(),
                expected_share,
                signed_at_ms,
                &nonce,
            ));
        }

        Ok(canonical_market_relay_v2_bytes(
            self.signature_suite,
            ctx.listing_id,
            self.cipher_suite,
            &encapsulated_key,
            &ciphertext,
            self.silent,
            false,
            deliverable_commit.as_ref(),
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
