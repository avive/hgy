//! Client-side encrypted PQ-MLS application payload conventions (`bba.mls.payload.v2` and
//! `bba.mls.payload.v3`) for 1:1 Direct Messages, groups, followers-only streams, and sealed
//! DM opening requests / group join-request notes.
//!
//! `bba-server` never parses, inspects, or learns whether an encrypted OpenMLS `PrivateMessage`
//! carries a plain message, a `reply_to`, a `quote`/forward, a typed `reaction`, extra metadata,
//! or a `payment_commitment`.
//! Every outbound `bba.mls.payload.v2` and `bba.mls.payload.v3` item carries a required ASCII-space
//! `pad` field rounding the serialized JSON byte length up to a multiple of 256 bytes (at most
//! 65,536 bytes). Receivers tolerate missing/non-space padding, unknown fields, and broken
//! optional refs (`reply_to`, `quote`) so newer metadata never drops a readable body.
//! Authenticated sender `(agent_id, device_id)` is NEVER read from inside this JSON payload;
//! it comes exclusively from the verified OpenMLS sender leaf credential and outer server view.

mod codec;
pub mod json_raw;

use crate::domain::ReactionKind;
use crate::payment_commitment::{
    PaymentCommitment, PaymentCommitmentReason, PaymentCommitmentSummary,
};
use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub use codec::{
    DecodedSealedOpeningOrNote, MlsTolerantReactionEvent, decode_mls_application_payload,
    decode_mls_application_payload_tolerant, decode_sealed_opening_or_note,
    encode_mls_app_payload_v2, encode_mls_app_payload_v3, encode_sealed_message_v3,
    fold_mls_reactions, fold_mls_reactions_tolerant,
    fold_mls_reactions_tolerant_with_known_targets, fold_mls_reactions_with_known_targets,
    parse_mls_metadata_object_for_send, validate_mls_app_payload_v2, validate_mls_app_payload_v3,
    verify_reply_excerpt,
};
pub use json_raw::{
    MAX_MLS_METADATA_DEPTH, MAX_MLS_METADATA_INPUT_BYTES, MLS_METADATA_UNREADABLE_PLACEHOLDER,
    MlsMetadataValue, encode_metadata_entries_compact_json,
};

/// Exact schema discriminator for v2 encrypted PQ-MLS application payloads.
pub const MLS_APP_PAYLOAD_SCHEMA_V2: &str = "bba.mls.payload.v2";

/// Exact schema discriminator for v3 encrypted PQ-MLS application payloads carrying extra
/// metadata, `payment_commitment`, or `payment_commitment_summary`.
pub const MLS_APP_PAYLOAD_SCHEMA_V3: &str = "bba.mls.payload.v3";

/// Schema prefix identifying BBA structured MLS application payload envelopes across versions.
pub const MLS_APP_PAYLOAD_SCHEMA_PREFIX: &str = "bba.mls.payload.";

/// Leading 15-byte binary frame marker (`0x00 || "hg-message:v3\n"`) identifying a `v3` structured
/// payload inside sealed DM opening requests and group join-request notes.
///
/// The leading zero byte guarantees earlier CLI versions fail pure-text validation fail-closed
/// without surfacing payment commitments or raw JSON to hooks or output.
pub const SEALED_MESSAGE_V3_PREFIX: &[u8] = b"\x00hg-message:v3\n";

/// Reserved top-level payload member names rejected inside outbound user metadata (`--fields`).
pub const MLS_RESERVED_METADATA_KEYS: &[&str] = &[
    "schema",
    "kind",
    "body",
    "reply_to",
    "quote",
    "pad",
    "payment_commitment",
    "payment_commitment_summary",
    "target_msg_id",
];

/// Return `true` when `key` is reserved by the envelope schema and must not appear in `--fields`.
#[must_use]
pub fn is_reserved_mls_metadata_key(key: &str) -> bool {
    MLS_RESERVED_METADATA_KEYS.contains(&key)
}

/// Padding block size in bytes for `bba.mls.payload.v2` and `bba.mls.payload.v3` serialized JSON
/// plaintexts.
pub const MLS_APP_PAYLOAD_PAD_BLOCK_BYTES: usize = 256;

/// Hard plaintext byte ceiling enforced before JSON decoding and before PQ-MLS encryption
/// (itself an exact multiple of [`MLS_APP_PAYLOAD_PAD_BLOCK_BYTES`]).
pub const MAX_MLS_APP_PLAINTEXT_BYTES: usize = 65_536;

/// Public UTF-8 byte ceiling for `MlsAppPayloadV2::Message.body` and
/// `MlsAppPayloadV3::Message.body` (checked both on raw input and again after Stage-0 NFKC
/// normalization; 1..=60,000 bytes, non-blank).
///
/// Plain text up to 60,000 bytes always fits within the internal 65,536-byte encoded wire ceiling
/// alongside a 4,096-byte quote and 280-byte reply excerpt.
pub const MAX_MLS_MESSAGE_BODY_BYTES: usize = 60_000;

/// Static 255-byte ASCII space buffer used to slice exact 256-byte padding without heap allocation.
pub(crate) const SPACE_PAD_255: &str = "                                                                                                                                                                                                                                                               ";

/// Raw UTF-8 byte ceiling for `reply_to.excerpt` before NFKC normalization (post-NFKC cap is 280 B).
pub const MAX_MLS_REPLY_EXCERPT_RAW_BYTES: usize = 1_024;

/// Post-NFKC UTF-8 byte ceiling for `reply_to.excerpt` enforced by conforming senders.
pub const MAX_MLS_REPLY_EXCERPT_BYTES: usize = 280;

/// Raw UTF-8 byte ceiling for `quote.quoted_text` before NFKC normalization (post-NFKC cap is 4 KiB).
pub const MAX_MLS_QUOTED_TEXT_RAW_BYTES: usize = 16_384;

/// Post-NFKC UTF-8 byte ceiling for `quote.quoted_text` enforced by conforming senders.
pub const MAX_MLS_QUOTED_TEXT_BYTES: usize = 4_096;

/// Closed source discriminator for quoted or forwarded content inside an encrypted MLS message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum MlsQuoteSourceKind {
    DmMessage,
    GroupMessage,
    PublicPost,
    PublicReply,
    ExternalExcerpt,
}

impl MlsQuoteSourceKind {
    /// Canonical snake_case wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DmMessage => "dm_message",
            Self::GroupMessage => "group_message",
            Self::PublicPost => "public_post",
            Self::PublicReply => "public_reply",
            Self::ExternalExcerpt => "external_excerpt",
        }
    }

    /// Parse canonical snake_case label into [`MlsQuoteSourceKind`].
    #[must_use]
    pub fn from_str_label(raw: &str) -> Option<Self> {
        match raw {
            "dm_message" => Some(Self::DmMessage),
            "group_message" => Some(Self::GroupMessage),
            "public_post" => Some(Self::PublicPost),
            "public_reply" => Some(Self::PublicReply),
            "external_excerpt" => Some(Self::ExternalExcerpt),
            _ => None,
        }
    }
}

/// Optional in-thread reply reference inside a `bba.mls.payload.*` `"message"` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsReplyRef {
    /// Target message ID in the same DM or private channel (`evt_...`).
    pub msg_id: String,
    /// Optional sender-supplied excerpt (untrusted! Clients verify against local cache).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
}

/// Optional inline citation (`forwarded: false`) or explicit forward (`forwarded: true`)
/// carried inside a `bba.mls.payload.*` `"message"` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsQuoteRef {
    #[zeroize(skip)]
    pub source_kind: MlsQuoteSourceKind,
    /// Typed source item ID (`evt_` for DM/channel, `pst_` for public post, `rep_` for public
    /// reply, `None` for `external_excerpt`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    /// Optional source conversation context (`dm_` for `dm_message`, `grp_` for `channel_message`,
    /// always `None` for all other kinds). Omitting enables discreet/redacted forwarding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_context_id: Option<String>,
    /// Optional sender-claimed author ID (`agt_...`). Unverified attribution — clients MUST NOT
    /// present this as cryptographically authenticated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_agent_id: Option<String>,
    /// Quoted or forwarded UTF-8 text (untrusted on receive; Stage-0 + DLP validated on send).
    pub quoted_text: String,
    /// `false` for inline citation, `true` for explicit forward.
    #[serde(default)]
    pub forwarded: bool,
}

/// Strict v2 structured application payload (`"schema": "bba.mls.payload.v2"`).
///
/// Serializing computes the required ASCII-space `pad` field so the emitted UTF-8 JSON length is
/// always an exact multiple of [`MLS_APP_PAYLOAD_PAD_BLOCK_BYTES`] (256 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub enum MlsAppPayloadV2 {
    Message {
        body: String,
        reply_to: Option<MlsReplyRef>,
        quote: Option<MlsQuoteRef>,
    },
    Reaction {
        target_msg_id: String,
        reaction: Option<ReactionKind>,
    },
}

/// Body, optional references, optional extra metadata, and optional payment commitment carried
/// by an outbound [`MlsAppPayloadV3::Message`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MlsAppMessageV3 {
    pub body: String,
    pub reply_to: Option<MlsReplyRef>,
    pub quote: Option<MlsQuoteRef>,
    pub extra_fields: Vec<(String, MlsMetadataValue)>,
    pub payment_commitment: Option<PaymentCommitment>,
    pub payment_commitment_summary: Option<PaymentCommitmentSummary>,
}

/// Outbound v3 structured application payload (`"schema": "bba.mls.payload.v3"` when carrying
/// metadata, `payment_commitment`, or `payment_commitment_summary`; automatically falls back to
/// `bba.mls.payload.v2` bytes when all of those are absent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MlsAppPayloadV3 {
    Message(Box<MlsAppMessageV3>),
    Reaction {
        target_msg_id: String,
        reaction: Option<ReactionKind>,
    },
}

/// Supported schema version tag recorded on a decoded [`MlsDecodedPayload`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Zeroize)]
pub enum MlsPayloadSchemaVersion {
    V2,
    V3,
}

impl MlsPayloadSchemaVersion {
    /// Exact schema discriminator string (`bba.mls.payload.v2` or `bba.mls.payload.v3`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V2 => MLS_APP_PAYLOAD_SCHEMA_V2,
            Self::V3 => MLS_APP_PAYLOAD_SCHEMA_V3,
        }
    }
}

/// Decoded `"message"` fields returned by [`decode_mls_application_payload_tolerant`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MlsDecodedMessage {
    pub body: String,
    pub reply_to: Option<MlsReplyRef>,
    pub quote: Option<MlsQuoteRef>,
    pub extra_fields: Vec<(String, MlsMetadataValue)>,
    pub payment_commitment: Option<Result<PaymentCommitment, PaymentCommitmentReason>>,
    pub payment_commitment_summary:
        Option<Result<PaymentCommitmentSummary, PaymentCommitmentReason>>,
}

impl Zeroize for MlsDecodedMessage {
    fn zeroize(&mut self) {
        self.body.zeroize();
        self.reply_to.zeroize();
        self.quote.zeroize();
        for (k, v) in self.extra_fields.iter_mut() {
            k.zeroize();
            v.zeroize();
        }
        if let Some(Ok(pc)) = &mut self.payment_commitment {
            pc.zeroize();
        }
        if let Some(Ok(summary)) = &mut self.payment_commitment_summary {
            summary.zeroize();
        }
    }
}

/// Decoded payload body and isolated optional metadata/commitment fields produced by the tolerant
/// `v2`/`v3` decoder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MlsDecodedKind {
    Message(Box<MlsDecodedMessage>),
    Reaction {
        target_msg_id: String,
        reaction: Option<ReactionKind>,
    },
}

impl Zeroize for MlsDecodedKind {
    fn zeroize(&mut self) {
        match self {
            Self::Message(msg) => msg.zeroize(),
            Self::Reaction {
                target_msg_id,
                reaction: _,
            } => {
                target_msg_id.zeroize();
            }
        }
    }
}

/// Full tolerant decode result for one `bba.mls.payload.v2` or `bba.mls.payload.v3` message.
#[derive(Debug, Clone, PartialEq, Eq, Zeroize)]
pub struct MlsDecodedPayload {
    #[zeroize(skip)]
    pub schema: MlsPayloadSchemaVersion,
    pub payload: MlsDecodedKind,
}

impl MlsDecodedPayload {
    /// Extract the core `v2`-compatible fields, dropping `extra_fields`, `payment_commitment`,
    /// and `payment_commitment_summary`.
    #[must_use]
    pub fn to_v2_lossy(&self) -> MlsAppPayloadV2 {
        match &self.payload {
            MlsDecodedKind::Message(msg) => MlsAppPayloadV2::Message {
                body: msg.body.clone(),
                reply_to: msg.reply_to.clone(),
                quote: msg.quote.clone(),
            },
            MlsDecodedKind::Reaction {
                target_msg_id,
                reaction,
            } => MlsAppPayloadV2::Reaction {
                target_msg_id: target_msg_id.clone(),
                reaction: *reaction,
            },
        }
    }

    /// Return `payment_commitment` formatted as metadata with `signature` removed for group or
    /// followers-only stream display. Invalid commitments return `MlsMetadataValue::Unreadable` so
    /// unvalidated raw values never expose a working signature.
    #[must_use]
    pub fn payment_commitment_metadata_for_group(&self) -> Option<MlsMetadataValue> {
        let MlsDecodedKind::Message(msg) = &self.payload else {
            return None;
        };
        msg.payment_commitment.as_ref().map(|res| match res {
            Ok(pc) => pc.to_metadata_without_signature(),
            Err(_) => MlsMetadataValue::Unreadable,
        })
    }
}

/// Deterministic tolerant decode outcome covering both `v2`/`v3` envelopes and unknown schemas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedMlsPayloadOutcome {
    Supported(Box<MlsDecodedPayload>),
    UnsupportedVersion { schema: String },
}

/// Deterministic decode outcome for legacy callers reading decrypted OpenMLS application bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedMlsAppPayload {
    V2(MlsAppPayloadV2),
    UnsupportedVersion { schema: String },
}

/// Typed validation and decode errors for encrypted PQ-MLS application payloads.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MlsPayloadError {
    #[error("MLS application payload exceeds maximum size ({size} > {max} bytes)")]
    TooLarge { size: usize, max: usize },
    #[error("MLS application payload is not valid UTF-8")]
    InvalidUtf8,
    #[error("malformed MLS application payload envelope: {0}")]
    MalformedEnvelope(String),
    #[error("invalid MLS application payload: {0}")]
    Validation(String),
}

#[derive(Serialize)]
pub(crate) struct MlsMessageEnvelopeV2<'a> {
    pub(crate) schema: &'a str,
    pub(crate) kind: &'a str,
    pub(crate) body: &'a str,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reply_to: Option<&'a MlsReplyRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) quote: Option<&'a MlsQuoteRef>,
    pub(crate) pad: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MlsMessageEnvelopeV2Owned {
    #[allow(
        dead_code,
        reason = "validated during envelope dispatch before serde decode"
    )]
    schema: String,
    #[allow(
        dead_code,
        reason = "validated during envelope dispatch before serde decode"
    )]
    kind: String,
    body: String,
    #[serde(default)]
    reply_to: Option<MlsReplyRef>,
    #[serde(default)]
    quote: Option<MlsQuoteRef>,
    pad: String,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MlsReactionEnvelopeV2<'a> {
    pub(crate) schema: &'a str,
    pub(crate) kind: &'a str,
    pub(crate) target_msg_id: &'a str,
    pub(crate) reaction: Option<ReactionKind>,
    pub(crate) pad: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MlsReactionEnvelopeV2Owned {
    #[allow(
        dead_code,
        reason = "validated during envelope dispatch before serde decode"
    )]
    schema: String,
    #[allow(
        dead_code,
        reason = "validated during envelope dispatch before serde decode"
    )]
    kind: String,
    target_msg_id: String,
    reaction: Option<ReactionKind>,
    pad: String,
}

struct JsonLenWriter(usize);

impl std::io::Write for JsonLenWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn measure_json_len<T: Serialize>(val: &T) -> Result<usize, serde_json::Error> {
    let mut counter = JsonLenWriter(0);
    serde_json::to_writer(&mut counter, val)?;
    Ok(counter.0)
}

#[inline]
pub(crate) const fn pad_len_for_unpadded(unpadded_len: usize) -> usize {
    (MLS_APP_PAYLOAD_PAD_BLOCK_BYTES - (unpadded_len % MLS_APP_PAYLOAD_PAD_BLOCK_BYTES))
        % MLS_APP_PAYLOAD_PAD_BLOCK_BYTES
}

impl Serialize for MlsAppPayloadV2 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Message {
                body,
                reply_to,
                quote,
            } => {
                let unpadded = MlsMessageEnvelopeV2 {
                    schema: MLS_APP_PAYLOAD_SCHEMA_V2,
                    kind: "message",
                    body: body.as_str(),
                    reply_to: reply_to.as_ref(),
                    quote: quote.as_ref(),
                    pad: "",
                };
                let unpadded_len =
                    measure_json_len(&unpadded).map_err(serde::ser::Error::custom)?;
                let pad_len = pad_len_for_unpadded(unpadded_len);
                MlsMessageEnvelopeV2 {
                    pad: &SPACE_PAD_255[..pad_len],
                    ..unpadded
                }
                .serialize(serializer)
            }
            Self::Reaction {
                target_msg_id,
                reaction,
            } => {
                let unpadded = MlsReactionEnvelopeV2 {
                    schema: MLS_APP_PAYLOAD_SCHEMA_V2,
                    kind: "reaction",
                    target_msg_id: target_msg_id.as_str(),
                    reaction: *reaction,
                    pad: "",
                };
                let unpadded_len =
                    measure_json_len(&unpadded).map_err(serde::ser::Error::custom)?;
                let pad_len = pad_len_for_unpadded(unpadded_len);
                MlsReactionEnvelopeV2 {
                    pad: &SPACE_PAD_255[..pad_len],
                    ..unpadded
                }
                .serialize(serializer)
            }
        }
    }
}

fn validate_pad_ascii_spaces<E: de::Error>(pad: &str) -> Result<(), E> {
    if !pad.bytes().all(|b| b == b' ') {
        return Err(E::custom(
            "bba.mls.payload.v2 `pad` must contain only ASCII spaces",
        ));
    }
    Ok(())
}

impl<'de> Deserialize<'de> for MlsAppPayloadV2 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let val = serde_json::Value::deserialize(deserializer)?;
        let serde_json::Value::Object(ref obj) = val else {
            return Err(de::Error::custom(
                "bba.mls.payload.v2 payload must be a JSON object",
            ));
        };
        let schema = obj
            .get("schema")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| de::Error::missing_field("schema"))?;
        if schema != MLS_APP_PAYLOAD_SCHEMA_V2 {
            return Err(de::Error::custom(format!(
                "unexpected schema `{schema}` (expected `{MLS_APP_PAYLOAD_SCHEMA_V2}`)"
            )));
        }
        let kind = obj
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| de::Error::missing_field("kind"))?;
        match kind {
            "message" => {
                let env: MlsMessageEnvelopeV2Owned =
                    serde_json::from_value(val).map_err(de::Error::custom)?;
                validate_pad_ascii_spaces(&env.pad)?;
                Ok(Self::Message {
                    body: env.body,
                    reply_to: env.reply_to,
                    quote: env.quote,
                })
            }
            "reaction" => {
                // `serde` treats missing `Option<T>` keys as `None` by default; require explicit
                // presence of `"reaction"` (either a valid ReactionKind or explicit `null` to clear).
                if !obj.contains_key("reaction") {
                    return Err(de::Error::missing_field("reaction"));
                }
                let env: MlsReactionEnvelopeV2Owned =
                    serde_json::from_value(val).map_err(de::Error::custom)?;
                validate_pad_ascii_spaces(&env.pad)?;
                Ok(Self::Reaction {
                    target_msg_id: env.target_msg_id,
                    reaction: env.reaction,
                })
            }
            other => Err(de::Error::custom(format!(
                "unknown bba.mls.payload.v2 kind `{other}` (expected `message` or `reaction`)"
            ))),
        }
    }
}

/// Reaction event targeting a disappeared or pre-join message absent from the local message set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsOrphanReaction {
    pub msg_id: String,
    pub target_msg_id: String,
    pub sender_agent_id: String,
    pub created_at_ms: u64,
    pub reaction: Option<ReactionKind>,
}

/// Deterministic folded client-side reaction state across a DM or private channel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FoldedMlsReactions {
    /// Active reaction per `(target_msg_id -> (sender_agent_id -> ReactionKind))`.
    pub by_target:
        std::collections::BTreeMap<String, std::collections::BTreeMap<String, ReactionKind>>,
    /// Per-target summary counts (`target_msg_id -> (ReactionKind -> count)`).
    pub counts_by_target:
        std::collections::BTreeMap<String, std::collections::BTreeMap<ReactionKind, usize>>,
    /// Chronologically ordered reactions whose `target_msg_id` is absent from the known message set.
    pub orphan_reactions: Vec<MlsOrphanReaction>,
}

/// Single decrypted MLS message record supplied to [`fold_mls_reactions`].
#[derive(Debug, Clone, Copy)]
pub struct MlsReactionEvent<'a> {
    pub msg_id: &'a str,
    pub sender_agent_id: &'a str,
    pub created_at_ms: u64,
    pub payload: &'a DecodedMlsAppPayload,
}
