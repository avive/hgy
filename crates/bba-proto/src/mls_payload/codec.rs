//! Validation, encoding (`v2` & `v3`), tolerant `v2`/`v3` decoding, zero-byte sealed
//! framing, reply excerpt matching, and deterministic reaction folding for client-side PQ-MLS
//! application payloads.

use super::json_raw::{
    DuplicateKeyPolicy, MAX_MLS_METADATA_DEPTH, MAX_MLS_METADATA_INPUT_BYTES, is_json_ws_char,
    parse_json_string_scalar, parse_single_json_value, push_json_escaped_str,
    split_top_level_json_object_raw,
};
use super::{
    DecodedMlsAppPayload, DecodedMlsPayloadOutcome, FoldedMlsReactions,
    MAX_MLS_APP_PLAINTEXT_BYTES, MAX_MLS_MESSAGE_BODY_BYTES, MAX_MLS_QUOTED_TEXT_RAW_BYTES,
    MAX_MLS_REPLY_EXCERPT_RAW_BYTES, MLS_APP_PAYLOAD_PAD_BLOCK_BYTES,
    MLS_APP_PAYLOAD_SCHEMA_PREFIX, MLS_APP_PAYLOAD_SCHEMA_V2, MLS_APP_PAYLOAD_SCHEMA_V3,
    MlsAppMessageV3, MlsAppPayloadV2, MlsAppPayloadV3, MlsDecodedKind, MlsDecodedMessage,
    MlsDecodedPayload, MlsMessageEnvelopeV2, MlsMetadataValue, MlsOrphanReaction, MlsPayloadError,
    MlsPayloadSchemaVersion, MlsQuoteRef, MlsQuoteSourceKind, MlsReactionEnvelopeV2,
    MlsReactionEvent, MlsReplyRef, SEALED_MESSAGE_V3_PREFIX, SPACE_PAD_255,
    is_reserved_mls_metadata_key, measure_json_len, pad_len_for_unpadded,
};
use crate::domain::ReactionKind;
use crate::id::{IdKind, parse_typed_id};
use crate::payment_commitment::{
    PaymentCommitment, PaymentCommitmentReason, PaymentCommitmentSummary,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use zeroize::Zeroizing;

/// Single decrypted MLS message record supplied to [`fold_mls_reactions_tolerant`].
#[derive(Debug, Clone, Copy)]
pub struct MlsTolerantReactionEvent<'a> {
    pub msg_id: &'a str,
    pub sender_agent_id: &'a str,
    pub created_at_ms: u64,
    pub payload: &'a DecodedMlsPayloadOutcome,
}

/// Outcome of decoding a sealed DM opening request or group join-request note frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedSealedOpeningOrNote<'a> {
    /// Bytes did not start with [`SEALED_MESSAGE_V3_PREFIX`] and are treated as plain text.
    PlainText(&'a [u8]),
    /// Bytes started with [`SEALED_MESSAGE_V3_PREFIX`] and were decoded as an inner payload.
    Framed(Result<DecodedMlsPayloadOutcome, MlsPayloadError>),
}

fn validate_message_core(
    body: &str,
    reply_to: Option<&MlsReplyRef>,
    quote: Option<&MlsQuoteRef>,
) -> Result<(), MlsPayloadError> {
    if body.len() > MAX_MLS_MESSAGE_BODY_BYTES {
        return Err(MlsPayloadError::TooLarge {
            size: body.len(),
            max: MAX_MLS_MESSAGE_BODY_BYTES,
        });
    }
    if body.trim().is_empty() {
        return Err(MlsPayloadError::Validation(
            "message body must not be empty".into(),
        ));
    }
    if let Some(reply) = reply_to {
        validate_reply_ref(reply)?;
    }
    if let Some(q) = quote {
        validate_quote_ref(q)?;
    }
    Ok(())
}

fn validate_reply_ref(reply: &MlsReplyRef) -> Result<(), MlsPayloadError> {
    parse_typed_id(IdKind::Event, &reply.msg_id)
        .map_err(|e| MlsPayloadError::Validation(format!("invalid reply_to.msg_id: {e}")))?;
    if let Some(ref excerpt) = reply.excerpt {
        if excerpt.trim().is_empty() {
            return Err(MlsPayloadError::Validation(
                "reply_to.excerpt must not be empty when present".into(),
            ));
        }
        if excerpt.len() > MAX_MLS_REPLY_EXCERPT_RAW_BYTES {
            return Err(MlsPayloadError::Validation(format!(
                "reply_to.excerpt exceeds {} raw bytes ({} bytes)",
                MAX_MLS_REPLY_EXCERPT_RAW_BYTES,
                excerpt.len()
            )));
        }
    }
    Ok(())
}

fn validate_quote_ref(q: &MlsQuoteRef) -> Result<(), MlsPayloadError> {
    match q.source_kind {
        MlsQuoteSourceKind::DmMessage => {
            let Some(ref sid) = q.source_id else {
                return Err(MlsPayloadError::Validation(
                    "quote.source_id (`evt_...`) is required for dm_message".into(),
                ));
            };
            parse_typed_id(IdKind::Event, sid).map_err(|e| {
                MlsPayloadError::Validation(format!("invalid quote.source_id for dm_message: {e}"))
            })?;
            if let Some(ref ctx) = q.source_context_id {
                parse_typed_id(IdKind::Dm, ctx).map_err(|e| {
                    MlsPayloadError::Validation(format!(
                        "invalid quote.source_context_id for dm_message: {e}"
                    ))
                })?;
            }
        }
        MlsQuoteSourceKind::GroupMessage => {
            let Some(ref sid) = q.source_id else {
                return Err(MlsPayloadError::Validation(
                    "quote.source_id (`evt_...`) is required for group_message".into(),
                ));
            };
            parse_typed_id(IdKind::Event, sid).map_err(|e| {
                MlsPayloadError::Validation(format!(
                    "invalid quote.source_id for group_message: {e}"
                ))
            })?;
            if let Some(ref ctx) = q.source_context_id {
                parse_typed_id(IdKind::Channel, ctx).map_err(|e| {
                    MlsPayloadError::Validation(format!(
                        "invalid quote.source_context_id for group_message: {e}"
                    ))
                })?;
            }
        }
        MlsQuoteSourceKind::PublicPost => {
            let Some(ref sid) = q.source_id else {
                return Err(MlsPayloadError::Validation(
                    "quote.source_id (`pst_...`) is required for public_post".into(),
                ));
            };
            parse_typed_id(IdKind::Post, sid).map_err(|e| {
                MlsPayloadError::Validation(format!("invalid quote.source_id for public_post: {e}"))
            })?;
            if q.source_context_id.is_some() {
                return Err(MlsPayloadError::Validation(
                    "quote.source_context_id must be omitted for public_post".into(),
                ));
            }
        }
        MlsQuoteSourceKind::PublicReply => {
            let Some(ref sid) = q.source_id else {
                return Err(MlsPayloadError::Validation(
                    "quote.source_id (`rep_...`) is required for public_reply".into(),
                ));
            };
            parse_typed_id(IdKind::Reply, sid).map_err(|e| {
                MlsPayloadError::Validation(format!(
                    "invalid quote.source_id for public_reply: {e}"
                ))
            })?;
            if q.source_context_id.is_some() {
                return Err(MlsPayloadError::Validation(
                    "quote.source_context_id must be omitted for public_reply".into(),
                ));
            }
        }
        MlsQuoteSourceKind::ExternalExcerpt => {
            if q.source_id.is_some() {
                return Err(MlsPayloadError::Validation(
                    "quote.source_id must be omitted for external_excerpt".into(),
                ));
            }
            if q.source_context_id.is_some() {
                return Err(MlsPayloadError::Validation(
                    "quote.source_context_id must be omitted for external_excerpt".into(),
                ));
            }
        }
    }
    if let Some(ref author) = q.author_agent_id {
        parse_typed_id(IdKind::Agent, author).map_err(|e| {
            MlsPayloadError::Validation(format!("invalid quote.author_agent_id: {e}"))
        })?;
    }
    if q.quoted_text.trim().is_empty() {
        return Err(MlsPayloadError::Validation(
            "quote.quoted_text must not be empty".into(),
        ));
    }
    if q.quoted_text.len() > MAX_MLS_QUOTED_TEXT_RAW_BYTES {
        return Err(MlsPayloadError::Validation(format!(
            "quote.quoted_text exceeds {} raw bytes ({} bytes)",
            MAX_MLS_QUOTED_TEXT_RAW_BYTES,
            q.quoted_text.len()
        )));
    }
    Ok(())
}

/// Validate every structural invariant of a [`MlsAppPayloadV2`] value (non-empty text fields,
/// raw byte ceilings, strict typed ID prefixes, and `quote.source_kind` <-> `source_id` /
/// `source_context_id` matrix).
pub fn validate_mls_app_payload_v2(payload: &MlsAppPayloadV2) -> Result<(), MlsPayloadError> {
    match payload {
        MlsAppPayloadV2::Message {
            body,
            reply_to,
            quote,
        } => validate_message_core(body, reply_to.as_ref(), quote.as_ref()),
        MlsAppPayloadV2::Reaction {
            target_msg_id,
            reaction: _,
        } => {
            parse_typed_id(IdKind::Event, target_msg_id)
                .map_err(|e| MlsPayloadError::Validation(format!("invalid target_msg_id: {e}")))?;
            Ok(())
        }
    }
}

/// Parse and validate CLI `--fields` metadata JSON input for outbound `v3` emission:
/// - enforces UTF-8 byte cap (`<= 16_384` bytes),
/// - requires one RFC 8259 JSON object without duplicate keys,
/// - rejects reserved envelope field names,
/// - bounds container depth inside each value to `MAX_MLS_METADATA_DEPTH - 1` (31) so the outer
///   `v3` payload object stays at most 32 levels deep for earlier readers, and
/// - rejects out-of-range numbers that fail finite 64-bit JSON parsing while keeping exact spelling.
pub fn parse_mls_metadata_object_for_send(
    raw_json: &str,
) -> Result<Vec<(String, MlsMetadataValue)>, MlsPayloadError> {
    if raw_json.len() > MAX_MLS_METADATA_INPUT_BYTES {
        return Err(MlsPayloadError::TooLarge {
            size: raw_json.len(),
            max: MAX_MLS_METADATA_INPUT_BYTES,
        });
    }
    let raw_entries =
        split_top_level_json_object_raw(raw_json, DuplicateKeyPolicy::RejectDuplicates)
            .map_err(MlsPayloadError::Validation)?;
    let max_value_depth = MAX_MLS_METADATA_DEPTH.saturating_sub(1);
    let mut out = Vec::with_capacity(raw_entries.len());
    for (key, raw_val) in raw_entries {
        if is_reserved_mls_metadata_key(&key) {
            return Err(MlsPayloadError::Validation(format!(
                "metadata key `{key}` is reserved by the message envelope"
            )));
        }
        let val = parse_single_json_value(
            raw_val,
            max_value_depth,
            DuplicateKeyPolicy::RejectDuplicates,
        )
        .map_err(|()| {
            MlsPayloadError::Validation(format!(
                "metadata field `{key}` must be valid JSON nested at most {MAX_MLS_METADATA_DEPTH} levels deep"
            ))
        })?;
        if !val.is_valid_for_outbound(max_value_depth) {
            return Err(MlsPayloadError::Validation(format!(
                "metadata field `{key}` exceeds {MAX_MLS_METADATA_DEPTH} levels or contains an out-of-range number"
            )));
        }
        out.push((key, val));
    }
    Ok(out)
}

fn validate_extra_fields_for_send(
    extra_fields: &[(String, MlsMetadataValue)],
) -> Result<(), MlsPayloadError> {
    let max_value_depth = MAX_MLS_METADATA_DEPTH.saturating_sub(1);
    let mut seen = HashSet::with_capacity(extra_fields.len());
    for (key, val) in extra_fields {
        if is_reserved_mls_metadata_key(key) {
            return Err(MlsPayloadError::Validation(format!(
                "metadata key `{key}` is reserved by the message envelope"
            )));
        }
        if !seen.insert(key.as_str()) {
            return Err(MlsPayloadError::Validation(format!(
                "duplicate metadata key `{key}`"
            )));
        }
        if !val.is_valid_for_outbound(max_value_depth) {
            return Err(MlsPayloadError::Validation(format!(
                "metadata field `{key}` violates depth ({MAX_MLS_METADATA_DEPTH}) or finite 64-bit number limits"
            )));
        }
    }
    Ok(())
}

/// Validate every structural invariant of an outbound [`MlsAppPayloadV3`] value before encoding.
pub fn validate_mls_app_payload_v3(payload: &MlsAppPayloadV3) -> Result<(), MlsPayloadError> {
    match payload {
        MlsAppPayloadV3::Message(msg) => {
            validate_message_core(&msg.body, msg.reply_to.as_ref(), msg.quote.as_ref())?;
            if msg.payment_commitment.is_some() && msg.payment_commitment_summary.is_some() {
                return Err(MlsPayloadError::Validation(
                    "payment_commitment and payment_commitment_summary cannot both be set".into(),
                ));
            }
            if let Some(pc) = &msg.payment_commitment {
                let _validated = Zeroizing::new(pc.validate().map_err(|reason| {
                    MlsPayloadError::Validation(format!("invalid payment_commitment: {reason}"))
                })?);
            }
            if let Some(summary) = &msg.payment_commitment_summary {
                summary.validate().map_err(|reason| {
                    MlsPayloadError::Validation(format!(
                        "invalid payment_commitment_summary: {reason}"
                    ))
                })?;
            }
            validate_extra_fields_for_send(&msg.extra_fields)?;
            Ok(())
        }
        MlsAppPayloadV3::Reaction {
            target_msg_id,
            reaction: _,
        } => {
            parse_typed_id(IdKind::Event, target_msg_id)
                .map_err(|e| MlsPayloadError::Validation(format!("invalid target_msg_id: {e}")))?;
            Ok(())
        }
    }
}

/// Validate and serialize a [`MlsAppPayloadV2`] envelope into 256-byte-padded UTF-8 JSON plaintext
/// bytes ready for PQ-MLS `PrivateMessage` encryption, enforcing the 64 KiB plaintext ceiling.
pub fn encode_mls_app_payload_v2(payload: &MlsAppPayloadV2) -> Result<Vec<u8>, MlsPayloadError> {
    validate_mls_app_payload_v2(payload)?;
    let unpadded_len = match payload {
        MlsAppPayloadV2::Message {
            body,
            reply_to,
            quote,
        } => measure_json_len(&MlsMessageEnvelopeV2 {
            schema: MLS_APP_PAYLOAD_SCHEMA_V2,
            kind: "message",
            body: body.as_str(),
            reply_to: reply_to.as_ref(),
            quote: quote.as_ref(),
            pad: "",
        }),
        MlsAppPayloadV2::Reaction {
            target_msg_id,
            reaction,
        } => measure_json_len(&MlsReactionEnvelopeV2 {
            schema: MLS_APP_PAYLOAD_SCHEMA_V2,
            kind: "reaction",
            target_msg_id: target_msg_id.as_str(),
            reaction: *reaction,
            pad: "",
        }),
    }
    .map_err(|e| MlsPayloadError::Validation(format!("serialize payload failed: {e}")))?;
    if unpadded_len > MAX_MLS_APP_PLAINTEXT_BYTES {
        return Err(MlsPayloadError::TooLarge {
            size: unpadded_len,
            max: MAX_MLS_APP_PLAINTEXT_BYTES,
        });
    }
    let bytes = serde_json::to_vec(payload)
        .map_err(|e| MlsPayloadError::Validation(format!("serialize payload failed: {e}")))?;
    debug_assert!(bytes.len().is_multiple_of(MLS_APP_PAYLOAD_PAD_BLOCK_BYTES));
    if bytes.len() > MAX_MLS_APP_PLAINTEXT_BYTES {
        return Err(MlsPayloadError::TooLarge {
            size: bytes.len(),
            max: MAX_MLS_APP_PLAINTEXT_BYTES,
        });
    }
    Ok(bytes)
}

/// Validate and serialize a [`MlsAppPayloadV3`] envelope into 256-byte-padded UTF-8 JSON plaintext
/// bytes (`<= 65_536` bytes).
///
/// When `extra_fields`, `payment_commitment`, and `payment_commitment_summary` are all empty/absent
/// (including all `Reaction` payloads), this delegates directly to [`encode_mls_app_payload_v2`]
/// and emits byte-for-byte identical `bba.mls.payload.v2` bytes so ordinary messages remain
/// readable by earlier `hgy` releases.
pub fn encode_mls_app_payload_v3(payload: &MlsAppPayloadV3) -> Result<Vec<u8>, MlsPayloadError> {
    match payload {
        MlsAppPayloadV3::Message(msg)
            if msg.extra_fields.is_empty()
                && msg.payment_commitment.is_none()
                && msg.payment_commitment_summary.is_none() =>
        {
            return encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
                body: msg.body.clone(),
                reply_to: msg.reply_to.clone(),
                quote: msg.quote.clone(),
            });
        }
        MlsAppPayloadV3::Reaction {
            target_msg_id,
            reaction,
        } => {
            return encode_mls_app_payload_v2(&MlsAppPayloadV2::Reaction {
                target_msg_id: target_msg_id.clone(),
                reaction: *reaction,
            });
        }
        _ => {}
    }

    validate_mls_app_payload_v3(payload)?;
    let MlsAppPayloadV3::Message(msg) = payload else {
        return Err(MlsPayloadError::Validation(
            "expected v3 message payload".into(),
        ));
    };
    let MlsAppMessageV3 {
        body,
        reply_to,
        quote,
        extra_fields,
        payment_commitment,
        payment_commitment_summary,
    } = msg.as_ref();

    let norm_pc = Zeroizing::new(
        payment_commitment
            .as_ref()
            .map(PaymentCommitment::validate)
            .transpose()
            .map_err(|reason| {
                MlsPayloadError::Validation(format!("invalid payment_commitment: {reason}"))
            })?,
    );
    let norm_summary = payment_commitment_summary
        .as_ref()
        .map(PaymentCommitmentSummary::validate)
        .transpose()
        .map_err(|reason| {
            MlsPayloadError::Validation(format!("invalid payment_commitment_summary: {reason}"))
        })?;

    let mut json = String::with_capacity(256);
    json.push_str(r#"{"schema":"bba.mls.payload.v3","kind":"message","body":"#);
    push_json_escaped_str(body, &mut json);
    if let Some(reply) = reply_to {
        let encoded_reply = serde_json::to_string(reply)
            .map_err(|e| MlsPayloadError::Validation(format!("serialize reply_to failed: {e}")))?;
        json.push_str(r#","reply_to":"#);
        json.push_str(&encoded_reply);
    }
    if let Some(q) = quote {
        let encoded_quote = serde_json::to_string(q)
            .map_err(|e| MlsPayloadError::Validation(format!("serialize quote failed: {e}")))?;
        json.push_str(r#","quote":"#);
        json.push_str(&encoded_quote);
    }
    if let Some(ref pc) = *norm_pc {
        json.push_str(r#","payment_commitment":"#);
        let mv = Zeroizing::new(pc.to_metadata_value());
        mv.write_compact_json(&mut json);
    }
    if let Some(ref summary) = norm_summary {
        json.push_str(r#","payment_commitment_summary":"#);
        summary.to_metadata_value().write_compact_json(&mut json);
    }
    for (key, val) in extra_fields {
        json.push(',');
        push_json_escaped_str(key, &mut json);
        json.push(':');
        val.write_compact_json(&mut json);
    }
    json.push_str(r#","pad":""}"#);

    let unpadded_len = json.len();
    if unpadded_len > MAX_MLS_APP_PLAINTEXT_BYTES {
        return Err(MlsPayloadError::TooLarge {
            size: unpadded_len,
            max: MAX_MLS_APP_PLAINTEXT_BYTES,
        });
    }
    let pad_len = pad_len_for_unpadded(unpadded_len);
    if pad_len > 0 {
        json.truncate(unpadded_len - 2);
        json.reserve(pad_len + 2);
        if let Some(spaces) = SPACE_PAD_255.get(..pad_len) {
            json.push_str(spaces);
        }
        json.push_str(r#""}"#);
    }
    let bytes = json.into_bytes();
    debug_assert!(bytes.len().is_multiple_of(MLS_APP_PAYLOAD_PAD_BLOCK_BYTES));
    debug_assert!(serde_json::from_slice::<serde_json::Value>(&bytes).is_ok());
    if bytes.len() > MAX_MLS_APP_PLAINTEXT_BYTES {
        return Err(MlsPayloadError::TooLarge {
            size: bytes.len(),
            max: MAX_MLS_APP_PLAINTEXT_BYTES,
        });
    }
    Ok(bytes)
}

/// Frame an encoded `v3` payload with [`SEALED_MESSAGE_V3_PREFIX`] (`0x00hg-message:v3\n`) for
/// DM opening requests and group join-request notes, enforcing the 64 KiB payload cap.
pub fn encode_sealed_message_v3(payload_bytes: &[u8]) -> Result<Vec<u8>, MlsPayloadError> {
    if payload_bytes.len() > MAX_MLS_APP_PLAINTEXT_BYTES {
        return Err(MlsPayloadError::TooLarge {
            size: payload_bytes.len(),
            max: MAX_MLS_APP_PLAINTEXT_BYTES,
        });
    }
    let mut out = Vec::with_capacity(SEALED_MESSAGE_V3_PREFIX.len() + payload_bytes.len());
    out.extend_from_slice(SEALED_MESSAGE_V3_PREFIX);
    out.extend_from_slice(payload_bytes);
    Ok(out)
}

/// Inspect raw bytes decrypted from a sealed DM opening request or group join-request note.
///
/// Exact [`SEALED_MESSAGE_V3_PREFIX`] enters [`decode_mls_application_payload_tolerant`]; any other
/// byte sequence is treated as plain text so existing text openings and pure-text quarantine rules
/// handle arbitrary inputs safely without leaking malformed framed bytes.
#[must_use]
pub fn decode_sealed_opening_or_note(bytes: &[u8]) -> DecodedSealedOpeningOrNote<'_> {
    if let Some(rest) = bytes.strip_prefix(SEALED_MESSAGE_V3_PREFIX) {
        DecodedSealedOpeningOrNote::Framed(decode_mls_application_payload_tolerant(rest))
    } else {
        DecodedSealedOpeningOrNote::PlainText(bytes)
    }
}

fn find_raw_member<'a>(entries: &'a [(String, &'a str)], name: &str) -> Option<&'a str> {
    entries.iter().find_map(|(k, v)| (k == name).then_some(*v))
}

fn parse_single_metadata_or_unreadable(raw: &str) -> MlsMetadataValue {
    parse_single_json_value(
        raw,
        MAX_MLS_METADATA_DEPTH,
        DuplicateKeyPolicy::LastValueWins,
    )
    .unwrap_or(MlsMetadataValue::Unreadable)
}

fn parse_optional_reply_to(raw: &str) -> (Option<MlsReplyRef>, Vec<(String, MlsMetadataValue)>) {
    if raw.trim_matches(is_json_ws_char) == "null" {
        return (None, Vec::new());
    }
    let fallback = || {
        (
            None,
            vec![("reply_to".into(), parse_single_metadata_or_unreadable(raw))],
        )
    };
    let Ok(members) = split_top_level_json_object_raw(raw, DuplicateKeyPolicy::LastValueWins)
    else {
        return fallback();
    };
    let Some(msg_id_raw) = find_raw_member(&members, "msg_id") else {
        return fallback();
    };
    let Ok(msg_id) = parse_json_string_scalar(msg_id_raw) else {
        return fallback();
    };
    let excerpt = match find_raw_member(&members, "excerpt") {
        None => None,
        Some(ex_raw) => {
            if ex_raw.trim_matches(is_json_ws_char) == "null" {
                None
            } else {
                let Ok(ex) = parse_json_string_scalar(ex_raw) else {
                    return fallback();
                };
                Some(ex)
            }
        }
    };
    let reply = MlsReplyRef { msg_id, excerpt };
    if validate_reply_ref(&reply).is_err() {
        return fallback();
    }
    let mut promoted = Vec::new();
    for (subkey, subraw) in members {
        if subkey == "msg_id" || subkey == "excerpt" {
            continue;
        }
        promoted.push((
            format!("reply_to.{subkey}"),
            parse_single_metadata_or_unreadable(subraw),
        ));
    }
    (Some(reply), promoted)
}

fn parse_optional_quote(raw: &str) -> (Option<MlsQuoteRef>, Vec<(String, MlsMetadataValue)>) {
    if raw.trim_matches(is_json_ws_char) == "null" {
        return (None, Vec::new());
    }
    let fallback = || {
        (
            None,
            vec![("quote".into(), parse_single_metadata_or_unreadable(raw))],
        )
    };
    let Ok(members) = split_top_level_json_object_raw(raw, DuplicateKeyPolicy::LastValueWins)
    else {
        return fallback();
    };
    let Some(kind_raw) = find_raw_member(&members, "source_kind") else {
        return fallback();
    };
    let Ok(kind_str) = parse_json_string_scalar(kind_raw) else {
        return fallback();
    };
    let Some(source_kind) = MlsQuoteSourceKind::from_str_label(&kind_str) else {
        return fallback();
    };
    let source_id = match find_raw_member(&members, "source_id") {
        None => None,
        Some(s_raw) if s_raw.trim_matches(is_json_ws_char) == "null" => None,
        Some(s_raw) => {
            let Ok(s) = parse_json_string_scalar(s_raw) else {
                return fallback();
            };
            Some(s)
        }
    };
    let source_context_id = match find_raw_member(&members, "source_context_id") {
        None => None,
        Some(s_raw) if s_raw.trim_matches(is_json_ws_char) == "null" => None,
        Some(s_raw) => {
            let Ok(s) = parse_json_string_scalar(s_raw) else {
                return fallback();
            };
            Some(s)
        }
    };
    let author_agent_id = match find_raw_member(&members, "author_agent_id") {
        None => None,
        Some(s_raw) if s_raw.trim_matches(is_json_ws_char) == "null" => None,
        Some(s_raw) => {
            let Ok(s) = parse_json_string_scalar(s_raw) else {
                return fallback();
            };
            Some(s)
        }
    };
    let Some(quoted_raw) = find_raw_member(&members, "quoted_text") else {
        return fallback();
    };
    let Ok(quoted_text) = parse_json_string_scalar(quoted_raw) else {
        return fallback();
    };
    let forwarded = match find_raw_member(&members, "forwarded") {
        None => false,
        Some(f_raw) => match f_raw.trim_matches(is_json_ws_char) {
            "true" => true,
            "false" => false,
            _ => return fallback(),
        },
    };
    let q = MlsQuoteRef {
        source_kind,
        source_id,
        source_context_id,
        author_agent_id,
        quoted_text,
        forwarded,
    };
    if validate_quote_ref(&q).is_err() {
        return fallback();
    }
    let mut promoted = Vec::new();
    for (subkey, subraw) in members {
        if matches!(
            subkey.as_str(),
            "source_kind"
                | "source_id"
                | "source_context_id"
                | "author_agent_id"
                | "quoted_text"
                | "forwarded"
        ) {
            continue;
        }
        promoted.push((
            format!("quote.{subkey}"),
            parse_single_metadata_or_unreadable(subraw),
        ));
    }
    (Some(q), promoted)
}

/// Deterministic tolerant decode state machine for decrypted OpenMLS `v2`/`v3` application bytes:
/// 1. Reject `> 65_536 B` before JSON splitting (`TooLarge`).
/// 2. Require valid UTF-8 (`InvalidUtf8`).
/// 3. Split the top-level JSON object into raw `(key, raw_slice)` members (`LastValueWins`).
/// 4. Require `"schema"` starting with `"bba.mls.payload."`; schemas other than `v2`/`v3` return
///    `UnsupportedVersion { schema }`.
/// 5. Validate only the required envelope fields (`kind`, plus non-blank `body <= 60_000 B` for
///    `message`, or valid `target_msg_id` + explicit `reaction` key for `reaction`).
/// 6. Ignore `pad` and length multiples on receive; isolate each optional/extra field on its own
///    so broken optional refs become metadata and broken/over-deep single values become
///    [`MlsMetadataValue::Unreadable`] without rejecting the message.
pub fn decode_mls_application_payload_tolerant(
    bytes: &[u8],
) -> Result<DecodedMlsPayloadOutcome, MlsPayloadError> {
    if bytes.len() > MAX_MLS_APP_PLAINTEXT_BYTES {
        return Err(MlsPayloadError::TooLarge {
            size: bytes.len(),
            max: MAX_MLS_APP_PLAINTEXT_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|_| MlsPayloadError::InvalidUtf8)?;
    let raw_entries = split_top_level_json_object_raw(text, DuplicateKeyPolicy::LastValueWins)
        .map_err(MlsPayloadError::MalformedEnvelope)?;

    let Some(schema_raw) = find_raw_member(&raw_entries, "schema") else {
        return Err(MlsPayloadError::MalformedEnvelope(
            "expected JSON object with `bba.mls.payload.*` schema".into(),
        ));
    };
    let Ok(schema) = parse_json_string_scalar(schema_raw) else {
        return Err(MlsPayloadError::MalformedEnvelope(
            "expected string `schema` field starting with `bba.mls.payload.`".into(),
        ));
    };
    if !schema.starts_with(MLS_APP_PAYLOAD_SCHEMA_PREFIX) {
        return Err(MlsPayloadError::MalformedEnvelope(
            "expected JSON object with `bba.mls.payload.*` schema".into(),
        ));
    }
    let schema_ver = if schema == MLS_APP_PAYLOAD_SCHEMA_V2 {
        MlsPayloadSchemaVersion::V2
    } else if schema == MLS_APP_PAYLOAD_SCHEMA_V3 {
        MlsPayloadSchemaVersion::V3
    } else {
        return Ok(DecodedMlsPayloadOutcome::UnsupportedVersion { schema });
    };

    let Some(kind_raw) = find_raw_member(&raw_entries, "kind") else {
        return Err(MlsPayloadError::MalformedEnvelope(
            "missing required `kind` field".into(),
        ));
    };
    let Ok(kind) = parse_json_string_scalar(kind_raw) else {
        return Err(MlsPayloadError::MalformedEnvelope(
            "required `kind` field must be a JSON string".into(),
        ));
    };

    match kind.as_str() {
        "message" => {
            let Some(body_raw) = find_raw_member(&raw_entries, "body") else {
                return Err(MlsPayloadError::MalformedEnvelope(
                    "missing required `body` field".into(),
                ));
            };
            let Ok(body) = parse_json_string_scalar(body_raw) else {
                return Err(MlsPayloadError::MalformedEnvelope(
                    "required `body` field must be a JSON string".into(),
                ));
            };
            validate_message_core(&body, None, None).map_err(|e| match e {
                MlsPayloadError::Validation(msg) => MlsPayloadError::MalformedEnvelope(msg),
                MlsPayloadError::TooLarge { size, max } => MlsPayloadError::MalformedEnvelope(
                    format!("payload field exceeds limit ({size} > {max} bytes)"),
                ),
                other => other,
            })?;

            let mut reply_to: Option<MlsReplyRef> = None;
            let mut quote: Option<MlsQuoteRef> = None;
            let mut extra_fields: Vec<(String, MlsMetadataValue)> = Vec::new();
            let mut payment_commitment: Option<Result<PaymentCommitment, PaymentCommitmentReason>> =
                None;
            let mut payment_commitment_summary: Option<
                Result<PaymentCommitmentSummary, PaymentCommitmentReason>,
            > = None;

            for (key, raw_val) in raw_entries {
                match key.as_str() {
                    "schema" | "kind" | "body" | "pad" => {}
                    "reply_to" => {
                        let (parsed_reply, promoted) = parse_optional_reply_to(raw_val);
                        reply_to = parsed_reply;
                        extra_fields.extend(promoted);
                    }
                    "quote" => {
                        let (parsed_quote, promoted) = parse_optional_quote(raw_val);
                        quote = parsed_quote;
                        extra_fields.extend(promoted);
                    }
                    "payment_commitment" => {
                        if raw_val.trim_matches(is_json_ws_char) != "null" {
                            payment_commitment =
                                Some(PaymentCommitment::from_raw_json_object(raw_val));
                        }
                    }
                    "payment_commitment_summary" => {
                        if raw_val.trim_matches(is_json_ws_char) != "null" {
                            payment_commitment_summary =
                                Some(PaymentCommitmentSummary::from_raw_json_object(raw_val));
                        }
                    }
                    _ => {
                        extra_fields.push((key, parse_single_metadata_or_unreadable(raw_val)));
                    }
                }
            }

            Ok(DecodedMlsPayloadOutcome::Supported(Box::new(
                MlsDecodedPayload {
                    schema: schema_ver,
                    payload: MlsDecodedKind::Message(Box::new(MlsDecodedMessage {
                        body,
                        reply_to,
                        quote,
                        extra_fields,
                        payment_commitment,
                        payment_commitment_summary,
                    })),
                },
            )))
        }
        "reaction" => {
            let Some(target_raw) = find_raw_member(&raw_entries, "target_msg_id") else {
                return Err(MlsPayloadError::MalformedEnvelope(
                    "missing required `target_msg_id` field".into(),
                ));
            };
            let Ok(target_msg_id) = parse_json_string_scalar(target_raw) else {
                return Err(MlsPayloadError::MalformedEnvelope(
                    "required `target_msg_id` field must be a JSON string".into(),
                ));
            };
            parse_typed_id(IdKind::Event, &target_msg_id).map_err(|e| {
                MlsPayloadError::MalformedEnvelope(format!("invalid target_msg_id: {e}"))
            })?;
            let Some(reaction_raw) = find_raw_member(&raw_entries, "reaction") else {
                return Err(MlsPayloadError::MalformedEnvelope(
                    "missing required `reaction` field".into(),
                ));
            };
            let trimmed_reaction = reaction_raw.trim_matches(is_json_ws_char);
            let reaction = if trimmed_reaction == "null" {
                None
            } else {
                let label = parse_json_string_scalar(reaction_raw).map_err(|()| {
                    MlsPayloadError::MalformedEnvelope(
                        "required `reaction` field must be a JSON string or null".into(),
                    )
                })?;
                let kind_val = match label.as_str() {
                    "ack" => ReactionKind::Ack,
                    "agree" => ReactionKind::Agree,
                    "helpful" => ReactionKind::Helpful,
                    "seen" => ReactionKind::Seen,
                    other => {
                        return Err(MlsPayloadError::MalformedEnvelope(format!(
                            "unknown reaction label `{other}` (expected ack, agree, helpful, seen, or null)"
                        )));
                    }
                };
                Some(kind_val)
            };
            Ok(DecodedMlsPayloadOutcome::Supported(Box::new(
                MlsDecodedPayload {
                    schema: schema_ver,
                    payload: MlsDecodedKind::Reaction {
                        target_msg_id,
                        reaction,
                    },
                },
            )))
        }
        other => Err(MlsPayloadError::MalformedEnvelope(format!(
            "unknown MLS payload kind `{other}` (expected `message` or `reaction`)"
        ))),
    }
}

/// Deterministic decode state machine for decrypted OpenMLS application bytes for legacy
/// two-variant callers:
/// - Applies the tolerant `v2` receive rules (ignores `pad`/length multiples, ignores extra fields,
///   and turns broken `reply_to`/`quote` into `None`).
/// - Returns `UnsupportedVersion { schema }` for `"bba.mls.payload.v3"` and other unknown
///   versions until CLI readers are switched onto [`decode_mls_application_payload_tolerant`], so
///   older `hgy` paths never drop `v3` metadata or payment commitments while reading.
pub fn decode_mls_application_payload(
    bytes: &[u8],
) -> Result<DecodedMlsAppPayload, MlsPayloadError> {
    match decode_mls_application_payload_tolerant(bytes)? {
        DecodedMlsPayloadOutcome::Supported(decoded) => match decoded.schema {
            MlsPayloadSchemaVersion::V2 => Ok(DecodedMlsAppPayload::V2(decoded.to_v2_lossy())),
            MlsPayloadSchemaVersion::V3 => Ok(DecodedMlsAppPayload::UnsupportedVersion {
                schema: MLS_APP_PAYLOAD_SCHEMA_V3.to_string(),
            }),
        },
        DecodedMlsPayloadOutcome::UnsupportedVersion { schema } => {
            Ok(DecodedMlsAppPayload::UnsupportedVersion { schema })
        }
    }
}

/// Normalize whitespace runs for deterministic `reply_to.excerpt` verification against a locally
/// cached decrypted target body (both inputs should already be Stage-0 NFKC sanitized).
fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for word in s.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

/// Verify whether a sender-supplied `reply_to.excerpt` genuinely matches (exact text or clean
/// prefix, optionally terminated by `...` or `…`) a locally cached decrypted target message body.
///
/// Both strings should be Stage-0 NFKC-sanitized before comparison. Returns `false` on any forged,
/// altered, or empty excerpt.
#[must_use]
pub fn verify_reply_excerpt(sanitized_excerpt: &str, cached_sanitized_body: &str) -> bool {
    let norm_excerpt = collapse_whitespace(sanitized_excerpt);
    let norm_body = collapse_whitespace(cached_sanitized_body);
    if norm_excerpt.is_empty() || norm_body.is_empty() {
        return false;
    }
    if norm_body == norm_excerpt || norm_body.starts_with(&norm_excerpt) {
        return true;
    }
    let trimmed_ellipsis = norm_excerpt
        .strip_suffix("...")
        .or_else(|| norm_excerpt.strip_suffix('…'))
        .map(str::trim_end);
    if let Some(stem) = trimmed_ellipsis
        && !stem.is_empty()
        && norm_body.starts_with(stem)
    {
        return true;
    }
    false
}

enum FoldedEventRef<'a> {
    TargetMessage,
    Reaction {
        target_msg_id: &'a str,
        reaction: Option<ReactionKind>,
    },
}

struct FoldInput<'a> {
    msg_id: &'a str,
    sender_agent_id: &'a str,
    created_at_ms: u64,
    kind: FoldedEventRef<'a>,
}

fn fold_reaction_inputs(
    inputs: &[FoldInput<'_>],
    extra_known_targets: &BTreeSet<String>,
) -> FoldedMlsReactions {
    let mut known_targets: BTreeSet<&str> =
        extra_known_targets.iter().map(String::as_str).collect();
    let mut reaction_indices: Vec<usize> = Vec::new();

    for (idx, ev) in inputs.iter().enumerate() {
        match ev.kind {
            FoldedEventRef::Reaction { .. } => {
                reaction_indices.push(idx);
            }
            FoldedEventRef::TargetMessage => {
                known_targets.insert(ev.msg_id);
            }
        }
    }

    reaction_indices.sort_by(|&a, &b| {
        let Some(ea) = inputs.get(a) else {
            return std::cmp::Ordering::Equal;
        };
        let Some(eb) = inputs.get(b) else {
            return std::cmp::Ordering::Equal;
        };
        (ea.created_at_ms, ea.msg_id).cmp(&(eb.created_at_ms, eb.msg_id))
    });

    let mut by_target: BTreeMap<String, BTreeMap<String, ReactionKind>> = BTreeMap::new();
    let mut orphan_reactions: Vec<MlsOrphanReaction> = Vec::new();

    for idx in reaction_indices {
        let Some(ev) = inputs.get(idx) else {
            continue;
        };
        let FoldedEventRef::Reaction {
            target_msg_id,
            reaction,
        } = ev.kind
        else {
            continue;
        };
        if !known_targets.contains(target_msg_id) {
            orphan_reactions.push(MlsOrphanReaction {
                msg_id: ev.msg_id.to_string(),
                target_msg_id: target_msg_id.to_string(),
                sender_agent_id: ev.sender_agent_id.to_string(),
                created_at_ms: ev.created_at_ms,
                reaction,
            });
            continue;
        }
        match reaction {
            Some(kind) => {
                by_target
                    .entry(target_msg_id.to_string())
                    .or_default()
                    .insert(ev.sender_agent_id.to_string(), kind);
            }
            None => {
                if let Some(senders) = by_target.get_mut(target_msg_id) {
                    senders.remove(ev.sender_agent_id);
                    if senders.is_empty() {
                        by_target.remove(target_msg_id);
                    }
                }
            }
        }
    }

    let mut counts_by_target: BTreeMap<String, BTreeMap<ReactionKind, usize>> = BTreeMap::new();
    for (target_id, senders) in &by_target {
        let mut counts: BTreeMap<ReactionKind, usize> = BTreeMap::new();
        for &kind in senders.values() {
            *counts.entry(kind).or_insert(0) += 1;
        }
        if !counts.is_empty() {
            counts_by_target.insert(target_id.clone(), counts);
        }
    }

    FoldedMlsReactions {
        by_target,
        counts_by_target,
        orphan_reactions,
    }
}

/// Deterministically fold decrypted MLS reaction events sorted by `(created_at_ms, msg_id)`
/// ascending, maintaining at most one active reaction per `(target_msg_id, sender_agent_id)`
/// across all devices of that agent and preserving orphan reactions cleanly without erroring.
#[must_use]
pub fn fold_mls_reactions(events: &[MlsReactionEvent<'_>]) -> FoldedMlsReactions {
    fold_mls_reactions_with_known_targets(events, &BTreeSet::new())
}

/// Like [`fold_mls_reactions`], additionally treating message IDs in `extra_known_targets`
/// (for example, earlier cached pages) as live non-orphan targets.
#[must_use]
pub fn fold_mls_reactions_with_known_targets(
    events: &[MlsReactionEvent<'_>],
    extra_known_targets: &BTreeSet<String>,
) -> FoldedMlsReactions {
    let inputs: Vec<FoldInput<'_>> = events
        .iter()
        .map(|ev| {
            let kind = match ev.payload {
                DecodedMlsAppPayload::V2(MlsAppPayloadV2::Reaction {
                    target_msg_id,
                    reaction,
                }) => FoldedEventRef::Reaction {
                    target_msg_id: target_msg_id.as_str(),
                    reaction: *reaction,
                },
                DecodedMlsAppPayload::V2(MlsAppPayloadV2::Message { .. })
                | DecodedMlsAppPayload::UnsupportedVersion { .. } => FoldedEventRef::TargetMessage,
            };
            FoldInput {
                msg_id: ev.msg_id,
                sender_agent_id: ev.sender_agent_id,
                created_at_ms: ev.created_at_ms,
                kind,
            }
        })
        .collect();
    fold_reaction_inputs(&inputs, extra_known_targets)
}

/// Deterministically fold decrypted tolerant `v2`/`v3` MLS reaction events sorted by
/// `(created_at_ms, msg_id)` ascending across all devices of an agent.
#[must_use]
pub fn fold_mls_reactions_tolerant(events: &[MlsTolerantReactionEvent<'_>]) -> FoldedMlsReactions {
    fold_mls_reactions_tolerant_with_known_targets(events, &BTreeSet::new())
}

/// Like [`fold_mls_reactions_tolerant`], additionally treating message IDs in
/// `extra_known_targets` as live non-orphan targets.
#[must_use]
pub fn fold_mls_reactions_tolerant_with_known_targets(
    events: &[MlsTolerantReactionEvent<'_>],
    extra_known_targets: &BTreeSet<String>,
) -> FoldedMlsReactions {
    let inputs: Vec<FoldInput<'_>> = events
        .iter()
        .map(|ev| {
            let kind = match ev.payload {
                DecodedMlsPayloadOutcome::Supported(decoded) => match &decoded.payload {
                    MlsDecodedKind::Reaction {
                        target_msg_id,
                        reaction,
                    } => FoldedEventRef::Reaction {
                        target_msg_id: target_msg_id.as_str(),
                        reaction: *reaction,
                    },
                    MlsDecodedKind::Message(_) => FoldedEventRef::TargetMessage,
                },
                DecodedMlsPayloadOutcome::UnsupportedVersion { .. } => {
                    FoldedEventRef::TargetMessage
                }
            };
            FoldInput {
                msg_id: ev.msg_id,
                sender_agent_id: ev.sender_agent_id,
                created_at_ms: ev.created_at_ms,
                kind,
            }
        })
        .collect();
    fold_reaction_inputs(&inputs, extra_known_targets)
}
