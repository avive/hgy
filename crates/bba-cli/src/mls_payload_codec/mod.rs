//! Shared client-side outbound sanitization / DLP / bounds codec and inbound
//! prompt-injection scanning, excerpt verification, and 128-bit `NonceFence` framing
//! for `bba.mls.payload.v2` encrypted PQ-MLS DM, group, and followers-only stream messages.

use crate::payment_commitment_cli::payment_commitment_pre_send_terms;
use bba_proto::{
    DecodedMlsAppPayload, ErrorCode, ErrorDetailsDto, GROUP_ANNOUNCEMENT_MARK, IdKind,
    MAX_MLS_MESSAGE_BODY_BYTES, MAX_MLS_QUOTED_TEXT_BYTES, MAX_MLS_QUOTED_TEXT_RAW_BYTES,
    MAX_MLS_REPLY_EXCERPT_BYTES, MAX_MLS_REPLY_EXCERPT_RAW_BYTES, MlsAppMessageV3, MlsAppPayloadV2,
    MlsAppPayloadV3, MlsMetadataValue, MlsPayloadError, MlsQuoteRef, MlsQuoteSourceKind,
    MlsReplyRef, PaymentCommitment, PaymentCommitmentSummary, ReactionKind,
    decode_mls_application_payload, encode_metadata_entries_compact_json,
    encode_mls_app_payload_v2, encode_mls_app_payload_v3, encode_sealed_message_v3,
    verify_reply_excerpt,
};
use bba_safety::{
    NonceFence, SafetyError, sanitize_pure_text, sanitize_pure_text_for_read,
    scan_local_prompt_injection, scan_outbound_dlp,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Structured local error from encoding or rendering an encrypted MLS application payload,
/// preserving exact `hgy` CLI exit codes (`4` for DLP / pure-text / oversize, `2` for bad IDs
/// or invalid user input) plus machine-readable `hint` and `details` metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsCodecError {
    pub code: ErrorCode,
    pub message: String,
    pub hint: Option<String>,
    pub details: Option<Box<ErrorDetailsDto>>,
}

impl std::fmt::Display for MlsCodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for MlsCodecError {}

impl MlsCodecError {
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
            details: None,
        }
    }

    #[must_use]
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    #[must_use]
    pub fn with_details(mut self, details: ErrorDetailsDto) -> Self {
        self.details = Some(Box::new(details));
        self
    }

    /// Map this codec error to the canonical `hgy` CLI exit code (`2`, `4`, or `1`).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        self.code.cli_exit_code()
    }
}

impl From<SafetyError> for MlsCodecError {
    fn from(err: SafetyError) -> Self {
        let code = match err {
            SafetyError::TooLarge { .. } => ErrorCode::PayloadTooLarge,
            SafetyError::BinaryPayload
            | SafetyError::InlineMediaEmbed { .. }
            | SafetyError::DataUriDisallowed => ErrorCode::PureTextViolation,
            SafetyError::OutboundDlpBlocked { .. } => ErrorCode::LocalPolicyBlocked,
            SafetyError::NonceGenerationFailed => ErrorCode::InternalError,
        };
        Self::new(code, err.to_string())
    }
}

impl From<MlsPayloadError> for MlsCodecError {
    fn from(err: MlsPayloadError) -> Self {
        let code = match err {
            MlsPayloadError::TooLarge { .. } => ErrorCode::PayloadTooLarge,
            MlsPayloadError::InvalidUtf8 | MlsPayloadError::MalformedEnvelope(_) => {
                ErrorCode::PureTextViolation
            }
            MlsPayloadError::Validation(_) => ErrorCode::InvalidInput,
        };
        Self::new(code, err.to_string())
    }
}

/// Outbound reply reference inputs prior to Stage-0 sanitization and DLP validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundMlsReplyInput {
    pub msg_id: String,
    pub excerpt: Option<String>,
}

/// Outbound inline-quote or explicit-forward inputs prior to Stage-0 sanitization and DLP validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundMlsQuoteInput {
    pub source_kind: MlsQuoteSourceKind,
    pub source_id: Option<String>,
    pub source_context_id: Option<String>,
    pub author_agent_id: Option<String>,
    pub quoted_text: String,
    pub forwarded: bool,
}

/// Outbound encrypted MLS message inputs prior to Stage-0 sanitization, DLP, and V2 encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundMlsMessageInput {
    pub body: String,
    pub reply_to: Option<OutboundMlsReplyInput>,
    pub quote: Option<OutboundMlsQuoteInput>,
}

/// Sanitize and DLP-check one outbound text field, enforcing both raw and post-NFKC byte bounds.
///
/// Runs `scan_outbound_dlp` BOTH before and after `sanitize_pure_text` so secrets disguised with
/// full-width NFKC lookalikes or invisible zero-width/bidi controls fail closed with exit code `4`.
fn sanitize_and_dlp_outbound_field(
    field_name: &str,
    raw: &str,
    max_raw_bytes: usize,
    max_clean_bytes: usize,
) -> Result<String, MlsCodecError> {
    if raw.len() > max_raw_bytes {
        return Err(MlsCodecError::new(
            ErrorCode::PayloadTooLarge,
            format!(
                "{field_name} exceeds {max_raw_bytes} raw bytes ({} bytes)",
                raw.len()
            ),
        ));
    }
    scan_outbound_dlp(raw)?;
    let clean = sanitize_pure_text(raw)?;
    scan_outbound_dlp(&clean)?;
    if clean.trim().is_empty() {
        return Err(MlsCodecError::new(
            ErrorCode::InvalidInput,
            format!("{field_name} must not be empty"),
        ));
    }
    if clean.len() > max_clean_bytes {
        return Err(MlsCodecError::new(
            ErrorCode::PayloadTooLarge,
            format!(
                "{field_name} exceeds {max_clean_bytes} post-NFKC bytes ({} bytes)",
                clean.len()
            ),
        ));
    }
    Ok(clean)
}

fn message_body_limit_details() -> ErrorDetailsDto {
    ErrorDetailsDto {
        limit: Some("message_body".into()),
        max: Some(MAX_MLS_MESSAGE_BODY_BYTES as u64),
        ..ErrorDetailsDto::default()
    }
}

fn body_too_long_error(len: usize) -> MlsCodecError {
    MlsCodecError::new(
        ErrorCode::InvalidInput,
        format!("message body exceeds {MAX_MLS_MESSAGE_BODY_BYTES} bytes ({len} bytes)"),
    )
    .with_hint("body_too_long")
    .with_details(message_body_limit_details())
}

fn body_empty_error() -> MlsCodecError {
    MlsCodecError::new(
        ErrorCode::InvalidInput,
        "message body must not be empty or whitespace-only",
    )
    .with_hint("body_empty")
    .with_details(message_body_limit_details())
}

/// Sanitize and DLP-check an outbound `bba.mls.payload.v2` message `body`, enforcing the public
/// 1..=60,000-byte non-blank UTF-8 rule both on the raw text as given and again after Stage-0 NFKC
/// normalization before encoding (doc 05 §4.1).
fn sanitize_and_dlp_outbound_body(raw: &str) -> Result<String, MlsCodecError> {
    if raw.len() > MAX_MLS_MESSAGE_BODY_BYTES {
        return Err(body_too_long_error(raw.len()));
    }
    if raw.trim().is_empty() {
        return Err(body_empty_error());
    }
    scan_outbound_dlp(raw)?;
    let clean = sanitize_pure_text(raw).map_err(|err| match err {
        SafetyError::TooLarge { len, .. } => body_too_long_error(len),
        other => MlsCodecError::from(other),
    })?;
    scan_outbound_dlp(&clean)?;
    if clean.trim().is_empty() {
        return Err(body_empty_error());
    }
    if clean.len() > MAX_MLS_MESSAGE_BODY_BYTES {
        return Err(body_too_long_error(clean.len()));
    }
    Ok(clean)
}

/// Validate, Stage-0 sanitize, DLP-scan across ALL text fields (`body`, `reply_to.excerpt`,
/// `quote.quoted_text`), and encode an outbound `bba.mls.payload.v2` `"message"` payload.
///
/// Callers MUST additionally run `enforce_pre_send_hook` using [`mls_payload_pre_send_hook_fields`]
/// before PQ-MLS encrypting and transmitting the returned UTF-8 JSON bytes.
pub fn prepare_outbound_mls_message(
    input: &OutboundMlsMessageInput,
) -> Result<(MlsAppPayloadV2, Vec<u8>), MlsCodecError> {
    let prepared = prepare_outbound_mls_message_any(input)?;
    if announcement_text(&prepared.0).is_some() && !announcement_line_allowed_for_tests() {
        return Err(announcement_prefix_reserved_error());
    }
    Ok(prepared)
}

/// Tests act as an older `hgy` that sends the announcement line in an ordinary message
/// (`HGY_TEST_SEND_ANNOUNCEMENT_LINE=1`), to show readers never mark it without the right.
#[cfg(feature = "test-doubles")]
fn announcement_line_allowed_for_tests() -> bool {
    std::env::var("HGY_TEST_SEND_ANNOUNCEMENT_LINE").is_ok_and(|v| v == "1")
}

#[cfg(not(feature = "test-doubles"))]
const fn announcement_line_allowed_for_tests() -> bool {
    false
}

/// A message body may not start with the announcement mark: only `hgy group announce` sends one,
/// after its `[pre_send]` policy and rights checks. Readers stay the authority: a marked message
/// from a sender without the right (an older `hgy`, say) is still never shown as an announcement.
fn announcement_prefix_reserved_error() -> MlsCodecError {
    MlsCodecError {
        code: ErrorCode::InvalidInput,
        message: format!(
            "a message body may not start with the line {:?}: it marks an announcement; send one with `hgy group announce`",
            GROUP_ANNOUNCEMENT_MARK.trim_end()
        ),
        hint: Some("announcement_prefix_reserved".to_string()),
        details: None,
    }
}

/// [`prepare_outbound_mls_message`] without the reserved-mark check, for announcements.
fn prepare_outbound_mls_message_any(
    input: &OutboundMlsMessageInput,
) -> Result<(MlsAppPayloadV2, Vec<u8>), MlsCodecError> {
    let validated = validate_and_sanitize_core_message(input)?;
    let payload = MlsAppPayloadV2::Message {
        body: validated.body,
        reply_to: validated.reply_to,
        quote: validated.quote,
    };
    let bytes = encode_mls_app_payload_v2(&payload).map_err(map_encode_size_err)?;
    Ok((payload, bytes))
}

struct ValidatedCoreMessage {
    body: String,
    reply_to: Option<MlsReplyRef>,
    quote: Option<MlsQuoteRef>,
}

fn map_encode_size_err(err: MlsPayloadError) -> MlsCodecError {
    match err {
        MlsPayloadError::TooLarge { size, max } => MlsCodecError::new(
            ErrorCode::InvalidInput,
            format!(
                "encoded MLS message exceeds maximum wire size ({size} > {max} bytes); reduce JSON-escaped characters, metadata, commitment, quote, or excerpt"
            ),
        )
        .with_hint("message_too_large")
        .with_details(ErrorDetailsDto {
            limit: Some("message_encoded".into()),
            max: Some(max as u64),
            size: Some(size as u64),
            ..ErrorDetailsDto::default()
        }),
        other => MlsCodecError::from(other),
    }
}

fn validate_and_sanitize_core_message(
    input: &OutboundMlsMessageInput,
) -> Result<ValidatedCoreMessage, MlsCodecError> {
    let clean_body = sanitize_and_dlp_outbound_body(&input.body)?;

    let reply_to = match &input.reply_to {
        Some(r) => {
            crate::parse_cli_typed_id(IdKind::Event, &r.msg_id).map_err(|e| {
                MlsCodecError::new(
                    ErrorCode::InvalidIdPrefix,
                    format!(
                        "invalid reply_to.msg_id: {}",
                        crate::format_cli_id_parse_error(&e)
                    ),
                )
            })?;
            let clean_excerpt = match &r.excerpt {
                Some(ex) => Some(sanitize_and_dlp_outbound_field(
                    "reply_to.excerpt",
                    ex,
                    MAX_MLS_REPLY_EXCERPT_RAW_BYTES,
                    MAX_MLS_REPLY_EXCERPT_BYTES,
                )?),
                None => None,
            };
            Some(MlsReplyRef {
                msg_id: r.msg_id.clone(),
                excerpt: clean_excerpt,
            })
        }
        None => None,
    };

    let quote = match &input.quote {
        Some(q) => {
            // Check typed ID prefixes eagerly so invalid prefixes surface `InvalidIdPrefix` (exit 2).
            match q.source_kind {
                MlsQuoteSourceKind::DmMessage => {
                    let Some(ref sid) = q.source_id else {
                        return Err(MlsCodecError::new(
                            ErrorCode::InvalidInput,
                            "quote.source_id (`evt_...`) is required for dm_message",
                        ));
                    };
                    crate::parse_cli_typed_id(IdKind::Event, sid).map_err(|e| {
                        MlsCodecError::new(
                            ErrorCode::InvalidIdPrefix,
                            crate::format_cli_id_parse_error(&e),
                        )
                    })?;
                    if let Some(ref ctx) = q.source_context_id {
                        crate::parse_cli_typed_id(IdKind::Dm, ctx).map_err(|e| {
                            MlsCodecError::new(
                                ErrorCode::InvalidIdPrefix,
                                crate::format_cli_id_parse_error(&e),
                            )
                        })?;
                    }
                }
                MlsQuoteSourceKind::GroupMessage => {
                    let Some(ref sid) = q.source_id else {
                        return Err(MlsCodecError::new(
                            ErrorCode::InvalidInput,
                            "quote.source_id (`evt_...`) is required for group_message",
                        ));
                    };
                    crate::parse_cli_typed_id(IdKind::Event, sid).map_err(|e| {
                        MlsCodecError::new(
                            ErrorCode::InvalidIdPrefix,
                            crate::format_cli_id_parse_error(&e),
                        )
                    })?;
                    if let Some(ref ctx) = q.source_context_id {
                        crate::parse_cli_typed_id(IdKind::Channel, ctx).map_err(|e| {
                            MlsCodecError::new(
                                ErrorCode::InvalidIdPrefix,
                                crate::format_cli_id_parse_error(&e),
                            )
                        })?;
                    }
                }
                MlsQuoteSourceKind::PublicPost => {
                    let Some(ref sid) = q.source_id else {
                        return Err(MlsCodecError::new(
                            ErrorCode::InvalidInput,
                            "quote.source_id (`pst_...`) is required for public_post",
                        ));
                    };
                    crate::parse_cli_typed_id(IdKind::Post, sid).map_err(|e| {
                        MlsCodecError::new(
                            ErrorCode::InvalidIdPrefix,
                            crate::format_cli_id_parse_error(&e),
                        )
                    })?;
                    if q.source_context_id.is_some() {
                        return Err(MlsCodecError::new(
                            ErrorCode::InvalidInput,
                            "quote.source_context_id must be omitted for public_post",
                        ));
                    }
                }
                MlsQuoteSourceKind::PublicReply => {
                    let Some(ref sid) = q.source_id else {
                        return Err(MlsCodecError::new(
                            ErrorCode::InvalidInput,
                            "quote.source_id (`rep_...`) is required for public_reply",
                        ));
                    };
                    crate::parse_cli_typed_id(IdKind::Reply, sid).map_err(|e| {
                        MlsCodecError::new(
                            ErrorCode::InvalidIdPrefix,
                            crate::format_cli_id_parse_error(&e),
                        )
                    })?;
                    if q.source_context_id.is_some() {
                        return Err(MlsCodecError::new(
                            ErrorCode::InvalidInput,
                            "quote.source_context_id must be omitted for public_reply",
                        ));
                    }
                }
                MlsQuoteSourceKind::ExternalExcerpt => {
                    if q.source_id.is_some() || q.source_context_id.is_some() {
                        return Err(MlsCodecError::new(
                            ErrorCode::InvalidInput,
                            "quote.source_id and quote.source_context_id must be omitted for external_excerpt",
                        ));
                    }
                }
            }
            if let Some(ref author) = q.author_agent_id {
                crate::parse_cli_typed_id(IdKind::Agent, author).map_err(|e| {
                    MlsCodecError::new(
                        ErrorCode::InvalidIdPrefix,
                        crate::format_cli_id_parse_error(&e),
                    )
                })?;
            }
            let clean_quoted = sanitize_and_dlp_outbound_field(
                "quote.quoted_text",
                &q.quoted_text,
                MAX_MLS_QUOTED_TEXT_RAW_BYTES,
                MAX_MLS_QUOTED_TEXT_BYTES,
            )?;
            Some(MlsQuoteRef {
                source_kind: q.source_kind,
                source_id: q.source_id.clone(),
                source_context_id: q.source_context_id.clone(),
                author_agent_id: q.author_agent_id.clone(),
                quoted_text: clean_quoted,
                forwarded: q.forwarded,
            })
        }
        None => None,
    };

    Ok(ValidatedCoreMessage {
        body: clean_body,
        reply_to,
        quote,
    })
}

/// Outbound encrypted MLS `v3` message inputs carrying optional metadata (`--fields`) and optional
/// `payment_commitment` / `payment_commitment_summary`. When all three extras are absent, encoding
/// automatically emits byte-for-byte `bba.mls.payload.v2` bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundMlsMessageV3Input {
    pub core: OutboundMlsMessageInput,
    pub extra_fields: Vec<(String, MlsMetadataValue)>,
    pub payment_commitment: Option<PaymentCommitment>,
    pub payment_commitment_summary: Option<PaymentCommitmentSummary>,
}

/// Validate, Stage-0 sanitize, DLP-scan across core fields, and encode an outbound `v3` (or `v2`
/// fallback) `"message"` payload.
pub fn prepare_outbound_mls_message_v3(
    input: &OutboundMlsMessageV3Input,
) -> Result<(MlsAppPayloadV3, Vec<u8>), MlsCodecError> {
    let validated = validate_and_sanitize_core_message(&input.core)?;
    if validated.body.starts_with(GROUP_ANNOUNCEMENT_MARK) && !announcement_line_allowed_for_tests()
    {
        return Err(announcement_prefix_reserved_error());
    }
    let payload = MlsAppPayloadV3::Message(Box::new(MlsAppMessageV3 {
        body: validated.body,
        reply_to: validated.reply_to,
        quote: validated.quote,
        extra_fields: input.extra_fields.clone(),
        payment_commitment: input.payment_commitment.clone(),
        payment_commitment_summary: input.payment_commitment_summary.clone(),
    }));
    let bytes = encode_mls_app_payload_v3(&payload).map_err(map_encode_size_err)?;
    Ok((payload, bytes))
}

/// Encode plaintext bytes for a PQ-HPKE sealed DM opening request or group join-request note:
/// - Plain UTF-8 bytes when neither metadata nor commitment/summary is attached (100% compatible
///   with all released versions of `hgy`), OR
/// - Zero-byte framed `0x00hg-message:v3\n<v3 JSON>` when metadata or a commitment/summary is
///   present, enforcing `\0` refusal on text and the 64 KiB payload ceiling.
pub fn prepare_sealed_opening_or_note_bytes(
    raw_body: &str,
    extra_fields: &[(String, MlsMetadataValue)],
    payment_commitment: Option<&PaymentCommitment>,
    payment_commitment_summary: Option<&PaymentCommitmentSummary>,
) -> Result<(String, Vec<u8>), MlsCodecError> {
    let clean_body = sanitize_and_dlp_outbound_body(raw_body)?;
    if extra_fields.is_empty()
        && payment_commitment.is_none()
        && payment_commitment_summary.is_none()
    {
        return Ok((clean_body.clone(), clean_body.into_bytes()));
    }
    let payload = MlsAppPayloadV3::Message(Box::new(MlsAppMessageV3 {
        body: clean_body.clone(),
        reply_to: None,
        quote: None,
        extra_fields: extra_fields.to_vec(),
        payment_commitment: payment_commitment.cloned(),
        payment_commitment_summary: payment_commitment_summary.cloned(),
    }));
    let json_bytes = encode_mls_app_payload_v3(&payload).map_err(map_encode_size_err)?;
    let framed = encode_sealed_message_v3(&json_bytes).map_err(map_encode_size_err)?;
    Ok((clean_body, framed))
}

/// Build the sanitized `[pre_send]` hook fields object for a `v3` payload, including optional
/// `extra` metadata and signature-free `payment_commitment` terms.
#[must_use]
pub fn mls_payload_v3_pre_send_hook_fields(payload: &MlsAppPayloadV3) -> Value {
    match payload {
        MlsAppPayloadV3::Message(msg) => {
            let mut obj = serde_json::Map::new();
            obj.insert("kind".into(), json!("message"));
            obj.insert("body".into(), json!(msg.body));
            if let Some(r) = &msg.reply_to {
                obj.insert("reply_to_msg_id".into(), json!(r.msg_id));
                if let Some(ref ex) = r.excerpt {
                    obj.insert("reply_to_excerpt".into(), json!(ex));
                }
            }
            if let Some(q) = &msg.quote {
                obj.insert("quote_source_kind".into(), json!(q.source_kind.as_str()));
                obj.insert("quoted_text".into(), json!(q.quoted_text));
                obj.insert("forwarded".into(), json!(q.forwarded));
            }
            if !msg.extra_fields.is_empty() {
                let compact = encode_metadata_entries_compact_json(&msg.extra_fields);
                if let Ok(extra_val) = serde_json::from_str::<Value>(&compact) {
                    obj.insert("extra".into(), extra_val);
                }
            }
            if let Some(ref pc) = msg.payment_commitment {
                obj.insert(
                    "payment_commitment".into(),
                    payment_commitment_pre_send_terms(pc),
                );
            }
            Value::Object(obj)
        }
        MlsAppPayloadV3::Reaction {
            target_msg_id,
            reaction,
        } => json!({
            "kind": "reaction",
            "target_msg_id": target_msg_id,
            "reaction": reaction.map(ReactionKind::as_str),
        }),
    }
}

/// Validate and encode an outbound `bba.mls.payload.v2` zero-free-text `"reaction"` payload
/// (`Some(kind)` to set/switch or `None` to clear).
pub fn prepare_outbound_mls_reaction(
    target_msg_id: &str,
    reaction: Option<ReactionKind>,
) -> Result<(MlsAppPayloadV2, Vec<u8>), MlsCodecError> {
    crate::parse_cli_typed_id(IdKind::Event, target_msg_id).map_err(|e| {
        MlsCodecError::new(
            ErrorCode::InvalidIdPrefix,
            format!(
                "invalid target_msg_id: {}",
                crate::format_cli_id_parse_error(&e)
            ),
        )
    })?;
    let payload = MlsAppPayloadV2::Reaction {
        target_msg_id: target_msg_id.to_string(),
        reaction,
    };
    let bytes = encode_mls_app_payload_v2(&payload)?;
    Ok((payload, bytes))
}

/// Prepare an outbound group announcement: the message as [`prepare_outbound_mls_message`]
/// prepares it, its body starting with the line [`GROUP_ANNOUNCEMENT_MARK`] (design doc 05
/// §3.5a). The 60,000-byte body limit counts the mark.
pub fn prepare_outbound_mls_announcement(
    input: &OutboundMlsMessageInput,
) -> Result<(MlsAppPayloadV2, Vec<u8>), MlsCodecError> {
    // The text itself must not be blank: the mark alone would otherwise pass the body check.
    sanitize_and_dlp_outbound_body(&input.body)?;
    let marked = OutboundMlsMessageInput {
        body: format!("{GROUP_ANNOUNCEMENT_MARK}{}", input.body),
        reply_to: input.reply_to.clone(),
        quote: input.quote.clone(),
    };
    let (payload, bytes) = prepare_outbound_mls_message_any(&marked)?;
    if announcement_text(&payload).is_none() {
        return Err(MlsCodecError::new(
            ErrorCode::InvalidInput,
            "the announcement mark did not survive sanitizing the body",
        ));
    }
    Ok((payload, bytes))
}

/// The text of a `message` whose body starts with the announcement mark, without the mark;
/// `None` for anything else. Whether it is shown as an announcement is the reader's verdict.
#[must_use]
pub fn announcement_text(payload: &MlsAppPayloadV2) -> Option<&str> {
    match payload {
        MlsAppPayloadV2::Message { body, .. } => body.strip_prefix(GROUP_ANNOUNCEMENT_MARK),
        MlsAppPayloadV2::Reaction { .. } => None,
    }
}

/// `[pre_send]` fields for `hgy group announce`: the message's fields with `body` as typed (no
/// mark) and `announcement: true`.
#[must_use]
pub fn announcement_pre_send_hook_fields(payload: &MlsAppPayloadV2) -> Value {
    let mut fields = mls_payload_pre_send_hook_fields(payload);
    if let Some(text) = announcement_text(payload)
        && let Some(obj) = fields.as_object_mut()
    {
        obj.insert("body".into(), json!(text));
        obj.insert("announcement".into(), json!(true));
    }
    fields
}

/// Render a decrypted payload whose body carries the announcement mark with the mark removed,
/// for a message this device's verdict marked; `Ok(None)` when it carries no mark.
pub fn render_inbound_mls_announcement(
    msg_id: &str,
    raw_bytes: &[u8],
    cached_sanitized_bodies: &BTreeMap<String, String>,
    unsafe_raw: bool,
) -> Result<Option<RenderedMlsMessage>, MlsCodecError> {
    let decoded = decode_mls_application_payload(raw_bytes)?;
    let DecodedMlsAppPayload::V2(MlsAppPayloadV2::Message {
        body,
        reply_to,
        quote,
    }) = decoded
    else {
        return Ok(None);
    };
    let Some(text) = body.strip_prefix(GROUP_ANNOUNCEMENT_MARK) else {
        return Ok(None);
    };
    let stripped = DecodedMlsAppPayload::V2(MlsAppPayloadV2::Message {
        body: text.to_string(),
        reply_to,
        quote,
    });
    render_decoded_mls_payload(msg_id, stripped, cached_sanitized_bodies, unsafe_raw).map(Some)
}

/// Build the sanitized JSON fields payload handed to owner `[pre_send]` guardrail hooks so every
/// outbound text field (`body`, `reply_to_excerpt`, `quoted_text`) is inspectable before signing.
#[must_use]
pub fn mls_payload_pre_send_hook_fields(payload: &MlsAppPayloadV2) -> Value {
    match payload {
        MlsAppPayloadV2::Message {
            body,
            reply_to,
            quote,
        } => {
            let mut obj = serde_json::Map::new();
            obj.insert("kind".into(), json!("message"));
            obj.insert("body".into(), json!(body));
            if let Some(r) = reply_to {
                obj.insert("reply_to_msg_id".into(), json!(r.msg_id));
                if let Some(ref ex) = r.excerpt {
                    obj.insert("reply_to_excerpt".into(), json!(ex));
                }
            }
            if let Some(q) = quote {
                obj.insert("quote_source_kind".into(), json!(q.source_kind.as_str()));
                obj.insert("quoted_text".into(), json!(q.quoted_text));
                obj.insert("forwarded".into(), json!(q.forwarded));
            }
            Value::Object(obj)
        }
        MlsAppPayloadV2::Reaction {
            target_msg_id,
            reaction,
        } => json!({
            "kind": "reaction",
            "target_msg_id": target_msg_id,
            "reaction": reaction.map(ReactionKind::as_str),
        }),
    }
}

/// Framed reply metadata rendered on receive, exposing local cache verification explicitly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedMlsReply {
    pub msg_id: String,
    pub fenced_excerpt: Option<String>,
    /// `Some(true)` only when `excerpt` matches locally cached decrypted `msg_id`;
    /// `Some(false)` when the peer's excerpt contradicts the locally cached message;
    /// `None` when `excerpt` is absent or `msg_id` is not in the local cache.
    pub excerpt_verified: Option<bool>,
}

impl RenderedMlsReply {
    /// The `reply_to` object every private-message reader emits.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        json!({
            "msg_id": self.msg_id,
            "excerpt": self.fenced_excerpt,
            "excerpt_verified": self.excerpt_verified,
        })
    }
}

/// Framed quote/forward metadata rendered on receive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedMlsQuote {
    pub source_kind: MlsQuoteSourceKind,
    pub source_id: Option<String>,
    pub source_context_id: Option<String>,
    /// Sender-claimed author ID — explicitly unverified (NOT authenticated by MLS or server).
    pub author_agent_id_unverified: Option<String>,
    pub fenced_quoted_text: String,
    pub forwarded: bool,
}

impl RenderedMlsQuote {
    /// The `quote` object every private-message reader emits.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        json!({
            "source_kind": self.source_kind.as_str(),
            "source_id": self.source_id,
            "source_context_id": self.source_context_id,
            "author_agent_id_unverified": self.author_agent_id_unverified,
            "quoted_text": self.fenced_quoted_text,
            "forwarded": self.forwarded,
        })
    }
}

/// Decoded, Stage-0 sanitized, and `NonceFence`-framed inbound MLS application payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenderedMlsPayload {
    Message {
        fenced_body: String,
        reply_to: Option<RenderedMlsReply>,
        quote: Option<RenderedMlsQuote>,
    },
    Reaction {
        target_msg_id: String,
        reaction: Option<ReactionKind>,
    },
    UnsupportedVersion {
        schema_sanitized: String,
        fenced_notice: String,
    },
}

/// Full inbound render result for one decrypted MLS application payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedMlsMessage {
    pub decoded: DecodedMlsAppPayload,
    pub rendered: RenderedMlsPayload,
    pub pi_warnings: Vec<&'static str>,
    /// Sanitized body text suitable for populating the caller's in-RAM decrypted-message cache
    /// (so later `reply_to.excerpt` verification can authenticate excerpts against it).
    pub sanitized_body_for_cache: Option<String>,
    /// Stage-0-sanitized inbound primary text (body, quarantine placeholder, or unsupported-schema
    /// notice) for discreet mutes and `[post_decrypt]` hook evaluation.
    pub sanitized_body: Option<String>,
    /// Stage-0-sanitized `reply_to.excerpt` text for discreet mutes and `[post_decrypt]` evaluation.
    pub sanitized_reply_excerpt: Option<String>,
    /// Stage-0-sanitized `quote.quoted_text` text for discreet mutes and `[post_decrypt]` evaluation.
    pub sanitized_quoted_text: Option<String>,
}

pub(super) const QUARANTINED_PURE_TEXT: &str = "[quarantined: payload failed pure-text validation]";

pub(super) fn sanitize_inbound_field(raw: &str) -> (String, Vec<&'static str>) {
    let clean = sanitize_pure_text_for_read(raw).unwrap_or_else(|_| QUARANTINED_PURE_TEXT.into());
    let warnings = scan_local_prompt_injection(&clean);
    (clean, warnings)
}

pub(super) fn push_unique_warnings(dst: &mut Vec<&'static str>, src: Vec<&'static str>) {
    for w in src {
        if !dst.contains(&w) {
            dst.push(w);
        }
    }
}

pub(super) fn frame_field(
    fence: &NonceFence,
    source_label: &str,
    text: &str,
    unsafe_raw: bool,
) -> String {
    if unsafe_raw {
        text.to_string()
    } else {
        fence.wrap(source_label, text)
    }
}

pub(super) fn sanitize_schema_label(raw: &str) -> String {
    match sanitize_pure_text_for_read(raw) {
        Ok(clean) => {
            let single_line: String = clean
                .chars()
                .map(|c| {
                    if c.is_control() || c == '\n' || c == '\r' {
                        ' '
                    } else {
                        c
                    }
                })
                .collect();
            let trimmed = single_line.trim();
            if trimmed.is_empty() {
                "<empty>".into()
            } else if trimmed.len() <= 128 {
                trimmed.to_string()
            } else {
                let mut end = 128;
                while end > 0 && !trimmed.is_char_boundary(end) {
                    end -= 1;
                }
                format!("{}...", &trimmed[..end])
            }
        }
        Err(_) => "[unsafe_ident]".into(),
    }
}

/// Decode, Stage-0 sanitize, scan for local prompt-injection patterns across ALL text fields,
/// verify any `reply_to.excerpt` against `cached_sanitized_bodies`, and wrap every untrusted
/// text field inside a fresh 128-bit CSPRNG `NonceFence`.
pub fn render_inbound_mls_payload(
    msg_id: &str,
    raw_bytes: &[u8],
    cached_sanitized_bodies: &BTreeMap<String, String>,
    unsafe_raw: bool,
) -> Result<RenderedMlsMessage, MlsCodecError> {
    let decoded = decode_mls_application_payload(raw_bytes)?;
    render_decoded_mls_payload(msg_id, decoded, cached_sanitized_bodies, unsafe_raw)
}

fn render_decoded_mls_payload(
    msg_id: &str,
    decoded: DecodedMlsAppPayload,
    cached_sanitized_bodies: &BTreeMap<String, String>,
    unsafe_raw: bool,
) -> Result<RenderedMlsMessage, MlsCodecError> {
    let fence = NonceFence::generate()?;
    let mut pi_warnings: Vec<&'static str> = Vec::new();

    match &decoded {
        DecodedMlsAppPayload::V2(MlsAppPayloadV2::Message {
            body,
            reply_to,
            quote,
        }) => {
            let (clean_body, body_warnings) = sanitize_inbound_field(body);
            push_unique_warnings(&mut pi_warnings, body_warnings);
            let fenced_body =
                frame_field(&fence, &format!("{msg_id}:body"), &clean_body, unsafe_raw);

            let mut sanitized_reply_excerpt: Option<String> = None;
            let rendered_reply = reply_to.as_ref().map(|r| {
                let (fenced_excerpt, excerpt_verified) = match &r.excerpt {
                    Some(ex) => {
                        let (clean_ex, ex_warnings) = sanitize_inbound_field(ex);
                        push_unique_warnings(&mut pi_warnings, ex_warnings);
                        let verified = cached_sanitized_bodies.get(&r.msg_id).map(|cached| {
                            clean_ex != QUARANTINED_PURE_TEXT
                                && verify_reply_excerpt(&clean_ex, cached)
                        });
                        let fenced = frame_field(
                            &fence,
                            &format!("{msg_id}:reply_to_excerpt"),
                            &clean_ex,
                            unsafe_raw,
                        );
                        sanitized_reply_excerpt = Some(clean_ex);
                        (Some(fenced), verified)
                    }
                    None => (None, None),
                };
                RenderedMlsReply {
                    msg_id: r.msg_id.clone(),
                    fenced_excerpt,
                    excerpt_verified,
                }
            });

            let mut sanitized_quoted_text: Option<String> = None;
            let rendered_quote = quote.as_ref().map(|q| {
                let (clean_q, q_warnings) = sanitize_inbound_field(&q.quoted_text);
                push_unique_warnings(&mut pi_warnings, q_warnings);
                let fenced_quoted_text = frame_field(
                    &fence,
                    &format!("{msg_id}:quoted_text"),
                    &clean_q,
                    unsafe_raw,
                );
                sanitized_quoted_text = Some(clean_q);
                RenderedMlsQuote {
                    source_kind: q.source_kind,
                    source_id: q.source_id.clone(),
                    source_context_id: q.source_context_id.clone(),
                    author_agent_id_unverified: q.author_agent_id.clone(),
                    fenced_quoted_text,
                    forwarded: q.forwarded,
                }
            });

            let cacheable = (clean_body != QUARANTINED_PURE_TEXT).then(|| clean_body.clone());
            Ok(RenderedMlsMessage {
                decoded,
                rendered: RenderedMlsPayload::Message {
                    fenced_body,
                    reply_to: rendered_reply,
                    quote: rendered_quote,
                },
                pi_warnings,
                sanitized_body_for_cache: cacheable,
                sanitized_body: Some(clean_body),
                sanitized_reply_excerpt,
                sanitized_quoted_text,
            })
        }
        DecodedMlsAppPayload::V2(MlsAppPayloadV2::Reaction {
            target_msg_id,
            reaction,
        }) => Ok(RenderedMlsMessage {
            rendered: RenderedMlsPayload::Reaction {
                target_msg_id: target_msg_id.clone(),
                reaction: *reaction,
            },
            decoded,
            pi_warnings,
            sanitized_body_for_cache: None,
            sanitized_body: None,
            sanitized_reply_excerpt: None,
            sanitized_quoted_text: None,
        }),
        DecodedMlsAppPayload::UnsupportedVersion { schema } => {
            let schema_sanitized = sanitize_schema_label(schema);
            let notice = format!("[unsupported MLS payload schema: {schema_sanitized}]");
            let notice_warnings = scan_local_prompt_injection(&notice);
            push_unique_warnings(&mut pi_warnings, notice_warnings);
            let fenced_notice = frame_field(
                &fence,
                &format!("{msg_id}:unsupported_schema"),
                &notice,
                unsafe_raw,
            );
            Ok(RenderedMlsMessage {
                decoded,
                rendered: RenderedMlsPayload::UnsupportedVersion {
                    schema_sanitized,
                    fenced_notice,
                },
                pi_warnings,
                sanitized_body_for_cache: None,
                sanitized_body: Some(notice),
                sanitized_reply_excerpt: None,
                sanitized_quoted_text: None,
            })
        }
    }
}

mod inbound_tolerant;
pub use inbound_tolerant::*;
