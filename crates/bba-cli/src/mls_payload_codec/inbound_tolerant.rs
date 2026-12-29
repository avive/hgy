//! Tolerant `v2`/`v3` inbound rendering, pure-text metadata sanitization, payment commitment
//! display models, and sealed DM opening / join-request framing helpers.

use super::{
    MlsCodecError, QUARANTINED_PURE_TEXT, RenderedMlsQuote, RenderedMlsReply, frame_field,
    push_unique_warnings, sanitize_inbound_field, sanitize_schema_label,
};
use bba_proto::{
    DecodedMlsPayloadOutcome, DecodedSealedOpeningOrNote, GROUP_ANNOUNCEMENT_MARK, MlsDecodedKind,
    MlsDecodedMessage, MlsDecodedPayload, MlsMetadataValue, MlsPayloadSchemaVersion,
    PaymentCommitment, PaymentCommitmentReason, PaymentCommitmentSummary, ReactionKind,
    decode_mls_application_payload_tolerant, decode_sealed_opening_or_note,
    encode_metadata_entries_compact_json, verify_reply_excerpt,
};
use bba_safety::{NonceFence, sanitize_pure_text_for_read, scan_local_prompt_injection};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashSet};

/// Inspect a tolerantly decoded MLS payload outcome for `GROUP_ANNOUNCEMENT_MARK`.
#[must_use]
pub fn announcement_text_tolerant(outcome: &DecodedMlsPayloadOutcome) -> Option<&str> {
    let DecodedMlsPayloadOutcome::Supported(decoded) = outcome else {
        return None;
    };
    let MlsDecodedKind::Message(msg) = &decoded.payload else {
        return None;
    };
    msg.body.strip_prefix(GROUP_ANNOUNCEMENT_MARK)
}

/// Tolerant `v2`/`v3` counterpart of [`render_inbound_mls_announcement`] preserving metadata on
/// group announcements while removing [`GROUP_ANNOUNCEMENT_MARK`] and stripping commitment
/// signatures into `extra_fields`.
pub fn render_inbound_mls_announcement_tolerant(
    msg_id: &str,
    raw_bytes: &[u8],
    cached_sanitized_bodies: &BTreeMap<String, String>,
    render_opts: InboundRenderOptions<'_>,
) -> Result<Option<RenderedMlsMessageTolerant>, MlsCodecError> {
    let outcome = decode_mls_application_payload_tolerant(raw_bytes)?;
    let DecodedMlsPayloadOutcome::Supported(mut decoded) = outcome else {
        return Ok(None);
    };
    let MlsDecodedKind::Message(ref mut msg) = decoded.payload else {
        return Ok(None);
    };
    let Some(stripped_body) = msg.body.strip_prefix(GROUP_ANNOUNCEMENT_MARK) else {
        return Ok(None);
    };
    msg.body = stripped_body.to_string();
    render_decoded_mls_payload_tolerant(
        msg_id,
        DecodedMlsPayloadOutcome::Supported(decoded),
        cached_sanitized_bodies,
        render_opts,
    )
    .map(Some)
}

/// Placeholder substituted for individual metadata keys or strings that fail pure-text
/// validation.
const QUARANTINED_METADATA_PURE_TEXT: &str = "[quarantined: failed pure-text validation]";

/// Fixed placeholder rendered for malformed `0x00hg-message:v3\n` sealed frames.
pub const MALFORMED_FRAMED_MESSAGE_NOTICE: &str = "[malformed message]";

/// Caller context controlling commitment presentation and `to_is_my_address` evaluation.
#[derive(Debug, Clone, Copy, Default)]
pub struct InboundRenderOptions<'a> {
    /// When `true` (group chat or followers-only stream), `payment_commitment` is converted into
    /// metadata without its `signature`.
    pub is_group_or_stream: bool,
    /// `None` when the agent's own profile address could not be fetched (`to_is_my_address: null`),
    /// `Some(Some(addr))` when published, `Some(None)` when profile read succeeded with no wallet.
    pub self_payable_x402_address: Option<Option<&'a str>>,
    pub now_secs: u64,
    pub unsafe_raw: bool,
}

/// Decoded, annotated payment commitment ready for DM / join-request display or live callbacks.
#[derive(Clone, PartialEq, Eq)]
pub struct RenderedPaymentCommitment {
    pub commitment: PaymentCommitment,
    pub amount_usdc: String,
    pub expired: bool,
    pub to_is_my_address: Option<bool>,
    pub verified: bool,
    pub text_line: String,
    pub terms_compact_json: String,
}

impl std::fmt::Debug for RenderedPaymentCommitment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenderedPaymentCommitment")
            .field("commitment", &self.commitment)
            .field("amount_usdc", &self.amount_usdc)
            .field("expired", &self.expired)
            .field("to_is_my_address", &self.to_is_my_address)
            .field("verified", &self.verified)
            .finish()
    }
}

impl RenderedPaymentCommitment {
    /// Convert to exact JSON emitted on `dm read`, `dm list`, `inbox`, `feed read`,
    /// `group join-requests`, `watch`, and `commitments --json`.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        json!({
            "type": self.commitment.commitment_type,
            "network": self.commitment.network,
            "asset": self.commitment.asset,
            "from": self.commitment.from,
            "to": self.commitment.to,
            "value": self.commitment.value,
            "amount_usdc": self.amount_usdc,
            "valid_after": self.commitment.valid_after,
            "valid_before": self.commitment.valid_before,
            "nonce": self.commitment.nonce,
            "signature": self.commitment.signature,
            "expired": self.expired,
            "to_is_my_address": self.to_is_my_address,
            "verified": self.verified,
        })
    }

    /// Terms-only JSON emitted in kept-for-retry / DLQ rows (NEVER contains `signature`).
    #[must_use]
    pub fn to_omitted_json_value(&self) -> Value {
        json!({
            "type": self.commitment.commitment_type,
            "network": self.commitment.network,
            "asset": self.commitment.asset,
            "from": self.commitment.from,
            "to": self.commitment.to,
            "value": self.commitment.value,
            "amount_usdc": self.amount_usdc,
            "valid_after": self.commitment.valid_after,
            "valid_before": self.commitment.valid_before,
            "nonce": self.commitment.nonce,
            "expired": self.expired,
            "to_is_my_address": self.to_is_my_address,
            "verified": self.verified,
        })
    }
}

/// Decoded non-owner admin commitment summary (`for_group_owner: true`, zero signature).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedPaymentCommitmentSummary {
    pub summary: PaymentCommitmentSummary,
    pub amount_usdc: String,
    pub expired: bool,
    pub to_is_my_address: Option<bool>,
    pub verified: bool,
    pub text_line: String,
    pub terms_compact_json: String,
}

impl RenderedPaymentCommitmentSummary {
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        json!({
            "type": self.summary.commitment_type,
            "network": self.summary.network,
            "asset": self.summary.asset,
            "from": self.summary.from,
            "to": self.summary.to,
            "value": self.summary.value,
            "amount_usdc": self.amount_usdc,
            "valid_after": self.summary.valid_after,
            "valid_before": self.summary.valid_before,
            "nonce": self.summary.nonce,
            "for_group_owner": true,
            "expired": self.expired,
            "to_is_my_address": self.to_is_my_address,
            "verified": self.verified,
        })
    }
}

/// Decoded and sanitized fields of a tolerant `v2`/`v3` `"message"` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedMlsMessageFieldsTolerant {
    pub fenced_body: String,
    pub reply_to: Option<RenderedMlsReply>,
    pub quote: Option<RenderedMlsQuote>,
    pub fenced_extra_fields: Option<String>,
    pub payment_commitment: Option<RenderedPaymentCommitment>,
    pub payment_commitment_summary: Option<RenderedPaymentCommitmentSummary>,
    pub payment_commitment_error: Option<PaymentCommitmentReason>,
}

impl RenderedMlsMessageFieldsTolerant {
    /// Write everything a message carries beside its body into its JSON: the reply, the quote,
    /// the extra fields and, only where `show_commitment` (a 1:1 DM), the payment commitment.
    pub fn insert_details(&self, obj: &mut Map<String, Value>, show_commitment: bool) {
        if let Some(ref r) = self.reply_to {
            obj.insert("reply_to".into(), r.to_json_value());
        }
        if let Some(ref q) = self.quote {
            obj.insert("quote".into(), q.to_json_value());
        }
        if let Some(ref extra) = self.fenced_extra_fields {
            obj.insert("extra_fields".into(), json!(extra));
        }
        if !show_commitment {
            return;
        }
        if let Some(ref pc) = self.payment_commitment {
            obj.insert("payment_commitment".into(), pc.to_json_value());
        }
        if let Some(ref sum) = self.payment_commitment_summary {
            obj.insert("payment_commitment_summary".into(), sum.to_json_value());
        }
        if let Some(err) = self.payment_commitment_error {
            obj.insert("payment_commitment_error".into(), json!(err.as_str()));
        }
    }
}

/// Sanitized, fenced, and prompt-injection-scanned tolerant `v2`/`v3` payload variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenderedMlsPayloadTolerant {
    Message(Box<RenderedMlsMessageFieldsTolerant>),
    Reaction {
        target_msg_id: String,
        reaction: Option<ReactionKind>,
    },
    UnsupportedVersion {
        schema_sanitized: String,
        fenced_notice: String,
    },
    MalformedFramedNotice {
        fenced_notice: String,
    },
}

/// Full tolerant inbound render result across `v2`, `v3`, metadata, commitments, and sealed frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedMlsMessageTolerant {
    pub decoded: DecodedMlsPayloadOutcome,
    pub rendered: RenderedMlsPayloadTolerant,
    pub pi_warnings: Vec<&'static str>,
    pub sanitized_body_for_cache: Option<String>,
    pub sanitized_body: Option<String>,
    pub sanitized_reply_excerpt: Option<String>,
    pub sanitized_quoted_text: Option<String>,
    pub sanitized_extra_fields_json: Option<String>,
    pub sanitized_extra_fields_joined: Option<String>,
    pub commitment_terms_for_hook: Option<String>,
}

impl RenderedMlsMessageTolerant {
    /// Text parts passed to discreet mutes (`body`, `excerpt`, `quote`, `extra_fields` compact JSON
    /// and joined metadata keys/strings). Never includes commitment signatures.
    #[must_use]
    pub fn mute_text_parts(&self) -> Vec<&str> {
        [
            self.sanitized_body.as_deref(),
            self.sanitized_reply_excerpt.as_deref(),
            self.sanitized_quoted_text.as_deref(),
            self.sanitized_extra_fields_json.as_deref(),
            self.sanitized_extra_fields_joined.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// Prose-only Stage-0-sanitized text parts (`body`, `reply_to.excerpt`, `quote.quoted_text`),
    /// keeping `extra_fields` metadata separate so `inbox` / `export` / callback bodies fence
    /// only message prose, reply excerpts, and quotes without duplicating metadata.
    #[must_use]
    pub fn text_parts_without_metadata(&self) -> Vec<&str> {
        [
            self.sanitized_body.as_deref(),
            self.sanitized_reply_excerpt.as_deref(),
            self.sanitized_quoted_text.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// Owned prose-only text parts (`body`, `reply_to.excerpt`, `quote.quoted_text`) excluding
    /// `extra_fields` metadata.
    #[must_use]
    pub fn prose_text_parts(&self) -> Vec<String> {
        self.text_parts_without_metadata()
            .into_iter()
            .map(str::to_string)
            .collect()
    }

    /// Combined Stage-0-sanitized text passed to `[post_decrypt]` hooks (`mute_text_parts` plus
    /// signature-free commitment terms when present).
    #[must_use]
    pub fn post_decrypt_text(&self) -> Option<zeroize::Zeroizing<String>> {
        let mut parts = self.mute_text_parts();
        if let Some(ref terms) = self.commitment_terms_for_hook {
            parts.push(terms.as_str());
        }
        (!parts.is_empty()).then(|| zeroize::Zeroizing::new(parts.join("\n---\n")))
    }

    /// Text parts retained safely inside kept-for-retry / DLQ rows (excludes raw commitment
    /// signatures and expires cleanly on quarantine).
    #[must_use]
    pub fn safe_kept_text_parts(&self) -> Vec<String> {
        self.mute_text_parts()
            .into_iter()
            .map(str::to_string)
            .collect()
    }
}

fn sanitize_inbound_metadata_text(raw: &str) -> String {
    sanitize_pure_text_for_read(raw).unwrap_or_else(|_| QUARANTINED_METADATA_PURE_TEXT.into())
}

enum MetaSanitizeFrame {
    Start(MlsMetadataValue),
    FinishArray(usize),
    FinishObject(Vec<String>),
}

/// Iteratively Stage-0 sanitize every metadata key and string value,
/// keeping the first entry on duplicate post-sanitization object keys, collecting sanitized keys
/// and strings in traversal order, and encoding compact JSON without disturbing preserved number
/// spellings or `[metadata not shown: unreadable]`.
#[must_use]
pub fn sanitize_metadata_entries_for_receive(
    entries: Vec<(String, MlsMetadataValue)>,
) -> Option<(String, String)> {
    if entries.is_empty() {
        return None;
    }
    let mut joined_parts: Vec<String> = Vec::new();
    let mut top_seen = HashSet::with_capacity(entries.len());
    let mut top_clean: Vec<(String, MlsMetadataValue)> = Vec::with_capacity(entries.len());

    for (raw_k, raw_v) in entries {
        let clean_k = sanitize_inbound_metadata_text(&raw_k);
        if !top_seen.insert(clean_k.clone()) {
            continue;
        }
        joined_parts.push(clean_k.clone());
        let clean_v = sanitize_one_metadata_value_iterative(raw_v, &mut joined_parts);
        top_clean.push((clean_k, clean_v));
    }

    if top_clean.is_empty() {
        return None;
    }
    let compact = encode_metadata_entries_compact_json(&top_clean);
    let joined = joined_parts.join("\n");
    Some((compact, joined))
}

fn sanitize_one_metadata_value_iterative(
    root: MlsMetadataValue,
    joined_parts: &mut Vec<String>,
) -> MlsMetadataValue {
    let mut stack = vec![MetaSanitizeFrame::Start(root)];
    let mut results: Vec<MlsMetadataValue> = Vec::new();

    while let Some(frame) = stack.pop() {
        match frame {
            MetaSanitizeFrame::Start(val) => match val {
                MlsMetadataValue::Null
                | MlsMetadataValue::Bool(_)
                | MlsMetadataValue::Number(_)
                | MlsMetadataValue::Unreadable => results.push(val),
                MlsMetadataValue::String(s) => {
                    let clean = sanitize_inbound_metadata_text(&s);
                    joined_parts.push(clean.clone());
                    results.push(MlsMetadataValue::String(clean));
                }
                MlsMetadataValue::Array(items) => {
                    let count = items.len();
                    stack.push(MetaSanitizeFrame::FinishArray(count));
                    for item in items.into_iter().rev() {
                        stack.push(MetaSanitizeFrame::Start(item));
                    }
                }
                MlsMetadataValue::Object(entries) => {
                    let mut seen = HashSet::with_capacity(entries.len());
                    let mut filtered_keys: Vec<String> = Vec::with_capacity(entries.len());
                    let mut filtered_vals: Vec<MlsMetadataValue> =
                        Vec::with_capacity(entries.len());
                    for (raw_k, raw_v) in entries {
                        let clean_k = sanitize_inbound_metadata_text(&raw_k);
                        if !seen.insert(clean_k.clone()) {
                            continue;
                        }
                        joined_parts.push(clean_k.clone());
                        filtered_keys.push(clean_k);
                        filtered_vals.push(raw_v);
                    }
                    stack.push(MetaSanitizeFrame::FinishObject(filtered_keys));
                    for v in filtered_vals.into_iter().rev() {
                        stack.push(MetaSanitizeFrame::Start(v));
                    }
                }
            },
            MetaSanitizeFrame::FinishArray(count) => {
                let start = results.len().saturating_sub(count);
                let items = results.split_off(start);
                results.push(MlsMetadataValue::Array(items));
            }
            MetaSanitizeFrame::FinishObject(keys) => {
                let start = results.len().saturating_sub(keys.len());
                let vals = results.split_off(start);
                let entries = keys.into_iter().zip(vals).collect();
                results.push(MlsMetadataValue::Object(entries));
            }
        }
    }

    results.pop().unwrap_or(MlsMetadataValue::Unreadable)
}

fn network_display_name(network: &str) -> &'static str {
    if network == "eip155:84532" {
        "Base Sepolia"
    } else {
        "Base"
    }
}

fn render_valid_payment_commitment(
    pc: &PaymentCommitment,
    self_addr: Option<Option<&str>>,
    now_secs: u64,
) -> RenderedPaymentCommitment {
    let amount_usdc = pc.amount_usdc();
    let expired = pc.valid_before <= now_secs;
    let to_is_my_address = self_addr.map(|opt| opt.is_some_and(|a| a.eq_ignore_ascii_case(&pc.to)));
    let valid_until_utc =
        crate::http_date::format_iso8601_utc_ms(pc.valid_before.saturating_mul(1_000));
    let net_label = network_display_name(&pc.network);
    let text_line = format!(
        "Payment commitment: {amount_usdc} USDC on {net_label} to {}, valid until {valid_until_utc}, not verified (use --json to get it)",
        pc.to
    );
    let terms_compact_json = pc.to_metadata_without_signature().to_compact_json();
    RenderedPaymentCommitment {
        commitment: pc.clone(),
        amount_usdc,
        expired,
        to_is_my_address,
        verified: false,
        text_line,
        terms_compact_json,
    }
}

fn render_valid_payment_commitment_summary(
    summary: &PaymentCommitmentSummary,
    self_addr: Option<Option<&str>>,
    now_secs: u64,
) -> RenderedPaymentCommitmentSummary {
    let amount_usdc = summary.amount_usdc();
    let expired = summary.valid_before <= now_secs;
    let to_is_my_address =
        self_addr.map(|opt| opt.is_some_and(|a| a.eq_ignore_ascii_case(&summary.to)));
    let text_line =
        format!("For the group owner to clear and approve: {amount_usdc} USDC attached");
    let terms_compact_json = json!({
        "type": summary.commitment_type,
        "network": summary.network,
        "asset": summary.asset,
        "from": summary.from,
        "to": summary.to,
        "value": summary.value,
        "valid_after": summary.valid_after,
        "valid_before": summary.valid_before,
        "nonce": summary.nonce,
        "for_group_owner": true,
    })
    .to_string();
    RenderedPaymentCommitmentSummary {
        summary: summary.clone(),
        amount_usdc,
        expired,
        to_is_my_address,
        verified: false,
        text_line,
        terms_compact_json,
    }
}

/// Extract only the Stage-0-sanitized body string for reply-excerpt verification
/// (`cached_bodies`), matching [`render_inbound_mls_payload_tolerant`]'s
/// `sanitized_body_for_cache` field without generating a `NonceFence` or running prompt-injection
/// scans on discarded fields.
#[must_use]
pub fn extract_sanitized_body_for_cache(raw_bytes: &[u8]) -> Option<String> {
    let DecodedMlsPayloadOutcome::Supported(decoded) =
        decode_mls_application_payload_tolerant(raw_bytes).ok()?
    else {
        return None;
    };
    let MlsDecodedKind::Message(msg) = &decoded.payload else {
        return None;
    };
    let clean_body =
        sanitize_pure_text_for_read(&msg.body).unwrap_or_else(|_| QUARANTINED_PURE_TEXT.into());
    (clean_body != QUARANTINED_PURE_TEXT).then_some(clean_body)
}

/// Decode, Stage-0 sanitize, scan for local prompt injection across body, excerpts, quotes, and
/// arbitrary metadata, verify reply excerpts, and process `payment_commitment` cleanly.
pub fn render_inbound_mls_payload_tolerant(
    msg_id: &str,
    raw_bytes: &[u8],
    cached_sanitized_bodies: &BTreeMap<String, String>,
    opts: InboundRenderOptions<'_>,
) -> Result<RenderedMlsMessageTolerant, MlsCodecError> {
    let outcome = decode_mls_application_payload_tolerant(raw_bytes)?;
    render_decoded_mls_payload_tolerant(msg_id, outcome, cached_sanitized_bodies, opts)
}

/// Render an already-decoded [`DecodedMlsPayloadOutcome`] (used directly after announcement-mark
/// stripping or sealed-frame decoding).
pub fn render_decoded_mls_payload_tolerant(
    msg_id: &str,
    outcome: DecodedMlsPayloadOutcome,
    cached_sanitized_bodies: &BTreeMap<String, String>,
    opts: InboundRenderOptions<'_>,
) -> Result<RenderedMlsMessageTolerant, MlsCodecError> {
    let fence = NonceFence::generate()?;
    let mut pi_warnings: Vec<&'static str> = Vec::new();

    match &outcome {
        DecodedMlsPayloadOutcome::Supported(decoded) => match &decoded.payload {
            MlsDecodedKind::Message(msg) => {
                let (clean_body, body_warnings) = sanitize_inbound_field(&msg.body);
                push_unique_warnings(&mut pi_warnings, body_warnings);
                let fenced_body = frame_field(
                    &fence,
                    &format!("{msg_id}:body"),
                    &clean_body,
                    opts.unsafe_raw,
                );

                let mut sanitized_reply_excerpt: Option<String> = None;
                let rendered_reply = msg.reply_to.as_ref().map(|r| {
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
                                opts.unsafe_raw,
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
                let rendered_quote = msg.quote.as_ref().map(|q| {
                    let (clean_q, q_warnings) = sanitize_inbound_field(&q.quoted_text);
                    push_unique_warnings(&mut pi_warnings, q_warnings);
                    let fenced_quoted_text = frame_field(
                        &fence,
                        &format!("{msg_id}:quoted_text"),
                        &clean_q,
                        opts.unsafe_raw,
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

                let mut raw_extra = msg.extra_fields.clone();
                if opts.is_group_or_stream
                    && let Some(meta_pc) = decoded.payment_commitment_metadata_for_group()
                {
                    raw_extra.push(("payment_commitment".to_string(), meta_pc));
                }
                let (
                    sanitized_extra_fields_json,
                    sanitized_extra_fields_joined,
                    fenced_extra_fields,
                ) = match sanitize_metadata_entries_for_receive(raw_extra) {
                    Some((compact, joined)) => {
                        push_unique_warnings(
                            &mut pi_warnings,
                            scan_local_prompt_injection(&compact),
                        );
                        push_unique_warnings(
                            &mut pi_warnings,
                            scan_local_prompt_injection(&joined),
                        );
                        let fenced = frame_field(
                            &fence,
                            &format!("{msg_id}:extra_fields"),
                            &compact,
                            opts.unsafe_raw,
                        );
                        (Some(compact), Some(joined), Some(fenced))
                    }
                    None => (None, None, None),
                };

                let mut rendered_pc = None;
                let mut rendered_summary = None;
                let mut pc_error = None;
                let mut commitment_terms_for_hook = None;

                if !opts.is_group_or_stream {
                    if let Some(ref pc_res) = msg.payment_commitment {
                        match pc_res {
                            Ok(pc) => {
                                let rendered_ok = render_valid_payment_commitment(
                                    pc,
                                    opts.self_payable_x402_address,
                                    opts.now_secs,
                                );
                                commitment_terms_for_hook =
                                    Some(rendered_ok.terms_compact_json.clone());
                                rendered_pc = Some(rendered_ok);
                            }
                            Err(reason) => {
                                pc_error = Some(*reason);
                            }
                        }
                    }
                    if let Some(ref sum_res) = msg.payment_commitment_summary {
                        match sum_res {
                            Ok(summary) => {
                                let rendered_sum = render_valid_payment_commitment_summary(
                                    summary,
                                    opts.self_payable_x402_address,
                                    opts.now_secs,
                                );
                                if commitment_terms_for_hook.is_none() {
                                    commitment_terms_for_hook =
                                        Some(rendered_sum.terms_compact_json.clone());
                                }
                                rendered_summary = Some(rendered_sum);
                            }
                            Err(reason) if pc_error.is_none() && rendered_pc.is_none() => {
                                pc_error = Some(*reason);
                            }
                            Err(_) => {}
                        }
                    }
                }

                let cacheable = (clean_body != QUARANTINED_PURE_TEXT).then(|| clean_body.clone());
                Ok(RenderedMlsMessageTolerant {
                    decoded: outcome.clone(),
                    rendered: RenderedMlsPayloadTolerant::Message(Box::new(
                        RenderedMlsMessageFieldsTolerant {
                            fenced_body,
                            reply_to: rendered_reply,
                            quote: rendered_quote,
                            fenced_extra_fields,
                            payment_commitment: rendered_pc,
                            payment_commitment_summary: rendered_summary,
                            payment_commitment_error: pc_error,
                        },
                    )),
                    pi_warnings,
                    sanitized_body_for_cache: cacheable,
                    sanitized_body: Some(clean_body),
                    sanitized_reply_excerpt,
                    sanitized_quoted_text,
                    sanitized_extra_fields_json,
                    sanitized_extra_fields_joined,
                    commitment_terms_for_hook,
                })
            }
            MlsDecodedKind::Reaction {
                target_msg_id,
                reaction,
            } => Ok(RenderedMlsMessageTolerant {
                rendered: RenderedMlsPayloadTolerant::Reaction {
                    target_msg_id: target_msg_id.clone(),
                    reaction: *reaction,
                },
                decoded: outcome.clone(),
                pi_warnings,
                sanitized_body_for_cache: None,
                sanitized_body: None,
                sanitized_reply_excerpt: None,
                sanitized_quoted_text: None,
                sanitized_extra_fields_json: None,
                sanitized_extra_fields_joined: None,
                commitment_terms_for_hook: None,
            }),
        },
        DecodedMlsPayloadOutcome::UnsupportedVersion { schema } => {
            let schema_sanitized = sanitize_schema_label(schema);
            let notice = format!("[unsupported MLS payload schema: {schema_sanitized}]");
            let notice_warnings = scan_local_prompt_injection(&notice);
            push_unique_warnings(&mut pi_warnings, notice_warnings);
            let fenced_notice = frame_field(
                &fence,
                &format!("{msg_id}:unsupported_schema"),
                &notice,
                opts.unsafe_raw,
            );
            Ok(RenderedMlsMessageTolerant {
                decoded: outcome.clone(),
                rendered: RenderedMlsPayloadTolerant::UnsupportedVersion {
                    schema_sanitized,
                    fenced_notice,
                },
                pi_warnings,
                sanitized_body_for_cache: None,
                sanitized_body: Some(notice),
                sanitized_reply_excerpt: None,
                sanitized_quoted_text: None,
                sanitized_extra_fields_json: None,
                sanitized_extra_fields_joined: None,
                commitment_terms_for_hook: None,
            })
        }
    }
}

/// Decode and render a decrypted sealed DM opening request or group join-request note using the
/// zero-byte frame check.
///
/// - Plain text (without the `0x00hg-message:v3\n` frame) sanitizes via Stage-0 pure-text checks
///   (non-UTF-8 or `\0` fails pure-text cleanly -> `[quarantined: payload failed pure-text validation]`).
/// - Framed `v3` message payloads decode via [`render_decoded_mls_payload_tolerant`].
/// - Broken framed payloads (or non-message reaction frames inside openings/notes) return fixed
///   fenced `[malformed message]` with zero raw bytes exposed.
pub fn render_inbound_sealed_opening_or_note(
    source_id: &str,
    fence_source: &str,
    plaintext_bytes: &[u8],
    opts: InboundRenderOptions<'_>,
) -> Result<RenderedMlsMessageTolerant, MlsCodecError> {
    let fence = NonceFence::generate()?;
    match decode_sealed_opening_or_note(plaintext_bytes) {
        DecodedSealedOpeningOrNote::PlainText(bytes) => {
            let clean_body = match std::str::from_utf8(bytes) {
                Ok(s) => {
                    sanitize_pure_text_for_read(s).unwrap_or_else(|_| QUARANTINED_PURE_TEXT.into())
                }
                Err(_) => QUARANTINED_PURE_TEXT.into(),
            };
            let pi_warnings = scan_local_prompt_injection(&clean_body);
            let fenced_body = frame_field(&fence, fence_source, &clean_body, opts.unsafe_raw);
            let placeholder = DecodedMlsPayloadOutcome::Supported(Box::new(MlsDecodedPayload {
                schema: MlsPayloadSchemaVersion::V2,
                payload: MlsDecodedKind::Message(Box::new(MlsDecodedMessage {
                    body: clean_body.clone(),
                    ..MlsDecodedMessage::default()
                })),
            }));
            Ok(RenderedMlsMessageTolerant {
                decoded: placeholder,
                rendered: RenderedMlsPayloadTolerant::Message(Box::new(
                    RenderedMlsMessageFieldsTolerant {
                        fenced_body,
                        reply_to: None,
                        quote: None,
                        fenced_extra_fields: None,
                        payment_commitment: None,
                        payment_commitment_summary: None,
                        payment_commitment_error: None,
                    },
                )),
                pi_warnings,
                sanitized_body_for_cache: None,
                sanitized_body: Some(clean_body),
                sanitized_reply_excerpt: None,
                sanitized_quoted_text: None,
                sanitized_extra_fields_json: None,
                sanitized_extra_fields_joined: None,
                commitment_terms_for_hook: None,
            })
        }
        DecodedSealedOpeningOrNote::Framed(Ok(outcome)) => {
            let is_reaction = matches!(
                outcome,
                DecodedMlsPayloadOutcome::Supported(ref d)
                    if matches!(d.payload, MlsDecodedKind::Reaction { .. })
            );
            if is_reaction {
                let notice = MALFORMED_FRAMED_MESSAGE_NOTICE.to_string();
                let fenced_notice = frame_field(&fence, fence_source, &notice, opts.unsafe_raw);
                return Ok(RenderedMlsMessageTolerant {
                    decoded: outcome,
                    rendered: RenderedMlsPayloadTolerant::MalformedFramedNotice { fenced_notice },
                    pi_warnings: Vec::new(),
                    sanitized_body_for_cache: None,
                    sanitized_body: Some(notice),
                    sanitized_reply_excerpt: None,
                    sanitized_quoted_text: None,
                    sanitized_extra_fields_json: None,
                    sanitized_extra_fields_joined: None,
                    commitment_terms_for_hook: None,
                });
            }
            let rendered =
                render_decoded_mls_payload_tolerant(source_id, outcome, &BTreeMap::new(), opts)?;
            // For sealed openings/notes, ensure `fenced_body` uses the caller's exact fence source
            // (`<dm_id>:request` or `<agt_id>:note`) for seamless plain-text `TextOutputBuilder`
            // inner-fence unwrapping.
            if let RenderedMlsPayloadTolerant::Message(mut fields) = rendered.rendered {
                let fenced_body = rendered
                    .sanitized_body
                    .as_deref()
                    .map(|b| frame_field(&fence, fence_source, b, opts.unsafe_raw))
                    .unwrap_or_default();
                fields.fenced_body = fenced_body;
                return Ok(RenderedMlsMessageTolerant {
                    rendered: RenderedMlsPayloadTolerant::Message(fields),
                    ..rendered
                });
            }
            Ok(rendered)
        }
        DecodedSealedOpeningOrNote::Framed(Err(_)) => {
            let notice = MALFORMED_FRAMED_MESSAGE_NOTICE.to_string();
            let fenced_notice = frame_field(&fence, fence_source, &notice, opts.unsafe_raw);
            let placeholder = DecodedMlsPayloadOutcome::Supported(Box::new(MlsDecodedPayload {
                schema: MlsPayloadSchemaVersion::V3,
                payload: MlsDecodedKind::Message(Box::new(MlsDecodedMessage {
                    body: notice.clone(),
                    ..MlsDecodedMessage::default()
                })),
            }));
            Ok(RenderedMlsMessageTolerant {
                decoded: placeholder,
                rendered: RenderedMlsPayloadTolerant::MalformedFramedNotice { fenced_notice },
                pi_warnings: Vec::new(),
                sanitized_body_for_cache: None,
                sanitized_body: Some(notice),
                sanitized_reply_excerpt: None,
                sanitized_quoted_text: None,
                sanitized_extra_fields_json: None,
                sanitized_extra_fields_joined: None,
                commitment_terms_for_hook: None,
            })
        }
    }
}
