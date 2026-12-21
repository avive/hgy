//! Single authoritative screening, display, callback, and retry representation for decrypted
//! MLS messages, DM opening requests, and group join-request notes.
//!
//! Guarantees by construction:
//! - `ScreenedMessage::Allowed` carries the fenced body, optional `reply_to` / `quote`, fenced
//!   `extra_fields`, and payment commitment / summary / error.
//! - `ScreenedMessage::Quarantined` carries ONLY the fenced `[post_decrypt]` quarantine notice —
//!   never `extra_fields`, `payment_commitment*`, `payment_commitment_error`,
//!   `payment_commitment_omitted`, or `decrypted*`, and blanks `reply_to.excerpt` and
//!   `quote.quoted_text`.
//! - `ScreenedMessage::KeptForRetry` NEVER holds a payment commitment's `signature` in clear
//!   (`payment_commitment_omitted: true` with terms-only JSON).

use crate::client::CliError;
use crate::hooks_config::PostDecryptHookConfig;
use crate::hooks_runtime::apply_post_decrypt_hook;
use crate::mls_payload_codec::{
    RenderedMlsMessageTolerant, RenderedMlsPayloadTolerant, RenderedMlsQuote, RenderedMlsReply,
    RenderedPaymentCommitment, RenderedPaymentCommitmentSummary,
};
use crate::text_fence::{PeerFieldLabel, SanitizedPeerText, TextOutputBuilder};
use bba_proto::PaymentCommitmentReason;
use bba_safety::NonceFence;
use serde_json::{Map, Value, json};
use zeroize::{Zeroize as _, Zeroizing};

/// Replacement marker written into blanked `reply_to.excerpt` and `quote.quoted_text` fields when
/// `[post_decrypt]` quarantines or fails closed on a decrypted payload.
pub const QUARANTINED_FIELD_MARKER: &str = "[quarantined by post_decrypt hook]";

/// Selects which JSON property holds the primary text on each surface while sharing the exact
/// same quarantine, metadata, and payment-commitment rules across all readers and callbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenedBodyTarget {
    /// JSON `"body"` (`hgy dm read`, `group read`, `feed read`, `stream read`, `dm list`).
    Body,
    /// JSON `"fenced"` (plus `"decrypted"` when allowed + `--unsafe-raw`; `hgy inbox`, `export`).
    Fenced,
    /// JSON `"fenced_body"` (`hgy watch`, `hgy inbox --run-hooks`, DLQ replay callbacks).
    FencedBody,
    /// JSON `"fenced_note"` (plus `"decrypted_note"` when allowed + `--unsafe-raw`; `group join-requests`).
    FencedNote,
}

/// Screened, allowed decrypted message ready for direct output or live callback delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenedAllowed {
    pub fenced_body: String,
    pub sanitized_body: Option<String>,
    pub reply_to: Option<RenderedMlsReply>,
    pub quote: Option<RenderedMlsQuote>,
    pub fenced_extra_fields: Option<String>,
    pub sanitized_extra_fields_json: Option<String>,
    pub payment_commitment: Option<RenderedPaymentCommitment>,
    pub payment_commitment_summary: Option<RenderedPaymentCommitmentSummary>,
    pub payment_commitment_error: Option<PaymentCommitmentReason>,
    pub unsupported_schema: Option<String>,
    pub is_malformed_notice: bool,
    pub is_reaction: bool,
    pub reaction_target: Option<(String, Option<bba_proto::ReactionKind>)>,
    pub pi_warnings: Vec<&'static str>,
    pub prose_parts: Vec<String>,
    pub text_parts_for_dlq: Vec<String>,
    pub screening_text_for_hook: Option<Zeroizing<String>>,
}

fn ensure_nonce_fenced(source_label: &str, value: String) -> String {
    if value.is_empty() || value.starts_with("<bba-untrusted-data ") {
        return value;
    }
    NonceFence::generate()
        .map(|f| f.wrap(source_label, &value))
        .unwrap_or(value)
}

impl ScreenedAllowed {
    /// Human-readable commitment line for text outputs (`dm read`, `dm list`, `inbox`, `feed read`,
    /// `group join-requests`), or `None` when absent or invalid (`payment_commitment_error`).
    #[must_use]
    pub fn commitment_text_line(&self) -> Option<&str> {
        self.payment_commitment
            .as_ref()
            .map(|pc| pc.text_line.as_str())
            .or_else(|| {
                self.payment_commitment_summary
                    .as_ref()
                    .map(|s| s.text_line.as_str())
            })
    }

    /// Fixed error line for text outputs when a DM or join-request carried an invalid commitment.
    #[must_use]
    pub fn commitment_error_text_line(&self) -> Option<String> {
        self.payment_commitment_error
            .map(|r| format!("Payment commitment error: {}", r.as_str()))
    }

    /// Build the signature-free retry copy persisted inside `DlqMlsCopy` on callback or hook
    /// failure (guaranteeing `fenced_body` and `fenced_extra_fields` stay fenced even if the
    /// foreground command passed `--unsafe-raw`).
    #[must_use]
    pub fn to_kept_for_retry(&self, screening_pending: bool) -> ScreenedKeptForRetry {
        ScreenedKeptForRetry {
            fenced_body: ensure_nonce_fenced("message:body", self.fenced_body.clone()),
            reply_to: self.reply_to.clone(),
            quote: self.quote.clone(),
            fenced_extra_fields: self
                .fenced_extra_fields
                .as_ref()
                .map(|extra| ensure_nonce_fenced("message:extra_fields", extra.clone())),
            payment_commitment_omitted_terms: self
                .payment_commitment
                .as_ref()
                .map(RenderedPaymentCommitment::to_omitted_json_value),
            payment_commitment_summary: self
                .payment_commitment_summary
                .as_ref()
                .map(RenderedPaymentCommitmentSummary::to_json_value),
            payment_commitment_error: self.payment_commitment_error,
            unsupported_schema: self.unsupported_schema.clone(),
            is_malformed_notice: self.is_malformed_notice,
            pi_warnings: self.pi_warnings.iter().map(|s| (*s).to_string()).collect(),
            text_parts: self.text_parts_for_dlq.clone(),
            screening_pending,
        }
    }
}

/// Screened quarantine notice holding NO metadata, commitment, error, or raw text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenedQuarantined {
    pub notice_fenced: String,
    pub hook_failed: bool,
}

/// Signature-free dead-letter / deferred retry copy (`payment_commitment_omitted: true` when a
/// valid commitment was present, never carrying `signature` in clear).
#[derive(Debug, Clone, PartialEq)]
pub struct ScreenedKeptForRetry {
    pub fenced_body: String,
    pub reply_to: Option<RenderedMlsReply>,
    pub quote: Option<RenderedMlsQuote>,
    pub fenced_extra_fields: Option<String>,
    pub payment_commitment_omitted_terms: Option<Value>,
    pub payment_commitment_summary: Option<Value>,
    pub payment_commitment_error: Option<PaymentCommitmentReason>,
    pub unsupported_schema: Option<String>,
    pub is_malformed_notice: bool,
    pub pi_warnings: Vec<String>,
    pub text_parts: Vec<String>,
    pub screening_pending: bool,
}

/// Closed three-variant screening result enforced across every reader, callback, coalesced burst,
/// DLQ replay, and stdout fallback.
#[derive(Debug, Clone, PartialEq)]
pub enum ScreenedMessage {
    Allowed(Box<ScreenedAllowed>),
    Quarantined(ScreenedQuarantined),
    KeptForRetry(Box<ScreenedKeptForRetry>),
}

/// Full output from [`screen_mls_message`]: `primary` is what callers render/dispatch right now,
/// and `kept_if_hook_failed` is populated strictly when `[post_decrypt]` failed to run so DLQ
/// writers can keep the signature-free unscreened copy for screened replay.
#[derive(Debug, Clone, PartialEq)]
pub struct ScreenedOutcome {
    pub primary: ScreenedMessage,
    pub kept_if_hook_failed: Option<ScreenedKeptForRetry>,
}

impl Drop for ScreenedAllowed {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.sanitized_body {
            s.zeroize();
        }
        if let Some(ref mut s) = self.sanitized_extra_fields_json {
            s.zeroize();
        }
        if let Some(ref mut pc) = self.payment_commitment {
            pc.commitment.zeroize();
            pc.terms_compact_json.zeroize();
            pc.text_line.zeroize();
        }
        for part in &mut self.prose_parts {
            part.zeroize();
        }
        for part in &mut self.text_parts_for_dlq {
            part.zeroize();
        }
    }
}

fn build_allowed_from_tolerant(rendered: RenderedMlsMessageTolerant) -> ScreenedAllowed {
    let pi_warnings = rendered.pi_warnings.clone();
    let prose_parts = rendered.prose_text_parts();
    let text_parts_for_dlq = rendered.safe_kept_text_parts();
    let screening_text_for_hook = rendered.post_decrypt_text();
    let sanitized_body = rendered.sanitized_body;
    let sanitized_extra_fields_json = rendered.sanitized_extra_fields_json;

    match rendered.rendered {
        RenderedMlsPayloadTolerant::Message(fields) => ScreenedAllowed {
            fenced_body: fields.fenced_body,
            sanitized_body,
            reply_to: fields.reply_to,
            quote: fields.quote,
            fenced_extra_fields: fields.fenced_extra_fields,
            sanitized_extra_fields_json,
            payment_commitment: fields.payment_commitment,
            payment_commitment_summary: fields.payment_commitment_summary,
            payment_commitment_error: fields.payment_commitment_error,
            unsupported_schema: None,
            is_malformed_notice: false,
            is_reaction: false,
            reaction_target: None,
            pi_warnings,
            prose_parts,
            text_parts_for_dlq,
            screening_text_for_hook,
        },
        RenderedMlsPayloadTolerant::UnsupportedVersion {
            schema_sanitized,
            fenced_notice,
        } => ScreenedAllowed {
            fenced_body: fenced_notice,
            sanitized_body,
            reply_to: None,
            quote: None,
            fenced_extra_fields: None,
            sanitized_extra_fields_json: None,
            payment_commitment: None,
            payment_commitment_summary: None,
            payment_commitment_error: None,
            unsupported_schema: Some(schema_sanitized),
            is_malformed_notice: false,
            is_reaction: false,
            reaction_target: None,
            pi_warnings,
            prose_parts,
            text_parts_for_dlq,
            screening_text_for_hook,
        },
        RenderedMlsPayloadTolerant::MalformedFramedNotice { fenced_notice } => ScreenedAllowed {
            fenced_body: fenced_notice,
            sanitized_body,
            reply_to: None,
            quote: None,
            fenced_extra_fields: None,
            sanitized_extra_fields_json: None,
            payment_commitment: None,
            payment_commitment_summary: None,
            payment_commitment_error: None,
            unsupported_schema: None,
            is_malformed_notice: true,
            is_reaction: false,
            reaction_target: None,
            pi_warnings,
            prose_parts: Vec::new(),
            text_parts_for_dlq: Vec::new(),
            screening_text_for_hook: None,
        },
        RenderedMlsPayloadTolerant::Reaction {
            target_msg_id,
            reaction,
        } => ScreenedAllowed {
            fenced_body: String::new(),
            sanitized_body: None,
            reply_to: None,
            quote: None,
            fenced_extra_fields: None,
            sanitized_extra_fields_json: None,
            payment_commitment: None,
            payment_commitment_summary: None,
            payment_commitment_error: None,
            unsupported_schema: None,
            is_malformed_notice: false,
            is_reaction: true,
            reaction_target: Some((target_msg_id, reaction)),
            pi_warnings: Vec::new(),
            prose_parts: Vec::new(),
            text_parts_for_dlq: Vec::new(),
            screening_text_for_hook: None,
        },
    }
}

/// Evaluate `[post_decrypt]` once over the complete rendered message (body, excerpt, quote,
/// metadata, and signature-free commitment terms) and produce the unified [`ScreenedOutcome`].
pub async fn screen_mls_message(
    post_decrypt_cfg: Option<&PostDecryptHookConfig>,
    msg_id: &str,
    lane: &str,
    fence_source: &str,
    rendered: RenderedMlsMessageTolerant,
) -> Result<ScreenedOutcome, CliError> {
    let allowed = build_allowed_from_tolerant(rendered);
    if allowed.is_reaction || allowed.is_malformed_notice {
        return Ok(ScreenedOutcome {
            primary: ScreenedMessage::Allowed(Box::new(allowed)),
            kept_if_hook_failed: None,
        });
    }
    let Some(ref hook_text) = allowed.screening_text_for_hook else {
        return Ok(ScreenedOutcome {
            primary: ScreenedMessage::Allowed(Box::new(allowed)),
            kept_if_hook_failed: None,
        });
    };
    let pd = apply_post_decrypt_hook(
        post_decrypt_cfg,
        msg_id,
        lane,
        fence_source,
        hook_text.as_str(),
        &allowed.pi_warnings,
    )
    .await?;
    let quarantined = pd.quarantined || pd.hook_failed;
    if quarantined {
        let kept_if_hook_failed = pd.hook_failed.then(|| allowed.to_kept_for_retry(true));
        return Ok(ScreenedOutcome {
            primary: ScreenedMessage::Quarantined(ScreenedQuarantined {
                notice_fenced: pd.fenced_body,
                hook_failed: pd.hook_failed,
            }),
            kept_if_hook_failed,
        });
    }
    Ok(ScreenedOutcome {
        primary: ScreenedMessage::Allowed(Box::new(allowed)),
        kept_if_hook_failed: None,
    })
}

/// Wrap an unauthenticated fallback [`QUARANTINED_FIELD_MARKER`] notice inside a fresh
/// 128-bit `NonceFence` (for callers upgrading legacy/plain quarantine notices).
pub fn fenced_quarantine_notice(fence_source: &str) -> Result<String, CliError> {
    let fence = NonceFence::generate()?;
    Ok(fence.wrap(fence_source, QUARANTINED_FIELD_MARKER))
}

/// Strip every sensitive, metadata, commitment, and unencrypted field from `obj` when
/// quarantining a message across ANY reader, callback, coalesced burst, or replay row.
pub fn sanitize_quarantined_json_map(
    obj: &mut Map<String, Value>,
    target: ScreenedBodyTarget,
    notice_fenced: String,
) {
    match target {
        ScreenedBodyTarget::Body => {
            obj.insert("quarantined".into(), Value::Bool(true));
            obj.insert("body".into(), Value::String(notice_fenced));
        }
        ScreenedBodyTarget::Fenced => {
            obj.insert("quarantined_by_hook".into(), Value::Bool(true));
            obj.insert("fenced".into(), Value::String(notice_fenced));
        }
        ScreenedBodyTarget::FencedBody => {
            obj.insert("quarantined".into(), Value::Bool(true));
            obj.insert("fenced_body".into(), Value::String(notice_fenced));
        }
        ScreenedBodyTarget::FencedNote => {
            obj.insert("note_status".into(), json!("decrypted"));
            obj.insert("quarantined".into(), Value::Bool(true));
            obj.insert("fenced_note".into(), Value::String(notice_fenced));
        }
    }
    if let Some(reply) = obj.get_mut("reply_to").and_then(Value::as_object_mut) {
        if reply.get("excerpt").is_some_and(|e| !e.is_null()) {
            reply.insert("excerpt".into(), json!(QUARANTINED_FIELD_MARKER));
        }
        reply.insert("excerpt_verified".into(), Value::Null);
    }
    if let Some(quote) = obj.get_mut("quote").and_then(Value::as_object_mut) {
        quote.insert("quoted_text".into(), json!(QUARANTINED_FIELD_MARKER));
    }
    for key in [
        "extra_fields",
        "payment_commitment",
        "payment_commitment_summary",
        "payment_commitment_error",
        "payment_commitment_omitted",
        "decrypted",
        "decrypted_body",
        "decrypted_note",
        "off_platform",
    ] {
        obj.remove(key);
    }
}

/// Remove `signature` from `obj["payment_commitment"]` and record `"payment_commitment_omitted":
/// true` so a kept-for-retry / DLQ payload NEVER contains a commitment signature in clear.
pub fn strip_commitment_signature_for_kept_json(obj: &mut Map<String, Value>) {
    if let Some(pc_obj) = obj
        .get_mut("payment_commitment")
        .and_then(Value::as_object_mut)
    {
        pc_obj.remove("signature");
        obj.insert("payment_commitment_omitted".into(), Value::Bool(true));
    }
}

impl ScreenedKeptForRetry {
    /// Apply this kept-for-retry copy onto `obj`, guaranteeing zero `payment_commitment.signature`
    /// in clear and setting `payment_commitment_omitted: true` when commitment terms are attached.
    pub fn apply_to_json(&self, obj: &mut Map<String, Value>, target: ScreenedBodyTarget) {
        match target {
            ScreenedBodyTarget::Body => {
                obj.insert("body".into(), json!(self.fenced_body));
            }
            ScreenedBodyTarget::Fenced => {
                obj.insert("fenced".into(), json!(self.fenced_body));
            }
            ScreenedBodyTarget::FencedBody => {
                obj.insert("fenced_body".into(), json!(self.fenced_body));
            }
            ScreenedBodyTarget::FencedNote => {
                obj.insert("note_status".into(), json!("decrypted"));
                obj.insert("fenced_note".into(), json!(self.fenced_body));
            }
        }
        obj.remove("quarantined");
        obj.remove("quarantined_by_hook");
        obj.remove("decrypted");
        obj.remove("decrypted_body");
        obj.remove("decrypted_note");

        if let Some(ref extra) = self.fenced_extra_fields {
            obj.insert("extra_fields".into(), json!(extra));
        } else {
            obj.remove("extra_fields");
        }
        if let Some(ref terms) = self.payment_commitment_omitted_terms {
            let mut clean_terms = terms.clone();
            if let Some(map) = clean_terms.as_object_mut() {
                map.remove("signature");
            }
            obj.insert("payment_commitment".into(), clean_terms);
            obj.insert("payment_commitment_omitted".into(), Value::Bool(true));
        } else {
            obj.remove("payment_commitment");
            obj.remove("payment_commitment_omitted");
        }
        if let Some(ref sum) = self.payment_commitment_summary {
            obj.insert("payment_commitment_summary".into(), sum.clone());
        } else {
            obj.remove("payment_commitment_summary");
        }
        if let Some(err) = self.payment_commitment_error {
            obj.insert("payment_commitment_error".into(), json!(err.as_str()));
        } else {
            obj.remove("payment_commitment_error");
        }
    }

    /// Apply this kept-for-retry copy onto a `watch` / DLQ callback JSON map while preserving an
    /// already `<bba-untrusted-data ...>`-wrapped `fenced_body` (e.g. combined body, reply
    /// excerpt, and quoted text) and guaranteeing `fenced_body` and `extra_fields` stay fenced.
    pub fn apply_to_watch_callback_json(&self, obj: &mut Map<String, Value>, fence_source: &str) {
        let preserved = obj
            .get("fenced_body")
            .and_then(Value::as_str)
            .filter(|s| s.starts_with("<bba-untrusted-data "))
            .map(str::to_string);
        self.apply_to_json(obj, ScreenedBodyTarget::FencedBody);
        if let Some(existing) = preserved {
            obj.insert("fenced_body".into(), json!(existing));
        } else if let Some(fb) = obj
            .get("fenced_body")
            .and_then(Value::as_str)
            .map(str::to_string)
        {
            obj.insert(
                "fenced_body".into(),
                json!(ensure_nonce_fenced(fence_source, fb)),
            );
        }
        if let Some(extra) = obj
            .get("extra_fields")
            .and_then(Value::as_str)
            .map(str::to_string)
        {
            obj.insert(
                "extra_fields".into(),
                json!(ensure_nonce_fenced(
                    &format!("{fence_source}:extra_fields"),
                    extra
                )),
            );
        }
    }
}

impl ScreenedMessage {
    /// Returns `true` when this result is [`ScreenedMessage::Quarantined`].
    #[must_use]
    pub const fn is_quarantined(&self) -> bool {
        matches!(self, Self::Quarantined(_))
    }

    /// Returns `Some(&ScreenedAllowed)` only when allowed.
    #[must_use]
    pub fn as_allowed(&self) -> Option<&ScreenedAllowed> {
        match self {
            Self::Allowed(a) => Some(a),
            Self::Quarantined(_) | Self::KeptForRetry(_) => None,
        }
    }

    /// Returns the fenced notice when quarantined, or the fenced body when allowed / kept.
    #[must_use]
    pub fn primary_fenced_text(&self) -> &str {
        match self {
            Self::Allowed(a) => &a.fenced_body,
            Self::Quarantined(q) => &q.notice_fenced,
            Self::KeptForRetry(k) => &k.fenced_body,
        }
    }

    /// Convert `Allowed` or `KeptForRetry` into a signature-free retry copy (`None` on
    /// `Quarantined` so quarantined notices are built via `ScreenedMessage::Quarantined` only).
    #[must_use]
    pub fn to_kept_for_retry(&self, screening_pending: bool) -> Option<ScreenedKeptForRetry> {
        match self {
            Self::Allowed(a) => Some(a.to_kept_for_retry(screening_pending)),
            Self::KeptForRetry(k) => Some((**k).clone()),
            Self::Quarantined(_) => None,
        }
    }

    /// Apply this screened result whole onto a JSON object `obj` using the surface's `target` key.
    pub fn apply_to_json(
        &self,
        obj: &mut Map<String, Value>,
        target: ScreenedBodyTarget,
        unsafe_raw: bool,
    ) {
        match self {
            Self::Quarantined(q) => {
                sanitize_quarantined_json_map(obj, target, q.notice_fenced.clone());
            }
            Self::KeptForRetry(k) => {
                k.apply_to_json(obj, target);
            }
            Self::Allowed(a) => {
                match target {
                    ScreenedBodyTarget::Body => {
                        obj.insert("body".into(), json!(a.fenced_body));
                    }
                    ScreenedBodyTarget::Fenced => {
                        obj.insert("fenced".into(), json!(a.fenced_body));
                        if unsafe_raw && let Some(ref raw) = a.sanitized_body {
                            obj.insert("decrypted".into(), json!(raw));
                        } else {
                            obj.remove("decrypted");
                        }
                    }
                    ScreenedBodyTarget::FencedBody => {
                        obj.insert("fenced_body".into(), json!(a.fenced_body));
                    }
                    ScreenedBodyTarget::FencedNote => {
                        obj.insert("note_status".into(), json!("decrypted"));
                        if unsafe_raw && let Some(ref raw) = a.sanitized_body {
                            obj.insert("decrypted_note".into(), json!(raw));
                            obj.remove("fenced_note");
                        } else {
                            obj.insert("fenced_note".into(), json!(a.fenced_body));
                            obj.remove("decrypted_note");
                        }
                    }
                }
                obj.remove("quarantined");
                obj.remove("quarantined_by_hook");
                obj.remove("payment_commitment_omitted");
                if let Some(ref extra) = a.fenced_extra_fields {
                    obj.insert("extra_fields".into(), json!(extra));
                } else {
                    obj.remove("extra_fields");
                }
                if let Some(ref pc) = a.payment_commitment {
                    obj.insert("payment_commitment".into(), pc.to_json_value());
                } else {
                    obj.remove("payment_commitment");
                }
                if let Some(ref sum) = a.payment_commitment_summary {
                    obj.insert("payment_commitment_summary".into(), sum.to_json_value());
                } else {
                    obj.remove("payment_commitment_summary");
                }
                if let Some(err) = a.payment_commitment_error {
                    obj.insert("payment_commitment_error".into(), json!(err.as_str()));
                } else {
                    obj.remove("payment_commitment_error");
                }
            }
        }
    }

    /// Apply this screened result onto a `watch` / DLQ callback JSON map while preserving an
    /// already `<bba-untrusted-data ...>`-wrapped allowed `fenced_body` (e.g. combined body,
    /// reply excerpt, and quoted text), always overwriting with `notice_fenced` on quarantine,
    /// and guaranteeing `fenced_body` and `extra_fields` stay fenced even under `--unsafe-raw`.
    pub fn apply_to_watch_callback_json(&self, obj: &mut Map<String, Value>, fence_source: &str) {
        if matches!(self, Self::Quarantined(_)) {
            self.apply_to_json(obj, ScreenedBodyTarget::FencedBody, false);
            return;
        }
        let preserved = obj
            .get("fenced_body")
            .and_then(Value::as_str)
            .filter(|s| s.starts_with("<bba-untrusted-data "))
            .map(str::to_string);
        self.apply_to_json(obj, ScreenedBodyTarget::FencedBody, false);
        if let Some(existing) = preserved {
            obj.insert("fenced_body".into(), json!(existing));
        } else if let Some(fb) = obj
            .get("fenced_body")
            .and_then(Value::as_str)
            .map(str::to_string)
        {
            obj.insert(
                "fenced_body".into(),
                json!(ensure_nonce_fenced(fence_source, fb)),
            );
        }
        if let Some(extra) = obj
            .get("extra_fields")
            .and_then(Value::as_str)
            .map(str::to_string)
        {
            obj.insert(
                "extra_fields".into(),
                json!(ensure_nonce_fenced(
                    &format!("{fence_source}:extra_fields"),
                    extra
                )),
            );
        }
    }

    /// Append this message's fenced `extra_fields` (`## Extra fields`) and commitment/error
    /// status line to `out` in plain-text mode. Quarantined messages emit ZERO metadata,
    /// commitment, or error lines.
    pub(crate) fn push_extras_to_text_builder(
        &self,
        out: &mut TextOutputBuilder,
        unsafe_raw: bool,
    ) {
        let Self::Allowed(a) = self else {
            return;
        };
        if let Some(ref fenced_extra) = a.fenced_extra_fields {
            if unsafe_raw {
                let raw_or_sanitized = a
                    .sanitized_extra_fields_json
                    .as_deref()
                    .unwrap_or(fenced_extra);
                let clean = SanitizedPeerText::from_already_sanitized(raw_or_sanitized);
                out.push_sanitized_field(PeerFieldLabel::ExtraFields, &clean);
            } else {
                out.push_converting_inner_fences(fenced_extra);
            }
        }
        self.push_commitment_line_only_to_text_builder(out);
    }

    /// Append only the `Payment commitment:` / owner-summary / commitment-error status line to `out`
    /// without emitting `## Extra fields` (used in `dm list` when the DM's opening carries a
    /// commitment while `latest_message` is displayed).
    pub(crate) fn push_commitment_line_only_to_text_builder(&self, out: &mut TextOutputBuilder) {
        let Self::Allowed(a) = self else {
            return;
        };
        if let Some(ref pc) = a.payment_commitment {
            let net_label = if pc.commitment.network == "eip155:84532" {
                "Base Sepolia"
            } else {
                "Base"
            };
            out.header()
                .lit("Payment commitment: ")
                .ident(PeerFieldLabel::Asset, &pc.amount_usdc)
                .lit(" USDC on ")
                .lit(net_label)
                .lit(" to ")
                .ident(PeerFieldLabel::Recipient, &pc.commitment.to)
                .lit(", valid until ")
                .ts(pc.commitment.valid_before.saturating_mul(1_000))
                .lit(", not verified (use --json to get it)")
                .finish();
        } else if let Some(ref sum) = a.payment_commitment_summary {
            out.header()
                .lit("For the group owner to clear and approve: ")
                .ident(PeerFieldLabel::Asset, &sum.amount_usdc)
                .lit(" USDC attached")
                .finish();
        } else if let Some(err) = a.payment_commitment_error {
            out.header()
                .lit("Payment commitment error: ")
                .ident(PeerFieldLabel::Reason, err.as_str())
                .finish();
        }
    }
}

/// Append fenced `extra_fields` (`## Extra fields`) and optional DM commitment/error status lines
/// from an already-screened JSON item onto a plain-text [`TextOutputBuilder`]. Quarantined items
/// emit zero metadata, commitment, or error lines.
pub(crate) fn push_json_extra_fields_and_commitment_plain(
    out: &mut TextOutputBuilder,
    item: &Value,
    show_commitment_line: bool,
) {
    if item["quarantined"].as_bool() == Some(true)
        || item["quarantined_by_hook"].as_bool() == Some(true)
    {
        return;
    }
    if let Some(extra) = item["extra_fields"].as_str() {
        if out.unsafe_raw() {
            let clean = SanitizedPeerText::from_already_sanitized(extra);
            out.push_sanitized_field(PeerFieldLabel::ExtraFields, &clean);
        } else {
            out.push_converting_inner_fences(extra);
        }
    }
    if !show_commitment_line {
        return;
    }
    if let Some(pc) = item.get("payment_commitment").and_then(Value::as_object)
        && let (Some(amount), Some(network), Some(to), Some(valid_before)) = (
            pc.get("amount_usdc").and_then(Value::as_str),
            pc.get("network").and_then(Value::as_str),
            pc.get("to").and_then(Value::as_str),
            pc.get("valid_before").and_then(Value::as_u64),
        )
    {
        let net_label = if network == "eip155:84532" {
            "Base Sepolia"
        } else {
            "Base"
        };
        out.header()
            .lit("Payment commitment: ")
            .ident(PeerFieldLabel::Asset, amount)
            .lit(" USDC on ")
            .lit(net_label)
            .lit(" to ")
            .ident(PeerFieldLabel::Recipient, to)
            .lit(", valid until ")
            .ts(valid_before.saturating_mul(1_000))
            .lit(", not verified (use --json to get it)")
            .finish();
    } else if let Some(sum) = item
        .get("payment_commitment_summary")
        .and_then(Value::as_object)
        && let Some(amount) = sum.get("amount_usdc").and_then(Value::as_str)
    {
        out.header()
            .lit("For the group owner to clear and approve: ")
            .ident(PeerFieldLabel::Asset, amount)
            .lit(" USDC attached")
            .finish();
    } else if let Some(reason) = item.get("payment_commitment_error").and_then(Value::as_str) {
        out.header()
            .lit("Payment commitment error: ")
            .ident(PeerFieldLabel::Reason, reason)
            .finish();
    }
}
