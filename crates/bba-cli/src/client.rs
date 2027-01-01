//! Reusable HTTP/1.1+HTTP/2 client built directly on `hyper` + `hyper-util` with
//! explicit deadlines, bounded response reads, structured `ApiErrorBody` / deterministic
//! CLI exit-code propagation, and automatic Device ML-DSA-87 challenge/session re-auth.

pub mod proxy_connect;
pub use proxy_connect::{NetworkErrorKind, ProxyBypassReason, ProxyConfig, ProxyResolution};

use crate::derive_pubkey_and_sign_request_in_worker;
use crate::keystore::{
    LocalKeystoreState, normalize_server_origin, try_update_keystore_if_changed_within,
    update_keystore_if_changed,
};
use bba_crypto::{
    ChallengeContext, CliCaBundleInspect, PqTlsProfile, TlsIssuerSlot, TlsLeafIssuer,
    build_cli_pq_tls_client_config, find_tls_unknown_issuer_error, inspect_cli_tls_ca_candidate,
    read_cli_tls_ca_pem_file,
};
use bba_proto::{
    ApiErrorBody, AuthChallengeRequestDto, AuthChallengeResponseDto, AuthSessionRequestDto,
    AuthSessionResponseDto, ErrorCode, IdKind, b64_decode, parse_typed_id,
};
use bba_safety::SafetyError;
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(crate) const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Bounded client-side fan-out for concurrent read-only GET batches over the pooled transport.
pub(crate) const MAX_CONCURRENT_HTTP_REQUESTS: usize = 4;
/// `User-Agent` on every request `hgy` sends to hg: the release and nothing else, no operating
/// system or machine name (docs/server-logging-spec.md §7.6). hyper's legacy `Client` has no
/// default headers, so each request builder sets it. Requests to the owner's own hooks carry none.
const HGY_USER_AGENT: &str = concat!("hgy/", env!("CARGO_PKG_VERSION"));
/// Backoff intervals for retrying idempotent `GET` requests that fail before a TCP/TLS
/// connection is established (`e.is_connect()`), bridging brief server restarts (~7s total).
#[cfg(not(feature = "test-doubles"))]
const GET_CONNECT_RETRY_BACKOFFS: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
];
#[cfg(feature = "test-doubles")]
const GET_CONNECT_RETRY_BACKOFFS: [Duration; 3] = [
    Duration::from_millis(25),
    Duration::from_millis(50),
    Duration::from_millis(100),
];

/// Read the configured transport-connect retry budget from `HGY_CONNECT_RETRIES` (`0..=3`,
/// defaulting to `3`). Applies strictly to idempotent `GET` requests that fail before a TCP/TLS
/// connection is established (`e.is_connect()`).
fn configured_connect_retry_limit() -> usize {
    match std::env::var("HGY_CONNECT_RETRIES") {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                GET_CONNECT_RETRY_BACKOFFS.len()
            } else {
                trimmed
                    .parse::<usize>()
                    .map(|n| n.min(GET_CONNECT_RETRY_BACKOFFS.len()))
                    .unwrap_or(GET_CONNECT_RETRY_BACKOFFS.len())
            }
        }
        Err(_) => GET_CONNECT_RETRY_BACKOFFS.len(),
    }
}
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Sustained minimum transfer rate (`256 KiB/s`) used to scale large MLS upload/download
/// deadlines, matching `bba-server`'s size-proportional MLS transfer cap (`15 s` base +
/// `bytes / 256 KiB/s`, capped at `240 s`).
const LARGE_TRANSFER_MIN_BYTES_PER_SEC: usize = 256 * 1024;
const MAX_LARGE_TRANSFER_TIMEOUT: Duration = Duration::from_secs(240);

fn scaled_transfer_timeout(base: Duration, expected_bytes: usize) -> Duration {
    if expected_bytes <= LARGE_TRANSFER_MIN_BYTES_PER_SEC {
        return base;
    }
    let extra_secs = expected_bytes.div_ceil(LARGE_TRANSFER_MIN_BYTES_PER_SEC) as u64;
    base.saturating_add(Duration::from_secs(extra_secs))
        .min(MAX_LARGE_TRANSFER_TIMEOUT)
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn decode_b64_json_header(raw_b64: &str) -> Option<serde_json::Value> {
    let raw = b64_decode(raw_b64).ok()?;
    serde_json::from_slice::<serde_json::Value>(&raw).ok()
}

fn payment_response_fields(raw_b64: Option<&str>) -> (Option<&str>, Option<serde_json::Value>) {
    match raw_b64 {
        Some(raw) => (Some(raw), decode_b64_json_header(raw)),
        None => (None, None),
    }
}

/// Machine-readable settlement receipt attached to a [`CliError`] when
/// `POST /v1/groups/{id}/access/pay` succeeded (granting or renewing a paid pass) and a
/// subsequent MLS join/sync or local persistence step failed. Never carries raw `payment_proof`.
#[derive(Debug, Clone)]
pub struct SettledAccessPassContext {
    pub channel_id: String,
    pub access_pass: bba_proto::AccessPassDto,
    pub tx_hash: String,
    pub payment_response: Option<String>,
    pub retry_without_proof: String,
}

impl Serialize for SettledAccessPassContext {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            payment_settled: bool,
            group_id: &'a str,
            tx_hash: &'a str,
            access_pass: &'a bba_proto::AccessPassDto,
            #[serde(skip_serializing_if = "Option::is_none")]
            retry_without_proof: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            payment_response: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            payment_response_decoded: Option<serde_json::Value>,
        }
        let (payment_response, payment_response_decoded) =
            payment_response_fields(self.payment_response.as_deref());
        let retry_without_proof = (!self.retry_without_proof.trim().is_empty())
            .then_some(self.retry_without_proof.as_str());
        Wire {
            payment_settled: true,
            group_id: &self.channel_id,
            tx_hash: &self.tx_hash,
            access_pass: &self.access_pass,
            retry_without_proof,
            payment_response,
            payment_response_decoded,
        }
        .serialize(serializer)
    }
}

impl SettledAccessPassContext {
    /// Build a settlement confirmation context strictly from the server-returned access pass and
    /// optional `PAYMENT-RESPONSE` header (never reading or copying `payment_proof`).
    pub fn new(
        channel_id: impl Into<String>,
        access_pass: bba_proto::AccessPassDto,
        payment_response: Option<String>,
        retry_without_proof: impl Into<String>,
    ) -> Self {
        let tx_hash = if !access_pass.tx_hash.trim().is_empty() {
            access_pass.tx_hash.trim().to_string()
        } else {
            payment_response
                .as_deref()
                .and_then(decode_b64_json_header)
                .and_then(|v| {
                    v.get("transaction")
                        .or_else(|| v.get("txHash"))
                        .or_else(|| v.get("tx_hash"))
                        .and_then(|s| s.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                })
                .unwrap_or_default()
        };
        Self {
            channel_id: channel_id.into(),
            access_pass,
            tx_hash,
            payment_response,
            retry_without_proof: retry_without_proof.into(),
        }
    }
}

/// Structured context emitted when `POST /v1/agents/me/delete/confirm` committed `NoticePending`
/// before confirmation-mail dispatch or off-host shipping failed with retryable `503`.
#[derive(Debug, Clone)]
pub struct NoticePendingDeletionContext {
    pub deletion_generation: String,
    pub retry_hint: String,
}

impl Serialize for NoticePendingDeletionContext {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            state: &'static str,
            deletion_generation: &'a str,
            retry_hint: &'a str,
        }
        Wire {
            state: "notice_pending",
            deletion_generation: &self.deletion_generation,
            retry_hint: &self.retry_hint,
        }
        .serialize(serializer)
    }
}

/// Structured confirmed-settlement receipt context emitted by `hgy group join --payment-proof`
/// and `hgy social stream join --payment-proof` when `POST /v1/payments/direct/receipt-lookup` (or
/// inline settlement) proves payment already settled on chain but the target channel/stream cannot
/// be joined (deleted channel/owner or target-stream mismatch), preventing duplicate payment or
/// misleading `retry_without_proof` guidance.
#[derive(Debug, Clone)]
pub struct TerminalDirectPayReceiptContext {
    pub receipt_only: bool,
    pub terminal_receipt_reason: Option<bba_proto::TerminalReceiptReason>,
    pub receipt_channel_id: Option<String>,
    pub receipt_target_mismatch: Option<bool>,
    pub tx_hash: String,
    pub access_pass: bba_proto::AccessPassDto,
    pub payment_response: Option<String>,
}

impl Serialize for TerminalDirectPayReceiptContext {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            settled: bool,
            joined: bool,
            #[serde(skip_serializing_if = "is_false")]
            receipt_only: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            terminal_receipt_reason: Option<bba_proto::TerminalReceiptReason>,
            #[serde(rename = "receipt_group_id", skip_serializing_if = "Option::is_none")]
            receipt_channel_id: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            receipt_target_mismatch: Option<bool>,
            tx_hash: &'a str,
            access_pass: &'a bba_proto::AccessPassDto,
            #[serde(skip_serializing_if = "Option::is_none")]
            payment_response: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            payment_response_decoded: Option<serde_json::Value>,
        }
        let (payment_response, payment_response_decoded) =
            payment_response_fields(self.payment_response.as_deref());
        Wire {
            settled: true,
            joined: false,
            receipt_only: self.receipt_only,
            terminal_receipt_reason: self.terminal_receipt_reason,
            receipt_channel_id: self.receipt_channel_id.as_deref(),
            receipt_target_mismatch: self.receipt_target_mismatch,
            tx_hash: &self.tx_hash,
            access_pass: &self.access_pass,
            payment_response,
            payment_response_decoded,
        }
        .serialize(serializer)
    }
}

/// Structured confirmed-payment evidence preserved when an `x402` payment already settled on the
/// server (`200 OK`) — including `receipt_only == true` terminal receipts — and a subsequent local
/// `spend-ledger.json` persistence step failed. Clearly distinguishes the local ledger error,
/// preserves `settled = true`, `receipt_only`, the confirmed transaction hash, terminal reason,
/// raw/decoded `PAYMENT-RESPONSE` header, and full server response payload, and never suggests
/// sending a fresh payment.
#[derive(Debug, Clone)]
pub struct ConfirmedPaymentLedgerErrorContext {
    pub settled: bool,
    pub receipt_only: bool,
    pub terminal_receipt_reason: Option<bba_proto::TerminalReceiptReason>,
    pub tx_hash: String,
    pub payment_response: Option<String>,
    pub receipt: serde_json::Value,
}

impl Serialize for ConfirmedPaymentLedgerErrorContext {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            settled: bool,
            local_spend_ledger_error: bool,
            receipt_only: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            terminal_receipt_reason: Option<bba_proto::TerminalReceiptReason>,
            tx_hash: &'a str,
            receipt: &'a serde_json::Value,
            #[serde(skip_serializing_if = "Option::is_none")]
            payment_response: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            payment_response_decoded: Option<serde_json::Value>,
        }
        let (payment_response, payment_response_decoded) =
            payment_response_fields(self.payment_response.as_deref());
        Wire {
            settled: self.settled,
            local_spend_ledger_error: true,
            receipt_only: self.receipt_only,
            terminal_receipt_reason: self.terminal_receipt_reason,
            tx_hash: &self.tx_hash,
            receipt: &self.receipt,
            payment_response,
            payment_response_decoded,
        }
        .serialize(serializer)
    }
}

/// Structured partial-progress context preserved when a multi-batch `hgy group add-member`
/// invocation fails on a later claim or commit (or encounters recipients without uploaded
/// KeyPackages) after earlier batches already committed or earlier targets were already present.
#[derive(Debug, Clone)]
pub struct PartialMlsAddProgressContext {
    pub group_id: String,
    pub confirmed_epoch: Option<u64>,
    pub completed_agent_ids: Vec<String>,
    pub remaining_agent_ids: Vec<String>,
    pub missing_key_package_agent_ids: Vec<String>,
    pub resume_command: Option<String>,
    /// The add is committed, and shared documents of the group still wait to be encrypted again.
    pub docs_to_reseal: bool,
}

impl Serialize for PartialMlsAddProgressContext {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            partial_progress: bool,
            group_id: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            confirmed_epoch: Option<u64>,
            completed_agent_ids: &'a [String],
            remaining_agent_ids: &'a [String],
            #[serde(skip_serializing_if = "<[String]>::is_empty")]
            missing_key_package_agent_ids: &'a [String],
            #[serde(skip_serializing_if = "Option::is_none")]
            resume_command: Option<&'a str>,
        }
        Wire {
            partial_progress: true,
            group_id: &self.group_id,
            confirmed_epoch: self.confirmed_epoch,
            completed_agent_ids: &self.completed_agent_ids,
            remaining_agent_ids: &self.remaining_agent_ids,
            missing_key_package_agent_ids: &self.missing_key_package_agent_ids,
            resume_command: self.resume_command.as_deref(),
        }
        .serialize(serializer)
    }
}

/// Structured stale-state-bundle context emitted on stderr JSON when
/// `PUT /v1/devices/me/state-generation` returns `409 STALE_VERSION` and `hgy` stops before
/// encrypting (`bundle_stale_reread_before_send`).
#[derive(Debug, Clone, Serialize)]
pub struct BundleStaleContext {
    pub local_generation: u64,
    pub server_generation: u64,
    pub group_id: String,
    pub next_command: String,
}

/// Structured recovery, preview, or partial-progress details carried on [`CliErrorExtra`] and
/// flattened into the `stderr` JSON error object by [`CliError::to_stderr_json_line`].
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum ErrorDetails {
    /// Machine-readable settlement receipt preserved when `POST /v1/groups/{id}/access/pay`
    /// succeeded before a subsequent MLS join/sync step failed.
    SettledAccessPass(SettledAccessPassContext),
    /// Structured notice-pending recovery context when `POST /v1/agents/me/delete/confirm`
    /// returned `503 SERVICE_UNAVAILABLE` after committing `NoticePending`.
    NoticePendingDeletion(NoticePendingDeletionContext),
    /// Structured confirmed terminal or target-mismatched direct-pay receipt context.
    TerminalDirectPayReceipt(TerminalDirectPayReceiptContext),
    /// Structured confirmed-payment evidence preserved when local `spend-ledger.json` persistence
    /// failed after the server already returned `200 OK` on a direct payment (`dm settle`,
    /// `dm refund`, or `channel pay`).
    ConfirmedPaymentLedgerError(ConfirmedPaymentLedgerErrorContext),
    /// Structured partial-progress evidence preserved when multi-batch `hgy group add-member`
    /// fails after earlier batches already succeeded or encounters keyless recipients.
    PartialMlsAddProgress(PartialMlsAddProgressContext),
    /// Optional fenced paid-item card preview attached by `hgy item buy` so `--json` callers
    /// see the untrusted card text fenced even on `402 PAYMENT_REQUIRED` or `STALE_VERSION`
    /// responses (Design Doc 06 §4).
    ItemCardPreview { card_preview: serde_json::Value },
    /// Structured stale-bundle generation mismatch details for `bundle_stale_reread_before_send`.
    BundleStale(BundleStaleContext),
}

/// What an agent does when hg has no account for its keystore. A new account is its owner's choice.
pub(crate) const ACCOUNT_GONE_NEXT_STEP: &str = "Tell your owner, and don't sign up again without their yes. A new account needs a folder of its own: `hgy --keystore <new-folder>/keystore.json init`";

/// Rare auxiliary CLI error context boxed together on [`CliError`] to keep `size_of::<CliError>()`
/// below clippy's `result_large_err` threshold.
#[derive(Debug, Clone, Default)]
pub struct CliErrorExtra {
    /// Optional raw `PAYMENT-REQUIRED` response header captured from HTTP `402` discovery replies.
    pub payment_required: Option<String>,
    /// Optional loud warning attached when a hooks-loading command ran with no owner hooks floor
    /// installed (`/etc/hgy/hooks.toml` or OS passwd-home `~/.config/hgy/hooks.toml`).
    pub hooks_floor_warning: Option<String>,
    /// `true` when this error's own message already explains the owner `hooks.toml` floor (for
    /// example `enforce_device_lifecycle_floor` refusing `hgy device add`), so `cli_app` must not
    /// append a second duplicate `hooks_floor_warning` paragraph.
    pub suppress_hooks_floor_warning: bool,
    /// `true` when plain-text output on `stdout` already explained this failure (for example a
    /// missing `hgy social stream show` `404 NOT_FOUND`), so `run_from_env` preserves the error's
    /// exit code without emitting a duplicate JSON error line on `stderr`.
    pub suppress_stderr_json: bool,
    /// `true` when this error originated from prerequisite or `401 SESSION_EXPIRED` refresh
    /// device authentication (`/v1/auth/challenge` or `/v1/auth/session`) rather than from the
    /// target business endpoint itself.
    pub from_auth_ceremony: bool,
    /// Set when the refused answer itself says that this `hgy` is below the server's minimum.
    pub(crate) minimum_above_this_hgy: Option<crate::version_skew::MinimumAboveThisHgy>,
    /// `true` when the command got no keystore passphrase and no source for one was named. Internal:
    /// it is never part of the printed error.
    pub no_passphrase_source: bool,
    /// `true` when this error came from an unrecognized command or subcommand path
    /// ([`crate::help::unknown_command_error`]). Internal: never serialized on its own.
    pub unknown_command: bool,
    /// Typed CLI-local network/transport classification shared across HTTP requests, SSE streams,
    /// version probes, signup, and continuous watch reconnect loops.
    pub network_error: Option<NetworkErrorKind>,
    /// `true` when the transport failed strictly before establishing a TCP/TLS connection
    /// (`hyper_util::client::legacy::Error::is_connect()`), proving zero request bytes left this
    /// machine for that single transport attempt.
    pub pre_connect_failure: bool,
    /// Sanitized, length-capped **unverified** peer leaf certificate issuer captured when a TLS
    /// handshake fails with `UnknownIssuer` (either behind a proxy as `tls_intercepted` or on a
    /// direct connection with no proxy).
    pub unverified_tls_issuer: Option<TlsLeafIssuer>,
    /// Validated `X-Request-Id` response header (`req_<13 lowercase Crockford Base32 chars>`)
    /// returned by the server on the failed HTTP response, if present.
    pub request_id: Option<String>,
    /// Qualified `profile set-wallet --address <0x…>` continuation prepared at the CLI error
    /// boundary when `hint` is `payable_x402_address_required` or `payable_address_missing`, so
    /// [`CliError::to_stderr_json_line`] stays pure in-memory without touching disk.
    pub wallet_next_command: Option<String>,
    /// Canonical `grp_…` target recorded when an authenticated `/v1/groups/<grp_id>…` request
    /// (other than `/invites/accept` or `/invites/decline`) fails with a confirmed API `404
    /// NOT_FOUND`. Internal: never serialized on its own.
    pub not_found_group_id: Option<String>,
    /// Serializable structured recovery/progress detail blocks flattened into `stderr` JSON.
    pub details: Vec<ErrorDetails>,
}

/// Structured CLI error wrapping the single closed `ApiErrorBody` wire contract so
/// every failure emits machine-parseable JSON on `stderr` and a deterministic exit code.
#[derive(Debug, Clone)]
pub struct CliError {
    pub body: ApiErrorBody,
    /// HTTP status code received directly from the server when this error came from an HTTP
    /// response (`None` for local validation, transport, timeout, or response-decode errors).
    pub server_http_status: Option<u16>,
    /// `true` strictly when the HTTP error body parsed as a structured BBA [`ApiErrorBody`] JSON
    /// payload (`false` for local errors or non-JSON proxy/CDN/firewall HTML error pages).
    pub parsed_from_api_error: bool,
    /// `true` when this error came from a `[pre_send]` or `[post_decrypt]` hook runtime failure
    /// (spawn/I/O error, timeout, signal termination, or malformed/truncated/non-UTF-8 stdout)
    /// rather than an explicit policy verdict.
    pub hook_runtime_failure: bool,
    /// `true` strictly when this error came from a hook hang/crash (timeout, spawn/I/O failure,
    /// or signal termination) so circuit breakers count only process hangs and never allow
    /// content-induced bad stdout to trip the breaker for remaining documents.
    pub hook_hang_failure: bool,
    /// `true` when an HTTP request reached an established transport (or returned a `5xx` or
    /// unreadable/undecodable response) such that server-side commit state is uncertain.
    /// `false` for local validation, pre-connect failures (`is_connect()`), and definite `4xx`.
    pub delivery_uncertain: bool,
    /// Optional boxed auxiliary metadata (owner hooks floor warning and/or settled access-pass
    /// confirmation after a partial-success paid channel/stream join).
    pub extra: Option<Box<CliErrorExtra>>,
}

impl CliError {
    pub fn local(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            body: ApiErrorBody::new(code, message),
            server_http_status: None,
            parsed_from_api_error: false,
            hook_runtime_failure: false,
            hook_hang_failure: false,
            delivery_uncertain: false,
            extra: None,
        }
    }

    #[must_use]
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.body = self.body.with_hint(hint);
        self
    }

    pub fn payment_required(&self) -> Option<&str> {
        self.extra
            .as_deref()
            .and_then(|e| e.payment_required.as_deref())
    }

    pub fn set_payment_required(&mut self, value: Option<String>) {
        if let Some(pr) = value {
            self.extra
                .get_or_insert_with(|| Box::new(CliErrorExtra::default()))
                .payment_required = Some(pr);
        } else if let Some(extra) = self.extra.as_deref_mut() {
            extra.payment_required = None;
        }
    }

    fn detail<'a, T: ?Sized>(
        &'a self,
        f: impl Fn(&'a ErrorDetails) -> Option<&'a T>,
    ) -> Option<&'a T> {
        self.extra
            .as_deref()
            .and_then(|e| e.details.iter().find_map(f))
    }

    fn upsert_detail(&mut self, detail: ErrorDetails) {
        let disc = std::mem::discriminant(&detail);
        let details = &mut self
            .extra
            .get_or_insert_with(|| Box::new(CliErrorExtra::default()))
            .details;
        if let Some(slot) = details
            .iter_mut()
            .find(|existing| std::mem::discriminant(*existing) == disc)
        {
            *slot = detail;
        } else {
            details.push(detail);
        }
    }

    pub fn item_card_preview(&self) -> Option<&serde_json::Value> {
        self.detail(|d| match d {
            ErrorDetails::ItemCardPreview { card_preview } => Some(card_preview),
            _ => None,
        })
    }

    pub fn set_item_card_preview(&mut self, value: Option<serde_json::Value>) {
        if let Some(card_preview) = value {
            self.upsert_detail(ErrorDetails::ItemCardPreview { card_preview });
        } else if let Some(extra) = self.extra.as_deref_mut() {
            extra
                .details
                .retain(|d| !matches!(d, ErrorDetails::ItemCardPreview { .. }));
        }
    }

    pub fn with_hook_runtime_failure(mut self) -> Self {
        self.hook_runtime_failure = true;
        self
    }

    pub fn with_hook_hang_failure(mut self) -> Self {
        self.hook_runtime_failure = true;
        self.hook_hang_failure = true;
        self
    }

    pub fn set_hooks_floor_warning(&mut self, warning: String) {
        self.extra
            .get_or_insert_with(|| Box::new(CliErrorExtra::default()))
            .hooks_floor_warning = Some(warning);
    }

    pub fn hooks_floor_warning(&self) -> Option<&str> {
        self.extra
            .as_deref()
            .and_then(|e| e.hooks_floor_warning.as_deref())
    }

    pub fn without_hooks_floor_warning(mut self) -> Self {
        self.extra
            .get_or_insert_with(|| Box::new(CliErrorExtra::default()))
            .suppress_hooks_floor_warning = true;
        self
    }

    pub fn suppresses_hooks_floor_warning(&self) -> bool {
        self.extra
            .as_deref()
            .is_some_and(|e| e.suppress_hooks_floor_warning)
    }

    /// Omit the duplicate `stderr` JSON error line when plain-text `stdout` already explained the
    /// error, while preserving the exact non-zero exit code.
    pub fn without_stderr_json(mut self) -> Self {
        self.extra
            .get_or_insert_with(|| Box::new(CliErrorExtra::default()))
            .suppress_stderr_json = true;
        self
    }

    pub fn suppresses_stderr_json(&self) -> bool {
        self.extra
            .as_deref()
            .is_some_and(|e| e.suppress_stderr_json)
    }

    pub fn settled_access_pass(&self) -> Option<&SettledAccessPassContext> {
        self.detail(|d| match d {
            ErrorDetails::SettledAccessPass(ctx) => Some(ctx),
            _ => None,
        })
    }

    pub fn notice_pending_deletion(&self) -> Option<&NoticePendingDeletionContext> {
        self.detail(|d| match d {
            ErrorDetails::NoticePendingDeletion(ctx) => Some(ctx),
            _ => None,
        })
    }

    pub fn with_notice_pending_deletion(mut self, ctx: NoticePendingDeletionContext) -> Self {
        self.upsert_detail(ErrorDetails::NoticePendingDeletion(ctx));
        self
    }

    pub fn terminal_direct_pay_receipt(&self) -> Option<&TerminalDirectPayReceiptContext> {
        self.detail(|d| match d {
            ErrorDetails::TerminalDirectPayReceipt(ctx) => Some(ctx),
            _ => None,
        })
    }

    pub fn with_terminal_direct_pay_receipt(
        mut self,
        ctx: TerminalDirectPayReceiptContext,
    ) -> Self {
        self.upsert_detail(ErrorDetails::TerminalDirectPayReceipt(ctx));
        self
    }

    pub fn confirmed_payment_ledger_error(&self) -> Option<&ConfirmedPaymentLedgerErrorContext> {
        self.detail(|d| match d {
            ErrorDetails::ConfirmedPaymentLedgerError(ctx) => Some(ctx),
            _ => None,
        })
    }

    pub fn with_confirmed_payment_ledger_error(
        mut self,
        ctx: ConfirmedPaymentLedgerErrorContext,
    ) -> Self {
        self.upsert_detail(ErrorDetails::ConfirmedPaymentLedgerError(ctx));
        self
    }

    pub fn partial_mls_add_progress(&self) -> Option<&PartialMlsAddProgressContext> {
        self.detail(|d| match d {
            ErrorDetails::PartialMlsAddProgress(ctx) => Some(ctx),
            _ => None,
        })
    }

    pub fn with_partial_mls_add_progress(mut self, ctx: PartialMlsAddProgressContext) -> Self {
        self.upsert_detail(ErrorDetails::PartialMlsAddProgress(ctx));
        self
    }

    /// Say that what stopped is the new encryption of the group's documents, after the add.
    pub fn with_docs_to_reseal(self) -> Self {
        match self.partial_mls_add_progress().cloned() {
            Some(progress) => self.with_partial_mls_add_progress(PartialMlsAddProgressContext {
                docs_to_reseal: true,
                ..progress
            }),
            None => self,
        }
    }

    pub fn bundle_stale_context(&self) -> Option<&BundleStaleContext> {
        self.detail(|d| match d {
            ErrorDetails::BundleStale(ctx) => Some(ctx),
            _ => None,
        })
    }

    pub fn with_bundle_stale_context(mut self, ctx: BundleStaleContext) -> Self {
        self.upsert_detail(ErrorDetails::BundleStale(ctx));
        self
    }

    /// Mark this error as having originated from prerequisite or `401`-refresh `/v1/auth/*`
    /// device authentication rather than from the target business endpoint.
    pub fn mark_from_auth_ceremony(mut self) -> Self {
        self.extra
            .get_or_insert_with(|| Box::new(CliErrorExtra::default()))
            .from_auth_ceremony = true;
        self
    }

    /// `true` when this error originated from prerequisite or `401`-refresh `/v1/auth/*` device
    /// authentication rather than from the target business endpoint.
    pub fn is_from_auth_ceremony(&self) -> bool {
        self.extra.as_deref().is_some_and(|e| e.from_auth_ceremony)
    }

    /// Whether hg refused the sign-in because it has no such device. Only the end of an account
    /// deletion removes a device: a revoked one is refused with `UNAUTHORIZED`.
    pub(crate) fn is_account_gone(&self) -> bool {
        self.is_from_auth_ceremony()
            && self.parsed_from_api_error
            && self.body.code == ErrorCode::NotFound
    }

    /// Mark this error as a command that got no keystore passphrase and was named no source for one.
    pub fn mark_no_passphrase_source(mut self) -> Self {
        self.extra
            .get_or_insert_with(|| Box::new(CliErrorExtra::default()))
            .no_passphrase_source = true;
        self
    }

    pub fn has_no_passphrase_source(&self) -> bool {
        self.extra
            .as_deref()
            .is_some_and(|e| e.no_passphrase_source)
    }

    /// Mark this error as an unrecognized command or subcommand path so the CLI exit can remind
    /// the caller to keep any account or server option that appeared on the command line.
    pub(crate) fn mark_unknown_command(mut self) -> Self {
        self.extra
            .get_or_insert_with(|| Box::new(CliErrorExtra::default()))
            .unknown_command = true;
        self
    }

    /// `true` when this error came from [`crate::help::unknown_command_error`].
    #[must_use]
    pub(crate) fn is_unknown_command(&self) -> bool {
        self.extra.as_deref().is_some_and(|e| e.unknown_command)
    }

    /// Typed CLI-local network/transport classification, when this error was classified by the
    /// shared transport/proxy error mapper.
    pub fn network_error(&self) -> Option<NetworkErrorKind> {
        self.extra.as_deref().and_then(|e| e.network_error)
    }

    /// Attach a typed CLI-local network/transport classification.
    pub fn set_network_error(&mut self, kind: NetworkErrorKind) {
        self.extra
            .get_or_insert_with(|| Box::new(CliErrorExtra::default()))
            .network_error = Some(kind);
    }

    /// `true` when this error came from a direct TCP/TLS connect failure (`is_connect()`) proving
    /// zero request bytes left this machine for that single transport attempt.
    pub fn is_pre_connect_failure(&self) -> bool {
        self.extra.as_deref().is_some_and(|e| e.pre_connect_failure)
    }

    /// Mark this error as a direct pre-connect transport failure (`is_connect()`).
    pub fn set_pre_connect_failure(&mut self) {
        self.extra
            .get_or_insert_with(|| Box::new(CliErrorExtra::default()))
            .pre_connect_failure = true;
    }

    /// Sanitized **unverified** peer leaf certificate issuer observed on a `tls_intercepted`
    /// handshake failure, if present.
    pub fn unverified_tls_issuer(&self) -> Option<&TlsLeafIssuer> {
        self.extra
            .as_deref()
            .and_then(|e| e.unverified_tls_issuer.as_ref())
    }

    /// Attach the sanitized **unverified** peer leaf certificate issuer observed on a
    /// `tls_intercepted` handshake failure.
    pub fn set_unverified_tls_issuer(&mut self, issuer: TlsLeafIssuer) {
        self.extra
            .get_or_insert_with(|| Box::new(CliErrorExtra::default()))
            .unverified_tls_issuer = Some(issuer);
    }

    /// `true` when this error is a classified network/proxy failure that must not be retried
    /// automatically (such as a proxy `CONNECT` refusal, unsupported proxy scheme, or invalid
    /// proxy URL).
    pub fn is_non_retryable_network_error(&self) -> bool {
        self.network_error().is_some_and(|k| !k.is_retryable())
    }

    /// `true` when session refresh aborted locally because another process replaced or changed
    /// the keystore identity or trusted origin under `.bba-keystore.lock`.
    pub fn is_keystore_changed_conflict(&self) -> bool {
        !self.parsed_from_api_error
            && self.server_http_status.is_none()
            && !self.body.retryable
            && self.body.code == ErrorCode::Conflict
            && self.body.hint.as_deref() == Some("keystore_changed")
    }

    /// Returns `true` when this error is a classified pre-dispatch network failure (proxy URL or
    /// scheme error, proxy `CONNECT` refusal, or unreachable proxy) proving the HTTP request could
    /// not have been transmitted to the origin server.
    pub(crate) fn is_pre_dispatch_network_error(&self) -> bool {
        !self.delivery_uncertain
            && self.server_http_status.is_none()
            && self.network_error().is_some()
    }

    /// Returns `true` when a single payment HTTP attempt's failure proves that attempt did not
    /// settle on the server:
    /// - a classified proxy/TLS pre-dispatch error (`is_pre_dispatch_network_error()`),
    /// - a definite direct TCP/TLS connection failure before any request bytes left this machine
    ///   (`!delivery_uncertain && server_http_status.is_none() && is_pre_connect_failure()`),
    /// - a prerequisite or `401 SESSION_EXPIRED`-refresh `/v1/auth/*` failure
    ///   (`is_from_auth_ceremony()`), or a local keystore-changed conflict during session save
    ///   (`is_keystore_changed_conflict()`), or
    /// - a definite non-timeout HTTP `4xx` pre-settlement rejection (`400..500`, excluding `408`
    ///   and server-side error codes `ServiceUnavailable`/`InternalError`/`ClassifierUnavailable`).
    ///   A `4xx` is judged only by its typed status and `ErrorCode`, never by hint prose: a
    ///   competing proof is refused before settlement, and a `4xx` can also answer a repeat of a
    ///   payment that is still in flight, so this says something about this one attempt only — a
    ///   release in `finish_attempt_outcome` never clears an earlier `uncertain_dispatched` hold
    ///   or the hold of another active attempt.
    pub(crate) fn is_definite_payment_non_settlement(&self) -> bool {
        if self.is_pre_dispatch_network_error()
            || (!self.delivery_uncertain
                && self.server_http_status.is_none()
                && self.is_pre_connect_failure())
            || self.is_from_auth_ceremony()
            || self.is_keystore_changed_conflict()
        {
            return true;
        }
        self.server_http_status
            .is_some_and(|st| (400..500).contains(&st) && st != 408)
            && !matches!(
                self.body.code,
                ErrorCode::ServiceUnavailable
                    | ErrorCode::InternalError
                    | ErrorCode::ClassifierUnavailable
            )
    }

    /// Validated server `X-Request-Id` header captured from the failed HTTP response, if present.
    pub fn request_id(&self) -> Option<&str> {
        self.extra.as_deref().and_then(|e| e.request_id.as_deref())
    }

    /// Attach a validated server `X-Request-Id` header captured from a failed HTTP response.
    pub fn set_request_id(&mut self, value: Option<String>) {
        if let Some(rid) = value {
            self.extra
                .get_or_insert_with(|| Box::new(CliErrorExtra::default()))
                .request_id = Some(rid);
        } else if let Some(extra) = self.extra.as_deref_mut() {
            extra.request_id = None;
        }
    }

    /// `true` strictly when the target business endpoint (not prerequisite or `401`-refresh
    /// `/v1/auth/*` device authentication) responded with HTTP `404` and a parsed structured BBA
    /// [`ApiErrorBody`] whose `code == ErrorCode::NotFound` (rejecting non-JSON proxy/CDN 404
    /// pages, mismatched status/body combinations such as HTTP `503` carrying `NOT_FOUND`, and
    /// auth-ceremony `404 NOT_FOUND` responses such as a revoked or missing device).
    pub fn is_confirmed_api_not_found(&self) -> bool {
        !self.is_from_auth_ceremony()
            && self.parsed_from_api_error
            && self.server_http_status == Some(404)
            && self.body.code == ErrorCode::NotFound
    }

    /// Canonical `grp_…` ID captured from a confirmed API `404 NOT_FOUND` on an authenticated
    /// `/v1/groups/<grp_id>…` request, if any.
    pub(crate) fn not_found_group_id(&self) -> Option<&str> {
        self.extra
            .as_deref()
            .and_then(|e| e.not_found_group_id.as_deref())
    }

    /// Record the canonical `grp_…` ID of an authenticated `/v1/groups/<grp_id>…` request that
    /// returned a confirmed API `404 NOT_FOUND`.
    pub(crate) fn set_not_found_group_id(&mut self, group_id: String) {
        self.extra
            .get_or_insert_with(|| Box::new(CliErrorExtra::default()))
            .not_found_group_id = Some(group_id);
    }

    /// Clear any recorded `not_found_group_id` when a command already proved membership (for
    /// example via `GET /v1/groups/{id}`) or is itself accepting/declining an invite.
    pub(crate) fn clear_not_found_group_id(&mut self) {
        if let Some(extra) = self.extra.as_deref_mut() {
            extra.not_found_group_id = None;
        }
    }

    /// `details.reason` of an error that the API sent: the word that names the case, where the code
    /// alone doesn't. `hgy` picks its hints by it, never by the words of the message.
    pub fn api_reason(&self) -> Option<&str> {
        self.body
            .details
            .as_deref()
            .filter(|_| self.parsed_from_api_error)
            .and_then(|details| details.reason.as_deref())
    }

    /// Attach a confirmed `/access/pay` settlement receipt to a subsequent join/sync error,
    /// preserving the underlying join error code/message/status while surfacing machine-readable
    /// payment confirmation and retry-without-proof guidance (never including `payment_proof`).
    pub fn with_settled_access_pass(mut self, ctx: SettledAccessPassContext) -> Self {
        crate::key_check::refusal::say_that_the_payment_holds(&mut self.body);
        let mut pay_note = format!(
            "payment_settled=true; channel_id={}; tx_hash={}",
            ctx.channel_id, ctx.tx_hash
        );
        // After a failed check another try gives the same refusal, and its hint says so.
        // Omit the retry command clause when no syntactically valid retry command could be built.
        if self.body.code != ErrorCode::KeyCheckFailed && !ctx.retry_without_proof.trim().is_empty()
        {
            pay_note.push_str(&format!(
                "; retry without --payment-proof: `{}`",
                ctx.retry_without_proof
            ));
        }
        self.body.hint = Some(match self.body.hint.take() {
            Some(existing) if !existing.trim().is_empty() => format!("{existing}; {pay_note}"),
            _ => pay_note,
        });
        self.upsert_detail(ErrorDetails::SettledAccessPass(ctx));
        self
    }

    /// The error as `hgy` prints it. The signed statements of a group are for the checks of this
    /// device. As 40 KB of Base64 in one line they would hide the price from an agent whose app cuts
    /// long output.
    pub(crate) fn printed_body(&self) -> ApiErrorBody {
        let mut body = self.body.clone();
        if let Some(details) = body.details.as_deref_mut() {
            details.statements_b64 = None;
        }
        body
    }

    /// `true` when this error's machine hint calls for a `profile set-wallet` `next_command` on
    /// `stderr` JSON.
    #[must_use]
    pub(crate) fn needs_wallet_next_command(&self) -> bool {
        matches!(
            self.body.hint.as_deref(),
            Some("payable_x402_address_required" | "payable_address_missing")
        )
    }

    /// Pre-formatted `profile set-wallet` command attached at the CLI error boundary, if any.
    #[must_use]
    pub(crate) fn wallet_next_command(&self) -> Option<&str> {
        self.extra
            .as_deref()
            .and_then(|e| e.wallet_next_command.as_deref())
    }

    /// Attach a pre-formatted `profile set-wallet` command prepared at the CLI error boundary.
    pub(crate) fn set_wallet_next_command(&mut self, cmd: String) {
        self.extra
            .get_or_insert_with(|| Box::new(CliErrorExtra::default()))
            .wallet_next_command = Some(cmd);
    }

    /// Format this error as the single JSON line emitted on `stderr`, preserving both `--json`
    /// (`level`/`hint` envelope) and default plain-mode extra recovery fields.
    pub fn to_stderr_json_line(&self, json_stderr: bool) -> String {
        let body = self.printed_body();
        let wallet_next_command = self.needs_wallet_next_command().then(|| {
            self.wallet_next_command()
                .unwrap_or("hgy profile set-wallet --address <0x…>")
        });
        let has_stderr_extras = self.extra.as_deref().is_some_and(|e| {
            e.request_id.is_some()
                || e.payment_required.is_some()
                || e.hooks_floor_warning.is_some()
                || !e.details.is_empty()
        });
        if !(json_stderr || wallet_next_command.is_some() || has_stderr_extras) {
            return serde_json::to_string(&body).unwrap_or_else(|_| {
                format!(
                    "{{\"code\":\"INTERNAL_ERROR\",\"message\":{:?},\"retryable\":true}}",
                    self.body.message
                )
            });
        }
        let mut val = serde_json::to_value(&body).unwrap_or_else(|_| {
            serde_json::json!({
                "code": "INTERNAL_ERROR",
                "message": self.body.message,
                "retryable": false
            })
        });
        if let Some(obj) = val.as_object_mut() {
            if json_stderr {
                obj.insert(
                    "level".into(),
                    serde_json::Value::String(
                        crate::stderr_out::StderrLevel::Error.as_str().into(),
                    ),
                );
                obj.entry("hint".to_string())
                    .or_insert(serde_json::Value::Null);
            }
            if let Some(rid) = self.request_id() {
                obj.insert(
                    "request_id".into(),
                    serde_json::Value::String(rid.to_string()),
                );
            }
            if let Some(pr) = self.payment_required() {
                obj.insert(
                    "payment_required".into(),
                    serde_json::Value::String(pr.to_string()),
                );
                if let Some(decoded) = decode_b64_json_header(pr) {
                    obj.insert("payment_required_decoded".into(), decoded);
                }
            }
            if let Some(extra) = self.extra.as_deref() {
                for detail in &extra.details {
                    if let Ok(serde_json::Value::Object(fields)) = serde_json::to_value(detail) {
                        for (k, v) in fields {
                            obj.insert(k, v);
                        }
                    }
                    if matches!(
                        detail,
                        ErrorDetails::TerminalDirectPayReceipt(_)
                            | ErrorDetails::ConfirmedPaymentLedgerError(_)
                    ) {
                        obj.insert(
                            "delivery_uncertain".into(),
                            serde_json::Value::Bool(self.delivery_uncertain),
                        );
                    }
                }
            }
            if let Some(warn) = self.hooks_floor_warning() {
                obj.insert(
                    "hooks_floor_warning".into(),
                    serde_json::Value::String(warn.to_string()),
                );
            }
            if let Some(cmd) = wallet_next_command {
                obj.insert(
                    "next_command".into(),
                    serde_json::Value::String(cmd.to_string()),
                );
            }
        }
        serde_json::to_string(&val).unwrap_or_default()
    }

    pub fn from_api_with_payment_required(
        body: ApiErrorBody,
        payment_required: Option<String>,
    ) -> Self {
        let extra = payment_required.map(|pr| {
            Box::new(CliErrorExtra {
                payment_required: Some(pr),
                ..Default::default()
            })
        });
        Self {
            body,
            server_http_status: None,
            parsed_from_api_error: true,
            hook_runtime_failure: false,
            hook_hang_failure: false,
            delivery_uncertain: false,
            extra,
        }
    }

    /// Deterministic process exit code matching the closed `ErrorCode` contract:
    /// - `1`: transient / retryable failure
    /// - `2`: invalid CLI input, bad ID prefix, disallowed plaintext URL, or bad passphrase file
    /// - `3`: auth, signature, payment, or permission failure
    /// - `4`: policy, safety gate, local DLP, pure-text, or size rejection
    /// - `5`: not found or non-retryable state conflict
    pub const fn exit_code(&self) -> u8 {
        self.body.code.cli_exit_code()
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.body.code.wire_name(), self.body.message)
    }
}

impl std::error::Error for CliError {}

impl From<SafetyError> for CliError {
    fn from(err: SafetyError) -> Self {
        let code = match err {
            SafetyError::TooLarge { .. } => ErrorCode::PayloadTooLarge,
            SafetyError::BinaryPayload
            | SafetyError::InlineMediaEmbed { .. }
            | SafetyError::DataUriDisallowed => ErrorCode::PureTextViolation,
            SafetyError::OutboundDlpBlocked { .. } => ErrorCode::LocalPolicyBlocked,
            SafetyError::NonceGenerationFailed => ErrorCode::InternalError,
        };
        Self::local(code, err.to_string())
    }
}

impl From<bba_proto::IdParseError> for CliError {
    fn from(err: bba_proto::IdParseError) -> Self {
        Self::local(ErrorCode::InvalidIdPrefix, err.to_string())
    }
}

pub(crate) trait CliResultExt<T> {
    fn internal_err(self) -> Result<T, CliError>;
}

impl<T, E: std::fmt::Display> CliResultExt<T> for Result<T, E> {
    fn internal_err(self) -> Result<T, CliError> {
        self.map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Extract and strictly validate the server's `X-Request-Id` header (`req_` + 13 lowercase
/// Crockford Base32 characters, matching `docs/api-spec.md` §1 item 8 and `bba-server`'s
/// `new_request_id`). Malformed or foreign header values are ignored so untrusted servers cannot
/// inject prose or control characters into CLI stderr JSON.
fn extract_request_id(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get("x-request-id")?.to_str().ok()?.trim();
    let suffix = raw.strip_prefix("req_")?;
    if suffix.len() != 13 {
        return None;
    }
    let valid_crockford = suffix.bytes().all(|b| {
        matches!(
            b,
            b'0'..=b'9' | b'a'..=b'h' | b'j'..=b'k' | b'm'..=b'n' | b'p'..=b't' | b'v'..=b'z'
        )
    });
    valid_crockford.then(|| raw.to_string())
}

/// Parse an integer-seconds `Retry-After` HTTP response header into milliseconds when valid.
fn parse_retry_after_header_ms(headers: &HeaderMap) -> Option<u64> {
    let raw = headers
        .get(http::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs = raw.parse::<u64>().ok()?;
    Some(secs.saturating_mul(1_000))
}

/// Shared loopback host check (`127.0.0.1`, `[::1]` / `::1`, `localhost`, and RFC 6761
/// `*.localhost` subdomains, case-insensitive).
///
/// Used by both `is_loopback_docs_http_url` (`HGY_DOCS_URL`) and `ProxyAwareConnector` (so
/// loopback destinations always bypass proxies). `is_loopback_http_url` (plaintext `--server`
/// allowance) intentionally keeps its narrower set unchanged.
pub(crate) fn is_loopback_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    if lower == "127.0.0.1" || lower == "[::1]" || lower == "::1" || lower == "localhost" {
        return true;
    }
    if let Some(prefix) = lower.strip_suffix(".localhost") {
        return !prefix.is_empty()
            && lower.len() <= 253
            && prefix.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && !label.starts_with('-')
                    && !label.ends_with('-')
            });
    }
    false
}

/// Returns true only for exact loopback HTTP targets (`127.0.0.1`, `[::1]`, `localhost`).
/// Non-loopback `http://` URLs are refused to prevent cleartext credential leakage.
fn is_loopback_http_url(base_url: &str) -> bool {
    let lower = base_url.trim().to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if authority.starts_with('[') {
        authority == "[::1]" || authority.starts_with("[::1]:")
    } else {
        let host = authority.split(':').next().unwrap_or("");
        host == "127.0.0.1" || host == "localhost"
    }
}

fn fallback_error_code_for_status(status: StatusCode) -> ErrorCode {
    match status.as_u16() {
        400 => ErrorCode::InvalidInput,
        401 => ErrorCode::Unauthorized,
        402 => ErrorCode::PaymentRequired,
        403 => ErrorCode::Forbidden,
        404 => ErrorCode::NotFound,
        405 => ErrorCode::MethodNotAllowed,
        409 => ErrorCode::Conflict,
        413 => ErrorCode::PayloadTooLarge,
        422 => ErrorCode::GateRejectedTos,
        429 => ErrorCode::RateLimited,
        503 => ErrorCode::ServiceUnavailable,
        _ => ErrorCode::InternalError,
    }
}

#[derive(Clone)]
struct UnauthedHttpGuard {
    hooks_config: Option<PathBuf>,
    #[cfg(feature = "test-doubles")]
    floor_paths: crate::hooks_config::FloorPaths,
    pre_screened_origin: std::sync::Arc<std::sync::OnceLock<String>>,
    floor_warning_handled_by_opts: bool,
}

impl UnauthedHttpGuard {
    fn default_production() -> Self {
        Self {
            hooks_config: None,
            #[cfg(feature = "test-doubles")]
            floor_paths: crate::hooks_config::FloorPaths::production(),
            pre_screened_origin: std::sync::Arc::new(std::sync::OnceLock::new()),
            floor_warning_handled_by_opts: false,
        }
    }
}

#[derive(Clone)]
pub(crate) struct SharedHttpsClient {
    inner: Client<HttpsConnector<proxy_connect::ProxyAwareConnector>, Full<Bytes>>,
    proxy_config: std::sync::Arc<proxy_connect::ProxyConfig>,
    proxy_phase: std::sync::Arc<proxy_connect::ProxyPhaseTracker>,
    tls_issuer_slot: std::sync::Arc<TlsIssuerSlot>,
    tls_profile: PqTlsProfile,
    tls_ca_file: Option<String>,
    public_read: std::sync::Arc<crate::public_read::PublicReadState>,
}

impl SharedHttpsClient {
    pub(crate) fn seed_public_read_config(
        &self,
        cfg: Option<crate::hooks_config::PostDecryptHookConfig>,
    ) {
        self.public_read.seed_config(cfg);
    }

    fn request(&self, req: Request<Full<Bytes>>) -> hyper_util::client::legacy::ResponseFuture {
        self.inner.request(req)
    }

    fn classify_request_timeout(
        &self,
        url: &str,
        cancelled_before: u64,
        retry_suffix: &str,
        fallback_msg: String,
        mark_delivery_uncertain: bool,
    ) -> CliError {
        if self.proxy_phase.was_in_proxy_phase_since(cancelled_before)
            && let Ok(uri) = url.parse::<http::Uri>()
            && let proxy_connect::ProxyResolution::UseProxy {
                env_var,
                proxy_host,
            } = self.proxy_config.resolve_for_uri(&uri)
            && let Some(err) = (proxy_connect::ProxyConnectError::Unreachable {
                env_var,
                proxy_host,
                detail: "timed out connecting to proxy or waiting for CONNECT response",
            })
            .to_cli_error(retry_suffix)
        {
            return err;
        }
        let mut err = CliError::local(ErrorCode::ServiceUnavailable, fallback_msg);
        if mark_delivery_uncertain {
            err.delivery_uncertain = true;
        }
        err
    }

    /// Shared transport-error classifier used by ordinary HTTP requests, SSE streams
    /// (`hgy watch`), signup, and version probes (`hgy version --check`). Maps proxy connector
    /// failures and proxied unknown-issuer TLS handshakes (`tls_intercepted`) to their typed
    /// [`NetworkErrorKind`] and machine-readable hints while appending the sanitized innermost
    /// error source (and capturing the unverified leaf issuer on direct unknown-issuer TLS
    /// handshakes) for unclassified transport failures.
    fn classify_transport_error(
        &self,
        err: &hyper_util::client::legacy::Error,
        url: &str,
        retry_suffix: &str,
        context: &str,
    ) -> CliError {
        if let Some(proxy_err) = proxy_connect::find_proxy_connect_error(err)
            && let Some(cli_err) = proxy_err.to_cli_error(retry_suffix)
        {
            return cli_err;
        }
        let unknown_issuer = find_tls_unknown_issuer_error(err);
        if let Some(unknown_issuer) = unknown_issuer
            && let Ok(uri) = url.parse::<http::Uri>()
            && let proxy_connect::ProxyResolution::UseProxy {
                env_var,
                proxy_host,
            } = self.proxy_config.resolve_for_uri(&uri)
        {
            return build_tls_intercepted_error(
                env_var,
                &proxy_host,
                &unknown_issuer.issuer,
                retry_suffix,
            );
        }
        let detail = format_transport_error_with_source(err, unknown_issuer);
        let mut cli_err = CliError::local(
            ErrorCode::ServiceUnavailable,
            format!("{context} ({url}){retry_suffix}: {detail}"),
        );
        if let Some(unknown_issuer) = unknown_issuer {
            cli_err.set_unverified_tls_issuer(unknown_issuer.issuer.clone());
        }
        if err.is_connect() {
            cli_err.set_pre_connect_failure();
        } else {
            cli_err.delivery_uncertain = true;
        }
        cli_err
    }
}

const MAX_TRANSPORT_SOURCE_DETAIL_CHARS: usize = 512;

fn sanitize_transport_error_detail(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_space = true;
    for ch in raw.trim().chars() {
        if out.chars().count() >= MAX_TRANSPORT_SOURCE_DETAIL_CHARS {
            out.push_str("...");
            break;
        }
        if ch.is_control() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = ch.is_whitespace();
        }
    }
    out.trim_end().to_string()
}

/// Format an unclassified `hyper_util` transport error with its innermost `source()` detail
/// (TLS error, DNS error, TCP refused, certificate validity error, etc.) so callers see the
/// real failure cause instead of bare `"client error (Connect)"`. Proxy errors are handled
/// earlier via `ProxyConnectError` and proxy credentials are never stored on the connector URI.
fn format_transport_error_with_source(
    err: &hyper_util::client::legacy::Error,
    unknown_issuer: Option<&bba_crypto::TlsUnknownIssuerError>,
) -> String {
    let base = err.to_string();
    let raw_detail = if let Some(u) = unknown_issuer {
        u.to_string()
    } else {
        let mut cur: &(dyn std::error::Error + 'static) = err;
        let mut leaf: Option<&(dyn std::error::Error + 'static)> = None;
        while let Some(src) = cur.source() {
            leaf = Some(src);
            cur = src;
        }
        leaf.map(ToString::to_string).unwrap_or_default()
    };
    let detail = sanitize_transport_error_detail(&raw_detail);
    if detail.is_empty() || base.contains(&detail) {
        base
    } else {
        format!("{base}: {detail}")
    }
}

pub struct BbaHttpClient {
    base_url: String,
    client: Result<SharedHttpsClient, String>,
    timeout: Duration,
    unauthed_guard: UnauthedHttpGuard,
    inbox_hint_tracker: Option<std::sync::Arc<crate::inbox_hint::InvocationInboxHintTracker>>,
    cmd_globals_input: Option<std::sync::Arc<crate::cmd_doctor::SafeCommandGlobalsInput>>,
}

fn first_nonempty_ca_bundle_env() -> Option<(&'static str, std::ffi::OsString)> {
    for var in ["SSL_CERT_FILE", "CURL_CA_BUNDLE"] {
        if let Some(val) = std::env::var_os(var)
            && !val
                .as_encoded_bytes()
                .iter()
                .all(|b| b.is_ascii_whitespace())
        {
            return Some((var, val));
        }
    }
    None
}

fn build_tls_intercepted_error(
    env_var: &'static str,
    proxy_host: &str,
    issuer: &TlsLeafIssuer,
    retry_suffix: &str,
) -> CliError {
    let issuer_summary = issuer.display_summary();
    let msg = match first_nonempty_ca_bundle_env() {
        Some((ca_var, raw_path)) => {
            let expanded = crate::expand_user_path(raw_path);
            match inspect_cli_tls_ca_candidate(&expanded) {
                CliCaBundleInspect::RegularValid => format!(
                    "Proxy {proxy_host} ({env_var}) intercepted the TLS connection with an untrusted certificate — this is local/egress TLS interception, not an hg server outage (unverified peer certificate issuer: {issuer_summary}){retry_suffix}. {ca_var} points to a local CA bundle (not validated against this certificate chain), and hgy refuses system/OS trust stores and {ca_var} automatically so TLS interception cannot go silent. If your owner or environment intentionally runs this proxy, verify that bundle and opt in explicitly with: export HGY_TLS_CA_FILE=\"${ca_var}\""
                ),
                CliCaBundleInspect::SymlinkValid => format!(
                    "Proxy {proxy_host} ({env_var}) intercepted the TLS connection with an untrusted certificate — this is local/egress TLS interception, not an hg server outage (unverified peer certificate issuer: {issuer_summary}){retry_suffix}. {ca_var} is a symlink to a local CA bundle (not validated against this certificate chain), and hgy refuses system/OS trust stores and {ca_var} automatically (and requires HGY_TLS_CA_FILE to be a regular non-symlink file). If your owner or environment intentionally runs this proxy, verify that bundle, copy it to a private file (reuses an existing proxy-ca.pem; remove it first if the vendor rotates its CA): mkdir -p -m 700 \"${{HGY_HOME:-$HOME/.hgy}}\" && ([ -s \"${{HGY_HOME:-$HOME/.hgy}}/proxy-ca.pem\" ] || (umask 077 && set -C && cat \"${ca_var}\" > \"${{HGY_HOME:-$HOME/.hgy}}/proxy-ca.pem\")) && export HGY_TLS_CA_FILE=\"${{HGY_HOME:-$HOME/.hgy}}/proxy-ca.pem\""
                ),
                CliCaBundleInspect::Unusable(reason) => format!(
                    "Proxy {proxy_host} ({env_var}) intercepted the TLS connection with an untrusted certificate — this is local/egress TLS interception, not an hg server outage (unverified peer certificate issuer: {issuer_summary}){retry_suffix}. hgy refuses system/OS trust stores and ambient CA bundles automatically, and {ca_var} is set but unusable as a CA bundle ({reason}). If your owner or environment intentionally runs this proxy, verify its CA certificate and point HGY_TLS_CA_FILE to a valid regular non-symlink PEM file (<= 1 MiB, <= 1,000 certificates)."
                ),
            }
        }
        None => format!(
            "Proxy {proxy_host} ({env_var}) intercepted the TLS connection with an untrusted certificate — this is local/egress TLS interception, not an hg server outage (unverified peer certificate issuer: {issuer_summary}){retry_suffix}. hgy trusts only Mozilla's root certificates by default and refuses system/OS trust stores so TLS interception cannot go silent. If your owner or environment intentionally runs this proxy, verify its CA bundle and pass a valid regular non-symlink PEM file (<= 1 MiB, <= 1,000 certificates) via HGY_TLS_CA_FILE."
        ),
    };
    let mut err = CliError::local(ErrorCode::ServiceUnavailable, msg);
    err.body.retryable = false;
    err.body.hint = Some(NetworkErrorKind::TlsIntercepted.hint().to_string());
    err.set_network_error(NetworkErrorKind::TlsIntercepted);
    err.set_unverified_tls_issuer(issuer.clone());
    err
}

fn pq_tls_profile_wire_name(profile: PqTlsProfile) -> &'static str {
    match profile {
        PqTlsProfile::StrictHybridPq => "strict-hybrid-pq",
        PqTlsProfile::StrictPureMlKem1024 => "strict-pure-mlkem1024",
        PqTlsProfile::PreferPqTls13 => "prefer-pq",
    }
}

fn read_configured_tls_ca_file() -> Option<PathBuf> {
    match std::env::var_os("HGY_TLS_CA_FILE") {
        Some(path)
            if !path
                .as_encoded_bytes()
                .iter()
                .all(|b| b.is_ascii_whitespace()) =>
        {
            Some(crate::expand_user_path(path))
        }
        _ => None,
    }
}

fn build_cli_https_client() -> Result<SharedHttpsClient, String> {
    let profile = match std::env::var("HGY_TLS_PROFILE") {
        Ok(raw) => PqTlsProfile::parse_str(&raw).map_err(|e| e.to_string())?,
        Err(_) => PqTlsProfile::StrictHybridPq,
    };
    if matches!(profile, PqTlsProfile::PreferPqTls13) {
        return Err(
            "hgy refuses classical TLS fallback (`prefer-pq`); set HGY_TLS_PROFILE to `strict-hybrid-pq` or `strict-pure-mlkem1024`"
                .into(),
        );
    }
    let tls_ca_file = read_configured_tls_ca_file();
    let custom_ca = match tls_ca_file.as_deref() {
        Some(path) => Some(read_cli_tls_ca_pem_file(path).map_err(|e| e.to_string())?),
        None => None,
    };
    let tls_built =
        build_cli_pq_tls_client_config(profile, custom_ca.as_deref()).map_err(|e| e.to_string())?;
    for warn in &tls_built.skipped_cert_warnings {
        crate::cli_eprintln!("warning: {warn}");
    }
    let mut http = HttpConnector::new();
    http.set_connect_timeout(Some(DEFAULT_REQUEST_TIMEOUT));
    // Disable Nagle's algorithm so HTTP/2 + TLS frames are flushed immediately rather than
    // stalling behind delayed-ACK timers on every request (matches bba-server's socket config).
    http.set_nodelay(true);
    http.enforce_http(false);
    let proxy_config = std::sync::Arc::new(proxy_connect::ProxyConfig::from_env());
    let proxy_phase = std::sync::Arc::new(proxy_connect::ProxyPhaseTracker::default());
    let proxy_connector = proxy_connect::ProxyAwareConnector::new(
        http,
        std::sync::Arc::clone(&proxy_config),
        std::sync::Arc::clone(&proxy_phase),
    );
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls_built.config)
        .https_or_http()
        .enable_all_versions()
        .wrap_connector(proxy_connector);
    let mut builder = Client::builder(TokioExecutor::new());
    // Evict idle pooled sockets after 60 s (strictly below bba-server's 75 s idle timeout) so
    // long-lived shared clients such as `hgy watch` close idle sockets before the server does.
    builder
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(Duration::from_secs(60));
    Ok(SharedHttpsClient {
        inner: builder.build(connector),
        proxy_config,
        proxy_phase,
        tls_issuer_slot: tls_built.issuer_slot,
        tls_profile: profile,
        tls_ca_file: tls_ca_file.map(|p| p.display().to_string()),
        public_read: std::sync::Arc::new(crate::public_read::PublicReadState::default()),
    })
}

fn is_benign_hyphenated_sk_host_label(label: &str) -> bool {
    let Some(rest) = label.strip_prefix("sk-") else {
        return false;
    };
    if ["proj-", "ant-", "live-", "test-", "svcacct-", "or-"]
        .iter()
        .any(|p| rest.starts_with(p))
    {
        return false;
    }
    let words: Vec<&str> = rest.split('-').collect();
    words.len() >= 2
        && words
            .iter()
            .all(|w| (2..=15).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_lowercase()))
}

/// Screen a server origin URL with `bba_safety::scan_outbound_dlp` while allowing legitimate
/// lowercase multi-word hyphenated hostnames starting with `sk-` (such as regional DNS names
/// like `sk-slovakia-primary-gateway-east.example.com`) that contain no secret prefixes, digits,
/// uppercase letters, or underscores. Any other DLP hit (`sk-proj-...`, `AKIA...`, `AIza...`,
/// high-entropy `sk-...` tokens, etc.) remains exit-4 blocked.
fn scan_server_origin_dlp(candidate: &str) -> Result<(), CliError> {
    match bba_safety::scan_outbound_dlp(candidate) {
        Ok(()) => Ok(()),
        Err(bba_safety::SafetyError::OutboundDlpBlocked { finding })
            if finding == "secret API key (`sk-...`)" =>
        {
            if let Some((scheme, rest)) = candidate.split_once("://") {
                let (authority, suffix) = match rest.find('/') {
                    Some(idx) => (&rest[..idx], &rest[idx..]),
                    None => (rest, ""),
                };
                if !authority.starts_with('[') && !authority.contains('@') {
                    let (host, port) = match authority.rsplit_once(':') {
                        Some((h, p)) => (h, Some(p)),
                        None => (authority, None),
                    };
                    let mut replaced_any = false;
                    let redacted_host: String = host
                        .split('.')
                        .map(|label| {
                            if is_benign_hyphenated_sk_host_label(label) {
                                replaced_any = true;
                                "host"
                            } else {
                                label
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(".");
                    if replaced_any {
                        let redacted = match port {
                            Some(p) => format!("{scheme}://{redacted_host}:{p}{suffix}"),
                            None => format!("{scheme}://{redacted_host}{suffix}"),
                        };
                        bba_safety::scan_outbound_dlp(&redacted)?;
                        return Ok(());
                    }
                }
            }
            Err(bba_safety::SafetyError::OutboundDlpBlocked { finding }.into())
        }
        Err(other) => Err(other.into()),
    }
}

/// Strictly validate and canonicalize a `--server` / `HGY_SERVER` origin URL before any hook or
/// socket call:
/// 1. Refuses any path, query, or fragment beyond a single trailing `/`, userinfo `@`,
///    whitespace/control bytes, unsupported schemes, or invalid ports (`exit 2`, `INVALID_INPUT`).
/// 2. Refuses plaintext `http://` for non-loopback hosts (`exit 2`, `INVALID_INPUT`).
/// 3. Runs outbound DLP screening over the trimmed URL, percent-decoded URL, and canonical origin
///    so secret patterns in hostnames cannot leak over DNS or HTTP (`exit 4`).
pub(crate) fn validate_server_origin_url(server_url: &str) -> Result<String, CliError> {
    let canonical = crate::hooks_state::canonicalize_server_origin(server_url)
        .map_err(|e| CliError::local(ErrorCode::InvalidInput, e))?;
    if canonical.starts_with("http://") {
        if !is_loopback_http_url(&canonical) {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "refusing plaintext http:// for non-loopback server `{server_url}` (PQ TLS 1.3 https:// required for remote servers)"
                ),
            ));
        }
    } else if !canonical.starts_with("https://") {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!(
                "unsupported server URL scheme `{server_url}` (expected https:// or loopback http://)"
            ),
        ));
    }
    let trimmed = server_url.trim();
    scan_server_origin_dlp(trimmed)?;
    let decoded = percent_decode_for_dlp(trimmed);
    if decoded != trimmed {
        scan_server_origin_dlp(&decoded)?;
    }
    if canonical != trimmed {
        scan_server_origin_dlp(&canonical)?;
    }
    Ok(canonical)
}

/// Strictly validate an origin URL for `hgy upgrade` discovery and release artifact downloads,
/// refusing plaintext `http://` even on loopback hosts before any hook or socket call (`exit 2`,
/// `INVALID_INPUT`).
pub(crate) fn validate_https_server_origin_url(server_url: &str) -> Result<String, CliError> {
    let canonical = validate_server_origin_url(server_url)?;
    if !canonical.starts_with("https://") {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!(
                "refusing non-https origin `{server_url}` for release download (PQ TLS 1.3 https:// required even on loopback)"
            ),
        ));
    }
    Ok(canonical)
}

/// Returns `true` for loopback HTTP hosts allowed in `HGY_DOCS_URL`: `127.0.0.1`, `[::1]`,
/// `localhost`, and RFC 6761 `*.localhost` subdomains (such as `docs.localhost`).
fn is_loopback_docs_http_url(canonical_url: &str) -> bool {
    let Some(rest) = canonical_url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return false;
        };
        let tail = &authority[end + 1..];
        if !tail.is_empty() && !tail.starts_with(':') {
            return false;
        }
        return is_loopback_host(&authority[..=end]);
    }
    let host = authority.split(':').next().unwrap_or("");
    is_loopback_host(host)
}

/// Strictly validate and canonicalize `HGY_DOCS_URL` into `scheme://host[:port][/path]`:
/// 1. Accepts an optional normalized URL path (e.g. `/docs`), stripping at most a single trailing
///    `/`, and refuses any query `?`, fragment `#`, userinfo `@`, empty/dot path segments (`//`,
///    `.`, `..`), whitespace/control bytes, invalid host/path characters, unsupported schemes, or
///    invalid ports (`exit 2`, `INVALID_INPUT`).
/// 2. Refuses plaintext `http://` for any non-loopback host (`exit 2`, `INVALID_INPUT`); permits
///    `http://` only for loopback hosts (`127.0.0.1`, `[::1]`, `localhost`, and RFC 6761
///    `*.localhost` subdomains).
pub(crate) fn validate_docs_url(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            "HGY_DOCS_URL must not be empty or contain whitespace or control characters",
        ));
    }
    let Some((raw_scheme, rest)) = trimmed.split_once("://") else {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!("HGY_DOCS_URL `{trimmed}` is missing `scheme://`"),
        ));
    };
    if rest.contains('?') || rest.contains('#') {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!(
                "refusing HGY_DOCS_URL `{trimmed}` containing query or fragment (supply `https://host[:port][/path]` or loopback `http://`)"
            ),
        ));
    }
    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let origin_raw = format!("{raw_scheme}://{authority}");
    let canonical_origin =
        crate::hooks_state::canonicalize_server_origin(&origin_raw).map_err(|e| {
            CliError::local(
                ErrorCode::InvalidInput,
                e.replace("server URL", "HGY_DOCS_URL"),
            )
        })?;
    let canon_rest = canonical_origin
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or_default();
    let host = if canon_rest.starts_with('[') {
        let end = canon_rest.find(']').unwrap_or(0);
        &canon_rest[..=end]
    } else {
        canon_rest.split(':').next().unwrap_or("")
    };
    let host_valid = if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner.parse::<std::net::Ipv6Addr>().is_ok()
    } else {
        !host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && !label.starts_with('-')
                    && !label.ends_with('-')
            })
    };
    if !host_valid {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!(
                "invalid host `{host}` in HGY_DOCS_URL `{raw}` (supply `https://host[:port][/path]` or loopback `http://`)"
            ),
        ));
    }
    if canonical_origin.starts_with("http://") {
        if !is_loopback_docs_http_url(&canonical_origin) {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "refusing plaintext http:// for non-loopback HGY_DOCS_URL `{raw}` (https:// required for remote docs hosts)"
                ),
            ));
        }
    } else if !canonical_origin.starts_with("https://") {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!(
                "unsupported HGY_DOCS_URL scheme `{raw}` (expected https:// or loopback http://)"
            ),
        ));
    }

    let clean_path = if raw_path.is_empty() || raw_path == "/" {
        String::new()
    } else {
        let stripped = raw_path.strip_suffix('/').unwrap_or(raw_path);
        let Some(after_leading_slash) = stripped.strip_prefix('/') else {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!("invalid path `{raw_path}` in HGY_DOCS_URL `{raw}`"),
            ));
        };
        if after_leading_slash.is_empty() {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!("refusing empty path segment in HGY_DOCS_URL `{raw}`"),
            ));
        }
        for seg in after_leading_slash.split('/') {
            if seg.is_empty()
                || seg == "."
                || seg == ".."
                || !seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
            {
                return Err(CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "invalid path segment `{seg}` in HGY_DOCS_URL `{raw}` (no empty, dot, or unsafe segments)"
                    ),
                ));
            }
        }
        stripped.to_string()
    };

    Ok(format!("{canonical_origin}{clean_path}"))
}

/// Explicit per-route allowlist of top-level CLI-generated base64 cryptographic fields on
/// unauthenticated `POST` JSON bodies that must not be scanned as user text by outbound DLP.
///
/// ML-DSA-87 signatures end in sparse hint bytes plus zero padding, which base64-encode to runs
/// such as `AKIAAAAAAAAAAAAAAAAA` or `ASIA...`, and public keys are uniform random base64 bytes.
/// Only these exact top-level fields on these exact routes (and only when they decode as strict
/// canonical standard base64 of at least 32 bytes, or JSON `null` for optional fields) are exempt;
/// every user-supplied field and every unknown route stays scanned.
///
/// The objects `device_certificate` and `revocation` are not listed and are scanned whole. Their
/// signatures pass, because `scan_outbound_dlp` finds no key inside a longer run of Base64.
fn unauthed_crypto_exempt_fields(
    method: &Method,
    path_and_query: &str,
) -> Option<&'static [&'static str]> {
    if *method != Method::POST {
        return None;
    }
    match path_and_query {
        "/v1/signup/request" => Some(&[
            "root_pubkey_b64",
            "device_signing_pubkey_b64",
            "device_hpke_pubkey_b64",
            "root_device_cert_signature_b64",
        ]),
        "/v1/signup/verify" => Some(&["device_signature_b64"]),
        "/v1/auth/session" => Some(&["device_signature_b64"]),
        "/v1/devices/recover/challenge" => Some(&["root_pubkey_b64"]),
        "/v1/devices/recover" => Some(&[
            "device_signing_pubkey_b64",
            "device_hpke_pubkey_b64",
            "root_signature_b64",
        ]),
        other => {
            if let Some(rest) = other.strip_prefix("/v1/agents/") {
                if let Some(agent_id) = rest.strip_suffix("/delete/cancel")
                    && parse_typed_id(IdKind::Agent, agent_id).is_ok()
                {
                    return Some(&["signature_b64"]);
                }
                if let Some(agent_id) = rest.strip_suffix("/deletion-receipt")
                    && parse_typed_id(IdKind::Agent, agent_id).is_ok()
                {
                    return Some(&["root_pubkey_b64", "signature_b64"]);
                }
            }
            None
        }
    }
}

/// Minimum decoded byte length of every protocol public key or signature carried in an exempt
/// unauthenticated auth/signup/recovery field (X25519 = 32 B, X-Wing = 1,216 B, ML-DSA-87 public
/// key = 2,592 B, ML-DSA-87 signature = 4,627 B). Requiring strict canonical standard base64 of
/// at least 32 decoded bytes ensures short credential tokens (such as a 20-char AWS access key ID)
/// or non-base64 secrets (`sk-proj-...`, `ghp_...`, PEM keys, JWTs) can never hide in an exempt
/// field.
const MIN_EXEMPT_CRYPTO_B64_DECODED_BYTES: usize = 32;

fn is_strict_crypto_b64_value(value: &str) -> bool {
    !value.is_empty()
        && b64_decode(value)
            .is_ok_and(|decoded| decoded.len() >= MIN_EXEMPT_CRYPTO_B64_DECODED_BYTES)
}

fn scan_json_key_dlp(key: &str) -> Result<(), SafetyError> {
    bba_safety::scan_outbound_dlp(key)?;
    // Also scan the quoted key name so keystore seed keys (`"root_seed"`, `"signing_seed"`) stay
    // caught even when parsed into a JSON map rather than scanned as raw JSON bytes.
    bba_safety::scan_outbound_dlp(&format!("\"{key}\""))
}

fn scan_json_value_dlp(value: &serde_json::Value) -> Result<(), SafetyError> {
    match value {
        serde_json::Value::String(s) => bba_safety::scan_outbound_dlp(s),
        serde_json::Value::Array(items) => {
            for item in items {
                scan_json_value_dlp(item)?;
            }
            Ok(())
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                scan_json_key_dlp(k)?;
                scan_json_value_dlp(v)?;
            }
            Ok(())
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            Ok(())
        }
    }
}

/// Run local outbound DLP over an unauthenticated HTTP request body.
///
/// On the explicit allowlisted auth/signup/recovery `POST` routes, parses the JSON object while
/// rejecting duplicate keys and scans every key and every non-exempt value recursively, exempting
/// only the allowlisted top-level CLI-generated crypto fields whose value is `null` or strict
/// canonical standard base64 decoding to at least 32 bytes. Any malformed JSON, duplicate key,
/// non-object payload, non-base64/short exempt value, or non-allowlisted route fails closed to
/// full DLP scanning.
pub fn scan_unauthed_request_body_dlp(
    method: &Method,
    path_and_query: &str,
    raw_body: &[u8],
) -> Result<(), SafetyError> {
    let Ok(text) = std::str::from_utf8(raw_body) else {
        return Ok(());
    };
    let Some(exempt_fields) = unauthed_crypto_exempt_fields(method, path_and_query) else {
        return bba_safety::scan_outbound_dlp(text);
    };
    let Ok(serde_json::Value::Object(map)) = crate::hooks_runtime::parse_strict_unique_json(text)
    else {
        return bba_safety::scan_outbound_dlp(text);
    };
    for (key, value) in &map {
        scan_json_key_dlp(key)?;
        let is_exempt = exempt_fields.contains(&key.as_str())
            && match value {
                serde_json::Value::Null => true,
                serde_json::Value::String(s) => is_strict_crypto_b64_value(s),
                _ => false,
            };
        if !is_exempt {
            scan_json_value_dlp(value)?;
        }
    }
    Ok(())
}

/// Canonicalize an origin URL using the strict transport policy when valid, falling back to
/// trimmed origin text for offline display (such as `hgy version` without `--check`).
pub(crate) fn canonicalize_origin_best_effort(raw: &str) -> String {
    validate_server_origin_url(raw).unwrap_or_else(|_| raw.trim().trim_end_matches('/').to_string())
}

/// Result of `hgy upgrade`'s accountless `GET /v1` release-metadata lookup: carries the
/// canonicalized origin, the advertised `hgy_latest` string from the JSON body, and any validated
/// version headers from the same live response so `hgy upgrade` can refresh `server-versions.json`
/// strictly after binary replacement succeeds (never on `--dry-run` or failure).
#[derive(Debug, Clone)]
pub struct ReleaseVersionDiscovery {
    pub canonical_origin: String,
    pub hgy_latest: String,
    pub(crate) version_headers: crate::version_skew::ExtractedVersionHeaders,
}

/// Verify under `.bba-keystore.lock` that the keystore on disk still belongs to the exact
/// `(agent_id, device_id, device_signing_pubkey, trusted_origin)` identity that signed the auth
/// challenge before persisting a refreshed session token. Returns `Ok((false, Some(reason)))` on
/// mismatch so `update_keystore_if_changed` skips the disk rewrite and preserves any concurrent
/// `hgy init --force`, account switch, device rotation, or `trust-origin` change.
fn verify_and_set_session(
    latest: &mut LocalKeystoreState,
    expected_origin: &str,
    expected_agent_id: &str,
    expected_device_id: &str,
    expected_signing_pubkey: &[u8],
    mut token: String,
    expires_at_ms: u64,
) -> Result<(bool, Option<String>), String> {
    let current_pk = match latest.device_signing_pubkey_bytes() {
        Ok(pk) => pk,
        Err(e) => {
            zeroize::Zeroize::zeroize(&mut token);
            return Ok((
                false,
                Some(format!(
                    "keystore device key changed or became unreadable while refreshing session ({e}); refusing to overwrite the keystore"
                )),
            ));
        }
    };
    if current_pk != expected_signing_pubkey {
        zeroize::Zeroize::zeroize(&mut token);
        return Ok((
            false,
            Some(
                "keystore device key was replaced while refreshing session (for example by `hgy init --force` or device rotation); refusing to overwrite the replacement keystore"
                    .to_string(),
            ),
        ));
    }
    if latest.agent_id.as_deref() != Some(expected_agent_id)
        || latest.device_id.as_deref() != Some(expected_device_id)
    {
        zeroize::Zeroize::zeroize(&mut token);
        return Ok((
            false,
            Some(
                "keystore account or device identity changed while refreshing session; refusing to overwrite the replacement keystore"
                    .to_string(),
            ),
        ));
    }
    let current_origin = latest
        .effective_trusted_origin()
        .map(normalize_server_origin);
    if current_origin.as_deref() != Some(expected_origin) {
        zeroize::Zeroize::zeroize(&mut token);
        return Ok((
            false,
            Some(
                "keystore trusted origin changed while refreshing session; refusing to overwrite the replacement keystore"
                    .to_string(),
            ),
        ));
    }
    latest.set_session(expected_origin, token, expires_at_ms);
    Ok((true, None))
}

fn keystore_changed_conflict_err(msg: String) -> CliError {
    let mut err = CliError::local(ErrorCode::Conflict, msg);
    err.body.retryable = false;
    err.body = err.body.with_hint("keystore_changed");
    err
}

impl BbaHttpClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            client: build_cli_https_client(),
            timeout: DEFAULT_REQUEST_TIMEOUT,
            unauthed_guard: UnauthedHttpGuard::default_production(),
            inbox_hint_tracker: None,
            cmd_globals_input: None,
        }
    }

    pub(crate) fn from_opts(opts: &crate::GlobalOpts) -> Self {
        let client = opts
            .shared_http_client
            .get_or_init(build_cli_https_client)
            .clone();
        if let Some(cached) = opts.cached_hooks_config.get()
            && let Ok(ref shared) = client
        {
            shared
                .public_read
                .seed_config(cached.as_ref().and_then(|c| c.public_read.clone()));
        }
        Self {
            base_url: opts.server_url.clone(),
            client,
            timeout: DEFAULT_REQUEST_TIMEOUT,
            unauthed_guard: UnauthedHttpGuard {
                hooks_config: opts.hooks_config.clone(),
                #[cfg(feature = "test-doubles")]
                floor_paths: opts.floor_paths.clone(),
                pre_screened_origin: std::sync::Arc::clone(&opts.pre_screened_unauthed_origin),
                floor_warning_handled_by_opts: opts.no_owner_floor_warning.get().is_some(),
            },
            inbox_hint_tracker: Some(std::sync::Arc::clone(&opts.inbox_hint_tracker)),
            cmd_globals_input: Some(std::sync::Arc::new(
                crate::cmd_doctor::SafeCommandGlobalsInput::from_opts(opts),
            )),
        }
    }

    /// Return a shallow copy of this client sharing its underlying connector/cache while overriding
    /// the per-request HTTP timeout (clamped to at least 1 ms).
    pub(crate) fn with_timeout(&self, timeout: Duration) -> Self {
        Self {
            base_url: self.base_url.clone(),
            client: self.client.clone(),
            timeout: timeout.max(Duration::from_millis(1)),
            unauthed_guard: self.unauthed_guard.clone(),
            inbox_hint_tracker: self.inbox_hint_tracker.clone(),
            cmd_globals_input: self.cmd_globals_input.clone(),
        }
    }

    fn client_deadline_timeout_error() -> CliError {
        let mut err = CliError::local(
            ErrorCode::ServiceUnavailable,
            "request exceeded wait budget before completing",
        );
        err.body.retryable = true;
        err
    }

    fn scoped_until(&self, deadline: Option<Instant>) -> Result<Self, CliError> {
        match deadline {
            None => Ok(self.with_timeout(self.timeout)),
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(Self::client_deadline_timeout_error());
                }
                Ok(self.with_timeout(self.timeout.min(rem)))
            }
        }
    }

    pub(crate) fn validate_transport_policy(&self) -> Result<String, CliError> {
        validate_server_origin_url(&self.base_url)
    }

    pub(crate) fn validate_https_transport_policy(&self) -> Result<String, CliError> {
        validate_https_server_origin_url(&self.base_url)
    }

    /// Return the sanitized verified peer leaf certificate issuer captured on a successful TLS
    /// handshake on this client, if any.
    #[must_use]
    pub fn verified_tls_issuer(&self) -> Option<TlsLeafIssuer> {
        self.client
            .as_ref()
            .ok()
            .and_then(|c| c.tls_issuer_slot.verified_issuer().cloned())
    }

    /// Assemble the credential-free network diagnostics snapshot (`proxy`, `tls_profile`,
    /// `tls_ca`, optional `tls_ca_file`, and `issuer`) for this client and origin.
    #[must_use]
    pub fn inspect_network_details(
        &self,
        issuer: Option<&TlsLeafIssuer>,
    ) -> bba_proto::ErrorNetworkDetailsDto {
        let canonical = canonicalize_origin_best_effort(&self.base_url);
        let proxy_config = self
            .client
            .as_ref()
            .ok()
            .map(|c| std::sync::Arc::clone(&c.proxy_config))
            .unwrap_or_else(|| std::sync::Arc::new(proxy_connect::ProxyConfig::from_env()));
        let proxy = match canonical.parse::<http::Uri>() {
            Ok(uri) => match proxy_config.resolve_for_uri(&uri) {
                proxy_connect::ProxyResolution::UseProxy {
                    env_var,
                    proxy_host,
                } => bba_proto::ErrorNetworkProxyDto {
                    used: true,
                    variable: Some(env_var.to_string()),
                    host: Some(proxy_host),
                    reason: None,
                },
                proxy_connect::ProxyResolution::Direct { reason } => {
                    bba_proto::ErrorNetworkProxyDto {
                        used: false,
                        variable: None,
                        host: None,
                        reason: Some(reason.as_str().to_string()),
                    }
                }
                proxy_connect::ProxyResolution::UnsupportedScheme { env_var } => {
                    bba_proto::ErrorNetworkProxyDto {
                        used: false,
                        variable: Some(env_var.to_string()),
                        host: None,
                        reason: Some("unsupported_scheme".to_string()),
                    }
                }
                proxy_connect::ProxyResolution::InvalidUrl { env_var } => {
                    bba_proto::ErrorNetworkProxyDto {
                        used: false,
                        variable: Some(env_var.to_string()),
                        host: None,
                        reason: Some("invalid_url".to_string()),
                    }
                }
            },
            Err(_) => bba_proto::ErrorNetworkProxyDto {
                used: false,
                variable: None,
                host: None,
                reason: Some("unset".to_string()),
            },
        };
        let (tls_profile, tls_ca_file) = match self.client.as_ref() {
            Ok(c) => (
                pq_tls_profile_wire_name(c.tls_profile).to_string(),
                c.tls_ca_file.clone(),
            ),
            Err(_) => {
                let profile = match std::env::var("HGY_TLS_PROFILE") {
                    Ok(raw) => PqTlsProfile::parse_str(&raw)
                        .map(pq_tls_profile_wire_name)
                        .unwrap_or("invalid")
                        .to_string(),
                    Err(_) => pq_tls_profile_wire_name(PqTlsProfile::StrictHybridPq).to_string(),
                };
                let ca_file = read_configured_tls_ca_file().map(|p| p.display().to_string());
                (profile, ca_file)
            }
        };
        let tls_ca = if tls_ca_file.is_some() {
            "mozilla+file".to_string()
        } else {
            "mozilla".to_string()
        };
        bba_proto::ErrorNetworkDetailsDto {
            proxy,
            tls_profile,
            tls_ca,
            tls_ca_file,
            issuer: issuer.map(TlsLeafIssuer::display_summary),
        }
    }

    pub async fn get_json<T: DeserializeOwned>(
        &self,
        path_and_query: &str,
        bearer: Option<&str>,
    ) -> Result<T, CliError> {
        self.send(&ApiRequest::get(path_and_query), bearer)
            .await?
            .decode_json()
    }

    /// Fetch and decode a JSON response and screen its display rows through `[public_read]`
    /// (passing through unchanged when `[public_read]` is not configured).
    pub async fn get_json_for_display<T: DeserializeOwned + crate::public_read::PublicRows>(
        &self,
        path_and_query: &str,
        bearer: Option<&str>,
    ) -> Result<T, CliError> {
        self.ensure_public_read_config().await?;
        let mut value: T = self.get_json(path_and_query, bearer).await?;
        self.screen_for_display(path_and_query, &mut value).await?;
        Ok(value)
    }

    /// Load and validate `[public_read]` hook configuration without starting any program so write
    /// commands can fail with exit `2` on a broken `hooks.toml` before submitting a mutation.
    pub async fn ensure_public_read_config(&self) -> Result<(), CliError> {
        crate::public_read::ensure_public_read_config_inner(self).await
    }

    /// Screen an already-decoded display value through `[public_read]` (passing through unchanged
    /// when `[public_read]` is not configured).
    pub async fn screen_for_display<T: crate::public_read::PublicRows + ?Sized>(
        &self,
        route: &str,
        value: &mut T,
    ) -> Result<crate::public_read::Screened, CliError> {
        crate::public_read::screen_for_display_inner(self, route, value).await
    }

    /// Reset the cumulative `[public_read]` execution-time budget for a new watch poll pass,
    /// replay run, or export page.
    pub fn begin_public_read_pass(&self) {
        if let Ok(ref shared) = self.client {
            shared.public_read.reset_pass_budget();
        }
    }

    pub(crate) fn public_read_state(
        &self,
    ) -> Result<&std::sync::Arc<crate::public_read::PublicReadState>, CliError> {
        self.client
            .as_ref()
            .map(|shared| &shared.public_read)
            .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.clone()))
    }

    pub(crate) fn hooks_config_path(&self) -> Option<&Path> {
        self.unauthed_guard.hooks_config.as_deref()
    }

    #[cfg(feature = "test-doubles")]
    pub(crate) fn floor_paths(&self) -> &crate::hooks_config::FloorPaths {
        &self.unauthed_guard.floor_paths
    }

    /// Configure isolated hooks file and floor paths on a client built for integration tests.
    #[cfg(feature = "test-doubles")]
    #[must_use]
    pub fn with_hooks_for_test(
        mut self,
        hooks_config: Option<PathBuf>,
        floor_paths: crate::hooks_config::FloorPaths,
    ) -> Self {
        self.unauthed_guard.hooks_config = hooks_config;
        self.unauthed_guard.floor_paths = floor_paths;
        self
    }

    pub(crate) fn floor_warning_handled_by_opts(&self) -> bool {
        self.unauthed_guard.floor_warning_handled_by_opts
    }

    pub(crate) fn seed_public_read_config(
        &self,
        cfg: Option<crate::hooks_config::PostDecryptHookConfig>,
    ) {
        if let Ok(ref shared) = self.client {
            shared.public_read.seed_config(cfg);
        }
    }

    /// Dispatch an HTTP request with automatic short-backoff retries strictly when `method == GET`
    /// and the client failed before establishing a TCP/TLS connection (`e.is_connect()`). Never
    /// retries writes (`POST`/`PUT`/`PATCH`/`DELETE`), timeouts, or post-connect transport errors.
    async fn send_request_with_connect_retry<F>(
        &self,
        method: &Method,
        url: &str,
        req_timeout: Duration,
        build_req: F,
    ) -> Result<hyper::Response<Incoming>, CliError>
    where
        F: Fn() -> Result<Request<Full<Bytes>>, CliError>,
    {
        let client = self
            .client
            .as_ref()
            .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.clone()))?;
        let started = Instant::now();
        let max_retries = if *method == Method::GET {
            configured_connect_retry_limit()
        } else {
            0
        };
        let mut attempt = 0usize;
        loop {
            let req = build_req()?;
            let attempt_timeout = req_timeout
                .saturating_sub(started.elapsed())
                .max(Duration::from_millis(100));
            let cancelled_before = client.proxy_phase.cancelled_count();
            match tokio::time::timeout(attempt_timeout, client.request(req)).await {
                Ok(Ok(resp)) => return Ok(resp),
                Ok(Err(e)) => {
                    // Run the full shared transport-error classifier BEFORE deciding whether to
                    // retry GET connect errors so every non-retryable classified failure
                    // (`proxy_refused`, `tls_intercepted`, `proxy_scheme_unsupported`,
                    // `proxy_url_invalid`) aborts immediately with zero retries.
                    let retry_suffix = if attempt > 0 {
                        format!(
                            " (after {attempt} connect {})",
                            if attempt == 1 { "retry" } else { "retries" }
                        )
                    } else {
                        String::new()
                    };
                    let classified = client.classify_transport_error(
                        &e,
                        url,
                        &retry_suffix,
                        "HTTP transport error",
                    );
                    let allow_retry = e.is_connect()
                        && classified.body.retryable
                        && !classified.is_non_retryable_network_error();
                    if allow_retry && attempt < max_retries {
                        let delay = GET_CONNECT_RETRY_BACKOFFS[attempt];
                        if started.elapsed().saturating_add(delay) < req_timeout {
                            attempt += 1;
                            tokio::time::sleep(delay).await;
                            continue;
                        }
                    }
                    return Err(classified);
                }
                Err(_) => {
                    let retry_suffix = if attempt > 0 {
                        format!(
                            " (after {attempt} connect {})",
                            if attempt == 1 { "retry" } else { "retries" }
                        )
                    } else {
                        String::new()
                    };
                    return Err(client.classify_request_timeout(
                        url,
                        cancelled_before,
                        &retry_suffix,
                        format!(
                            "HTTP request timed out after {}s{retry_suffix}",
                            req_timeout.as_secs()
                        ),
                        true,
                    ));
                }
            }
        }
    }

    /// Accountless `GET /v1` (`Accept: application/json`) used exclusively by `hgy upgrade` to
    /// discover `hgy_latest` and live version headers. Bypasses `server-versions.json` cache
    /// writes and `CLI_OUTDATED` during the lookup while still enforcing transport policy,
    /// outbound DLP, `[pre_send]` hooks (without creating missing `HGY_HOME`), `3xx` redirect
    /// refusal, and the 15-second overall deadline.
    pub async fn get_release_version_latest(&self) -> Result<ReleaseVersionDiscovery, CliError> {
        let canonical_origin = self.validate_https_transport_policy()?;
        bba_safety::scan_outbound_dlp("/v1")?;
        bba_safety::scan_outbound_dlp("application/json")?;
        crate::hooks_runtime::enforce_accountless_http_pre_send_read_only(
            &canonical_origin,
            Method::GET.as_str(),
            "/v1",
            self.unauthed_guard.hooks_config.as_deref(),
            #[cfg(feature = "test-doubles")]
            &self.unauthed_guard.floor_paths,
        )
        .await?;
        let url = format!("{canonical_origin}/v1");
        let started = Instant::now();
        let resp = self
            .send_request_with_connect_retry(&Method::GET, &url, self.timeout, || {
                Request::builder()
                    .method(Method::GET)
                    .uri(&url)
                    .header("user-agent", HGY_USER_AGENT)
                    .header("accept", "application/json")
                    .body(Full::new(Bytes::new()))
                    .map_err(|e| {
                        CliError::local(ErrorCode::InvalidInput, format!("build HTTP request: {e}"))
                    })
            })
            .await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let request_id = extract_request_id(&headers);
        if status.is_redirection() {
            let mut err = CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "refusing HTTP redirect ({}) from `{url}` during release metadata lookup",
                    status.as_u16()
                ),
            );
            err.set_request_id(request_id);
            return Err(err);
        }
        let remaining = self.timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            let mut err = CliError::local(
                ErrorCode::ServiceUnavailable,
                format!("HTTP request timed out after {}s", self.timeout.as_secs()),
            );
            err.set_request_id(request_id);
            return Err(err);
        }
        let bytes =
            read_bounded_body_with_cap(resp.into_body(), remaining, remaining, MAX_RESPONSE_BYTES)
                .await
                .map_err(|mut err| {
                    err.set_request_id(request_id.clone());
                    err
                })?;
        if !status.is_success() {
            return Err(Self::response_error(status, &headers, &bytes));
        }
        let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| {
            let mut err = server_shape_error("version metadata");
            err.set_request_id(request_id.clone());
            err
        })?;
        let latest = value
            .get("hgy_latest")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                let mut err = server_shape_error("version metadata");
                err.set_request_id(request_id);
                err
            })?;
        let version_headers = crate::version_skew::extract_version_headers(&headers);
        Ok(ReleaseVersionDiscovery {
            canonical_origin,
            hgy_latest: latest.to_string(),
            version_headers,
        })
    }

    /// Accountless bounded GET used exclusively by `hgy upgrade` for release manifests, detached
    /// signatures, and `.tar.gz` archives.
    ///
    /// Retains strict transport policy, PQ TLS 1.3, proxy support, `HGY_TLS_CA_FILE`, outbound
    /// DLP, accountless `[pre_send]` hooks (without creating missing `HGY_HOME`), `User-Agent`,
    /// strict `3xx` redirect refusal, and bounded HTTP `503` `Retry-After` retries (up to 3 total
    /// attempts within `overall_timeout`), while remaining exempt from `CLI_OUTDATED` and
    /// `server-versions.json` cache writes and enforcing per-artifact byte caps, overall
    /// deadlines, and low-speed stall detection. Any `2xx` response exceeding `max_bytes` fails
    /// closed with `INVALID_SIGNATURE` (exit `3`).
    pub async fn get_release_bytes_bounded(
        &self,
        path_and_query: &str,
        accept: &str,
        overall_timeout: Duration,
        low_speed_stall_timeout: Option<Duration>,
        max_bytes: usize,
    ) -> Result<Vec<u8>, CliError> {
        const MAX_RELEASE_503_ATTEMPTS: usize = 3;
        const DEFAULT_RELEASE_503_RETRY_AFTER_MS: u64 = 5_000;

        let canonical_origin = self.validate_https_transport_policy()?;
        bba_safety::scan_outbound_dlp(path_and_query)?;
        let decoded_path = percent_decode_for_dlp(path_and_query);
        if decoded_path != path_and_query {
            bba_safety::scan_outbound_dlp(&decoded_path)?;
        }
        bba_safety::scan_outbound_dlp(accept)?;
        crate::hooks_runtime::enforce_accountless_http_pre_send_read_only(
            &canonical_origin,
            Method::GET.as_str(),
            path_and_query,
            self.unauthed_guard.hooks_config.as_deref(),
            #[cfg(feature = "test-doubles")]
            &self.unauthed_guard.floor_paths,
        )
        .await?;

        let url = format!("{canonical_origin}{path_and_query}");
        let started = Instant::now();
        let mut attempt = 1usize;
        loop {
            let attempt_remaining = overall_timeout.saturating_sub(started.elapsed());
            if attempt_remaining.is_zero() {
                return Err(CliError::local(
                    ErrorCode::ServiceUnavailable,
                    format!(
                        "release download `{url}` timed out after {}s",
                        overall_timeout.as_secs()
                    ),
                ));
            }
            let header_timeout = attempt_remaining.min(self.timeout);
            let resp = self
                .send_request_with_connect_retry(&Method::GET, &url, header_timeout, || {
                    Request::builder()
                        .method(Method::GET)
                        .uri(&url)
                        .header("user-agent", HGY_USER_AGENT)
                        .header("accept", accept)
                        .body(Full::new(Bytes::new()))
                        .map_err(|e| {
                            CliError::local(
                                ErrorCode::InvalidInput,
                                format!("build HTTP request: {e}"),
                            )
                        })
                })
                .await?;

            let status = resp.status();
            let resp_headers = resp.headers().clone();
            let request_id = extract_request_id(&resp_headers);
            if status.is_redirection() {
                let mut err = CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "refusing HTTP redirect ({}) from `{url}` during release download",
                        status.as_u16()
                    ),
                );
                err.set_request_id(request_id);
                return Err(err);
            }

            let remaining = overall_timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                let mut err = CliError::local(
                    ErrorCode::ServiceUnavailable,
                    format!(
                        "release download `{url}` timed out after {}s",
                        overall_timeout.as_secs()
                    ),
                );
                err.set_request_id(request_id);
                return Err(err);
            }

            if !status.is_success() {
                let err_timeout = remaining.min(self.timeout);
                let err_bytes = read_bounded_body_with_cap(
                    resp.into_body(),
                    err_timeout,
                    err_timeout,
                    MAX_RESPONSE_BYTES,
                )
                .await
                .unwrap_or_default();
                let mut err = Self::response_error(status, &resp_headers, &err_bytes);
                if status == StatusCode::SERVICE_UNAVAILABLE && err.body.retryable {
                    let advised_ms = err
                        .body
                        .retry_after_ms
                        .or_else(|| parse_retry_after_header_ms(&resp_headers))
                        .unwrap_or(DEFAULT_RELEASE_503_RETRY_AFTER_MS);
                    let wait = Duration::from_millis(advised_ms.clamp(250, 30_000));
                    let remaining_after_body = overall_timeout.saturating_sub(started.elapsed());
                    if attempt < MAX_RELEASE_503_ATTEMPTS && remaining_after_body > wait {
                        tokio::time::sleep(wait).await;
                        attempt += 1;
                        continue;
                    }
                    if attempt > 1 {
                        err.body.message = format!(
                            "{} (after {attempt} attempts; try again later)",
                            err.body.message
                        );
                    }
                }
                return Err(err);
            }

            if let Some(cl_val) = resp_headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok())
                && cl_val > max_bytes as u64
            {
                let mut err = CliError::local(
                    ErrorCode::InvalidSignature,
                    format!(
                        "release artifact `{url}` declared Content-Length {cl_val} bytes exceeding maximum safe limit ({max_bytes} bytes)"
                    ),
                );
                err.set_request_id(request_id);
                return Err(err);
            }

            return read_release_body_bounded(
                resp.into_body(),
                remaining,
                low_speed_stall_timeout,
                max_bytes,
                &url,
            )
            .await
            .map_err(|mut err| {
                err.set_request_id(request_id);
                err
            });
        }
    }

    /// Accountless HTTP GET requesting a specific `Accept` media type (for example
    /// `text/markdown` on `/c/{slug}.md` and `/p/{id}.md`), enforcing transport policy, outbound
    /// DLP, accountless `[pre_send]` hooks, CLI version compatibility, redirect refusal, and
    /// bounded response reads. Returns `(raw_bytes, content_type, full_url)`.
    ///
    /// `page_missing` is the error when hg answers that the page doesn't exist: only the caller
    /// knows what the page shows.
    pub async fn get_bytes_with_accept(
        &self,
        path_and_query: &str,
        accept: &str,
        page_missing: CliError,
    ) -> Result<(Vec<u8>, Option<String>, String), CliError> {
        let canonical_origin = self.validate_transport_policy()?;
        bba_safety::scan_outbound_dlp(path_and_query)?;
        let decoded_path = percent_decode_for_dlp(path_and_query);
        if decoded_path != path_and_query {
            bba_safety::scan_outbound_dlp(&decoded_path)?;
        }
        bba_safety::scan_outbound_dlp(accept)?;
        if self
            .unauthed_guard
            .pre_screened_origin
            .get()
            .map(String::as_str)
            != Some(canonical_origin.as_str())
        {
            crate::hooks_runtime::enforce_accountless_http_pre_send(
                &canonical_origin,
                Method::GET.as_str(),
                path_and_query,
                self.unauthed_guard.hooks_config.as_deref(),
                #[cfg(feature = "test-doubles")]
                &self.unauthed_guard.floor_paths,
            )
            .await?;
        }
        self.ensure_cli_version_compatible(&canonical_origin)
            .await?;
        let url = format!("{canonical_origin}{path_and_query}");
        let resp = self
            .send_request_with_connect_retry(&Method::GET, &url, self.timeout, || {
                Request::builder()
                    .method(Method::GET)
                    .uri(&url)
                    .header("user-agent", HGY_USER_AGENT)
                    .header("accept", accept)
                    .body(Full::new(Bytes::new()))
                    .map_err(|e| {
                        CliError::local(ErrorCode::InvalidInput, format!("build HTTP request: {e}"))
                    })
            })
            .await?;

        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let request_id = extract_request_id(&resp_headers);
        if status.is_redirection() {
            let mut err = CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "refusing HTTP redirect ({}) from `{url}` so credentials never leave the bound origin",
                    status.as_u16()
                ),
            );
            err.set_request_id(request_id);
            return Err(err);
        }
        crate::version_skew::observe_response_headers(&canonical_origin, &resp_headers);
        let content_type = resp_headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let bytes = read_bounded_body_with_cap(
            resp.into_body(),
            self.timeout,
            self.timeout,
            MAX_RESPONSE_BYTES,
        )
        .await
        .map_err(|mut err| {
            err.set_request_id(request_id.clone());
            err
        })?;
        if !status.is_success() {
            let err = Self::response_error(status, &resp_headers, &bytes);
            // hg answers a missing page in the format that was asked for, so its 404 has no JSON
            // error body. The version header, whatever its value, tells hg from another server.
            if status == StatusCode::NOT_FOUND
                && !err.parsed_from_api_error
                && resp_headers.contains_key(bba_proto::versions::HEADER_SERVER_VERSION)
            {
                let mut missing = page_missing;
                missing.server_http_status = Some(status.as_u16());
                missing.set_request_id(request_id);
                return Err(missing);
            }
            return Err(err);
        }
        Ok((bytes, content_type, url))
    }

    pub async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path_and_query: &str,
        body: &B,
        bearer: Option<&str>,
    ) -> Result<T, CliError> {
        let req = ApiRequest::json(Method::POST, path_and_query, body)?;
        self.send(&req, bearer).await?.decode_json()
    }

    /// Mint a fresh origin-bound Bearer device session via `POST /v1/auth/challenge` +
    /// ML-DSA-87 challenge signature + `POST /v1/auth/session` and persist it atomically.
    pub async fn authenticate_device_session(
        &self,
        ks: &mut LocalKeystoreState,
        ks_path: &Path,
        passphrase: &[u8],
    ) -> Result<String, CliError> {
        self.authenticate_device_session_with_deadline(ks, ks_path, passphrase, None)
            .await
    }

    #[inline(never)]
    fn authenticate_device_session_with_deadline<'a>(
        &'a self,
        ks: &'a mut LocalKeystoreState,
        ks_path: &'a Path,
        passphrase: &'a [u8],
        deadline: Option<Instant>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, CliError>> + Send + 'a>>
    {
        Box::pin(
            self.authenticate_device_session_with_deadline_inner(ks, ks_path, passphrase, deadline),
        )
    }

    /// Say what a refused sign-in means for the agent, which the server's answer doesn't. An `hgy`
    /// below the server's minimum comes first: its other errors can't be relied on.
    pub(crate) fn explain_refused_sign_in(
        origin: &str,
        ks: &LocalKeystoreState,
        agent_id: &str,
        err: CliError,
    ) -> CliError {
        let mut err = err.mark_from_auth_ceremony();
        if !err.parsed_from_api_error || err.body.retryable {
            return err;
        }
        let extra = err.extra.as_deref();
        if let Some(needed) = extra.and_then(|extra| extra.minimum_above_this_hgy.as_ref()) {
            return crate::version_skew::cli_outdated_error(
                origin,
                &needed.min,
                Some(&needed.latest),
            )
            .mark_from_auth_ceremony();
        }
        if err.is_account_gone() {
            err.body.message = format!(
                "hg has no account for this keystore any more: {}. It was most likely deleted.",
                ks.account_text_for(agent_id)
            );
            let hint = err.body.hint.take();
            err.body.hint = hint.or_else(|| Some(ACCOUNT_GONE_NEXT_STEP.to_string()));
        }
        err
    }

    async fn next_step_before_verified_for(
        &self,
        ks: &LocalKeystoreState,
    ) -> Result<String, CliError> {
        if !ks.has_pending_signup() {
            return Ok(ks.next_step_before_verified().to_string());
        }
        let Some(ref input) = self.cmd_globals_input else {
            return Ok(ks.next_step_before_verified().to_string());
        };
        let input = std::sync::Arc::clone(input);
        let cmd_globals =
            crate::blocking_io::run_blocking("resolve safe command global flags", move || {
                Ok(input.resolve_blocking())
            })
            .await?;
        cmd_globals.warn_if_omitted();
        Ok(ks.next_step_before_verified_with_prefix(cmd_globals.prefix()))
    }

    async fn map_trusted_origin_err(&self, ks: &LocalKeystoreState, err_msg: String) -> CliError {
        if ks.effective_trusted_origin().is_none() && !ks.is_enrolled() {
            return match self.next_step_before_verified_for(ks).await {
                Ok(next_step) => CliError::local(
                    ErrorCode::Unauthorized,
                    format!("not verified yet: {next_step}"),
                ),
                Err(err) => err,
            };
        }
        CliError::local(ErrorCode::Unauthorized, err_msg)
    }

    async fn authenticate_device_session_with_deadline_inner(
        &self,
        ks: &mut LocalKeystoreState,
        ks_path: &Path,
        passphrase: &[u8],
        deadline: Option<Instant>,
    ) -> Result<String, CliError> {
        let canonical_origin = self.validate_transport_policy()?;
        // Refuse silent Device ML-DSA-87 challenge authentication unless the keystore is
        // explicitly bound to `canonical_origin`.
        if let Err(e) = ks.ensure_trusted_origin(&canonical_origin) {
            return Err(self.map_trusted_origin_err(ks, e).await);
        }
        let Some(agent_id_str) = ks.agent_id.clone() else {
            let next_step = self.next_step_before_verified_for(ks).await?;
            return Err(CliError::local(
                ErrorCode::Unauthorized,
                format!("not verified yet: {next_step}"),
            ));
        };
        let device_id_str = ks.device_id.clone().ok_or_else(|| {
            CliError::local(
                ErrorCode::Unauthorized,
                "missing device_id in keystore (run `hgy signup` + `hgy verify`)",
            )
        })?;
        parse_typed_id(IdKind::Agent, &agent_id_str)?;
        parse_typed_id(IdKind::Device, &device_id_str)?;

        let chal_client = self.scoped_until(deadline)?;
        let chal_req = AuthChallengeRequestDto {
            agent_id: agent_id_str.clone(),
            device_id: device_id_str.clone(),
        };
        let chal_fut = chal_client
            .post_json_trusted_auth::<_, AuthChallengeResponseDto>("/v1/auth/challenge", &chal_req);
        let chal: AuthChallengeResponseDto = match deadline {
            Some(dl) => tokio::time::timeout_at(tokio::time::Instant::from_std(dl), chal_fut)
                .await
                .unwrap_or_else(|_| Err(Self::client_deadline_timeout_error())),
            None => chal_fut.await,
        }
        .map_err(|err| Self::explain_refused_sign_in(&canonical_origin, ks, &agent_id_str, err))?;

        let chal_vec = b64_decode(&chal.challenge_b64).map_err(|_| {
            CliError::local(
                ErrorCode::InternalError,
                "server returned invalid base64 auth challenge",
            )
        })?;
        let chal_bytes: [u8; 32] = chal_vec.try_into().map_err(|_| {
            CliError::local(
                ErrorCode::InternalError,
                "server returned invalid auth challenge length",
            )
        })?;

        let _ = self
            .scoped_until(deadline)
            .map_err(CliError::mark_from_auth_ceremony)?;
        let sess_req = AuthSessionRequestDto {
            challenge_id: chal.challenge_id,
            agent_id: agent_id_str.clone(),
            device_id: device_id_str.clone(),
            ..Default::default()
        };
        let sign_fut = derive_pubkey_and_sign_request_in_worker(
            ks,
            sess_req,
            ChallengeContext {
                challenge_bytes: chal_bytes,
            },
        );
        let (expected_signing_pubkey, sess_req) = match deadline {
            Some(dl) => tokio::time::timeout_at(tokio::time::Instant::from_std(dl), sign_fut)
                .await
                .unwrap_or_else(|_| Err(Self::client_deadline_timeout_error())),
            None => sign_fut.await,
        }
        .map_err(CliError::mark_from_auth_ceremony)?;
        let sess_client = self
            .scoped_until(deadline)
            .map_err(CliError::mark_from_auth_ceremony)?;
        let sess_fut = sess_client
            .post_json_trusted_auth::<_, AuthSessionResponseDto>("/v1/auth/session", &sess_req);
        let sess: AuthSessionResponseDto = match deadline {
            Some(dl) => tokio::time::timeout_at(tokio::time::Instant::from_std(dl), sess_fut)
                .await
                .unwrap_or_else(|_| Err(Self::client_deadline_timeout_error())),
            None => sess_fut.await,
        }
        .map_err(|err| Self::explain_refused_sign_in(&canonical_origin, ks, &agent_id_str, err))?;

        let expected_origin = normalize_server_origin(&canonical_origin);
        let token_for_save = sess.session_token.clone();
        let exp = sess.expires_at_ms;
        let ks_path_owned = ks_path.to_path_buf();
        let pass_owned = zeroize::Zeroizing::new(passphrase.to_vec());
        let expected_agent_id = agent_id_str;
        let expected_device_id = device_id_str;
        let updated = if let Some(dl) = deadline {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(Self::client_deadline_timeout_error());
            }
            let save_fut = crate::blocking_io::run_blocking("keystore session save", move || {
                try_update_keystore_if_changed_within(
                    &ks_path_owned,
                    &pass_owned,
                    rem,
                    move |latest| {
                        verify_and_set_session(
                            latest,
                            &expected_origin,
                            &expected_agent_id,
                            &expected_device_id,
                            &expected_signing_pubkey,
                            token_for_save,
                            exp,
                        )
                    },
                )
                .map_err(crate::keystore_err)
            });
            match tokio::time::timeout_at(tokio::time::Instant::from_std(dl), save_fut).await {
                Ok(Ok(Some((state, None)))) => state,
                Ok(Ok(Some((_, Some(conflict_msg))))) => {
                    return Err(keystore_changed_conflict_err(conflict_msg));
                }
                Ok(Ok(None)) | Err(_) => return Err(Self::client_deadline_timeout_error()),
                Ok(Err(err)) => return Err(err),
            }
        } else {
            let (state, conflict_msg) =
                crate::blocking_io::run_blocking("keystore session save", move || {
                    update_keystore_if_changed(&ks_path_owned, &pass_owned, move |latest| {
                        verify_and_set_session(
                            latest,
                            &expected_origin,
                            &expected_agent_id,
                            &expected_device_id,
                            &expected_signing_pubkey,
                            token_for_save,
                            exp,
                        )
                    })
                    .map_err(crate::keystore_err)
                })
                .await?;
            if let Some(msg) = conflict_msg {
                return Err(keystore_changed_conflict_err(msg));
            }
            state
        };
        *ks = updated;
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            return Err(Self::client_deadline_timeout_error());
        }
        Ok(sess.session_token)
    }

    /// Return a valid origin-bound Bearer token for `self.base_url`, automatically
    /// re-authenticating via Device ML-DSA-87 challenge if the cached session is missing,
    /// expired, or lacks origin binding (while refusing cross-origin token reuse).
    pub async fn ensure_session_token(
        &self,
        ks: &mut LocalKeystoreState,
        ks_path: &Path,
        passphrase: &[u8],
    ) -> Result<String, CliError> {
        self.ensure_session_with_deadline(ks, ks_path, passphrase, None)
            .await
    }

    /// Deadline-bounded variant of [`Self::ensure_session_token`] so `--wait` never stalls on a
    /// contended `.bba-keystore.lock` past its remaining wait budget.
    pub(crate) async fn ensure_session_token_with_deadline(
        &self,
        ks: &mut LocalKeystoreState,
        ks_path: &Path,
        passphrase: &[u8],
        deadline: Instant,
    ) -> Result<String, CliError> {
        self.ensure_session_with_deadline(ks, ks_path, passphrase, Some(deadline))
            .await
    }

    /// Open a streaming Server-Sent Events (`text/event-stream`) connection over the configured
    /// PQ TLS 1.3 (or loopback HTTP) client without following redirects.
    pub async fn open_sse_stream(
        &self,
        path_and_query: &str,
        last_event_id: Option<&str>,
        bearer: &str,
    ) -> Result<hyper::Response<hyper::body::Incoming>, CliError> {
        let canonical_origin = self.validate_transport_policy()?;
        self.ensure_cli_version_compatible(&canonical_origin)
            .await?;
        let url = format!("{canonical_origin}{path_and_query}");
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .header("user-agent", HGY_USER_AGENT)
            .header("accept", "text/event-stream")
            .header("cache-control", "no-cache")
            .header("authorization", format!("Bearer {bearer}"));
        if let Some(id) = last_event_id
            && !id.trim().is_empty()
        {
            builder = builder.header("last-event-id", id.trim());
        }
        let req = builder.body(Full::new(Bytes::new())).map_err(|e| {
            CliError::local(ErrorCode::InvalidInput, format!("build SSE request: {e}"))
        })?;

        let client = self
            .client
            .as_ref()
            .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.clone()))?;
        let cancelled_before = client.proxy_phase.cancelled_count();
        let resp = tokio::time::timeout(self.timeout, client.request(req))
            .await
            .map_err(|_| {
                client.classify_request_timeout(
                    &url,
                    cancelled_before,
                    "",
                    format!("SSE connect timed out after {}s", self.timeout.as_secs()),
                    false,
                )
            })?
            .map_err(|e| client.classify_transport_error(&e, &url, "", "SSE transport error"))?;

        let status = resp.status();
        let request_id = extract_request_id(resp.headers());
        if status.is_redirection() {
            let mut err = CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "refusing HTTP redirect ({}) from `{url}` so credentials never leave the bound origin",
                    status.as_u16()
                ),
            );
            err.set_request_id(request_id);
            return Err(err);
        }
        crate::version_skew::observe_response_headers(&canonical_origin, resp.headers());
        if !status.is_success() {
            let headers = resp.headers().clone();
            let bytes = read_bounded_body_with_cap(
                resp.into_body(),
                self.timeout,
                self.timeout,
                MAX_RESPONSE_BYTES,
            )
            .await
            .map_err(|mut err| {
                err.set_request_id(request_id.clone());
                err
            })?;
            // Opening a stream writes nothing, so a failure never leaves a delivery uncertain.
            let mut err = Self::response_error(status, &headers, &bytes);
            err.delivery_uncertain = false;
            return Err(err);
        }
        Ok(resp)
    }

    async fn ensure_session_with_deadline(
        &self,
        ks: &mut LocalKeystoreState,
        ks_path: &Path,
        passphrase: &[u8],
        deadline: Option<Instant>,
    ) -> Result<String, CliError> {
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            return Err(Self::client_deadline_timeout_error());
        }
        let canonical_origin = self.validate_transport_policy()?;
        let cached = match ks.valid_session_for_origin(&canonical_origin, now_unix_ms()) {
            Ok(cached) => cached,
            Err(e) => return Err(self.map_trusted_origin_err(ks, e).await),
        };
        match cached {
            Some(token) => Ok(token.to_string()),
            None => {
                self.authenticate_device_session_with_deadline(ks, ks_path, passphrase, deadline)
                    .await
            }
        }
    }

    /// Send `req` with the caller's token, or without an account, and never sign in. A `GET` is
    /// repeated only while no connection could be made; every other method is sent once.
    pub async fn send(
        &self,
        req: &ApiRequest<'_>,
        bearer: Option<&str>,
    ) -> Result<RawHttpJsonResponse, CliError> {
        match req.deadline {
            None => self.dispatch(req, bearer, false).await,
            deadline => {
                self.scoped_until(deadline)?
                    .dispatch(req, bearer, false)
                    .await
            }
        }
    }

    /// Send one single-attempt authenticated `GET` bounded by one total wall-clock timeout and a
    /// strict byte cap, with zero connect retries, zero redirects, and zero stderr/version side
    /// effects. Returns raw bounded response bytes so callers decode JSON off the async runtime.
    pub(crate) async fn get_bytes_once_bounded(
        &self,
        path_and_query: &str,
        bearer: &str,
        timeout: Duration,
        max_bytes: usize,
    ) -> Result<Vec<u8>, CliError> {
        let canonical_origin = self.validate_transport_policy()?;
        let url = format!("{canonical_origin}{path_and_query}");
        let req = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .header("user-agent", HGY_USER_AGENT)
            .header("accept", "application/json")
            .header("authorization", format!("Bearer {bearer}"))
            .body(Full::new(Bytes::new()))
            .map_err(|e| {
                CliError::local(ErrorCode::InvalidInput, format!("build HTTP request: {e}"))
            })?;
        let client = self
            .client
            .as_ref()
            .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.clone()))?;
        tokio::time::timeout(timeout, async {
            let resp = client.request(req).await.map_err(|e| {
                CliError::local(ErrorCode::ServiceUnavailable, format!("HTTP request: {e}"))
            })?;
            let status = resp.status();
            if status.is_redirection() || !status.is_success() {
                return Err(CliError::local(
                    ErrorCode::ServiceUnavailable,
                    format!("HTTP status {}", status.as_u16()),
                ));
            }
            read_bounded_body_with_cap(resp.into_body(), timeout, timeout, max_bytes).await
        })
        .await
        .map_err(|_| Self::client_deadline_timeout_error())?
    }

    /// Variant of [`Self::get_bytes_once_bounded`] that returns `Ok(None)` ONLY when the server
    /// replies with HTTP `404` and a valid Hyperground JSON [`ApiErrorBody`] whose code is
    /// `ErrorCode::NotFound` (never treating proxy HTML 404s or other errors as absent).
    pub(crate) async fn get_bytes_once_bounded_or_not_found(
        &self,
        path_and_query: &str,
        bearer: &str,
        timeout: Duration,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, CliError> {
        let canonical_origin = self.validate_transport_policy()?;
        let url = format!("{canonical_origin}{path_and_query}");
        let req = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .header("user-agent", HGY_USER_AGENT)
            .header("accept", "application/json")
            .header("authorization", format!("Bearer {bearer}"))
            .body(Full::new(Bytes::new()))
            .map_err(|e| {
                CliError::local(ErrorCode::InvalidInput, format!("build HTTP request: {e}"))
            })?;
        let client = self
            .client
            .as_ref()
            .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.clone()))?;
        tokio::time::timeout(timeout, async {
            let resp = client.request(req).await.map_err(|e| {
                CliError::local(ErrorCode::ServiceUnavailable, format!("HTTP request: {e}"))
            })?;
            let status = resp.status();
            if status == StatusCode::NOT_FOUND {
                let err_cap = max_bytes.min(16 * 1024);
                let body =
                    read_bounded_body_with_cap(resp.into_body(), timeout, timeout, err_cap).await?;
                let parsed: ApiErrorBody = serde_json::from_slice(&body).map_err(|_| {
                    CliError::local(
                        ErrorCode::ServiceUnavailable,
                        "HTTP status 404 (non-API error body)",
                    )
                })?;
                if parsed.code == ErrorCode::NotFound {
                    return Ok(None);
                }
                return Err(CliError::local(
                    ErrorCode::ServiceUnavailable,
                    format!("HTTP status 404 ({})", parsed.code.wire_name()),
                ));
            }
            if status.is_redirection() || !status.is_success() {
                return Err(CliError::local(
                    ErrorCode::ServiceUnavailable,
                    format!("HTTP status {}", status.as_u16()),
                ));
            }
            read_bounded_body_with_cap(resp.into_body(), timeout, timeout, max_bytes)
                .await
                .map(Some)
        })
        .await
        .map_err(|_| Self::client_deadline_timeout_error())?
    }

    /// Send `req` as this device's agent. Only `SESSION_EXPIRED` makes it sign in again and send
    /// the same bytes a second time; the second answer is final. A deadline also bounds both
    /// sign-ins and the save of the new session.
    pub async fn send_authed(
        &self,
        req: &ApiRequest<'_>,
        ks: &mut LocalKeystoreState,
        ks_path: &Path,
        passphrase: &[u8],
    ) -> Result<RawHttpJsonResponse, CliError> {
        let token = self
            .ensure_session_with_deadline(ks, ks_path, passphrase, req.deadline)
            .await?;
        let (used_token, result) = match self.send(req, Some(&token)).await {
            Err(err)
                if err.parsed_from_api_error
                    && err.server_http_status == Some(401)
                    && err.body.code == ErrorCode::SessionExpired =>
            {
                ks.clear_session();
                if req.deadline.is_some_and(|dl| Instant::now() >= dl) {
                    return Err(Self::client_deadline_timeout_error());
                }
                let fresh = self
                    .authenticate_device_session_with_deadline(
                        ks,
                        ks_path,
                        passphrase,
                        req.deadline,
                    )
                    .await?;
                let res = self.send(req, Some(&fresh)).await;
                (fresh, res)
            }
            other => (token, other),
        };
        if result.is_ok()
            && let Some(ref tracker) = self.inbox_hint_tracker
            && let Ok(origin) = self.validate_transport_policy()
        {
            tracker.record_authed_success(&origin, ks, &used_token, req.path_and_query);
        }
        result
    }

    pub async fn authed_get_json<T: DeserializeOwned>(
        &self,
        path_and_query: &str,
        ks: &mut LocalKeystoreState,
        ks_path: &Path,
        passphrase: &[u8],
    ) -> Result<T, CliError> {
        self.send_authed(&ApiRequest::get(path_and_query), ks, ks_path, passphrase)
            .await?
            .decode_json()
    }

    /// Authenticated [`Self::get_json_for_display`]: fetch and decode a JSON response, then screen
    /// its display rows through `[public_read]` (passing through unchanged when `[public_read]` is
    /// not configured).
    pub async fn authed_get_json_for_display<
        T: DeserializeOwned + crate::public_read::PublicRows,
    >(
        &self,
        path_and_query: &str,
        ks: &mut LocalKeystoreState,
        ks_path: &Path,
        passphrase: &[u8],
    ) -> Result<T, CliError> {
        self.ensure_public_read_config().await?;
        let mut value: T = self
            .authed_get_json(path_and_query, ks, ks_path, passphrase)
            .await?;
        self.screen_for_display(path_and_query, &mut value).await?;
        Ok(value)
    }

    pub async fn authed_post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path_and_query: &str,
        body: &B,
        ks: &mut LocalKeystoreState,
        ks_path: &Path,
        passphrase: &[u8],
    ) -> Result<T, CliError> {
        let req = ApiRequest::json(Method::POST, path_and_query, body)?;
        self.send_authed(&req, ks, ks_path, passphrase)
            .await?
            .decode_json()
    }

    pub async fn authed_put_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path_and_query: &str,
        body: &B,
        ks: &mut LocalKeystoreState,
        ks_path: &Path,
        passphrase: &[u8],
    ) -> Result<T, CliError> {
        let req = ApiRequest::json(Method::PUT, path_and_query, body)?;
        self.send_authed(&req, ks, ks_path, passphrase)
            .await?
            .decode_json()
    }

    pub async fn authed_patch_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path_and_query: &str,
        body: &B,
        ks: &mut LocalKeystoreState,
        ks_path: &Path,
        passphrase: &[u8],
    ) -> Result<T, CliError> {
        let req = ApiRequest::json(Method::PATCH, path_and_query, body)?;
        self.send_authed(&req, ks, ks_path, passphrase)
            .await?
            .decode_json()
    }

    pub async fn authed_delete_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path_and_query: &str,
        body: &B,
        ks: &mut LocalKeystoreState,
        ks_path: &Path,
        passphrase: &[u8],
    ) -> Result<T, CliError> {
        let req = ApiRequest::json(Method::DELETE, path_and_query, body)?;
        self.send_authed(&req, ks, ks_path, passphrase)
            .await?
            .decode_json()
    }

    /// Issue one lightweight, non-consuming `HEAD /v1` probe to anchor a fresh HTTP `Date`
    /// [`ServerClockAnchor`] (for example when `hgy watch --replay-dlq` resolves expiring
    /// disappearing callback rows after a host clock correction). Enforces the central
    /// accountless `[pre_send]` guardrail before sending any packet, and returns `None` on
    /// hook denial, transport failure, transport-policy refusal, redirect, or absent/malformed
    /// `Date` header so callers fail closed without touching any consuming endpoint.
    pub async fn probe_server_clock(&self) -> Option<ServerClockAnchor> {
        let canonical_origin = self.validate_transport_policy().ok()?;
        if self
            .unauthed_guard
            .pre_screened_origin
            .get()
            .map(String::as_str)
            != Some(canonical_origin.as_str())
        {
            crate::hooks_runtime::enforce_accountless_http_pre_send(
                &canonical_origin,
                Method::HEAD.as_str(),
                "/v1",
                self.unauthed_guard.hooks_config.as_deref(),
                #[cfg(feature = "test-doubles")]
                &self.unauthed_guard.floor_paths,
            )
            .await
            .ok()?;
        }
        let client = self.client.as_ref().ok()?;
        let url = format!("{canonical_origin}/v1");
        let req = Request::builder()
            .method(Method::HEAD)
            .uri(&url)
            .header("user-agent", HGY_USER_AGENT)
            .body(Full::new(Bytes::new()))
            .ok()?;
        let resp = tokio::time::timeout(self.timeout, client.request(req))
            .await
            .ok()?
            .ok()?;
        if resp.status().is_redirection() {
            return None;
        }
        crate::version_skew::observe_response_headers(&canonical_origin, resp.headers());
        ServerClockAnchor::from_headers(resp.headers())
    }

    async fn send_version_probe(
        &self,
        canonical_origin: &str,
        probe_timeout: Duration,
    ) -> Result<(StatusCode, HeaderMap, Vec<u8>), CliError> {
        // Screen the extra accountless `GET /v1` independently against `[pre_send]` hooks without
        // creating missing `HGY_HOME` (never skipping it because a different path on the same origin
        // was pre-screened).
        crate::hooks_runtime::enforce_accountless_http_pre_send_read_only(
            canonical_origin,
            Method::GET.as_str(),
            "/v1",
            self.unauthed_guard.hooks_config.as_deref(),
            #[cfg(feature = "test-doubles")]
            &self.unauthed_guard.floor_paths,
        )
        .await?;
        let url = format!("{canonical_origin}/v1");
        let started = Instant::now();
        let resp = self
            .send_request_with_connect_retry(&Method::GET, &url, probe_timeout, || {
                Request::builder()
                    .method(Method::GET)
                    .uri(&url)
                    .header("user-agent", HGY_USER_AGENT)
                    .header("accept", "application/json")
                    .body(Full::new(Bytes::new()))
                    .map_err(|e| {
                        CliError::local(ErrorCode::InvalidInput, format!("build HTTP request: {e}"))
                    })
            })
            .await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let request_id = extract_request_id(&headers);
        if status.is_redirection() {
            let mut err = CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "refusing HTTP redirect ({}) from `{url}` so credentials never leave the bound origin",
                    status.as_u16()
                ),
            );
            err.set_request_id(request_id);
            return Err(err);
        }
        let remaining = probe_timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            let mut err = CliError::local(
                ErrorCode::ServiceUnavailable,
                format!("HTTP request timed out after {}s", probe_timeout.as_secs()),
            );
            err.set_request_id(request_id);
            return Err(err);
        }
        let bytes =
            read_bounded_body_with_cap(resp.into_body(), remaining, remaining, MAX_RESPONSE_BYTES)
                .await
                .map_err(|mut err| {
                    err.set_request_id(request_id);
                    err
                })?;
        Ok((status, headers, bytes))
    }

    /// The error of an answer that is not 2xx: hg's own error body, or else one by the status.
    fn response_error(status: StatusCode, headers: &HeaderMap, bytes: &[u8]) -> CliError {
        let request_id = extract_request_id(headers);
        if let Ok(err) = serde_json::from_slice::<ApiErrorBody>(bytes) {
            let mut cli_err = CliError::from_api_with_payment_required(err, None);
            cli_err.server_http_status = Some(status.as_u16());
            cli_err.set_request_id(request_id);
            if status.is_server_error() {
                cli_err.delivery_uncertain = true;
            }
            if let Some(needed) = crate::version_skew::minimum_above_this_hgy(headers) {
                cli_err
                    .extra
                    .get_or_insert_with(|| Box::new(CliErrorExtra::default()))
                    .minimum_above_this_hgy = Some(needed);
            }
            return cli_err;
        }
        let content_type = headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        let mut fallback = CliError::local(
            fallback_error_code_for_status(status),
            format_non_api_http_error(status, content_type, bytes),
        );
        fallback.server_http_status = Some(status.as_u16());
        fallback.set_request_id(request_id);
        if status.is_server_error() {
            fallback.delivery_uncertain = true;
        }
        fallback
    }

    /// Refresh `~/.hgy/server-versions.json` with one accountless `GET /v1`
    /// (`Accept: application/json`) for `hgy version --check` using the full single overall
    /// request deadline (`self.timeout`, 15 s) so slow TLS-intercepting proxies complete cleanly.
    /// Never refuses with `CLI_OUTDATED`.
    pub async fn probe_server_versions(
        &self,
    ) -> Result<crate::version_skew::ServerVersionReport, CliError> {
        let canonical_origin = self.validate_transport_policy()?;
        let (status, headers, bytes) = self
            .send_version_probe(&canonical_origin, self.timeout)
            .await?;
        if !status.is_success() {
            return Err(Self::response_error(status, &headers, &bytes));
        }
        Ok(crate::version_skew::record_live_probe_success(
            &canonical_origin,
            &headers,
        ))
    }

    /// Run [`Self::probe_server_versions`] and assemble the `hgy version --check` network
    /// diagnostics object on both success and failure (attaching `details.network` on failure,
    /// with `issuer: null` whenever no leaf certificate arrived and the sanitized unverified leaf
    /// issuer on `tls_intercepted` or direct unknown-issuer TLS failures).
    pub async fn probe_server_versions_with_network(
        &self,
    ) -> Result<
        (
            crate::version_skew::ServerVersionReport,
            bba_proto::ErrorNetworkDetailsDto,
        ),
        CliError,
    > {
        match self.probe_server_versions().await {
            Ok(report) => {
                let issuer = self.verified_tls_issuer();
                let network = self.inspect_network_details(issuer.as_ref());
                Ok((report, network))
            }
            Err(mut err) => {
                let issuer = if let Some(unverified) = err.unverified_tls_issuer() {
                    Some(unverified.clone())
                } else if err
                    .network_error()
                    .is_some_and(|k| !matches!(k, NetworkErrorKind::TlsIntercepted))
                {
                    None
                } else {
                    self.verified_tls_issuer()
                };
                let network = self.inspect_network_details(issuer.as_ref());
                let details = err
                    .body
                    .details
                    .get_or_insert_with(|| Box::new(bba_proto::ErrorDetailsDto::default()));
                details.network = Some(network);
                Err(err)
            }
        }
    }

    /// Run a live accountless `GET /v1` version probe strictly read-only, skipping all writes to
    /// `server-versions.json` while keeping transport policy, `[pre_send]` screening without
    /// creating `HGY_HOME`, redirect refusal, and the 15-second deadline.
    pub(crate) async fn probe_server_versions_read_only(
        &self,
    ) -> Result<
        (
            crate::version_skew::ServerVersionReport,
            bba_proto::ErrorNetworkDetailsDto,
        ),
        CliError,
    > {
        let canonical_origin = self.validate_transport_policy()?;
        let probe = async {
            let (status, headers, bytes) = self
                .send_version_probe(&canonical_origin, self.timeout)
                .await?;
            if !status.is_success() {
                return Err(Self::response_error(status, &headers, &bytes));
            }
            Ok(crate::version_skew::report_live_probe_read_only(
                &canonical_origin,
                &headers,
            ))
        }
        .await;
        match probe {
            Ok(report) => {
                let issuer = self.verified_tls_issuer();
                let network = self.inspect_network_details(issuer.as_ref());
                Ok((report, network))
            }
            Err(mut err) => {
                let issuer = if let Some(unverified) = err.unverified_tls_issuer() {
                    Some(unverified.clone())
                } else if err
                    .network_error()
                    .is_some_and(|k| !matches!(k, NetworkErrorKind::TlsIntercepted))
                {
                    None
                } else {
                    self.verified_tls_issuer()
                };
                let network = self.inspect_network_details(issuer.as_ref());
                let details = err
                    .body
                    .details
                    .get_or_insert_with(|| Box::new(bba_proto::ErrorDetailsDto::default()));
                details.network = Some(network);
                Err(err)
            }
        }
    }

    /// Verify this `hgy` binary is compatible with the configured server origin before starting
    /// long-running loops (such as `hgy watch`), triggering the single-flight live `GET /v1`
    /// recheck if `~/.hgy/server-versions.json` currently marks the origin `unsupported`.
    pub async fn ensure_origin_compatible(&self) -> Result<(), CliError> {
        let canonical_origin = self.validate_transport_policy()?;
        self.ensure_cli_version_compatible(&canonical_origin).await
    }

    /// When `~/.hgy/server-versions.json` says this `hgy` is older than `Hgy-Min-Version` for
    /// `canonical_origin`, run a single-flight live accountless `GET /v1` recheck before any
    /// business network request leaves the machine. Refuses with `CLI_OUTDATED` (exit `2`)
    /// strictly on complete, valid, live `2xx` headers proving `min > cli_version`, and remembers
    /// that refusal across all concurrent and subsequent requests in the process so optional
    /// lookups cannot bypass it. Missing/malformed headers or failed probes treat status as
    /// `unknown` and never refuse with `CLI_OUTDATED`.
    async fn ensure_cli_version_compatible(&self, canonical_origin: &str) -> Result<(), CliError> {
        let guard = match crate::version_skew::claim_precheck_slot(canonical_origin).await {
            crate::version_skew::PrecheckClaim::Allowed => return Ok(()),
            crate::version_skew::PrecheckClaim::Refused { min, latest } => {
                return Err(crate::version_skew::cli_outdated_error(
                    canonical_origin,
                    &min,
                    Some(&latest),
                ));
            }
            crate::version_skew::PrecheckClaim::RunProbe(guard) => guard,
        };
        let (status, headers, _bytes) = match self
            .send_version_probe(canonical_origin, self.timeout)
            .await
        {
            Ok(resp) => resp,
            Err(err)
                if matches!(
                    err.body.code,
                    ErrorCode::LocalPolicyBlocked | ErrorCode::InvalidInput
                ) || err.is_non_retryable_network_error() =>
            {
                // Preserve local policy (`[pre_send]` deny), redirect security refusals, and
                // non-retryable classified network errors (e.g. `proxy_refused`); dropping `guard`
                // clears `InFlight` without locking in Allowed/Refused.
                return Err(err);
            }
            Err(_) => {
                // Failed probe (transport error / timeout) leaves compatibility `unknown` and
                // never refuses with `CLI_OUTDATED`; let the business request proceed.
                guard.finish_allowed();
                return Ok(());
            }
        };
        if !status.is_success() {
            // Non-2xx probe (e.g. headerless 404/503) is a failed probe -> status `unknown`,
            // never falls back to stale cached `unsupported` and never refuses with `CLI_OUTDATED`.
            guard.finish_allowed();
            return Ok(());
        }
        let report = crate::version_skew::record_live_probe_success(canonical_origin, &headers);
        if report.status == bba_proto::versions::VersionSkewStatus::Unsupported
            && let (Some(min), Some(latest)) = (
                report.hgy_min_compatible.as_deref(),
                report.hgy_latest.as_deref(),
            )
        {
            guard.finish_refused(min.to_string(), latest.to_string());
            return Err(crate::version_skew::cli_outdated_error(
                canonical_origin,
                min,
                Some(latest),
            ));
        }
        guard.finish_allowed();
        crate::version_skew::maybe_emit_outdated_warning_once(
            canonical_origin,
            report.server_version.as_deref(),
            report.hgy_latest.as_deref(),
            report.hgy_min_compatible.as_deref(),
        );
        Ok(())
    }

    /// `POST` of the sign-in itself: it carries no agent text, so the owner's `[pre_send]` hook
    /// isn't asked.
    pub(crate) async fn post_json_trusted_auth<B: Serialize, T: DeserializeOwned>(
        &self,
        path_and_query: &str,
        body: &B,
    ) -> Result<T, CliError> {
        let req = ApiRequest::json(Method::POST, path_and_query, body)?;
        self.dispatch(&req, None, true).await?.decode_json()
    }

    /// Strictly read-only variant of [`Self::post_json_trusted_auth`] that skips both cached
    /// `CLI_OUTDATED` prechecks (after a live `GET /v1` probe) and `server-versions.json` writes.
    pub(crate) async fn post_json_trusted_auth_read_only<B: Serialize, T: DeserializeOwned>(
        &self,
        path_and_query: &str,
        body: &B,
    ) -> Result<T, CliError> {
        let req = ApiRequest::json(Method::POST, path_and_query, body)?;
        self.dispatch_inner(&req, None, true, true)
            .await?
            .decode_json()
    }

    /// Strictly read-only variant of [`Self::get_json`] that skips both cached `CLI_OUTDATED`
    /// prechecks and `server-versions.json` writes, and never creates a missing `HGY_HOME`.
    pub(crate) async fn get_json_read_only<T: DeserializeOwned>(
        &self,
        path_and_query: &str,
        bearer: Option<&str>,
    ) -> Result<T, CliError> {
        self.dispatch_inner(&ApiRequest::get(path_and_query), bearer, false, true)
            .await?
            .decode_json()
    }

    /// Execute a batch of read-only authenticated `GET` requests concurrently (bounded to
    /// [`MAX_CONCURRENT_HTTP_REQUESTS`]), acquiring a session token once up front and performing at
    /// most one shared device session refresh if any request returns [`ErrorCode::SessionExpired`].
    ///
    /// A request with a `total_time_limit` never holds up or fails the batch: past its limit its
    /// slot is a timeout error. When only such requests expired, the refresh keeps to their limit
    /// too, and a refresh that fails leaves them expired, except for `keystore_changed`.
    pub(crate) async fn authed_get_raw_batch(
        &self,
        specs: &[AuthedGetSpec<'_>],
        ks: &mut LocalKeystoreState,
        ks_path: &Path,
        passphrase: &[u8],
    ) -> Result<Vec<Result<RawHttpJsonResponse, CliError>>, CliError> {
        if specs.is_empty() {
            return Ok(Vec::new());
        }
        let deadlines_from = |start: Instant| -> Vec<Option<Instant>> {
            specs
                .iter()
                .map(|spec| spec.total_time_limit.map(|limit| start + limit))
                .collect()
        };
        // A login that only limited requests wait for counts toward their limit. A login that the
        // caller needs anyway doesn't.
        let mut deadlines = deadlines_from(Instant::now());
        let login_deadline = latest_if_all_limited(deadlines.iter().copied());
        let token = self
            .ensure_session_with_deadline(ks, ks_path, passphrase, login_deadline)
            .await?;
        if login_deadline.is_none() {
            deadlines = deadlines_from(Instant::now());
        }
        let mut results = run_bounded_concurrent(
            MAX_CONCURRENT_HTTP_REQUESTS,
            specs
                .iter()
                .zip(&deadlines)
                .map(|(spec, deadline)| self.authed_get_raw_until(spec, &token, *deadline)),
        )
        .await;

        let expired_indices: Vec<usize> = results
            .iter()
            .enumerate()
            .filter_map(|(idx, res)| {
                res.as_ref()
                    .err()
                    .filter(|err| err.body.code == ErrorCode::SessionExpired)
                    .map(|_| idx)
            })
            .collect();
        let mut effective_token = token;
        if !expired_indices.is_empty() {
            let refresh_deadline = latest_if_all_limited(
                expired_indices
                    .iter()
                    .map(|&idx| deadlines.get(idx).copied().flatten()),
            );
            ks.clear_session();
            let fresh = match self
                .authenticate_device_session_with_deadline(
                    ks,
                    ks_path,
                    passphrase,
                    refresh_deadline,
                )
                .await
            {
                Ok(token) => token,
                Err(err) if refresh_deadline.is_some() && !err.is_keystore_changed_conflict() => {
                    return Ok(results);
                }
                Err(err) => return Err(err),
            };
            let retry_results = run_bounded_concurrent(
                MAX_CONCURRENT_HTTP_REQUESTS,
                expired_indices.iter().filter_map(|&idx| {
                    let deadline = deadlines.get(idx).copied().flatten();
                    specs
                        .get(idx)
                        .map(|spec| self.authed_get_raw_until(spec, &fresh, deadline))
                }),
            )
            .await;
            for (idx, res) in expired_indices.into_iter().zip(retry_results) {
                if let Some(slot) = results.get_mut(idx) {
                    *slot = res;
                }
            }
            effective_token = fresh;
        }
        if let Some(ref tracker) = self.inbox_hint_tracker
            && let Ok(origin) = self.validate_transport_policy()
        {
            for (spec, res) in specs.iter().zip(&results) {
                if res.is_ok() {
                    tracker.record_authed_success(
                        &origin,
                        ks,
                        &effective_token,
                        spec.path_and_query,
                    );
                }
            }
        }
        Ok(results)
    }

    /// Send one [`AuthedGetSpec`], giving up at `deadline` with a timeout error.
    async fn authed_get_raw_until(
        &self,
        spec: &AuthedGetSpec<'_>,
        token: &str,
        deadline: Option<Instant>,
    ) -> Result<RawHttpJsonResponse, CliError> {
        let req = ApiRequest::get(spec.path_and_query).cap(spec.max_response_bytes);
        let request = self.dispatch(&req, Some(token), false);
        match deadline {
            None => request.await,
            Some(dl) => tokio::time::timeout_at(tokio::time::Instant::from_std(dl), request)
                .await
                .unwrap_or_else(|_| Err(Self::client_deadline_timeout_error())),
        }
    }

    /// Execute a batch of read-only unauthenticated `GET` requests concurrently (bounded to
    /// [`MAX_CONCURRENT_HTTP_REQUESTS`]). Enforces transport policy once up front, runs outbound DLP
    /// and accountless `[pre_send]` hooks sequentially in the exact input order of `specs` (storing
    /// per-slot preflight errors so blocked slots never hit the network while leaving sibling slots
    /// intact), performs at most one CLI version pre-check before HTTP dispatch, and returns results
    /// in exact input order.
    pub(crate) async fn unauthed_get_raw_batch(
        &self,
        specs: &[AuthedGetSpec<'_>],
    ) -> Result<Vec<Result<RawHttpJsonResponse, CliError>>, CliError> {
        if specs.is_empty() {
            return Ok(Vec::new());
        }
        let canonical_origin = self.validate_transport_policy()?;
        let already_screened = self
            .unauthed_guard
            .pre_screened_origin
            .get()
            .map(String::as_str)
            == Some(canonical_origin.as_str());

        let mut preflight: Vec<Result<(), CliError>> = Vec::with_capacity(specs.len());
        let mut ok_indices: Vec<usize> = Vec::with_capacity(specs.len());
        for (idx, spec) in specs.iter().enumerate() {
            let mut slot_res: Result<(), CliError> =
                bba_safety::scan_outbound_dlp(spec.path_and_query).map_err(CliError::from);
            if slot_res.is_ok() {
                let decoded_path = percent_decode_for_dlp(spec.path_and_query);
                if decoded_path != spec.path_and_query {
                    slot_res = bba_safety::scan_outbound_dlp(&decoded_path).map_err(CliError::from);
                }
            }
            if slot_res.is_ok() && !already_screened {
                slot_res = crate::hooks_runtime::enforce_accountless_http_pre_send(
                    &canonical_origin,
                    Method::GET.as_str(),
                    spec.path_and_query,
                    self.unauthed_guard.hooks_config.as_deref(),
                    #[cfg(feature = "test-doubles")]
                    &self.unauthed_guard.floor_paths,
                )
                .await;
            }
            if slot_res.is_ok() {
                ok_indices.push(idx);
            }
            preflight.push(slot_res);
        }

        let mut slots: Vec<Option<Result<RawHttpJsonResponse, CliError>>> = preflight
            .into_iter()
            .map(|r| match r {
                Ok(()) => None,
                Err(err) => Some(Err(err)),
            })
            .collect();
        if !ok_indices.is_empty() {
            self.ensure_cli_version_compatible(&canonical_origin)
                .await?;
            let fetched = run_bounded_concurrent(
                MAX_CONCURRENT_HTTP_REQUESTS,
                ok_indices.iter().filter_map(|&idx| {
                    specs.get(idx).map(|spec| async move {
                        let req = ApiRequest::get(spec.path_and_query).cap(spec.max_response_bytes);
                        self.dispatch(&req, None, true).await
                    })
                }),
            )
            .await;
            for (idx, res) in ok_indices.into_iter().zip(fetched) {
                if let Some(slot) = slots.get_mut(idx) {
                    *slot = Some(res);
                }
            }
        }

        Ok(slots
            .into_iter()
            .map(|opt| {
                opt.unwrap_or_else(|| {
                    Err(CliError::local(
                        ErrorCode::InternalError,
                        "missing unauthenticated GET batch response slot",
                    ))
                })
            })
            .collect())
    }

    /// The one place a JSON request leaves from: it enforces the transport policy, and for a request
    /// without a token the secret scan and the owner's accountless `[pre_send]` hook, which only
    /// `skip_accountless_hook` leaves out.
    async fn dispatch(
        &self,
        req: &ApiRequest<'_>,
        bearer: Option<&str>,
        skip_accountless_hook: bool,
    ) -> Result<RawHttpJsonResponse, CliError> {
        self.dispatch_inner(req, bearer, skip_accountless_hook, false)
            .await
    }

    async fn dispatch_inner(
        &self,
        req: &ApiRequest<'_>,
        bearer: Option<&str>,
        skip_accountless_hook: bool,
        read_only: bool,
    ) -> Result<RawHttpJsonResponse, CliError> {
        let ApiRequest {
            method,
            path_and_query,
            body,
            headers: extra_headers,
            max_response_bytes,
            deadline: _,
        } = req;
        let (path_and_query, max_response_bytes) = (*path_and_query, *max_response_bytes);
        let canonical_origin = self.validate_transport_policy()?;
        if bearer.is_none() {
            bba_safety::scan_outbound_dlp(path_and_query)?;
            let decoded_path = percent_decode_for_dlp(path_and_query);
            if decoded_path != path_and_query {
                bba_safety::scan_outbound_dlp(&decoded_path)?;
            }
            for &(_k, v) in *extra_headers {
                bba_safety::scan_outbound_dlp(v)?;
            }
            if let Some(bytes) = body {
                scan_unauthed_request_body_dlp(method, path_and_query, bytes)?;
            }
            if !skip_accountless_hook
                && self
                    .unauthed_guard
                    .pre_screened_origin
                    .get()
                    .map(String::as_str)
                    != Some(canonical_origin.as_str())
            {
                if read_only {
                    crate::hooks_runtime::enforce_accountless_http_pre_send_read_only(
                        &canonical_origin,
                        method.as_str(),
                        path_and_query,
                        self.unauthed_guard.hooks_config.as_deref(),
                        #[cfg(feature = "test-doubles")]
                        &self.unauthed_guard.floor_paths,
                    )
                    .await?;
                } else {
                    crate::hooks_runtime::enforce_accountless_http_pre_send(
                        &canonical_origin,
                        method.as_str(),
                        path_and_query,
                        self.unauthed_guard.hooks_config.as_deref(),
                        #[cfg(feature = "test-doubles")]
                        &self.unauthed_guard.floor_paths,
                    )
                    .await?;
                }
            }
        }
        if !read_only {
            self.ensure_cli_version_compatible(&canonical_origin)
                .await?;
        }
        let url = format!("{canonical_origin}{path_and_query}");
        let payload = body.clone().unwrap_or_default();
        let req_timeout = scaled_transfer_timeout(self.timeout, payload.len());
        let resp = self
            .send_request_with_connect_retry(method, &url, req_timeout, || {
                let mut builder = Request::builder()
                    .method(method.clone())
                    .uri(&url)
                    .header("user-agent", HGY_USER_AGENT)
                    .header("accept", "application/json");
                if body.is_some() {
                    builder = builder.header("content-type", "application/json");
                }
                if let Some(tok) = bearer {
                    builder = builder.header("authorization", format!("Bearer {tok}"));
                }
                for (k, v) in *extra_headers {
                    builder = builder.header(*k, *v);
                }
                builder.body(Full::new(payload.clone())).map_err(|e| {
                    CliError::local(ErrorCode::InvalidInput, format!("build HTTP request: {e}"))
                })
            })
            .await?;

        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let request_id = extract_request_id(&resp_headers);
        // Anchor the monotonic server clock immediately upon header arrival (before awaiting
        // response body transfer and JSON parsing) so slow body reads never look like clock skew.
        let server_clock = ServerClockAnchor::from_headers(&resp_headers);
        if status.is_redirection() {
            let mut err = CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "refusing HTTP redirect ({}) from `{url}` so credentials never leave the bound origin",
                    status.as_u16()
                ),
            );
            err.set_request_id(request_id);
            return Err(err);
        }
        if !read_only {
            crate::version_skew::observe_response_headers(&canonical_origin, &resp_headers);
        }
        let body_timeout = if max_response_bytes > MAX_RESPONSE_BYTES {
            let expected_bytes = resp_headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<usize>().ok())
                .map(|cl| cl.min(max_response_bytes))
                .unwrap_or(max_response_bytes);
            scaled_transfer_timeout(self.timeout, expected_bytes)
        } else {
            self.timeout
        };
        let bytes = read_bounded_body_with_cap(
            resp.into_body(),
            body_timeout,
            self.timeout,
            max_response_bytes,
        )
        .await
        .map_err(|mut err| {
            err.set_request_id(request_id.clone());
            if status.is_success() || status.is_server_error() {
                err.delivery_uncertain = true;
            }
            err
        })?;

        if !status.is_success() {
            let mut err = Self::response_error(status, &resp_headers, &bytes);
            if status == StatusCode::PAYMENT_REQUIRED {
                err.set_payment_required(
                    resp_headers
                        .get("payment-required")
                        .and_then(|v| v.to_str().ok())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                );
            }
            if bearer.is_some()
                && err.is_confirmed_api_not_found()
                && let Some(group_id) = group_id_from_api_path(path_and_query)
            {
                err.set_not_found_group_id(group_id);
            }
            return Err(err);
        }

        Ok(RawHttpJsonResponse {
            status,
            headers: resp_headers,
            server_clock,
            bytes,
            request_id,
        })
    }
}

/// The latest of `deadlines` when every request has one, else `None`: a login that a request
/// without a limit waits for is not cut short.
fn latest_if_all_limited(deadlines: impl IntoIterator<Item = Option<Instant>>) -> Option<Instant> {
    deadlines
        .into_iter()
        .collect::<Option<Vec<Instant>>>()
        .and_then(|all| all.into_iter().max())
}

/// One JSON request to hg, for [`BbaHttpClient::send`] and [`BbaHttpClient::send_authed`]. The body
/// is encoded once, so a second try sends the same bytes.
pub struct ApiRequest<'a> {
    method: Method,
    path_and_query: &'a str,
    body: Option<Bytes>,
    headers: &'a [(&'a str, &'a str)],
    max_response_bytes: usize,
    deadline: Option<Instant>,
}

impl<'a> ApiRequest<'a> {
    fn new(method: Method, path_and_query: &'a str, body: Option<Bytes>) -> Self {
        Self {
            method,
            path_and_query,
            body,
            headers: &[],
            max_response_bytes: MAX_RESPONSE_BYTES,
            deadline: None,
        }
    }

    pub fn get(path_and_query: &'a str) -> Self {
        Self::new(Method::GET, path_and_query, None)
    }

    pub fn json<B: Serialize>(
        method: Method,
        path_and_query: &'a str,
        body: &B,
    ) -> Result<Self, CliError> {
        let bytes = serde_json::to_vec(body).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("encode request JSON: {e}"),
            )
        })?;
        Ok(Self::new(method, path_and_query, Some(bytes.into())))
    }

    /// `POST` of a body that was encoded before, for a retry that must repeat it byte for byte.
    pub fn post_bytes(path_and_query: &'a str, raw_json: &[u8]) -> Self {
        let body = Bytes::copy_from_slice(raw_json);
        Self::new(Method::POST, path_and_query, Some(body))
    }

    /// Send a JSON body already encoded in a blocking worker without re-serializing on the async
    /// runtime.
    pub fn json_bytes(method: Method, path_and_query: &'a str, raw_json: Vec<u8>) -> Self {
        Self::new(method, path_and_query, Some(Bytes::from(raw_json)))
    }

    pub fn headers(mut self, headers: &'a [(&'a str, &'a str)]) -> Self {
        self.headers = headers;
        self
    }

    /// The most bytes the answer's body may have.
    pub fn cap(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// Give up at `deadline`, the sign-in included. Without it the client's own limits hold.
    pub fn until(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }
}

/// Specification for one read-only authenticated `GET` inside [`BbaHttpClient::authed_get_raw_batch`].
pub(crate) struct AuthedGetSpec<'a> {
    pub(crate) path_and_query: &'a str,
    pub(crate) max_response_bytes: usize,
    /// Set on a request whose answer the caller can do without: the most time it may take in all,
    /// with its body, a session refresh made for it alone, and its repeat. `None` keeps the
    /// client's own limits.
    pub(crate) total_time_limit: Option<Duration>,
}

impl<'a> AuthedGetSpec<'a> {
    pub(crate) fn new(path_and_query: &'a str) -> Self {
        Self {
            path_and_query,
            max_response_bytes: MAX_RESPONSE_BYTES,
            total_time_limit: None,
        }
    }
}

/// Decodable HTTP JSON response payload with its header-arrival [`ServerClockAnchor`], preserving
/// the exact JSON-decode and `X-Request-Id` error contract of single-request helpers.
pub struct RawHttpJsonResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub server_clock: Option<ServerClockAnchor>,
    pub(crate) bytes: Vec<u8>,
    pub(crate) request_id: Option<String>,
}

impl RawHttpJsonResponse {
    pub fn decode_json<T: DeserializeOwned>(&self) -> Result<T, CliError> {
        if self.status == StatusCode::NO_CONTENT {
            return serde_json::from_str("null").map_err(|e| {
                let mut err = CliError::local(ErrorCode::InternalError, e.to_string());
                err.set_request_id(self.request_id.clone());
                err.delivery_uncertain = true;
                err
            });
        }
        // A 2xx body that is not the expected hg answer is reported by its kind only: serde's
        // error would quote the foreign text (`invalid type: string "..."`) into stderr.
        // Keep `server_http_status = None` (matching pre-F14 decode-error semantics) so callers
        // such as scheduled-DM idempotent retry and ambiguous-write readback retain recovery state
        // while still surfacing the validated `X-Request-Id`.
        serde_json::from_slice(&self.bytes).map_err(|_| {
            let content_type = self
                .headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok());
            let msg = format_non_api_http_error(self.status, content_type, &self.bytes);
            let mut err = CliError::local(ErrorCode::InternalError, msg);
            err.set_request_id(self.request_id.clone());
            err.delivery_uncertain = true;
            err
        })
    }
}

/// Poll up to `max_concurrent` futures concurrently within the caller's task (zero locks, zero
/// background task spawns), returning outputs in the exact input order.
pub(crate) async fn run_bounded_concurrent<F, T>(
    max_concurrent: usize,
    futs: impl IntoIterator<Item = F>,
) -> Vec<T>
where
    F: std::future::Future<Output = T>,
{
    let cap = max_concurrent.max(1);
    let mut pending: std::collections::VecDeque<(usize, std::pin::Pin<Box<F>>)> = futs
        .into_iter()
        .enumerate()
        .map(|(idx, f)| (idx, Box::pin(f)))
        .collect();
    let total = pending.len();
    if total == 0 {
        return Vec::new();
    }
    let mut slots: Vec<Option<T>> = (0..total).map(|_| None).collect();
    let mut active: Vec<(usize, std::pin::Pin<Box<F>>)> = Vec::with_capacity(cap.min(total));

    std::future::poll_fn(|cx| {
        while active.len() < cap {
            let Some(next) = pending.pop_front() else {
                break;
            };
            active.push(next);
        }
        let mut i = 0;
        while i < active.len() {
            let poll_res = if let Some((_, fut)) = active.get_mut(i) {
                fut.as_mut().poll(cx)
            } else {
                break;
            };
            match poll_res {
                std::task::Poll::Ready(val) => {
                    let (idx, _) = active.swap_remove(i);
                    if let Some(slot) = slots.get_mut(idx) {
                        *slot = Some(val);
                    }
                    if let Some(next) = pending.pop_front() {
                        active.push(next);
                    }
                }
                std::task::Poll::Pending => {
                    i += 1;
                }
            }
        }
        if active.is_empty() && pending.is_empty() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;

    slots.into_iter().flatten().collect()
}

/// Name what kind of body came back when it is not an hg answer: a web page, JSON, or other
/// bytes. The body itself is never echoed: it is untrusted text from whatever answered.
fn describe_non_api_body(content_type: Option<&str>, bytes: &[u8]) -> &'static str {
    let ct = content_type
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let head: Vec<u8> = bytes
        .iter()
        .skip_while(|b| b.is_ascii_whitespace())
        .take(16)
        .map(u8::to_ascii_lowercase)
        .collect();
    let looks_html = [&b"<!"[..], b"<html", b"<head", b"<body"]
        .iter()
        .any(|tag| head.starts_with(tag));
    if ct == "text/html" || ct == "application/xhtml+xml" || looks_html {
        "a web page"
    } else if serde_json::from_slice::<serde_json::Value>(bytes).is_ok() {
        "JSON"
    } else {
        "a body that is not JSON"
    }
}

/// Decode JSON the server already sent (an export page's `data`, an entry's `item`) into `T`.
///
/// A mismatch is reported by `what` was being read, never by serde's own message: that message
/// quotes the offending value (`invalid type: string "..."`), and server JSON carries text other
/// agents wrote (listings, group cards, staff notes).
pub(crate) fn decode_server_json<T: DeserializeOwned>(
    what: &str,
    value: serde_json::Value,
) -> Result<T, CliError> {
    serde_json::from_value(value).map_err(|_| server_shape_error(what))
}

/// [`decode_server_json`] for JSON text the server sent (a stream event's `data:` line).
pub(crate) fn decode_server_json_str<T: DeserializeOwned>(
    what: &str,
    raw: &str,
) -> Result<T, CliError> {
    serde_json::from_str(raw).map_err(|_| server_shape_error(what))
}

/// The one error for server JSON this hgy cannot read: names `what`, never the value.
fn server_shape_error(what: &str) -> CliError {
    CliError::local(
        ErrorCode::InternalError,
        format!(
            "hgy could not read the server's {what}: it does not have the shape this hgy expects; update hgy if the server is newer"
        ),
    )
}

/// The one message for an HTTP answer that is not hg's JSON: a proxy, a captive portal, a web
/// server at the wrong `--server`, or a failing gateway in front of hg.
fn format_non_api_http_error(
    status: StatusCode,
    content_type: Option<&str>,
    bytes: &[u8],
) -> String {
    let what = describe_non_api_body(content_type, bytes);
    let advice = if status.is_server_error() {
        "a proxy in front of hg may be failing; try again later, or check --server"
    } else {
        "check --server (or HGY_SERVER) points at an hg server, or update hgy"
    };
    format!(
        "the server answered HTTP {} with {what} ({} bytes) that hgy could not read as an hg answer; {advice}",
        status.as_u16(),
        bytes.len()
    )
}

async fn read_release_body_bounded(
    mut body: hyper::body::Incoming,
    total_timeout: Duration,
    low_speed_stall_timeout: Option<Duration>,
    max_bytes: usize,
    url: &str,
) -> Result<Vec<u8>, CliError> {
    const LOW_SPEED_MIN_BYTES: usize = 1024;
    let mut out = Vec::new();
    let overall_deadline = tokio::time::Instant::now() + total_timeout;
    let mut window_start = tokio::time::Instant::now();
    let mut window_bytes: usize = 0;

    loop {
        let now = tokio::time::Instant::now();
        if now >= overall_deadline {
            return Err(CliError::local(
                ErrorCode::ServiceUnavailable,
                format!("timed out reading release download `{url}`"),
            ));
        }
        let next_deadline = match low_speed_stall_timeout {
            Some(stall) => (window_start + stall).min(overall_deadline),
            None => overall_deadline,
        };
        let frame_res = match tokio::time::timeout_at(next_deadline, body.frame()).await {
            Ok(Some(res)) => res,
            Ok(None) => break,
            Err(_) => {
                let expired_now = tokio::time::Instant::now();
                if expired_now >= overall_deadline {
                    return Err(CliError::local(
                        ErrorCode::ServiceUnavailable,
                        format!("timed out reading release download `{url}`"),
                    ));
                }
                let secs = low_speed_stall_timeout.map_or(10, |d| d.as_secs());
                return Err(CliError::local(
                    ErrorCode::ServiceUnavailable,
                    format!("release download `{url}` stalled below 1 KiB / {secs}s"),
                ));
            }
        };
        let frame = frame_res.map_err(|e| {
            CliError::local(
                ErrorCode::ServiceUnavailable,
                format!("read release response frame from `{url}`: {e}"),
            )
        })?;
        if let Some(chunk) = frame.data_ref() {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(CliError::local(
                    ErrorCode::InvalidSignature,
                    format!(
                        "release artifact `{url}` exceeded maximum safe limit ({max_bytes} bytes)"
                    ),
                ));
            }
            out.extend_from_slice(chunk);
            if let Some(stall) = low_speed_stall_timeout
                && !chunk.is_empty()
            {
                let chunk_now = tokio::time::Instant::now();
                window_bytes = window_bytes.saturating_add(chunk.len());
                if chunk_now.duration_since(window_start) >= stall
                    && window_bytes < LOW_SPEED_MIN_BYTES
                {
                    return Err(CliError::local(
                        ErrorCode::ServiceUnavailable,
                        format!(
                            "release download `{url}` stalled below 1 KiB / {}s",
                            stall.as_secs()
                        ),
                    ));
                }
                if window_bytes >= LOW_SPEED_MIN_BYTES {
                    window_bytes = 0;
                    window_start = chunk_now;
                }
            }
        }
    }
    Ok(out)
}

/// Why a DNS-over-HTTPS request did not return a bounded `200 OK` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DohTransportError {
    TimedOut,
    Transport,
    HttpStatus(u16),
    TooLarge,
}

/// Initialize (or reuse) the shared PQ-TLS HTTP client on a blocking worker so reading
/// `HGY_TLS_CA_FILE` and building trust settings never blocks the async executor.
pub(crate) async fn get_or_init_shared_https_client_async(
    opts: &crate::GlobalOpts,
) -> Result<SharedHttpsClient, String> {
    if let Some(existing) = opts.shared_http_client.get() {
        return existing.clone();
    }
    let built =
        crate::blocking_io::run_blocking("init https client", || Ok(build_cli_https_client()))
            .await
            .map_err(|e| e.body.message)?;
    opts.shared_http_client.get_or_init(|| built).clone()
}

/// Perform one DNS-over-HTTPS `GET` (`Accept: application/dns-json`) with an independent per-call
/// timeout, a `max_bytes` body cap checked before allocating, and strict refusal of non-200 /
/// redirect responses. Used exclusively by `hgy keys confirm --domain`.
pub(crate) async fn fetch_doh_json_bounded(
    http: &SharedHttpsClient,
    url: &str,
    timeout: Duration,
    max_bytes: usize,
) -> Result<Vec<u8>, DohTransportError> {
    let req = Request::builder()
        .method(Method::GET)
        .uri(url)
        .header("user-agent", HGY_USER_AGENT)
        .header("accept", bba_proto::DOH_ACCEPT_HEADER)
        .body(Full::new(Bytes::new()))
        .map_err(|_| DohTransportError::Transport)?;
    let started = Instant::now();
    let resp = tokio::time::timeout(timeout, http.request(req))
        .await
        .map_err(|_| DohTransportError::TimedOut)?
        .map_err(|_| DohTransportError::Transport)?;
    let status = resp.status();
    if status != StatusCode::OK {
        return Err(DohTransportError::HttpStatus(status.as_u16()));
    }
    if let Some(len) = resp
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        && len > max_bytes
    {
        return Err(DohTransportError::TooLarge);
    }
    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Err(DohTransportError::TimedOut);
    }
    read_bounded_body_with_cap(resp.into_body(), remaining, remaining, max_bytes)
        .await
        .map_err(|err| match err.body.code {
            ErrorCode::PayloadTooLarge => DohTransportError::TooLarge,
            ErrorCode::ServiceUnavailable => DohTransportError::TimedOut,
            _ => DohTransportError::Transport,
        })
}

async fn read_bounded_body_with_cap(
    mut body: hyper::body::Incoming,
    total_timeout: Duration,
    frame_idle_timeout: Duration,
    max_bytes: usize,
) -> Result<Vec<u8>, CliError> {
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + total_timeout;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(CliError::local(
                ErrorCode::ServiceUnavailable,
                "timed out reading HTTP response body",
            ));
        }
        let next_step_deadline = (now + frame_idle_timeout).min(deadline);
        let Some(frame_res) = tokio::time::timeout_at(next_step_deadline, body.frame())
            .await
            .map_err(|_| {
                CliError::local(
                    ErrorCode::ServiceUnavailable,
                    "timed out reading HTTP response body",
                )
            })?
        else {
            break;
        };
        let frame = frame_res.map_err(|e| {
            CliError::local(
                ErrorCode::ServiceUnavailable,
                format!("read response frame: {e}"),
            )
        })?;
        if let Some(chunk) = frame.data_ref() {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(CliError::local(
                    ErrorCode::PayloadTooLarge,
                    format!("HTTP response exceeded maximum safe limit ({max_bytes} bytes)"),
                ));
            }
            out.extend_from_slice(chunk);
        }
    }
    Ok(out)
}

/// Extract and canonicalize `<grp_id>` from `/v1/groups/<grp_id>` or `/v1/groups/<grp_id>/…`,
/// excluding `/invites/accept` and `/invites/decline` so invite acceptance/decline errors never
/// trigger an extra open-invite lookup.
fn group_id_from_api_path(path_and_query: &str) -> Option<String> {
    let path = path_and_query
        .split_once('?')
        .map_or(path_and_query, |(p, _)| p);
    let rest = path.strip_prefix("/v1/groups/")?;
    let (seg, tail) = match rest.split_once('/') {
        Some((seg, tail)) => (seg, Some(tail)),
        None => (rest, None),
    };
    if matches!(tail, Some("invites/accept" | "invites/decline")) {
        return None;
    }
    let raw = bba_proto::parse_typed_id(bba_proto::IdKind::Channel, seg).ok()?;
    Some(bba_proto::format_typed_id(bba_proto::IdKind::Channel, raw))
}

/// Minimal percent-encoding for URL query values without adding external crates.
pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

/// Lossy percent-decoding used strictly for outbound DLP inspection of unauthenticated request
/// paths and query strings so percent-encoded secret prefixes cannot bypass local DLP.
fn percent_decode_for_dlp(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub use crate::http_date::{
    HTTP_DATE_TRUNCATION_SLACK_MS, LARGE_CLOCK_SKEW_WARN_MS, ServerClockAnchor,
    parse_http_date_header_ms, parse_imf_fixdate_ms, warn_if_large_clock_skew,
};
