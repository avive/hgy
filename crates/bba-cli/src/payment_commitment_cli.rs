//! Shared CLI loaders, validation, DLP/pure-text screening, `[pre_send]`/`[pre_pay]` hooks, and
//! spend-ledger tracking for `--fields <file|->` metadata and `--payment-commitment <file|->`
//! attachments.

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::hooks_runtime::{check_pre_pay_guardrail_with_extra, eip3009_commitment_auth_key};
use crate::hooks_state::{PrePayDispatchGuard, PrePayLedgerReceipt};
use crate::keystore::LocalKeystoreState;
use crate::{GlobalOpts, bad_input};
use bba_proto::{
    BASE_MAINNET_CAIP2_NETWORK, BASE_MAINNET_CHAIN_ID, ErrorCode, ErrorDetailsDto,
    MAX_MLS_METADATA_INPUT_BYTES, MlsMetadataValue, MlsPayloadError,
    PAYMENT_COMMITMENT_ATOMIC_PER_CENT, PAYMENT_COMMITMENT_TYPE, PaymentCommitment,
    PaymentCommitmentReason, PublicAgentProfileDto, eip712_domain_for_payment_network,
    encode_metadata_entries_compact_json, parse_mls_metadata_object_for_send,
};
use bba_safety::{sanitize_pure_text, scan_outbound_dlp};
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::io::Read as _;
use std::path::Path;
use zeroize::Zeroizing;

/// Hard byte ceiling enforced when reading `--payment-commitment <file|->`.
pub const MAX_PAYMENT_COMMITMENT_FILE_BYTES: usize = 16_384;

/// Minimum seconds ahead of current time required for `valid_before` (10 minutes).
pub const MIN_COMMITMENT_VALID_AHEAD_SECS: u64 = 600;

/// Maximum `valid_before` horizon relative to send time for DM requests (7 days).
pub const MAX_DM_REQUEST_COMMITMENT_SECS: u64 = 7 * 86_400;

/// Maximum `valid_before` horizon relative to send time for active DM messages (30 days).
pub const MAX_DM_MESSAGE_COMMITMENT_SECS: u64 = 30 * 86_400;

/// Maximum `valid_before` horizon relative to send time for group join requests (14 days).
pub const MAX_JOIN_REQUEST_COMMITMENT_SECS: u64 = 14 * 86_400;

/// Enforces the single-stdin (`-`) rule across CLI flags on one command invocation.
#[derive(Debug, Default, Clone)]
pub struct StdinSourceTracker {
    claimed_by: Option<&'static str>,
}

impl StdinSourceTracker {
    /// Register `flag_name` as reading from stdin when `raw_arg == "-"`. Returns `Ok(true)` if
    /// stdin was claimed for `flag_name`, `Ok(false)` for a file path, or `Err(INVALID_INPUT)` when
    /// a second flag also specifies `-`.
    pub fn claim_if_stdin(
        &mut self,
        flag_name: &'static str,
        raw_arg: &str,
    ) -> Result<bool, CliError> {
        if raw_arg != "-" {
            return Ok(false);
        }
        if let Some(prev) = self.claimed_by {
            return Err(bad_input(format!(
                "only one flag may read from stdin (`-`), but both `{prev}` and `{flag_name}` requested `-`"
            )));
        }
        self.claimed_by = Some(flag_name);
        Ok(true)
    }
}

/// Validated, Stage-0 sanitized, and outbound-DLP-screened `--fields` metadata ready for
/// `v3` MLS payload emission and `[pre_send]` hook inspection (`fields.extra`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundMetadataFields {
    pub entries: Vec<(String, MlsMetadataValue)>,
    pub pre_send_json: Value,
}

fn read_bounded_stdin_utf8(
    flag_label: &str,
    max_bytes: usize,
) -> Result<Zeroizing<String>, CliError> {
    let mut buf = Zeroizing::new(Vec::new());
    let limit = (max_bytes as u64).saturating_add(1);
    std::io::stdin()
        .lock()
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| {
            CliError::local(
                ErrorCode::InvalidInput,
                format!("read {flag_label} from stdin: {e}"),
            )
        })?;
    if buf.len() > max_bytes {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!("{flag_label} stdin input exceeds maximum of {max_bytes} bytes"),
        ));
    }
    if buf.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(bad_input(format!(
            "{flag_label} stdin input must not be empty"
        )));
    }
    let bytes = std::mem::take(&mut *buf);
    String::from_utf8(bytes)
        .map(Zeroizing::new)
        .map_err(|_| bad_input(format!("{flag_label} stdin input must be valid UTF-8")))
}

fn looks_like_inline_signature_or_json(raw_arg: &str) -> bool {
    let trimmed = raw_arg.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with('{')
        || trimmed.starts_with('"')
        || trimmed.contains('\n')
        || trimmed.contains('\r')
    {
        return true;
    }
    if trimmed.contains('/') || trimmed.contains('\\') {
        return false;
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        && hex.len() >= 2
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return true;
    }
    trimmed.len() >= 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

fn read_bounded_regular_utf8_inner(
    path: &Path,
    flag_label: &str,
    max_bytes: usize,
    redact_path: bool,
) -> Result<Zeroizing<String>, CliError> {
    let subject = if redact_path {
        format!("{flag_label} file")
    } else {
        format!("{flag_label} `{}`", path.display())
    };
    let with_redacted_hint = |err: CliError| {
        if redact_path {
            err.with_hint(format!(
                "{flag_label} takes a regular file path or `-` (stdin), never an inline signature or JSON value"
            ))
        } else {
            err
        }
    };

    let lmeta = std::fs::symlink_metadata(path).map_err(|e| {
        with_redacted_hint(CliError::local(
            ErrorCode::InvalidInput,
            format!("stat {subject}: {e}"),
        ))
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(with_redacted_hint(bad_input(format!(
            "{subject} must be a regular non-symlink file"
        ))));
    }
    if lmeta.len() > max_bytes as u64 {
        return Err(with_redacted_hint(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "{subject} size {} bytes exceeds maximum of {max_bytes} bytes",
                lmeta.len()
            ),
        )));
    }

    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = open_opts.open(path).map_err(|e| {
        with_redacted_hint(CliError::local(
            ErrorCode::InvalidInput,
            format!("open {subject}: {e}"),
        ))
    })?;
    let fmeta = file.metadata().map_err(|e| {
        with_redacted_hint(CliError::local(
            ErrorCode::InvalidInput,
            format!("fstat {subject}: {e}"),
        ))
    })?;
    if !fmeta.is_file() {
        return Err(with_redacted_hint(bad_input(format!(
            "{subject} must be a regular non-symlink file"
        ))));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(with_redacted_hint(bad_input(format!(
                "{subject} changed while opening"
            ))));
        }
    }
    if fmeta.len() > max_bytes as u64 {
        return Err(with_redacted_hint(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "{subject} size {} bytes exceeds maximum of {max_bytes} bytes",
                fmeta.len()
            ),
        )));
    }

    let mut buf = Zeroizing::new(Vec::new());
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit).read_to_end(&mut buf).map_err(|e| {
        with_redacted_hint(CliError::local(
            ErrorCode::InvalidInput,
            format!("read {subject}: {e}"),
        ))
    })?;
    if buf.len() > max_bytes {
        return Err(with_redacted_hint(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!("{subject} exceeds maximum of {max_bytes} bytes"),
        )));
    }
    if buf.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(with_redacted_hint(bad_input(format!(
            "{subject} must not be empty"
        ))));
    }
    let bytes = std::mem::take(&mut *buf);
    String::from_utf8(bytes)
        .map(Zeroizing::new)
        .map_err(|_| with_redacted_hint(bad_input(format!("{subject} must be valid UTF-8"))))
}

/// Read an explicit `<file|->` argument enforcing `<= max_bytes`, single-stdin `-` tracking, and
/// regular non-symlink local file semantics (`Zeroizing<String>`).
pub fn read_bounded_arg_file_or_stdin(
    flag_label: &'static str,
    raw_arg: &str,
    stdin_tracker: &mut StdinSourceTracker,
    max_bytes: usize,
) -> Result<Zeroizing<String>, CliError> {
    if stdin_tracker.claim_if_stdin(flag_label, raw_arg)? {
        read_bounded_stdin_utf8(flag_label, max_bytes)
    } else {
        let expanded = crate::expand_user_path(raw_arg);
        read_bounded_regular_utf8_inner(&expanded, flag_label, max_bytes, false)
    }
}

/// Read a signature-bearing `<file|->` argument (`--payment-commitment`, `--signature`) while
/// refusing inline signatures/JSON before any filesystem syscall and omitting the raw argument
/// from every error message so a pasted spendable signature never appears in stdout, stderr, or
/// saved error sidecars.
pub fn read_bounded_secret_arg_file_or_stdin(
    flag_label: &'static str,
    raw_arg: &str,
    stdin_tracker: &mut StdinSourceTracker,
    max_bytes: usize,
) -> Result<Zeroizing<String>, CliError> {
    if raw_arg != "-" && looks_like_inline_signature_or_json(raw_arg) {
        return Err(bad_input(format!(
            "{flag_label} takes a file path or `-` (stdin), never an inline signature or JSON value"
        ))
        .with_hint(format!(
            "save the value to a file and pass `{flag_label} <file>`, or pipe it via `{flag_label} -`"
        )));
    }
    if stdin_tracker.claim_if_stdin(flag_label, raw_arg)? {
        read_bounded_stdin_utf8(flag_label, max_bytes)
    } else {
        let expanded = crate::expand_user_path(raw_arg);
        read_bounded_regular_utf8_inner(&expanded, flag_label, max_bytes, true)
    }
}

fn sanitize_and_dlp_outbound_metadata_value(
    val: MlsMetadataValue,
) -> Result<MlsMetadataValue, CliError> {
    match val {
        MlsMetadataValue::Null | MlsMetadataValue::Bool(_) | MlsMetadataValue::Number(_) => Ok(val),
        MlsMetadataValue::Unreadable => Err(bad_input(
            "metadata value is unreadable or exceeds outbound depth/number rules",
        )),
        MlsMetadataValue::String(raw) => {
            scan_outbound_dlp(&raw)?;
            let clean = sanitize_pure_text(&raw)?;
            scan_outbound_dlp(&clean)?;
            Ok(MlsMetadataValue::String(clean))
        }
        MlsMetadataValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(sanitize_and_dlp_outbound_metadata_value(item)?);
            }
            Ok(MlsMetadataValue::Array(out))
        }
        MlsMetadataValue::Object(entries) => {
            let mut seen = HashSet::with_capacity(entries.len());
            let mut out = Vec::with_capacity(entries.len());
            for (raw_k, raw_v) in entries {
                scan_outbound_dlp(&raw_k)?;
                let clean_k = sanitize_pure_text(&raw_k)?;
                scan_outbound_dlp(&clean_k)?;
                if !seen.insert(clean_k.clone()) {
                    return Err(bad_input(format!(
                        "duplicate metadata key `{clean_k}` after normalization"
                    )));
                }
                let clean_v = sanitize_and_dlp_outbound_metadata_value(raw_v)?;
                out.push((clean_k, clean_v));
            }
            Ok(MlsMetadataValue::Object(out))
        }
    }
}

/// Load, validate, Stage-0 sanitize, and DLP-scan `--fields <file|->` (`<= 16 KiB` JSON object).
///
/// Enforces:
/// - reserved envelope field refusal AFTER Stage-0 sanitization (`INVALID_INPUT`, exit 2),
/// - depth (`<= 32` outer) and finite 64-bit number compatibility for older readers (exit 2),
/// - outbound pure-text + DLP checks across every key and string value before and after NFKC
///   (exit 4).
pub fn parse_and_screen_fields_arg(
    raw_arg: &str,
    stdin_tracker: &mut StdinSourceTracker,
) -> Result<OutboundMetadataFields, CliError> {
    let raw_json = read_bounded_arg_file_or_stdin(
        "--fields",
        raw_arg,
        stdin_tracker,
        MAX_MLS_METADATA_INPUT_BYTES,
    )?;
    let parsed = parse_mls_metadata_object_for_send(&raw_json).map_err(|err| match err {
        MlsPayloadError::TooLarge { .. } => {
            CliError::local(ErrorCode::PayloadTooLarge, err.to_string())
        }
        MlsPayloadError::InvalidUtf8 | MlsPayloadError::MalformedEnvelope(_) => {
            CliError::local(ErrorCode::PureTextViolation, err.to_string())
        }
        MlsPayloadError::Validation(_) => bad_input(err.to_string()),
    })?;

    let mut seen_top_keys = HashSet::with_capacity(parsed.len());
    let mut clean_entries = Vec::with_capacity(parsed.len());
    for (raw_k, raw_v) in parsed {
        scan_outbound_dlp(&raw_k)?;
        let clean_k = sanitize_pure_text(&raw_k)?;
        scan_outbound_dlp(&clean_k)?;
        if bba_proto::is_reserved_mls_metadata_key(&clean_k) {
            return Err(bad_input(format!(
                "metadata key `{clean_k}` in --fields is reserved by the message envelope"
            )));
        }
        if !seen_top_keys.insert(clean_k.clone()) {
            return Err(bad_input(format!(
                "duplicate metadata key `{clean_k}` in --fields after normalization"
            )));
        }
        let clean_v = sanitize_and_dlp_outbound_metadata_value(raw_v)?;
        clean_entries.push((clean_k, clean_v));
    }

    let compact = encode_metadata_entries_compact_json(&clean_entries);
    let pre_send_json: Value = serde_json::from_str(&compact)
        .map_err(|e| bad_input(format!("serialize --fields metadata failed: {e}")))?;
    Ok(OutboundMetadataFields {
        entries: clean_entries,
        pre_send_json,
    })
}

fn value_as_exact_str(val: &Value) -> Option<&str> {
    val.as_str().map(str::trim).filter(|s| !s.is_empty())
}

fn value_as_exact_u64(val: &Value) -> Option<u64> {
    if let Some(u) = val.as_u64() {
        return Some(u);
    }
    if let Some(s) = val.as_str() {
        let t = s.trim();
        if t == "0" {
            return Some(0);
        }
        if t.as_bytes()
            .first()
            .is_some_and(|b| matches!(b, b'1'..=b'9'))
            && t.bytes().all(|b| b.is_ascii_digit())
        {
            return t.parse::<u64>().ok();
        }
    }
    None
}

fn value_as_decimal_string(val: &Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        return Some(s.trim().to_string());
    }
    val.as_u64().map(|u| u.to_string())
}

fn network_for_chain_id(chain_id: u64) -> Option<&'static str> {
    if chain_id == BASE_MAINNET_CHAIN_ID {
        return Some(BASE_MAINNET_CAIP2_NETWORK);
    }
    #[cfg(feature = "test-doubles")]
    if chain_id == bba_proto::BASE_SEPOLIA_CHAIN_ID {
        return Some(bba_proto::BASE_SEPOLIA_CAIP2_NETWORK);
    }
    None
}

fn parse_commitment_from_typed_data(
    root: &Map<String, Value>,
) -> Result<PaymentCommitment, CliError> {
    let Some(td) = root.get("typed_data").and_then(Value::as_object) else {
        return Err(bad_input(
            "payment commitment typed_data file must contain object `typed_data`",
        ));
    };
    let sig = root
        .get("signature")
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or_else(|| bad_input("payment commitment file missing `signature` string"))?;

    if let Some(pt) = td.get("primaryType").and_then(Value::as_str)
        && pt != "TransferWithAuthorization"
    {
        return Err(bad_input(format!(
            "payment commitment typed_data.primaryType must be `TransferWithAuthorization` (got `{pt}`)"
        )));
    }
    let domain = td
        .get("domain")
        .and_then(Value::as_object)
        .ok_or_else(|| bad_input("payment commitment typed_data missing `domain` object"))?;
    let chain_id = domain
        .get("chainId")
        .and_then(value_as_exact_u64)
        .ok_or_else(|| {
            bad_input("payment commitment typed_data.domain missing numeric `chainId`")
        })?;
    let Some(network) = network_for_chain_id(chain_id) else {
        return Err(bad_input(format!(
            "unsupported EIP-712 chainId `{chain_id}` in payment commitment"
        ))
        .with_hint("commitment_unsupported_network"));
    };
    let Some(expected_domain) = eip712_domain_for_payment_network(network) else {
        return Err(bad_input("unsupported network in payment commitment")
            .with_hint("commitment_unsupported_network"));
    };
    if let Some(name) = domain.get("name").and_then(Value::as_str)
        && name != expected_domain.name
    {
        return Err(bad_input(format!(
            "payment commitment domain.name (`{name}`) disagrees with USDC EIP-712 domain (`{}`)",
            expected_domain.name
        )));
    }
    if let Some(ver) = domain.get("version").and_then(Value::as_str)
        && ver != expected_domain.version
    {
        return Err(bad_input(format!(
            "payment commitment domain.version (`{ver}`) disagrees with USDC EIP-712 version (`{}`)",
            expected_domain.version
        )));
    }
    let asset = domain
        .get("verifyingContract")
        .and_then(value_as_exact_str)
        .ok_or_else(|| {
            bad_input("payment commitment typed_data.domain missing `verifyingContract`")
        })?;
    if !asset.eq_ignore_ascii_case(expected_domain.asset) {
        return Err(
            bad_input("payment commitment verifyingContract is not Base USDC")
                .with_hint("commitment_unsupported_asset"),
        );
    }

    let msg = td
        .get("message")
        .and_then(Value::as_object)
        .ok_or_else(|| bad_input("payment commitment typed_data missing `message` object"))?;
    let from = msg
        .get("from")
        .and_then(value_as_exact_str)
        .ok_or_else(|| bad_input("payment commitment message missing `from`"))?;
    let to = msg
        .get("to")
        .and_then(value_as_exact_str)
        .ok_or_else(|| bad_input("payment commitment message missing `to`"))?;
    let value = msg
        .get("value")
        .and_then(value_as_decimal_string)
        .ok_or_else(|| bad_input("payment commitment message missing `value`"))?;
    let valid_after = msg
        .get("validAfter")
        .and_then(value_as_exact_u64)
        .ok_or_else(|| bad_input("payment commitment message missing `validAfter`"))?;
    let valid_before = msg
        .get("validBefore")
        .and_then(value_as_exact_u64)
        .ok_or_else(|| bad_input("payment commitment message missing `validBefore`"))?;
    let nonce = msg
        .get("nonce")
        .and_then(value_as_exact_str)
        .ok_or_else(|| bad_input("payment commitment message missing `nonce`"))?;

    Ok(PaymentCommitment {
        commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
        network: expected_domain.network.to_string(),
        asset: asset.to_string(),
        from: from.to_string(),
        to: to.to_string(),
        value,
        valid_after,
        valid_before,
        nonce: nonce.to_string(),
        signature: sig.to_string(),
    })
}

fn parse_commitment_from_x402(root: &Map<String, Value>) -> Result<PaymentCommitment, CliError> {
    let x402_ver = root
        .get("x402Version")
        .and_then(value_as_exact_u64)
        .ok_or_else(|| bad_input("x402 payment payload missing numeric `x402Version`"))?;
    if x402_ver != 2 {
        return Err(bad_input(format!(
            "payment commitment requires x402Version = 2 (got {x402_ver})"
        )));
    }
    let payload_obj = root
        .get("payload")
        .and_then(Value::as_object)
        .ok_or_else(|| bad_input("x402 payment payload missing `payload` object"))?;
    if payload_obj.contains_key("authorization") && root.contains_key("authorization") {
        return Err(bad_input(
            "ambiguous x402 payload carrying both payload.authorization and top-level authorization",
        ));
    }
    let auth_obj = payload_obj
        .get("authorization")
        .and_then(Value::as_object)
        .or_else(|| root.get("authorization").and_then(Value::as_object))
        .ok_or_else(|| bad_input("x402 payment payload missing `authorization` object"))?;
    let sig = payload_obj
        .get("signature")
        .and_then(Value::as_str)
        .or_else(|| root.get("signature").and_then(Value::as_str))
        .map(str::trim)
        .ok_or_else(|| bad_input("x402 payment payload missing `signature`"))?;

    let accepted_obj = root
        .get("accepted")
        .and_then(Value::as_object)
        .ok_or_else(|| bad_input("x402 payment payload missing `accepted` object"))?;
    if let Some(scheme) = accepted_obj.get("scheme").and_then(Value::as_str)
        && scheme != "exact"
    {
        return Err(bad_input(format!(
            "x402 accepted.scheme must be `exact` for USDC authorization (got `{scheme}`)"
        )));
    }
    let network = accepted_obj
        .get("network")
        .and_then(value_as_exact_str)
        .ok_or_else(|| bad_input("x402 payment payload missing `accepted.network`"))?;
    let Some(domain) = eip712_domain_for_payment_network(network) else {
        return Err(bad_input(format!(
            "unsupported network `{network}` in x402 accepted.network"
        ))
        .with_hint("commitment_unsupported_network"));
    };
    let asset = accepted_obj
        .get("asset")
        .and_then(value_as_exact_str)
        .ok_or_else(|| bad_input("x402 payment payload missing `accepted.asset`"))?;
    if !asset.eq_ignore_ascii_case(domain.asset) {
        return Err(
            bad_input("x402 accepted.asset disagrees with USDC asset for network")
                .with_hint("commitment_unsupported_asset"),
        );
    }

    let from = auth_obj
        .get("from")
        .and_then(value_as_exact_str)
        .ok_or_else(|| bad_input("x402 authorization missing `from`"))?;
    let to = auth_obj
        .get("to")
        .and_then(value_as_exact_str)
        .ok_or_else(|| bad_input("x402 authorization missing `to`"))?;
    let value = auth_obj
        .get("value")
        .and_then(value_as_decimal_string)
        .ok_or_else(|| bad_input("x402 authorization missing `value`"))?;
    let valid_after = auth_obj
        .get("validAfter")
        .and_then(value_as_exact_u64)
        .ok_or_else(|| bad_input("x402 authorization missing `validAfter`"))?;
    let valid_before = auth_obj
        .get("validBefore")
        .and_then(value_as_exact_u64)
        .ok_or_else(|| bad_input("x402 authorization missing `validBefore`"))?;
    let nonce = auth_obj
        .get("nonce")
        .and_then(value_as_exact_str)
        .ok_or_else(|| bad_input("x402 authorization missing `nonce`"))?;

    if let Some(pay_to) = accepted_obj.get("payTo").and_then(value_as_exact_str)
        && !pay_to.eq_ignore_ascii_case(to)
    {
        return Err(bad_input(
            "x402 accepted.payTo disagrees with signed authorization.to",
        ));
    }
    let accepted_amount = accepted_obj
        .get("amount")
        .map(|v| value_as_exact_u64(v).ok_or_else(|| bad_input("malformed x402 accepted.amount")))
        .transpose()?;
    let accepted_max = accepted_obj
        .get("maxAmountRequired")
        .map(|v| {
            value_as_exact_u64(v)
                .ok_or_else(|| bad_input("malformed x402 accepted.maxAmountRequired"))
        })
        .transpose()?;
    if let (Some(a), Some(b)) = (accepted_amount, accepted_max)
        && a != b
    {
        return Err(bad_input(format!(
            "x402 accepted.amount ({a}) disagrees with accepted.maxAmountRequired ({b})"
        )));
    }
    if let Some(acc_val) = accepted_amount.or(accepted_max) {
        let auth_val = value.parse::<u64>().map_err(|_| {
            bad_input("x402 authorization.value must be a plain base-10 integer string")
        })?;
        if acc_val != auth_val {
            return Err(bad_input(format!(
                "x402 accepted amount ({acc_val}) disagrees with signed authorization.value ({auth_val})"
            )));
        }
    }

    Ok(PaymentCommitment {
        commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
        network: domain.network.to_string(),
        asset: asset.to_string(),
        from: from.to_string(),
        to: to.to_string(),
        value,
        valid_after,
        valid_before,
        nonce: nonce.to_string(),
        signature: sig.to_string(),
    })
}

fn parse_commitment_direct(root: &Map<String, Value>) -> Result<PaymentCommitment, CliError> {
    let commitment_type = root
        .get("type")
        .and_then(value_as_exact_str)
        .ok_or_else(|| {
            bad_input("payment commitment object missing `type`")
                .with_hint("commitment_unsupported_type")
        })?;
    if commitment_type != PAYMENT_COMMITMENT_TYPE {
        return Err(bad_input(format!(
            "unsupported payment commitment type `{commitment_type}`"
        ))
        .with_hint("commitment_unsupported_type"));
    }
    let network = root
        .get("network")
        .and_then(value_as_exact_str)
        .ok_or_else(|| {
            bad_input("payment commitment missing `network`")
                .with_hint("commitment_unsupported_network")
        })?;
    let asset = root
        .get("asset")
        .and_then(value_as_exact_str)
        .ok_or_else(|| {
            bad_input("payment commitment missing `asset`")
                .with_hint("commitment_unsupported_asset")
        })?;
    let from = root
        .get("from")
        .and_then(value_as_exact_str)
        .ok_or_else(|| {
            bad_input("payment commitment missing `from`").with_hint("commitment_bad_address")
        })?;
    let to = root.get("to").and_then(value_as_exact_str).ok_or_else(|| {
        bad_input("payment commitment missing `to`").with_hint("commitment_bad_address")
    })?;
    let value = root
        .get("value")
        .and_then(value_as_exact_str)
        .ok_or_else(|| {
            bad_input("payment commitment missing string `value`").with_hint("commitment_bad_value")
        })?;
    let valid_after = root
        .get("valid_after")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            bad_input("payment commitment missing integer `valid_after`")
                .with_hint("commitment_bad_validity")
        })?;
    let valid_before = root
        .get("valid_before")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            bad_input("payment commitment missing integer `valid_before`")
                .with_hint("commitment_bad_validity")
        })?;
    let nonce = root
        .get("nonce")
        .and_then(value_as_exact_str)
        .ok_or_else(|| {
            bad_input("payment commitment missing `nonce`").with_hint("commitment_bad_nonce")
        })?;
    let signature = root
        .get("signature")
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or_else(|| {
            bad_input("payment commitment missing `signature`")
                .with_hint("commitment_bad_signature_format")
        })?;

    Ok(PaymentCommitment {
        commitment_type: commitment_type.to_string(),
        network: network.to_string(),
        asset: asset.to_string(),
        from: from.to_string(),
        to: to.to_string(),
        value: value.to_string(),
        valid_after,
        valid_before,
        nonce: nonce.to_string(),
        signature: signature.to_string(),
    })
}

/// Map a [`PaymentCommitmentReason`] to an exit-2 `INVALID_INPUT` [`CliError`] without echoing
/// any raw signature bytes. `WalletNotCreated` carries `details.reason = "wallet_not_created"`
/// and hint `"wallet_not_created"` so agents know to deploy/use the smart wallet on Base once
/// before signing again.
pub(crate) fn payment_commitment_reason_to_cli_error(reason: PaymentCommitmentReason) -> CliError {
    match reason {
        PaymentCommitmentReason::WalletNotCreated => {
            let mut err = bad_input(
                "this smart wallet does not exist on Base yet (`wallet_not_created`): use the wallet once on Base first, then sign again",
            )
            .with_hint(reason.as_str());
            err.body = err
                .body
                .with_details(ErrorDetailsDto::reason(reason.as_str()));
            err
        }
        other => bad_input(format!("invalid payment commitment: {}", other.as_str()))
            .with_hint(format!("commitment_{}", other.as_str())),
    }
}

/// Load and structurally validate `--payment-commitment <file|->` across all 3 supported JSON
/// formats (`commitments terms`, direct `PaymentCommitment`, or `x402` v2 payment payload),
/// returning a lowercase hex-normalized [`PaymentCommitment`] with zero signature exposure in errors.
pub fn load_payment_commitment_arg(
    raw_arg: &str,
    stdin_tracker: &mut StdinSourceTracker,
) -> Result<PaymentCommitment, CliError> {
    let raw_text = read_bounded_secret_arg_file_or_stdin(
        "--payment-commitment",
        raw_arg,
        stdin_tracker,
        MAX_PAYMENT_COMMITMENT_FILE_BYTES,
    )?;
    let parsed: Value = serde_json::from_str(&raw_text)
        .map_err(|_| bad_input("--payment-commitment must be a valid JSON object"))?;
    let Some(root) = parsed.as_object() else {
        return Err(bad_input("--payment-commitment must be a JSON object"));
    };

    let has_typed_data = root.contains_key("typed_data");
    let has_x402 = root.contains_key("x402Version");
    let has_direct_type = root.contains_key("type");
    let format_count =
        usize::from(has_typed_data) + usize::from(has_x402) + usize::from(has_direct_type);
    if format_count != 1 {
        return Err(bad_input(
            "--payment-commitment must match one format: `{typed_data, signature}`, `payment_commitment`, or `x402Version: 2` payload",
        ));
    }

    let mut raw_pc = if has_typed_data {
        parse_commitment_from_typed_data(root)?
    } else if has_x402 {
        parse_commitment_from_x402(root)?
    } else {
        parse_commitment_direct(root)?
    };
    let validated_res = raw_pc.validate();
    zeroize::Zeroize::zeroize(&mut raw_pc);
    validated_res.map_err(payment_commitment_reason_to_cli_error)
}

/// Load and screen optional `--fields <file|->` and `--payment-commitment <file|->` off async
/// worker threads while sharing one [`StdinSourceTracker`] and wrapping the loaded
/// [`PaymentCommitment`] in [`Zeroizing`].
pub(crate) async fn load_fields_and_commitment_async(
    fields_arg: Option<String>,
    payment_commitment_arg: Option<String>,
) -> Result<
    (
        Option<OutboundMetadataFields>,
        Option<Zeroizing<PaymentCommitment>>,
    ),
    CliError,
> {
    if fields_arg.is_none() && payment_commitment_arg.is_none() {
        return Ok((None, None));
    }
    crate::blocking_io::run_blocking("read fields and payment commitment", move || {
        let mut stdin_tracker = StdinSourceTracker::default();
        let extra_fields = fields_arg
            .as_deref()
            .map(|arg| parse_and_screen_fields_arg(arg, &mut stdin_tracker))
            .transpose()?;
        let payment_commitment = payment_commitment_arg
            .as_deref()
            .map(|arg| load_payment_commitment_arg(arg, &mut stdin_tracker))
            .transpose()?
            .map(Zeroizing::new);
        Ok((extra_fields, payment_commitment))
    })
    .await
}

/// Carrier constraints governing maximum `valid_before` horizon and expected price.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitmentSendCarrier {
    DmRequest { max_lifetime_secs: u64 },
    DmMessage { max_lifetime_secs: u64 },
    GroupJoinRequest { expected_price_cents: Option<u64> },
}

impl CommitmentSendCarrier {
    #[must_use]
    pub fn dm_request(auto_delete_ttl_ms: Option<u64>) -> Self {
        let secs = auto_delete_ttl_ms
            .map(|ms| (ms / 1_000).min(MAX_DM_REQUEST_COMMITMENT_SECS))
            .unwrap_or(MAX_DM_REQUEST_COMMITMENT_SECS);
        Self::DmRequest {
            max_lifetime_secs: secs,
        }
    }

    #[must_use]
    pub fn dm_message(auto_delete_ttl_ms: Option<u64>) -> Self {
        let secs = auto_delete_ttl_ms
            .map(|ms| (ms / 1_000).min(MAX_DM_MESSAGE_COMMITMENT_SECS))
            .unwrap_or(MAX_DM_MESSAGE_COMMITMENT_SECS);
        Self::DmMessage {
            max_lifetime_secs: secs,
        }
    }

    #[must_use]
    pub const fn group_join_request(expected_price_cents: Option<u64>) -> Self {
        Self::GroupJoinRequest {
            expected_price_cents,
        }
    }
}

/// Validate carrier rules (payee `payable_x402_address`, time windows relative to `now_secs`,
/// and exact group card price when known), failing with `INVALID_INPUT` (exit 2) and exact hints.
pub fn validate_commitment_against_carrier(
    pc: &PaymentCommitment,
    carrier: &CommitmentSendCarrier,
    payee_payable_x402_address: Option<&str>,
    now_secs: u64,
) -> Result<(), CliError> {
    let payee = payee_payable_x402_address
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            bad_input("payee has not published a `payable_x402_address` to receive payments")
                .with_hint("commitment_payee_unset")
        })?;
    if !pc.to.eq_ignore_ascii_case(payee) {
        return Err(bad_input(format!(
            "payment commitment `to` ({}) does not match payee's published `payable_x402_address` ({payee})",
            pc.to
        ))
        .with_hint("commitment_payee_mismatch"));
    }

    if pc.valid_after > now_secs {
        return Err(bad_input(format!(
            "payment commitment `valid_after` ({}) is in the future (now={now_secs})",
            pc.valid_after
        ))
        .with_hint("commitment_not_yet_valid"));
    }
    if pc.valid_before < now_secs.saturating_add(MIN_COMMITMENT_VALID_AHEAD_SECS) {
        return Err(bad_input(
            "payment commitment `valid_before` must be at least 10 minutes in the future",
        )
        .with_hint("commitment_expires_too_soon"));
    }

    let max_valid_before = match *carrier {
        CommitmentSendCarrier::DmRequest { max_lifetime_secs } => {
            now_secs.saturating_add(max_lifetime_secs.min(MAX_DM_REQUEST_COMMITMENT_SECS))
        }
        CommitmentSendCarrier::DmMessage { max_lifetime_secs } => {
            now_secs.saturating_add(max_lifetime_secs.min(MAX_DM_MESSAGE_COMMITMENT_SECS))
        }
        CommitmentSendCarrier::GroupJoinRequest { .. } => {
            now_secs.saturating_add(MAX_JOIN_REQUEST_COMMITMENT_SECS)
        }
    };
    if pc.valid_before > max_valid_before {
        return Err(bad_input(format!(
            "payment commitment `valid_before` ({}) exceeds the message's maximum lifetime ({max_valid_before})",
            pc.valid_before
        ))
        .with_hint("commitment_exceeds_message_lifetime"));
    }

    if let CommitmentSendCarrier::GroupJoinRequest {
        expected_price_cents: Some(cents),
    } = *carrier
    {
        let atomic = pc
            .value_atomic()
            .map_err(|r| bad_input(format!("invalid payment commitment value: {}", r.as_str())))?;
        let required_atomic = cents.saturating_mul(PAYMENT_COMMITMENT_ATOMIC_PER_CENT);
        if atomic != required_atomic {
            return Err(bad_input(format!(
                "payment commitment value ({} USDC base units) does not match group price ({required_atomic} base units = {cents}c)",
                pc.value
            ))
            .with_hint("commitment_price_mismatch"));
        }
    }
    Ok(())
}

/// Non-secret `[pre_send]` JSON summary for a [`PaymentCommitment`] (explicitly omits `signature`).
#[must_use]
pub fn payment_commitment_pre_send_terms(pc: &PaymentCommitment) -> Value {
    json!({
        "type": pc.commitment_type,
        "network": pc.network,
        "asset": pc.asset,
        "from": pc.from,
        "to": pc.to,
        "value": pc.value,
        "amount_usdc": pc.amount_usdc(),
        "valid_after": pc.valid_after,
        "valid_before": pc.valid_before,
        "nonce": pc.nonce,
    })
}

/// Active `[pre_pay]` reservation handle plus canonical authorization key for a payment commitment.
pub struct CommitmentPrePayReservation {
    guard: PrePayDispatchGuard,
    auth_key: String,
    dispatched: bool,
    uncertain_latched: bool,
}

impl CommitmentPrePayReservation {
    /// Enforce `[pre_pay]` caps, interactive confirmation, external `[pre_pay].command` (adding
    /// `"kind": "payment_commitment"` and `"valid_before"`), and reserve the monthly spend ledger
    /// entry keyed by canonical signed `(from, to, value, nonce)` on `opts.server_url`.
    pub(crate) async fn reserve(
        opts: &GlobalOpts,
        command: &str,
        target: &str,
        pc: &PaymentCommitment,
    ) -> Result<Self, CliError> {
        let atomic = pc
            .value_atomic()
            .map_err(|r| bad_input(format!("invalid payment commitment value: {}", r.as_str())))?;
        let amount_cents = atomic.div_ceil(PAYMENT_COMMITMENT_ATOMIC_PER_CENT);
        let auth_key =
            eip3009_commitment_auth_key(&opts.server_url, &pc.from, &pc.to, &pc.value, &pc.nonce);
        let mut extra = Map::new();
        extra.insert("kind".into(), json!("payment_commitment"));
        extra.insert("valid_before".into(), json!(pc.valid_before));
        let receipt: Option<PrePayLedgerReceipt> = check_pre_pay_guardrail_with_extra(
            opts,
            command,
            target,
            Some(amount_cents),
            &pc.asset,
            &pc.to,
            &auth_key,
            Some(&extra),
        )
        .await?;
        Ok(Self {
            guard: PrePayDispatchGuard::new(receipt),
            auth_key,
            dispatched: false,
            uncertain_latched: false,
        })
    }

    /// Record that the HTTP request carrying this commitment is about to be transmitted so
    /// dropping the reservation on cancellation never releases an in-flight or accepted payment.
    pub fn mark_dispatch_started(&mut self) {
        self.dispatched = true;
    }

    /// Record the committed send immediately once Hyperground accepts the message (BEFORE local
    /// MLS state persistence or stdout emission).
    pub fn confirm_accepted(&mut self) -> Result<(), CliError> {
        if let Some(receipt) = self.guard.take() {
            receipt.record_confirmed_tx(&self.auth_key)?;
        }
        Ok(())
    }

    /// Async variant of [`Self::confirm_accepted`] running spend-ledger locking and atomic write
    /// on a blocking worker.
    pub async fn confirm_accepted_async(&mut self) -> Result<(), CliError> {
        if let Some(receipt) = self.guard.take() {
            receipt.record_confirmed_tx_async(&self.auth_key).await?;
        }
        Ok(())
    }

    /// Release a pre-POST reservation when local preparation, MLS encryption, or pre-POST state
    /// persistence failed strictly before transmitting the HTTP POST request (`uncertain_latched`
    /// stays protected if an earlier attempt had already dispatched on a retry loop).
    pub fn release_not_dispatched(&mut self) {
        if let Some(receipt) = self.guard.take() {
            if self.uncertain_latched {
                receipt.mark_uncertain();
            } else {
                receipt.release_pre_dispatch();
            }
        }
    }

    /// Async variant of [`Self::release_not_dispatched`] running spend-ledger locking and update
    /// on a blocking worker.
    pub async fn release_not_dispatched_async(&mut self) {
        if let Some(receipt) = self.guard.take() {
            if self.uncertain_latched {
                receipt.mark_uncertain_async().await;
            } else {
                receipt.release_pre_dispatch_async().await;
            }
        }
    }

    /// Mark an intermediate retry attempt uncertain (e.g., HTTP timeout or 5xx on commit retry) so
    /// a later retry rejection, connect refusal, or auth error cannot release the reservation.
    pub fn note_attempt_error(&mut self, err: &CliError) {
        if err.is_definite_payment_non_settlement() {
            if !self.uncertain_latched {
                self.dispatched = false;
            }
        } else {
            self.uncertain_latched = true;
        }
    }

    /// Finalize a failed HTTP attempt: releases on pre-dispatch network errors or definite 4xx
    /// rejections (when no prior attempt turned uncertain), otherwise holds as uncertain.
    pub fn finish_failed(&mut self, err: &CliError) {
        if let Some(receipt) = self.guard.take() {
            if self.uncertain_latched {
                receipt.mark_uncertain();
            } else {
                receipt.release_if_definite_rejection(err);
            }
        }
    }

    /// Async variant of [`Self::finish_failed`] running spend-ledger locking and update on a
    /// blocking worker.
    pub async fn finish_failed_async(&mut self, err: &CliError) {
        if let Some(receipt) = self.guard.take() {
            if self.uncertain_latched {
                receipt.mark_uncertain_async().await;
            } else {
                receipt.release_if_definite_rejection_async(err).await;
            }
        }
    }
}

impl Drop for CommitmentPrePayReservation {
    fn drop(&mut self) {
        if self.dispatched || self.uncertain_latched {
            // The durable pending reservation (with this attempt's ID in `active_attempts`) is
            // already persisted in `spend-ledger.json`. Taking the guard without releasing keeps
            // an in-flight, accepted, or uncertain dispatch counted against the monthly cap
            // without doing synchronous file I/O on the async thread during drop.
            let _ = self.guard.take();
        }
    }
}

/// Fetch one agent's published `payable_x402_address` cleanly (`GET /v1/agents/{id}`).
pub async fn fetch_agent_payable_x402_address_checked(
    client: &BbaHttpClient,
    agent_id: &str,
) -> Result<Option<String>, CliError> {
    let profile: PublicAgentProfileDto = client
        .get_json(&format!("/v1/agents/{}", percent_encode(agent_id)), None)
        .await?;
    Ok(profile
        .payable_x402_address
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty()))
}

/// Best-effort lookup of this agent's own published `payable_x402_address` for `to_is_my_address`
/// computation (`None` when the lookup failed or was unavailable -> emits `null`,
/// `Some(addr_opt)` when the profile was read cleanly).
pub async fn fetch_self_payable_x402_address_best_effort(
    client: &BbaHttpClient,
    ks: &LocalKeystoreState,
) -> Option<Option<String>> {
    let self_id = ks.agent_id.as_deref()?;
    let prof: PublicAgentProfileDto = client
        .get_json(&format!("/v1/agents/{}", percent_encode(self_id)), None)
        .await
        .ok()?;
    Some(
        prof.payable_x402_address
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty()),
    )
}
