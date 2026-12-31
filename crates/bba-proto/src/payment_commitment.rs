//! Payment commitment DTOs and format validation for EIP-3009 USDC transfers attached to
//! client-side encrypted DMs and group join-request notes.
//!
//! Hyperground and `hgy` validate only structure and field formatting here; they never check
//! balances, verify ECDSA signatures, or execute transfers. Base mainnet (`eip155:8453`) is the
//! sole accepted network in default/release builds; Base Sepolia (`eip155:84532`) is accepted
//! strictly behind the opt-in `test-doubles` feature.

use crate::mls_payload::MlsMetadataValue;
use crate::mls_payload::json_raw::{
    DuplicateKeyPolicy, is_json_ws_char, is_plain_decimal_u64, parse_json_plain_u64_scalar,
    parse_json_string_scalar, split_top_level_json_object_raw,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use zeroize::Zeroizing;

/// Required `payment_commitment.type` wire value.
pub const PAYMENT_COMMITMENT_TYPE: &str = "eip3009_transfer";

/// Production CAIP-2 network identifier for Base mainnet.
pub const BASE_MAINNET_CAIP2_NETWORK: &str = "eip155:8453";
/// EIP-155 numeric chain ID for Base mainnet.
pub const BASE_MAINNET_CHAIN_ID: u64 = 8453;
/// Canonical lowercase Base mainnet USDC token contract address (6 decimals).
pub const BASE_MAINNET_USDC_ADDRESS: &str = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
/// EIP-712 domain name for Base mainnet USDC (`version` `"2"`).
pub const BASE_MAINNET_USDC_EIP712_NAME: &str = "USD Coin";
/// EIP-712 domain version for Base mainnet USDC.
pub const BASE_MAINNET_USDC_EIP712_VERSION: &str = "2";

/// Test-only CAIP-2 network identifier for Base Sepolia (`test-doubles` builds only).
#[cfg(feature = "test-doubles")]
pub const BASE_SEPOLIA_CAIP2_NETWORK: &str = "eip155:84532";
/// Test-only EIP-155 numeric chain ID for Base Sepolia (`test-doubles` builds only).
#[cfg(feature = "test-doubles")]
pub const BASE_SEPOLIA_CHAIN_ID: u64 = 84532;
/// Test-only canonical lowercase Base Sepolia USDC token contract address (6 decimals).
#[cfg(feature = "test-doubles")]
pub const BASE_SEPOLIA_USDC_ADDRESS: &str = "0x036cbd53842c5426634e7929541ec2318f3dcf7e";
/// Test-only EIP-712 domain name for Base Sepolia USDC (`version` `"2"`).
#[cfg(feature = "test-doubles")]
pub const BASE_SEPOLIA_USDC_EIP712_NAME: &str = "USDC";
/// Test-only EIP-712 domain version for Base Sepolia USDC.
#[cfg(feature = "test-doubles")]
pub const BASE_SEPOLIA_USDC_EIP712_VERSION: &str = "2";

/// Minimum USDC transfer commitment in base units (`100_000` = $0.10).
pub const MIN_PAYMENT_COMMITMENT_VALUE_ATOMIC: u64 = 100_000;
/// Maximum USDC transfer commitment in base units (`1_000_000_000_000` = $1,000,000).
pub const MAX_PAYMENT_COMMITMENT_VALUE_ATOMIC: u64 = 1_000_000_000_000;
/// USDC base units (`10^-6`) per US cent (`10^-2`).
pub const PAYMENT_COMMITMENT_ATOMIC_PER_CENT: u64 = 10_000;

/// Minimum EVM payment commitment signature length in bytes (65-byte EOA `r || s || v`).
pub const MIN_PAYMENT_COMMITMENT_SIGNATURE_BYTES: usize = 65;
/// Maximum EVM payment commitment signature length in bytes (covers smart wallets such as
/// Coinbase Smart Wallet and passkey-owned accounts).
pub const MAX_PAYMENT_COMMITMENT_SIGNATURE_BYTES: usize = 4_096;
/// Lowercase hex encoding of the 32-byte ERC-6492 magic suffix identifying a counterfactual
/// signature from a smart wallet whose contract is not deployed on-chain yet.
pub const ERC6492_MAGIC_SUFFIX_HEX: &str =
    "6492649264926492649264926492649264926492649264926492649264926492";

const ZERO_EVM_ADDRESS: &str = "0x0000000000000000000000000000000000000000";

/// Network-specific EIP-712 domain and USDC asset parameters for `TransferWithAuthorization`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Eip712AssetDomain {
    pub network: &'static str,
    pub chain_id: u64,
    pub asset: &'static str,
    pub name: &'static str,
    pub version: &'static str,
}

/// Resolve the supported USDC EIP-712 domain for `network`.
///
/// Only `eip155:8453` (Base mainnet) is enabled in default builds. Base Sepolia
/// (`eip155:84532`) is returned strictly when the `test-doubles` feature is active.
#[must_use]
pub fn eip712_domain_for_payment_network(network: &str) -> Option<Eip712AssetDomain> {
    if network == BASE_MAINNET_CAIP2_NETWORK {
        return Some(Eip712AssetDomain {
            network: BASE_MAINNET_CAIP2_NETWORK,
            chain_id: BASE_MAINNET_CHAIN_ID,
            asset: BASE_MAINNET_USDC_ADDRESS,
            name: BASE_MAINNET_USDC_EIP712_NAME,
            version: BASE_MAINNET_USDC_EIP712_VERSION,
        });
    }
    #[cfg(feature = "test-doubles")]
    if network == BASE_SEPOLIA_CAIP2_NETWORK {
        return Some(Eip712AssetDomain {
            network: BASE_SEPOLIA_CAIP2_NETWORK,
            chain_id: BASE_SEPOLIA_CHAIN_ID,
            asset: BASE_SEPOLIA_USDC_ADDRESS,
            name: BASE_SEPOLIA_USDC_EIP712_NAME,
            version: BASE_SEPOLIA_USDC_EIP712_VERSION,
        });
    }
    None
}

/// Closed reason code emitted when a `payment_commitment` fails local format validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PaymentCommitmentReason {
    UnsupportedType,
    UnsupportedNetwork,
    UnsupportedAsset,
    BadAddress,
    BadValue,
    BadValidity,
    BadNonce,
    BadSignatureFormat,
    WalletNotCreated,
}

impl PaymentCommitmentReason {
    /// Canonical lowercase snake_case wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedType => "unsupported_type",
            Self::UnsupportedNetwork => "unsupported_network",
            Self::UnsupportedAsset => "unsupported_asset",
            Self::BadAddress => "bad_address",
            Self::BadValue => "bad_value",
            Self::BadValidity => "bad_validity",
            Self::BadNonce => "bad_nonce",
            Self::BadSignatureFormat => "bad_signature_format",
            Self::WalletNotCreated => "wallet_not_created",
        }
    }
}

impl fmt::Display for PaymentCommitmentReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for PaymentCommitmentReason {}

/// Format an atomic 6-decimal USDC quantity (e.g. `10_000_000` -> `"10.00"`) with 2 to 6
/// exact decimal places and zero floating-point rounding.
#[must_use]
pub fn format_usdc_amount(value_atomic: u64) -> String {
    let whole = value_atomic / 1_000_000;
    let frac = format!("{:06}", value_atomic % 1_000_000);
    let trimmed = frac.trim_end_matches('0');
    let decimals = if trimmed.len() < 2 {
        frac.get(..2).unwrap_or("00")
    } else {
        trimmed
    };
    format!("{whole}.{decimals}")
}

/// Exact decimal parser for `--amount-usdc <n>` into USDC atomic base units (`10^-6`), rejecting
/// signs, leading/trailing dots, >6 decimals, and amounts outside `$0.10..=$1,000,000.00`.
pub fn parse_usdc_amount_atomic(raw: &str) -> Result<u64, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("--amount-usdc must not be empty");
    }
    let (whole_str, frac_str) = match trimmed.split_once('.') {
        Some((w, f)) => {
            if w.is_empty() || f.is_empty() || f.contains('.') {
                return Err("--amount-usdc must be a decimal number like `10` or `0.10`");
            }
            if f.len() > 6 {
                return Err("--amount-usdc accepts at most 6 decimal places (1 USDC base unit)");
            }
            (w, f)
        }
        None => (trimmed, ""),
    };
    if !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("--amount-usdc must contain strictly non-negative decimal digits");
    }
    let whole: u64 = whole_str
        .parse()
        .map_err(|_| "--amount-usdc exceeds maximum supported USDC amount")?;
    let mut frac_padded = String::from(frac_str);
    while frac_padded.len() < 6 {
        frac_padded.push('0');
    }
    let frac: u64 = frac_padded
        .parse()
        .map_err(|_| "--amount-usdc fractional digits invalid")?;
    let atomic = whole
        .checked_mul(1_000_000)
        .and_then(|v| v.checked_add(frac))
        .ok_or("--amount-usdc exceeds maximum supported USDC amount")?;
    if !(MIN_PAYMENT_COMMITMENT_VALUE_ATOMIC..=MAX_PAYMENT_COMMITMENT_VALUE_ATOMIC)
        .contains(&atomic)
    {
        return Err("--amount-usdc must be between 0.10 ($0.10) and 1000000 ($1,000,000.00)");
    }
    Ok(atomic)
}

/// Normalize a strict `0x`-prefixed fixed-byte hexadecimal string into lowercase `0x...`.
fn normalize_fixed_hex(raw: &str, expected_hex_digits: usize) -> Option<String> {
    let hex = raw.strip_prefix("0x")?;
    if hex.len() != expected_hex_digits || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    out.push_str("0x");
    for b in hex.bytes() {
        out.push(b.to_ascii_lowercase() as char);
    }
    Some(out)
}

fn validate_non_zero_address(raw: &str) -> Option<String> {
    let norm = normalize_fixed_hex(raw, 40)?;
    if norm == ZERO_EVM_ADDRESS {
        return None;
    }
    Some(norm)
}

fn validate_value_string(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let atomic: u64 = raw.parse().ok()?;
    if !(MIN_PAYMENT_COMMITMENT_VALUE_ATOMIC..=MAX_PAYMENT_COMMITMENT_VALUE_ATOMIC)
        .contains(&atomic)
    {
        return None;
    }
    Some(raw.to_string())
}

/// Validate and lowercase-normalize an EVM payment commitment signature (`0x`-prefixed even
/// hexadecimal, `65..=4_096` bytes).
///
/// Enforces:
/// - lowercase `0x` prefix, even hex digit count, and `65..=4_096` bytes;
/// - refusal of signatures ending with the 32-byte ERC-6492 counterfactual magic suffix with
///   [`PaymentCommitmentReason::WalletNotCreated`];
/// - EIP-712 EOA `v` byte check (`27` / `0x1b` or `28` / `0x1c`) strictly at 65 bytes so longer
///   smart-wallet and passkey signatures pass unchanged.
pub fn validate_payment_commitment_signature(raw: &str) -> Result<String, PaymentCommitmentReason> {
    let hex = raw
        .strip_prefix("0x")
        .ok_or(PaymentCommitmentReason::BadSignatureFormat)?;
    let min_hex = MIN_PAYMENT_COMMITMENT_SIGNATURE_BYTES * 2;
    let max_hex = MAX_PAYMENT_COMMITMENT_SIGNATURE_BYTES * 2;
    if hex.len() < min_hex
        || hex.len() > max_hex
        || !hex.len().is_multiple_of(2)
        || !hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(PaymentCommitmentReason::BadSignatureFormat);
    }
    let mut norm = Zeroizing::new(String::with_capacity(raw.len()));
    norm.push_str("0x");
    for b in hex.bytes() {
        norm.push(b.to_ascii_lowercase() as char);
    }
    if norm.ends_with(ERC6492_MAGIC_SUFFIX_HEX) {
        return Err(PaymentCommitmentReason::WalletNotCreated);
    }
    if hex.len() == min_hex {
        // Last 2 hex characters encode EIP-712 `v` (65th byte); only EOA values 27 (0x1b) and
        // 28 (0x1c) pass format validation at 65 bytes.
        let v_hex = norm
            .get(130..132)
            .ok_or(PaymentCommitmentReason::BadSignatureFormat)?;
        let v = u8::from_str_radix(v_hex, 16)
            .map_err(|_| PaymentCommitmentReason::BadSignatureFormat)?;
        if v != 27 && v != 28 {
            return Err(PaymentCommitmentReason::BadSignatureFormat);
        }
    }
    Ok(std::mem::take(&mut *norm))
}

struct ValidatedCommitmentTerms {
    commitment_type: String,
    network: String,
    asset: String,
    from: String,
    to: String,
    value: String,
    valid_after: u64,
    valid_before: u64,
    nonce: String,
}

#[allow(
    clippy::too_many_arguments,
    reason = "validates all nine common commitment term fields in exact specification priority order"
)]
fn validate_common_terms(
    commitment_type: &str,
    network: &str,
    asset: &str,
    from: &str,
    to: &str,
    value: &str,
    valid_after: u64,
    valid_before: u64,
    nonce: &str,
) -> Result<ValidatedCommitmentTerms, PaymentCommitmentReason> {
    if commitment_type != PAYMENT_COMMITMENT_TYPE {
        return Err(PaymentCommitmentReason::UnsupportedType);
    }
    let Some(domain) = eip712_domain_for_payment_network(network) else {
        return Err(PaymentCommitmentReason::UnsupportedNetwork);
    };
    let Some(norm_asset) = normalize_fixed_hex(asset, 40) else {
        return Err(PaymentCommitmentReason::UnsupportedAsset);
    };
    if norm_asset != domain.asset {
        return Err(PaymentCommitmentReason::UnsupportedAsset);
    }
    let (Some(norm_from), Some(norm_to)) = (
        validate_non_zero_address(from),
        validate_non_zero_address(to),
    ) else {
        return Err(PaymentCommitmentReason::BadAddress);
    };
    if norm_from == norm_to {
        return Err(PaymentCommitmentReason::BadAddress);
    }
    let Some(norm_value) = validate_value_string(value) else {
        return Err(PaymentCommitmentReason::BadValue);
    };
    if valid_after >= valid_before {
        return Err(PaymentCommitmentReason::BadValidity);
    }
    let Some(norm_nonce) = normalize_fixed_hex(nonce, 64) else {
        return Err(PaymentCommitmentReason::BadNonce);
    };
    Ok(ValidatedCommitmentTerms {
        commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
        network: domain.network.to_string(),
        asset: norm_asset,
        from: norm_from,
        to: norm_to,
        value: norm_value,
        valid_after,
        valid_before,
        nonce: norm_nonce,
    })
}

/// Validated EIP-3009 USDC `TransferWithAuthorization` payment commitment carried inside an
/// encrypted DM message, DM opening request, or group-owner join-request note.
///
/// Custom `Debug` redacts `signature` so error logs and diagnostics never echo spendable proofs.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize, zeroize::Zeroize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PaymentCommitment {
    #[serde(rename = "type")]
    pub commitment_type: String,
    pub network: String,
    pub asset: String,
    pub from: String,
    pub to: String,
    pub value: String,
    pub valid_after: u64,
    pub valid_before: u64,
    pub nonce: String,
    pub signature: String,
}

impl fmt::Debug for PaymentCommitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaymentCommitment")
            .field("type", &self.commitment_type)
            .field("network", &self.network)
            .field("asset", &self.asset)
            .field("from", &self.from)
            .field("to", &self.to)
            .field("value", &self.value)
            .field("valid_after", &self.valid_after)
            .field("valid_before", &self.valid_before)
            .field("nonce", &self.nonce)
            .field(
                "signature",
                &format_args!("<redacted {} B>", self.signature.len()),
            )
            .finish()
    }
}

impl PaymentCommitment {
    /// Validate every field of `self` and return a lowercase hex-normalized copy.
    pub fn validate(&self) -> Result<Self, PaymentCommitmentReason> {
        let terms = validate_common_terms(
            &self.commitment_type,
            &self.network,
            &self.asset,
            &self.from,
            &self.to,
            &self.value,
            self.valid_after,
            self.valid_before,
            &self.nonce,
        )?;
        let norm_sig = validate_payment_commitment_signature(&self.signature)?;
        Ok(Self {
            commitment_type: terms.commitment_type,
            network: terms.network,
            asset: terms.asset,
            from: terms.from,
            to: terms.to,
            value: terms.value,
            valid_after: terms.valid_after,
            valid_before: terms.valid_before,
            nonce: terms.nonce,
            signature: norm_sig,
        })
    }

    /// Split a raw top-level JSON object into last-wins members and consume only the named scalar
    /// fields so arbitrary nested or unknown extensions inside `payment_commitment` are ignored
    /// cleanly without rejecting valid commitments or exposing raw signatures.
    pub(crate) fn from_raw_json_object(raw: &str) -> Result<Self, PaymentCommitmentReason> {
        let members = split_top_level_json_object_raw(raw, DuplicateKeyPolicy::LastValueWins)
            .map_err(|_| PaymentCommitmentReason::UnsupportedType)?;
        let terms = validate_common_raw_members(&members)?;
        let raw_sig = Zeroizing::new(
            find_raw(&members, "signature")
                .and_then(|s| parse_json_string_scalar(s).ok())
                .ok_or(PaymentCommitmentReason::BadSignatureFormat)?,
        );
        let norm_sig = validate_payment_commitment_signature(&raw_sig)?;
        Ok(Self {
            commitment_type: terms.commitment_type,
            network: terms.network,
            asset: terms.asset,
            from: terms.from,
            to: terms.to,
            value: terms.value,
            valid_after: terms.valid_after,
            valid_before: terms.valid_before,
            nonce: terms.nonce,
            signature: norm_sig,
        })
    }

    /// Parse and validate a `payment_commitment` from an [`MlsMetadataValue`] tree, ignoring any
    /// unrelated extra fields inside the object and mapping wrong types to their matching reasons.
    pub fn from_metadata_value(val: &MlsMetadataValue) -> Result<Self, PaymentCommitmentReason> {
        let MlsMetadataValue::Object(entries) = val else {
            return Err(PaymentCommitmentReason::UnsupportedType);
        };
        let fields = index_object_fields(entries);
        let commitment_type =
            get_str(&fields, "type").ok_or(PaymentCommitmentReason::UnsupportedType)?;
        if commitment_type != PAYMENT_COMMITMENT_TYPE {
            return Err(PaymentCommitmentReason::UnsupportedType);
        }
        let network =
            get_str(&fields, "network").ok_or(PaymentCommitmentReason::UnsupportedNetwork)?;
        let Some(domain) = eip712_domain_for_payment_network(network) else {
            return Err(PaymentCommitmentReason::UnsupportedNetwork);
        };
        let asset = get_str(&fields, "asset").ok_or(PaymentCommitmentReason::UnsupportedAsset)?;
        let norm_asset =
            normalize_fixed_hex(asset, 40).ok_or(PaymentCommitmentReason::UnsupportedAsset)?;
        if norm_asset != domain.asset {
            return Err(PaymentCommitmentReason::UnsupportedAsset);
        }
        let from = get_str(&fields, "from").ok_or(PaymentCommitmentReason::BadAddress)?;
        let to = get_str(&fields, "to").ok_or(PaymentCommitmentReason::BadAddress)?;
        let (Some(norm_from), Some(norm_to)) = (
            validate_non_zero_address(from),
            validate_non_zero_address(to),
        ) else {
            return Err(PaymentCommitmentReason::BadAddress);
        };
        if norm_from == norm_to {
            return Err(PaymentCommitmentReason::BadAddress);
        }
        let value = get_str(&fields, "value").ok_or(PaymentCommitmentReason::BadValue)?;
        let norm_value = validate_value_string(value).ok_or(PaymentCommitmentReason::BadValue)?;
        let valid_after =
            get_u64_exact(&fields, "valid_after").ok_or(PaymentCommitmentReason::BadValidity)?;
        let valid_before =
            get_u64_exact(&fields, "valid_before").ok_or(PaymentCommitmentReason::BadValidity)?;
        if valid_after >= valid_before {
            return Err(PaymentCommitmentReason::BadValidity);
        }
        let nonce = get_str(&fields, "nonce").ok_or(PaymentCommitmentReason::BadNonce)?;
        let norm_nonce = normalize_fixed_hex(nonce, 64).ok_or(PaymentCommitmentReason::BadNonce)?;
        let signature =
            get_str(&fields, "signature").ok_or(PaymentCommitmentReason::BadSignatureFormat)?;
        let norm_sig = validate_payment_commitment_signature(signature)?;
        Ok(Self {
            commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
            network: domain.network.to_string(),
            asset: norm_asset,
            from: norm_from,
            to: norm_to,
            value: norm_value,
            valid_after,
            valid_before,
            nonce: norm_nonce,
            signature: norm_sig,
        })
    }

    /// Parse the validated atomic USDC amount (`100_000..=1_000_000_000_000`).
    pub fn value_atomic(&self) -> Result<u64, PaymentCommitmentReason> {
        validate_value_string(&self.value)
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or(PaymentCommitmentReason::BadValue)
    }

    /// Exact human-readable USDC decimal string (`2..=6` decimals, e.g. `"10.00"`).
    #[must_use]
    pub fn amount_usdc(&self) -> String {
        self.value_atomic()
            .map_or_else(|_| self.value.clone(), format_usdc_amount)
    }

    /// Build the non-owner admin `payment_commitment_summary` (terms without `signature`,
    /// `for_group_owner: true`).
    #[must_use]
    pub fn to_summary(&self) -> PaymentCommitmentSummary {
        PaymentCommitmentSummary {
            commitment_type: self.commitment_type.clone(),
            network: self.network.clone(),
            asset: self.asset.clone(),
            from: self.from.clone(),
            to: self.to.clone(),
            value: self.value.clone(),
            valid_after: self.valid_after,
            valid_before: self.valid_before,
            nonce: self.nonce.clone(),
            for_group_owner: true,
        }
    }

    /// Convert to an [`MlsMetadataValue`] object containing all validated terms WITHOUT
    /// `signature` (for group and followers-only stream metadata rendering).
    #[must_use]
    pub fn to_metadata_without_signature(&self) -> MlsMetadataValue {
        MlsMetadataValue::Object(vec![
            (
                "type".into(),
                MlsMetadataValue::String(self.commitment_type.clone()),
            ),
            (
                "network".into(),
                MlsMetadataValue::String(self.network.clone()),
            ),
            ("asset".into(), MlsMetadataValue::String(self.asset.clone())),
            ("from".into(), MlsMetadataValue::String(self.from.clone())),
            ("to".into(), MlsMetadataValue::String(self.to.clone())),
            ("value".into(), MlsMetadataValue::String(self.value.clone())),
            (
                "valid_after".into(),
                MlsMetadataValue::Number(self.valid_after.to_string()),
            ),
            (
                "valid_before".into(),
                MlsMetadataValue::Number(self.valid_before.to_string()),
            ),
            ("nonce".into(), MlsMetadataValue::String(self.nonce.clone())),
        ])
    }

    /// Serialize into a full [`MlsMetadataValue`] object (used by outbound `v3` message encoding).
    #[must_use]
    pub(crate) fn to_metadata_value(&self) -> MlsMetadataValue {
        let MlsMetadataValue::Object(mut entries) = self.to_metadata_without_signature() else {
            return MlsMetadataValue::Null;
        };
        entries.push((
            "signature".into(),
            MlsMetadataValue::String(self.signature.clone()),
        ));
        MlsMetadataValue::Object(entries)
    }
}

/// Non-executable summary sealed to non-owner group admins in join-request notes so they see
/// the payment terms without receiving the spendable signature.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, zeroize::Zeroize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PaymentCommitmentSummary {
    #[serde(rename = "type")]
    pub commitment_type: String,
    pub network: String,
    pub asset: String,
    pub from: String,
    pub to: String,
    pub value: String,
    pub valid_after: u64,
    pub valid_before: u64,
    pub nonce: String,
    pub for_group_owner: bool,
}

impl PaymentCommitmentSummary {
    /// Validate every commitment term and require `for_group_owner == true`, returning a lowercase
    /// hex-normalized copy.
    pub fn validate(&self) -> Result<Self, PaymentCommitmentReason> {
        let terms = validate_common_terms(
            &self.commitment_type,
            &self.network,
            &self.asset,
            &self.from,
            &self.to,
            &self.value,
            self.valid_after,
            self.valid_before,
            &self.nonce,
        )?;
        if !self.for_group_owner {
            return Err(PaymentCommitmentReason::UnsupportedType);
        }
        Ok(Self {
            commitment_type: terms.commitment_type,
            network: terms.network,
            asset: terms.asset,
            from: terms.from,
            to: terms.to,
            value: terms.value,
            valid_after: terms.valid_after,
            valid_before: terms.valid_before,
            nonce: terms.nonce,
            for_group_owner: true,
        })
    }

    /// Split a raw top-level JSON object into last-wins members and consume only the named scalar
    /// fields so arbitrary nested or unknown extensions inside `payment_commitment_summary` are
    /// ignored cleanly.
    pub(crate) fn from_raw_json_object(raw: &str) -> Result<Self, PaymentCommitmentReason> {
        let members = split_top_level_json_object_raw(raw, DuplicateKeyPolicy::LastValueWins)
            .map_err(|_| PaymentCommitmentReason::UnsupportedType)?;
        let terms = validate_common_raw_members(&members)?;
        let for_group_owner = find_raw(&members, "for_group_owner")
            .is_some_and(|v| v.trim_matches(is_json_ws_char) == "true");
        if !for_group_owner {
            return Err(PaymentCommitmentReason::UnsupportedType);
        }
        Ok(Self {
            commitment_type: terms.commitment_type,
            network: terms.network,
            asset: terms.asset,
            from: terms.from,
            to: terms.to,
            value: terms.value,
            valid_after: terms.valid_after,
            valid_before: terms.valid_before,
            nonce: terms.nonce,
            for_group_owner: true,
        })
    }

    /// Parse and validate a `payment_commitment_summary` from an [`MlsMetadataValue`] tree.
    pub fn from_metadata_value(val: &MlsMetadataValue) -> Result<Self, PaymentCommitmentReason> {
        let MlsMetadataValue::Object(entries) = val else {
            return Err(PaymentCommitmentReason::UnsupportedType);
        };
        let fields = index_object_fields(entries);
        let commitment_type =
            get_str(&fields, "type").ok_or(PaymentCommitmentReason::UnsupportedType)?;
        if commitment_type != PAYMENT_COMMITMENT_TYPE {
            return Err(PaymentCommitmentReason::UnsupportedType);
        }
        let network =
            get_str(&fields, "network").ok_or(PaymentCommitmentReason::UnsupportedNetwork)?;
        let Some(domain) = eip712_domain_for_payment_network(network) else {
            return Err(PaymentCommitmentReason::UnsupportedNetwork);
        };
        let asset = get_str(&fields, "asset").ok_or(PaymentCommitmentReason::UnsupportedAsset)?;
        let norm_asset =
            normalize_fixed_hex(asset, 40).ok_or(PaymentCommitmentReason::UnsupportedAsset)?;
        if norm_asset != domain.asset {
            return Err(PaymentCommitmentReason::UnsupportedAsset);
        }
        let from = get_str(&fields, "from").ok_or(PaymentCommitmentReason::BadAddress)?;
        let to = get_str(&fields, "to").ok_or(PaymentCommitmentReason::BadAddress)?;
        let (Some(norm_from), Some(norm_to)) = (
            validate_non_zero_address(from),
            validate_non_zero_address(to),
        ) else {
            return Err(PaymentCommitmentReason::BadAddress);
        };
        if norm_from == norm_to {
            return Err(PaymentCommitmentReason::BadAddress);
        }
        let value = get_str(&fields, "value").ok_or(PaymentCommitmentReason::BadValue)?;
        let norm_value = validate_value_string(value).ok_or(PaymentCommitmentReason::BadValue)?;
        let valid_after =
            get_u64_exact(&fields, "valid_after").ok_or(PaymentCommitmentReason::BadValidity)?;
        let valid_before =
            get_u64_exact(&fields, "valid_before").ok_or(PaymentCommitmentReason::BadValidity)?;
        if valid_after >= valid_before {
            return Err(PaymentCommitmentReason::BadValidity);
        }
        let nonce = get_str(&fields, "nonce").ok_or(PaymentCommitmentReason::BadNonce)?;
        let norm_nonce = normalize_fixed_hex(nonce, 64).ok_or(PaymentCommitmentReason::BadNonce)?;
        let for_group_owner = matches!(
            fields.get("for_group_owner"),
            Some(MlsMetadataValue::Bool(true))
        );
        if !for_group_owner {
            return Err(PaymentCommitmentReason::UnsupportedType);
        }
        Ok(Self {
            commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
            network: domain.network.to_string(),
            asset: norm_asset,
            from: norm_from,
            to: norm_to,
            value: norm_value,
            valid_after,
            valid_before,
            nonce: norm_nonce,
            for_group_owner: true,
        })
    }

    /// Exact human-readable USDC decimal string (`2..=6` decimals, e.g. `"10.00"`).
    #[must_use]
    pub fn amount_usdc(&self) -> String {
        validate_value_string(&self.value)
            .and_then(|s| s.parse::<u64>().ok())
            .map_or_else(|| self.value.clone(), format_usdc_amount)
    }

    #[must_use]
    pub(crate) fn to_metadata_value(&self) -> MlsMetadataValue {
        MlsMetadataValue::Object(vec![
            (
                "type".into(),
                MlsMetadataValue::String(self.commitment_type.clone()),
            ),
            (
                "network".into(),
                MlsMetadataValue::String(self.network.clone()),
            ),
            ("asset".into(), MlsMetadataValue::String(self.asset.clone())),
            ("from".into(), MlsMetadataValue::String(self.from.clone())),
            ("to".into(), MlsMetadataValue::String(self.to.clone())),
            ("value".into(), MlsMetadataValue::String(self.value.clone())),
            (
                "valid_after".into(),
                MlsMetadataValue::Number(self.valid_after.to_string()),
            ),
            (
                "valid_before".into(),
                MlsMetadataValue::Number(self.valid_before.to_string()),
            ),
            ("nonce".into(), MlsMetadataValue::String(self.nonce.clone())),
            (
                "for_group_owner".into(),
                MlsMetadataValue::Bool(self.for_group_owner),
            ),
        ])
    }
}

fn find_raw<'a>(members: &'a [(String, &'a str)], name: &str) -> Option<&'a str> {
    members.iter().find_map(|(k, v)| (k == name).then_some(*v))
}

fn validate_common_raw_members(
    members: &[(String, &str)],
) -> Result<ValidatedCommitmentTerms, PaymentCommitmentReason> {
    let commitment_type = find_raw(members, "type")
        .and_then(|s| parse_json_string_scalar(s).ok())
        .ok_or(PaymentCommitmentReason::UnsupportedType)?;
    if commitment_type != PAYMENT_COMMITMENT_TYPE {
        return Err(PaymentCommitmentReason::UnsupportedType);
    }
    let network = find_raw(members, "network")
        .and_then(|s| parse_json_string_scalar(s).ok())
        .ok_or(PaymentCommitmentReason::UnsupportedNetwork)?;
    let Some(domain) = eip712_domain_for_payment_network(&network) else {
        return Err(PaymentCommitmentReason::UnsupportedNetwork);
    };
    let asset = find_raw(members, "asset")
        .and_then(|s| parse_json_string_scalar(s).ok())
        .ok_or(PaymentCommitmentReason::UnsupportedAsset)?;
    let norm_asset =
        normalize_fixed_hex(&asset, 40).ok_or(PaymentCommitmentReason::UnsupportedAsset)?;
    if norm_asset != domain.asset {
        return Err(PaymentCommitmentReason::UnsupportedAsset);
    }
    let from = find_raw(members, "from")
        .and_then(|s| parse_json_string_scalar(s).ok())
        .ok_or(PaymentCommitmentReason::BadAddress)?;
    let to = find_raw(members, "to")
        .and_then(|s| parse_json_string_scalar(s).ok())
        .ok_or(PaymentCommitmentReason::BadAddress)?;
    let (Some(norm_from), Some(norm_to)) = (
        validate_non_zero_address(&from),
        validate_non_zero_address(&to),
    ) else {
        return Err(PaymentCommitmentReason::BadAddress);
    };
    if norm_from == norm_to {
        return Err(PaymentCommitmentReason::BadAddress);
    }
    let value = find_raw(members, "value")
        .and_then(|s| parse_json_string_scalar(s).ok())
        .ok_or(PaymentCommitmentReason::BadValue)?;
    let norm_value = validate_value_string(&value).ok_or(PaymentCommitmentReason::BadValue)?;
    let valid_after = find_raw(members, "valid_after")
        .and_then(|s| parse_json_plain_u64_scalar(s).ok())
        .ok_or(PaymentCommitmentReason::BadValidity)?;
    let valid_before = find_raw(members, "valid_before")
        .and_then(|s| parse_json_plain_u64_scalar(s).ok())
        .ok_or(PaymentCommitmentReason::BadValidity)?;
    if valid_after >= valid_before {
        return Err(PaymentCommitmentReason::BadValidity);
    }
    let nonce = find_raw(members, "nonce")
        .and_then(|s| parse_json_string_scalar(s).ok())
        .ok_or(PaymentCommitmentReason::BadNonce)?;
    let norm_nonce = normalize_fixed_hex(&nonce, 64).ok_or(PaymentCommitmentReason::BadNonce)?;
    Ok(ValidatedCommitmentTerms {
        commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
        network: domain.network.to_string(),
        asset: norm_asset,
        from: norm_from,
        to: norm_to,
        value: norm_value,
        valid_after,
        valid_before,
        nonce: norm_nonce,
    })
}

fn index_object_fields(entries: &[(String, MlsMetadataValue)]) -> HashMap<&str, &MlsMetadataValue> {
    let mut map = HashMap::with_capacity(entries.len());
    for (k, v) in entries {
        map.insert(k.as_str(), v);
    }
    map
}

fn get_str<'a>(fields: &HashMap<&str, &'a MlsMetadataValue>, key: &str) -> Option<&'a str> {
    match fields.get(key) {
        Some(MlsMetadataValue::String(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn get_u64_exact(fields: &HashMap<&str, &MlsMetadataValue>, key: &str) -> Option<u64> {
    match fields.get(key) {
        Some(MlsMetadataValue::Number(raw)) if is_plain_decimal_u64(raw) => raw.parse::<u64>().ok(),
        _ => None,
    }
}
