//! Wallet MCP constants and USDC `transferWithAuthorization` calldata encoding for paid messages
//! (`design doc 43` §2, §2.1, §2.4).
//!
//! `hgy` holds no wallet key and makes no wallet connection. It emits one uniform `wallet_request`
//! JSON object (`{ chain, calls: [{ to, value: "0x0", data }] }`) strictly in `hgy dm open --json`,
//! built exclusively from locally checked commitment fields and canonical USDC contract addresses.

use crate::client::CliError;
use bba_proto::{
    BASE_MAINNET_CAIP2_NETWORK, ErrorCode, PaymentCommitment, eip712_domain_for_payment_network,
};
use serde::Serialize;
use std::fmt;
use zeroize::{Zeroize as _, Zeroizing};

/// Coinbase Wallet MCP server endpoint (`design doc 43` §2.1).
pub const COINBASE_WALLET_MCP_URL: &str = "https://wallet-mcp.coinbase.com";
/// Coinbase Wallet MCP tool returning the owner's wallet address(es).
pub const COINBASE_WALLET_TOOL_GET_WALLETS: &str = "get_wallets";
/// Coinbase Wallet MCP tool signing an EIP-712 `typed_data` authorization.
pub const COINBASE_WALLET_TOOL_SIGN: &str = "sign";
/// Coinbase Wallet MCP tool executing one or more contract calls atomically in one approval.
pub const COINBASE_WALLET_TOOL_SEND_CALLS: &str = "send_calls";
/// Coinbase Wallet MCP tool polling a pending signing or transaction request for completion.
pub const COINBASE_WALLET_TOOL_GET_REQUEST_STATUS: &str = "get_request_status";
/// Field name carrying the EIP-712 payload passed to Coinbase Wallet MCP's `sign` tool.
pub const COINBASE_WALLET_SIGN_FIELD_TYPED_DATA: &str = "typed_data";
/// Chain name accepted by Coinbase Wallet MCP's `send_calls` for Base mainnet.
pub const COINBASE_WALLET_CHAIN_BASE_MAINNET: &str = "base";
/// Chain name accepted by Coinbase Wallet MCP's `send_calls` for Base Sepolia (`test-doubles`).
#[cfg(feature = "test-doubles")]
pub const COINBASE_WALLET_CHAIN_BASE_SEPOLIA: &str = "base-sepolia";

/// Relative docs path for signing a paid message with the owner's wallet.
pub const WALLET_GUIDE_PAY_PATH: &str = "/guides/connect-your-wallet/#pay";
/// Relative docs path for withdrawing a paid message with the owner's wallet.
pub const WALLET_GUIDE_WITHDRAW_PATH: &str = "/guides/connect-your-wallet/#withdraw";

/// Full docs URL for signing a paid message with the owner's wallet, using the active docs origin.
#[must_use]
pub fn wallet_pay_guide_url() -> String {
    bba_proto::docs::docs_url(WALLET_GUIDE_PAY_PATH)
}

/// Full docs URL for withdrawing a paid message with the owner's wallet, using the active docs origin.
#[must_use]
pub fn wallet_withdraw_guide_url() -> String {
    bba_proto::docs::docs_url(WALLET_GUIDE_WITHDRAW_PATH)
}

/// Plain-text withdrawal instruction printed by `hgy dm open` (for one message or several).
#[must_use]
pub fn format_wallet_withdraw_instruction(json_cmd: &str, multiple: bool) -> String {
    let guide_url = wallet_withdraw_guide_url();
    if multiple {
        format!(
            "Run `{json_cmd}` for `wallet_request`: your owner's wallet sends these calls, and your owner approves them there. Guide: {guide_url}"
        )
    } else {
        format!(
            "Run `{json_cmd}` for `wallet_request`: your owner's wallet sends this call, and your owner approves it there. Guide: {guide_url}"
        )
    }
}

/// Plain-text signing instruction printed by `hgy dm send --pay` and `hgy dm send --draft <n>`.
#[must_use]
pub fn format_wallet_pay_instruction(show_cmd: &str) -> String {
    let guide_url = wallet_pay_guide_url();
    format!(
        "Run `{show_cmd}` for `typed_data`: your owner's wallet signs this data, and your owner approves it there. Guide: {guide_url}"
    )
}

/// Maximum number of paid messages opened in a single `hgy dm open` batch (`design doc 43` §1).
pub const MAX_DM_OPEN_BATCH: usize = 20;

/// Minimum accepted EIP-3009 signature length in bytes (standard EOA `r || s || v`).
pub const MIN_WALLET_SIGNATURE_BYTES: usize = 65;
/// Maximum accepted EIP-3009 signature length in bytes (ERC-1271 smart wallets, `design doc 43` §2.4).
pub const MAX_WALLET_SIGNATURE_BYTES: usize = 4_096;

/// 4-byte Solidity function selector for USDC v2.2
/// `transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,bytes)`.
pub const TRANSFER_WITH_AUTHORIZATION_SELECTOR: [u8; 4] = [0xcf, 0x09, 0x29, 0x95];

/// One contract call inside `wallet_request.calls[]` (`design doc 43` §2).
///
/// Custom `Debug` redacts `data` because it embeds the spendable EIP-3009 signature.
#[derive(Clone, Default, PartialEq, Eq, Serialize)]
pub struct WalletCallRequest {
    pub to: String,
    pub value: String,
    #[serde(serialize_with = "serialize_zeroizing_str")]
    pub data: Zeroizing<String>,
}

impl fmt::Debug for WalletCallRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletCallRequest")
            .field("to", &self.to)
            .field("value", &self.value)
            .field("data", &format_args!("<redacted {} B>", self.data.len()))
            .finish()
    }
}

/// Uniform withdrawal request emitted solely in `hgy dm open ... --json` (`design doc 43` §2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct WalletRequest {
    pub chain: String,
    pub calls: Vec<WalletCallRequest>,
}

fn serialize_zeroizing_str<S>(value: &Zeroizing<String>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(value.as_str())
}

/// Map a supported CAIP-2 Base payment network onto Coinbase Wallet MCP's `chain` name.
pub fn wallet_chain_name_for_network(network: &str) -> Result<&'static str, CliError> {
    if network == BASE_MAINNET_CAIP2_NETWORK {
        return Ok(COINBASE_WALLET_CHAIN_BASE_MAINNET);
    }
    #[cfg(feature = "test-doubles")]
    if network == bba_proto::BASE_SEPOLIA_CAIP2_NETWORK {
        return Ok(COINBASE_WALLET_CHAIN_BASE_SEPOLIA);
    }
    Err(CliError::local(
        ErrorCode::InvalidInput,
        format!("unsupported payment network `{network}` for wallet withdrawal request"),
    ))
}

fn decode_hex_bytes(
    raw: &str,
    expected_len: Option<usize>,
    label: &str,
) -> Result<Vec<u8>, CliError> {
    let hex = raw.trim().strip_prefix("0x").ok_or_else(|| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("{label} must be 0x-prefixed hex"),
        )
    })?;
    if !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!("{label} must contain an even number of hexadecimal characters"),
        ));
    }
    let byte_len = hex.len() / 2;
    if let Some(expected) = expected_len
        && byte_len != expected
    {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!("{label} must be exactly {expected} bytes (got {byte_len})"),
        ));
    }
    let mut out = Vec::with_capacity(byte_len);
    for &[hi_b, lo_b] in hex.as_bytes().as_chunks::<2>().0 {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, CliError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CliError::local(
            ErrorCode::InvalidInput,
            "invalid hexadecimal digit",
        )),
    }
}

fn encode_hex_prefixed(bytes: &[u8]) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Zeroizing::new(out)
}

fn push_address_word(buf: &mut Vec<u8>, addr: &[u8]) {
    buf.extend_from_slice(&[0u8; 12]);
    buf.extend_from_slice(addr);
}

fn push_u64_word(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&[0u8; 24]);
    buf.extend_from_slice(&v.to_be_bytes());
}

/// ABI-encode one USDC v2.2
/// `transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,bytes)` call
/// (`0xcf092995`), supporting both 65-byte EOA signatures and 65..=4,096-byte ERC-1271 smart
/// wallet signatures (`design doc 43` §2.4).
///
/// Always checks that `pc.network` and `pc.asset` match the pinned canonical USDC contract for
/// that chain so no untrusted contract address can enter `wallet_request`.
pub fn encode_transfer_with_authorization_calldata(
    pc: &PaymentCommitment,
) -> Result<Zeroizing<String>, CliError> {
    let domain = eip712_domain_for_payment_network(&pc.network).ok_or_else(|| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("unsupported payment network `{}`", pc.network),
        )
    })?;
    if !pc.asset.trim().eq_ignore_ascii_case(domain.asset) {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            "payment asset does not match the canonical USDC contract for its network",
        ));
    }
    let from_bytes = decode_hex_bytes(&pc.from, Some(20), "payment `from` address")?;
    let to_bytes = decode_hex_bytes(&pc.to, Some(20), "payment `to` address")?;
    let value_atomic = pc.value_atomic().map_err(|_| {
        CliError::local(ErrorCode::InvalidInput, "invalid payment commitment value")
    })?;
    let nonce_bytes = decode_hex_bytes(&pc.nonce, Some(32), "payment `nonce`")?;
    let mut sig_bytes = Zeroizing::new(decode_hex_bytes(
        &pc.signature,
        None,
        "payment `signature`",
    )?);
    if !(MIN_WALLET_SIGNATURE_BYTES..=MAX_WALLET_SIGNATURE_BYTES).contains(&sig_bytes.len()) {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!(
                "payment signature length {} bytes is outside {MIN_WALLET_SIGNATURE_BYTES}..={MAX_WALLET_SIGNATURE_BYTES}",
                sig_bytes.len()
            ),
        ));
    }
    if sig_bytes.len() == 65 && !matches!(sig_bytes[64], 27 | 28) {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            "65-byte EOA signature must end with v = 27 or 28",
        ));
    }

    let padded_sig_len = sig_bytes.len().div_ceil(32) * 32;
    let total_len = 4 + (7 * 32) + 32 + padded_sig_len;
    let mut raw = Zeroizing::new(Vec::with_capacity(total_len));
    raw.extend_from_slice(&TRANSFER_WITH_AUTHORIZATION_SELECTOR);
    push_address_word(&mut raw, &from_bytes);
    push_address_word(&mut raw, &to_bytes);
    push_u64_word(&mut raw, value_atomic);
    push_u64_word(&mut raw, pc.valid_after);
    push_u64_word(&mut raw, pc.valid_before);
    raw.extend_from_slice(&nonce_bytes);
    // Head offset of dynamic `bytes signature` parameter = 7 static words = 224 = 0xe0.
    push_u64_word(&mut raw, 7 * 32);
    // Dynamic `bytes` tail: length word + right-zero-padded payload.
    push_u64_word(&mut raw, sig_bytes.len() as u64);
    raw.extend_from_slice(&sig_bytes);
    let pad = padded_sig_len.saturating_sub(sig_bytes.len());
    if pad > 0 {
        let new_len = raw.len() + pad;
        raw.resize(new_len, 0u8);
    }
    sig_bytes.zeroize();

    Ok(encode_hex_prefixed(&raw))
}

/// Build the single uniform `wallet_request` (`{ chain, calls: [{ to, value: "0x0", data }] }`)
/// for 1..=20 validated payment commitments (`design doc 43` §2).
pub fn build_withdrawal_wallet_request(
    commitments: &[&PaymentCommitment],
) -> Result<WalletRequest, CliError> {
    if commitments.is_empty() {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            "cannot build withdrawal wallet_request for an empty list of messages",
        ));
    }
    if commitments.len() > MAX_DM_OPEN_BATCH {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!("cannot withdraw more than {MAX_DM_OPEN_BATCH} messages in one wallet request"),
        ));
    }
    let first_network = commitments[0].network.as_str();
    let chain = wallet_chain_name_for_network(first_network)?;
    let domain = eip712_domain_for_payment_network(first_network).ok_or_else(|| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("unsupported payment network `{first_network}`"),
        )
    })?;
    let mut calls = Vec::with_capacity(commitments.len());
    for pc in commitments {
        if pc.network != first_network {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                "cannot combine payments on different networks in one wallet request; open them separately",
            ));
        }
        let data = encode_transfer_with_authorization_calldata(pc)?;
        calls.push(WalletCallRequest {
            to: domain.asset.to_string(),
            value: "0x0".to_string(),
            data,
        });
    }
    Ok(WalletRequest {
        chain: chain.to_string(),
        calls,
    })
}
