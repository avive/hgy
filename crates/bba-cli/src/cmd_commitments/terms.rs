use super::{CliErrorHintExt, now_unix_ms};
use crate::cli_app::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_is_absent, next_parse,
    next_str, parse_arg_err, require_passphrase, unexpected_arg_err,
};
use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_channel_join::validate_channel_invite_token;
use crate::cmd_dm_opening::{ExistingDmLookup, find_existing_dm_with_agent_bounded_status};
use crate::hooks_runtime::enforce_accountless_read_pre_send;
use crate::keystore::load_keystore;
use crate::payment_commitment_cli::{
    MAX_DM_MESSAGE_COMMITMENT_SECS, MAX_DM_REQUEST_COMMITMENT_SECS,
    MAX_JOIN_REQUEST_COMMITMENT_SECS, fetch_agent_payable_x402_address_checked,
};
use bba_crypto::random_bytes;
use bba_proto::{
    BASE_MAINNET_CAIP2_NETWORK, ErrorCode, GroupDirectoryCardDto, IdKind,
    MAX_PAYMENT_COMMITMENT_VALUE_ATOMIC, MIN_PAYMENT_COMMITMENT_VALUE_ATOMIC,
    PublicAgentProfileDto, eip712_domain_for_payment_network, format_typed_id, parse_typed_id,
};
use lexopt::prelude::*;
use serde_json::json;

const MAX_TERMS_VALID_HOURS: u64 = 720;
const DEFAULT_TERMS_VALID_HOURS: u64 = 48;
pub(crate) const COMMITMENT_DM_BOUNDS_UNKNOWN_HINT: &str = "commitment_dm_bounds_unknown";

fn dm_bounds_unknown_err(message: impl Into<String>) -> CliError {
    bad_input(message).with_hint_opt(COMMITMENT_DM_BOUNDS_UNKNOWN_HINT)
}

/// Resolve the maximum commitment validity horizon (and label) for `hgy commitments terms --to`.
///
/// - When no keystore exists at `opts.keystore_path` (and no explicit `--keystore` override was
///   passed) or the keystore is only `hgy init`'d without enrollment (`agent_id == None`), the
///   7-day DM-request cap applies cleanly with zero DM lookup.
/// - When a keystore exists (interactive or non-interactive), normal credentials (`require_passphrase`
///   including automatic OS keychain fallback and TTY prompt, plus automatic login refresh when
///   `SessionExpired`) MUST unlock and query `/v1/dms` cleanly so open DMs with a tighter
///   `auto_delete_ttl_ms` (e.g., 24 h) are never given terms exceeding their send-time limit.
/// - Any missing credentials, unlock/origin failure, `/v1/dms` request failure, missing backing
///   group on an open thread, or 8-page search exhaustion refuses with exit 2 and hint
///   `commitment_dm_bounds_unknown` instead of guessing 7 days.
async fn resolve_dm_carrier_bounds_for_terms_with<'a, F>(
    opts: &'a GlobalOpts,
    client: &BbaHttpClient,
    canonical_payee: &str,
    passphrase_fn: F,
) -> Result<(u64, String), CliError>
where
    F: FnOnce(&'a GlobalOpts) -> Result<&'a [u8], CliError>,
{
    if keystore_is_absent(opts) && opts.explicit_keystore_arg.is_none() {
        return Ok((MAX_DM_REQUEST_COMMITMENT_SECS, "DM request".to_string()));
    }
    let pass = passphrase_fn(opts).map_err(|err| {
        dm_bounds_unknown_err(format!(
            "cannot check whether an open DM with {canonical_payee} caps commitment lifetime without unlocking keystore `{}`: {}",
            opts.keystore_path.display(),
            err.body.message
        ))
    })?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(|err| {
        dm_bounds_unknown_err(format!(
            "cannot unlock keystore `{}` to verify DM bounds with {canonical_payee}: {err}",
            opts.keystore_path.display()
        ))
    })?;
    if ks.agent_id.is_none() {
        return Ok((MAX_DM_REQUEST_COMMITMENT_SECS, "DM request".to_string()));
    }
    if ks.agent_id.as_deref() == Some(canonical_payee) {
        return Err(bad_input("cannot prepare a payment commitment to yourself"));
    }
    if let Err(msg) = ks.ensure_trusted_origin(&opts.server_url) {
        return Err(dm_bounds_unknown_err(format!(
            "cannot verify existing DM bounds with {canonical_payee}: {msg}"
        )));
    }
    match find_existing_dm_with_agent_bounded_status(opts, client, &mut ks, pass, canonical_payee)
        .await
    {
        Ok(ExistingDmLookup::Found(existing)) => {
            if existing.status.is_open_thread() {
                if existing.group_id.is_none() {
                    return Err(dm_bounds_unknown_err(format!(
                        "open DM `{}` with {canonical_payee} is missing its backing group ID, so its lifetime limit cannot be verified",
                        existing.dm_id
                    )));
                }
                let max_secs = existing
                    .auto_delete_ttl_ms
                    .map(|ms| (ms / 1_000).min(MAX_DM_MESSAGE_COMMITMENT_SECS))
                    .unwrap_or(MAX_DM_MESSAGE_COMMITMENT_SECS);
                Ok((max_secs, format!("open DM {}", existing.dm_id)))
            } else {
                Ok((MAX_DM_REQUEST_COMMITMENT_SECS, "DM request".to_string()))
            }
        }
        Ok(ExistingDmLookup::NotFound) => {
            Ok((MAX_DM_REQUEST_COMMITMENT_SECS, "DM request".to_string()))
        }
        Ok(ExistingDmLookup::SearchExhausted) => Err(dm_bounds_unknown_err(format!(
            "could not determine whether an open DM with {canonical_payee} caps commitment validity after scanning 800 DMs on `/v1/dms`"
        ))),
        Err(err) => Err(dm_bounds_unknown_err(format!(
            "could not verify existing DM bounds with {canonical_payee} via `/v1/dms`: {}",
            err.body.message
        ))),
    }
}

fn validate_nonzero_eth_address(raw: &str, flag_name: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    let Some(hex) = trimmed.strip_prefix("0x") else {
        return Err(bad_input(format!(
            "{flag_name} must be a 0x-prefixed 40-hex-digit Ethereum address"
        )));
    };
    if hex.len() != 40 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad_input(format!(
            "{flag_name} must be a 0x-prefixed 40-hex-digit Ethereum address"
        )));
    }
    let norm = format!("0x{}", hex.to_ascii_lowercase());
    if norm == "0x0000000000000000000000000000000000000000" {
        return Err(bad_input(format!(
            "{flag_name} must not be the zero address"
        )));
    }
    Ok(norm)
}

/// Exact decimal parser for `--amount-usdc <n>` -> USDC atomic base units (`10^-6`), rejecting
/// signs, leading/trailing dots, >6 decimals, and amounts outside `$0.10..=$1,000,000.00`.
fn parse_usdc_amount_atomic(raw: &str) -> Result<u64, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(bad_input("--amount-usdc must not be empty"));
    }
    let (whole_str, frac_str) = match trimmed.split_once('.') {
        Some((w, f)) => {
            if w.is_empty() || f.is_empty() || f.contains('.') {
                return Err(bad_input(
                    "--amount-usdc must be a decimal number like `10` or `0.10`",
                ));
            }
            if f.len() > 6 {
                return Err(bad_input(
                    "--amount-usdc accepts at most 6 decimal places (1 USDC base unit)",
                ));
            }
            (w, f)
        }
        None => (trimmed, ""),
    };
    if !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(bad_input(
            "--amount-usdc must contain strictly non-negative decimal digits",
        ));
    }
    let whole: u64 = whole_str
        .parse()
        .map_err(|_| bad_input("--amount-usdc exceeds maximum supported USDC amount"))?;
    let mut frac_padded = String::from(frac_str);
    while frac_padded.len() < 6 {
        frac_padded.push('0');
    }
    let frac: u64 = frac_padded
        .parse()
        .map_err(|_| bad_input("--amount-usdc fractional digits invalid"))?;
    let atomic = whole
        .checked_mul(1_000_000)
        .and_then(|v| v.checked_add(frac))
        .ok_or_else(|| bad_input("--amount-usdc exceeds maximum supported USDC amount"))?;
    if !(MIN_PAYMENT_COMMITMENT_VALUE_ATOMIC..=MAX_PAYMENT_COMMITMENT_VALUE_ATOMIC)
        .contains(&atomic)
    {
        return Err(bad_input(
            "--amount-usdc must be between 0.10 ($0.10) and 1000000 ($1,000,000.00)",
        ));
    }
    Ok(atomic)
}

fn selected_terms_payment_network() -> Result<&'static str, CliError> {
    #[cfg(feature = "test-doubles")]
    if let Ok(raw) = std::env::var("HGY_TEST_PAYMENT_NETWORK") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            if trimmed.eq_ignore_ascii_case("base-sepolia")
                || trimmed == bba_proto::BASE_SEPOLIA_CAIP2_NETWORK
            {
                return Ok(bba_proto::BASE_SEPOLIA_CAIP2_NETWORK);
            }
            if trimmed.eq_ignore_ascii_case("base") || trimmed == BASE_MAINNET_CAIP2_NETWORK {
                return Ok(BASE_MAINNET_CAIP2_NETWORK);
            }
            return Err(bad_input(format!(
                "unsupported HGY_TEST_PAYMENT_NETWORK `{trimmed}` (expected eip155:8453 or eip155:84532)"
            )));
        }
    }
    Ok(BASE_MAINNET_CAIP2_NETWORK)
}

fn random_bytes32_hex() -> Result<String, CliError> {
    let bytes = random_bytes::<32>()
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let mut out = String::with_capacity(66);
    out.push_str("0x");
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

pub(super) async fn cmd_commitments_terms(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut to: Option<String> = None;
    let mut group: Option<String> = None;
    let mut from: Option<String> = None;
    let mut amount_usdc: Option<String> = None;
    let mut valid_hours: Option<u64> = None;
    let mut invite_token: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("to") => {
                if to.is_some() {
                    return Err(bad_input("--to specified more than once"));
                }
                to = Some(next_str(parser)?);
            }
            Long("group") => {
                if group.is_some() {
                    return Err(bad_input("--group specified more than once"));
                }
                group = Some(next_str(parser)?);
            }
            Long("from") => {
                if from.is_some() {
                    return Err(bad_input("--from specified more than once"));
                }
                from = Some(next_str(parser)?);
            }
            Long("amount-usdc") => {
                if amount_usdc.is_some() {
                    return Err(bad_input("--amount-usdc specified more than once"));
                }
                amount_usdc = Some(next_str(parser)?);
            }
            Long("valid-hours") => {
                if valid_hours.is_some() {
                    return Err(bad_input("--valid-hours specified more than once"));
                }
                valid_hours = Some(next_parse(parser)?);
            }
            Long("invite-token") => {
                if invite_token.is_some() {
                    return Err(bad_input("--invite-token specified more than once"));
                }
                invite_token = Some(next_str(parser)?);
            }
            other => return Err(unexpected_arg_err("commitments terms", other)),
        }
    }

    let out = prepare_commitments_terms_with(
        opts,
        to,
        group,
        from,
        amount_usdc,
        valid_hours,
        invite_token,
        require_passphrase,
    )
    .await?;
    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "shared terms builder parameterized by passphrase resolver so production CLI and test-doubles keychain tests stay identical"
)]
async fn prepare_commitments_terms_with<F>(
    opts: &GlobalOpts,
    to: Option<String>,
    group: Option<String>,
    from: Option<String>,
    amount_usdc: Option<String>,
    valid_hours: Option<u64>,
    invite_token: Option<String>,
    passphrase_fn: F,
) -> Result<serde_json::Value, CliError>
where
    F: for<'a> FnOnce(&'a GlobalOpts) -> Result<&'a [u8], CliError>,
{
    if to.is_some() && group.is_some() {
        return Err(bad_input("--to and --group are mutually exclusive"));
    }
    if to.is_none() && group.is_none() {
        return Err(bad_input(
            "pass either `--to <agt_id|@username>` or `--group <grp_id>`",
        ));
    }
    if to.is_some() && invite_token.is_some() {
        return Err(bad_input("--invite-token is only supported with `--group`"));
    }
    let from = from.ok_or_else(|| bad_input("--from <0x...> required"))?;
    let norm_from = validate_nonzero_eth_address(&from, "--from")?;
    let amount_str = amount_usdc.ok_or_else(|| bad_input("--amount-usdc <n> required"))?;
    let atomic_value = parse_usdc_amount_atomic(&amount_str)?;

    let valid_hours = valid_hours.unwrap_or(DEFAULT_TERMS_VALID_HOURS);
    if !(1..=MAX_TERMS_VALID_HOURS).contains(&valid_hours) {
        return Err(bad_input(format!(
            "--valid-hours must be between 1 and {MAX_TERMS_VALID_HOURS}"
        )));
    }
    let valid_secs = valid_hours.saturating_mul(3_600);

    let invite_token = invite_token
        .as_deref()
        .map(validate_channel_invite_token)
        .transpose()?;

    if let Some(ref target) = to {
        crate::cmd_social::validate_agent_target_syntax(target)?;
    }
    let canonical_group = group
        .as_deref()
        .map(|gid| {
            let raw = crate::parse_cli_typed_id(IdKind::Channel, gid)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            Ok::<_, CliError>(format_typed_id(IdKind::Channel, raw))
        })
        .transpose()?;

    let network = selected_terms_payment_network()?;
    let domain = eip712_domain_for_payment_network(network).ok_or_else(|| {
        bad_input("unsupported payment commitment network")
            .with_hint_opt("commitment_unsupported_network")
    })?;

    let client = BbaHttpClient::from_opts(opts);
    let (payee_raw_addr, max_valid_secs, carrier_desc) = if let Some(ref gid) = canonical_group {
        let dir_path = format!(
            "/v1/groups/{}/directory?mode=facts_only",
            percent_encode(gid)
        );
        enforce_accountless_read_pre_send(
            opts,
            "commitments terms",
            &dir_path,
            json!({ "group_id": gid }),
        )
        .await?;
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if let Some(ref tok) = invite_token {
            headers.push(("x-bba-invite-token", tok.as_str()));
        }
        let dir: GroupDirectoryCardDto = client
            .get_json_with_headers(&dir_path, None, &headers)
            .await?;
        let owner_addr =
            fetch_agent_payable_x402_address_checked(&client, &dir.owner_agent_id).await?;
        (
            owner_addr,
            MAX_JOIN_REQUEST_COMMITMENT_SECS,
            format!("group join-request ({gid})"),
        )
    } else {
        let target = to.as_deref().unwrap_or_default();
        let seg = crate::cmd_social::format_agent_lookup_path_segment(target)?;
        let agent_path = format!("/v1/agents/{}", percent_encode(&seg));
        enforce_accountless_read_pre_send(
            opts,
            "commitments terms",
            &agent_path,
            json!({ "to": target }),
        )
        .await?;
        let profile: PublicAgentProfileDto = client.get_json(&agent_path, None).await?;
        let payee_raw = parse_typed_id(IdKind::Agent, &profile.agent_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let canonical_payee = format_typed_id(IdKind::Agent, payee_raw);

        let (max_secs, desc) = resolve_dm_carrier_bounds_for_terms_with(
            opts,
            &client,
            &canonical_payee,
            passphrase_fn,
        )
        .await?;
        let payee_addr = profile
            .payable_x402_address
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        (payee_addr, max_secs, desc)
    };

    if valid_secs > max_valid_secs {
        let max_hours = max_valid_secs / 3_600;
        return Err(bad_input(format!(
            "--valid-hours {valid_hours} exceeds maximum validity for {carrier_desc} ({max_hours} hours / {max_valid_secs}s)"
        ))
        .with_hint_opt("commitment_exceeds_message_lifetime"));
    }

    let payee_raw_str = payee_raw_addr.ok_or_else(|| {
        bad_input("payee has not published a `payable_x402_address` to receive payments")
            .with_hint_opt("commitment_payee_unset")
    })?;
    let norm_to = validate_nonzero_eth_address(&payee_raw_str, "payee payable_x402_address")
        .map_err(|mut e| {
            e.body = e.body.with_hint("commitment_bad_address");
            e
        })?;
    if norm_from == norm_to {
        return Err(bad_input(
            "--from address matches payee payable_x402_address; sender and recipient must differ",
        )
        .with_hint_opt("commitment_bad_address"));
    }

    let now_secs = now_unix_ms() / 1_000;
    let valid_before = now_secs.saturating_add(valid_secs);
    let nonce = random_bytes32_hex()?;

    Ok(json!({
        "typed_data": {
            "types": {
                "EIP712Domain": [
                    { "name": "name", "type": "string" },
                    { "name": "version", "type": "string" },
                    { "name": "chainId", "type": "uint256" },
                    { "name": "verifyingContract", "type": "address" }
                ],
                "TransferWithAuthorization": [
                    { "name": "from", "type": "address" },
                    { "name": "to", "type": "address" },
                    { "name": "value", "type": "uint256" },
                    { "name": "validAfter", "type": "uint256" },
                    { "name": "validBefore", "type": "uint256" },
                    { "name": "nonce", "type": "bytes32" }
                ]
            },
            "primaryType": "TransferWithAuthorization",
            "domain": {
                "name": domain.name,
                "version": domain.version,
                "chainId": domain.chain_id,
                "verifyingContract": domain.asset,
            },
            "message": {
                "from": norm_from,
                "to": norm_to,
                "value": atomic_value.to_string(),
                "validAfter": 0u64,
                "validBefore": valid_before,
                "nonce": nonce,
            }
        }
    }))
}

#[cfg(feature = "test-doubles")]
#[allow(
    clippy::too_many_arguments,
    reason = "test-doubles harness mirroring `hgy commitments terms --to` with pluggable KeychainBackend & TtyPassphrasePrompt"
)]
pub async fn run_commitments_terms_to_with_keychain_for_test(
    server_url: &str,
    keystore_path: std::path::PathBuf,
    to: &str,
    from: &str,
    amount_usdc: &str,
    valid_hours: Option<u64>,
    non_interactive: bool,
    backend: &dyn crate::keychain::KeychainBackend,
    tty: &dyn crate::keychain::TtyPassphrasePrompt,
) -> Result<serde_json::Value, CliError> {
    let opts = GlobalOpts {
        server_url: server_url.to_string(),
        explicit_server_arg: false,
        keystore_path,
        explicit_keystore_arg: None,
        mls_state_path: None,
        cli_passphrase_file: None,
        explicit_passphrase_file_arg: None,
        cli_passphrase_fd: None,
        explicit_passphrase_fd_arg: None,
        env_passphrase_file_path: None,
        env_passphrase: None,
        use_keychain: false,
        non_interactive,
        resolved_passphrase: std::sync::OnceLock::new(),
        cached_hooks_config: std::sync::OnceLock::new(),
        pre_screened_unauthed_origin: std::sync::Arc::new(std::sync::OnceLock::new()),
        shared_http_client: std::sync::Arc::new(std::sync::OnceLock::new()),
        no_owner_floor_warning: std::sync::OnceLock::new(),
        no_owner_floor_warning_emitted: std::sync::atomic::AtomicBool::new(false),
        suppress_routine_no_owner_floor_warning: std::sync::atomic::AtomicBool::new(false),
        hooks_config: None,
        floor_paths: crate::hooks_config::FloorPaths::production(),
        json_output: true,
        unsafe_raw: false,
    };
    prepare_commitments_terms_with(
        &opts,
        Some(to.to_string()),
        None,
        Some(from.to_string()),
        Some(amount_usdc.to_string()),
        valid_hours,
        None,
        |o| {
            if let Some(cached) = o.resolved_passphrase.get() {
                return Ok(cached.as_bytes());
            }
            let input = o.resolve_passphrase_input()?;
            let (secret, _) = crate::keychain::resolve_passphrase_with(&input, backend, tty)
                .map_err(|e| bad_input(e.to_string()))?;
            let cached = o.resolved_passphrase.get_or_init(|| secret);
            Ok(cached.as_bytes())
        },
    )
    .await
}
