//! DNS-over-HTTPS key-code lookup and comparison (`hgy keys confirm --domain <domain> [<agent>]`).
//!
//! Only called when the user explicitly runs `hgy keys confirm --domain`. Queries two independent
//! public DoH services (`dns.google` and `cloudflare-dns.com`) concurrently for TXT records at
//! `_hyperground-key.<domain>`, using the shared parser and bounds in `bba_proto::dns_json` (5 s
//! per resolver, 64 KiB max answer, 64 TXT records, 8 CNAME steps, no redirects).

use crate::GlobalOpts;
use crate::client::{
    CliError, DohTransportError, SharedHttpsClient, fetch_doh_json_bounded,
    get_or_init_shared_https_client_async,
};
use crate::mls_state::KeyHash;
use bba_proto::{
    DOH_ACCEPT_HEADER, DOH_CLOUDFLARE_HOST, DOH_CLOUDFLARE_PATH, DOH_GOOGLE_HOST, DOH_GOOGLE_PATH,
    DOH_REQUEST_TIMEOUT_SECS, DnsTxtAnswer, ErrorCode, IdKind, MAX_DNS_ANSWER_BYTES,
    doh_txt_query_target, format_typed_id, parse_dns_json, parse_typed_id,
};
use bba_safety::normalize_identity_domain;
use std::collections::BTreeSet;
use std::time::Duration;

/// Label prepended to `<domain>` for Hyperground key-code TXT records: `_hyperground-key.<domain>`.
pub const KEY_TXT_LABEL: &str = "_hyperground-key";
/// Longest domain that leaves room for `_hyperground-key.` within a 253-byte DNS name.
pub const MAX_KEY_DOMAIN_BYTES: usize = 253 - (KEY_TXT_LABEL.len() + 1);
const IDENTITY_HASH_HEX_LEN: usize = 96;

/// Why one DNS-over-HTTPS resolver failed to produce a complete answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DohFetchError {
    TimedOut,
    Transport,
    HttpStatus(u16),
    TooLarge,
    Unreadable,
}

impl DohFetchError {
    #[must_use]
    pub fn describe(&self, resolver: &str) -> String {
        match self {
            Self::TimedOut => format!("{resolver} timed out after {DOH_REQUEST_TIMEOUT_SECS}s"),
            Self::Transport => format!("{resolver} could not be reached"),
            Self::HttpStatus(status) => format!("{resolver} answered with HTTP {status}"),
            Self::TooLarge => {
                format!("{resolver} returned an answer larger than {MAX_DNS_ANSWER_BYTES} bytes")
            }
            Self::Unreadable => {
                format!("{resolver} returned an unreadable or incomplete DNS answer")
            }
        }
    }
}

/// The single agreed agent key record extracted from both DNS resolvers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDnsKey {
    pub agent_raw: u64,
    pub agent_id: String,
    pub identity_hash: KeyHash,
    /// `true` only when both resolvers reported DNSSEC validation (`AD: true`).
    pub dnssec: bool,
}

/// Lowercase and strictly validate a public DNS domain for `_hyperground-key.<domain>`.
/// Rejects URLs, IP literals, ports, trailing dots, single-label names, local/private domains
/// (`localhost`, `.local`, `.internal`, `.localdomain`, `.home.arpa`), and names over
/// [`MAX_KEY_DOMAIN_BYTES`].
#[must_use]
pub fn normalize_key_domain(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_KEY_DOMAIN_BYTES {
        return None;
    }
    normalize_identity_domain(raw)
}

/// Format the DNS lookup name `_hyperground-key.<domain>` for an already-normalized domain.
#[must_use]
pub fn key_txt_name(domain: &str) -> String {
    format!("{KEY_TXT_LABEL}.{domain}")
}

/// Parse one TXT record in the canonical form `key=<agt_id>:<96 hex chars>`.
/// Returns `None` for any unrelated or malformed record (which is ignored per design doc 32 §4.4).
#[must_use]
pub fn parse_key_txt_record(value: &str) -> Option<(u64, KeyHash)> {
    let rest = value.strip_prefix("key=")?;
    let (agent_str, hex_str) = rest.split_once(':')?;
    let agent_raw = parse_typed_id(IdKind::Agent, agent_str).ok()?;
    if format_typed_id(IdKind::Agent, agent_raw) != agent_str {
        return None;
    }
    if hex_str.len() != IDENTITY_HASH_HEX_LEN {
        return None;
    }
    let mut hash = [0u8; 48];
    let bytes = hex_str.as_bytes();
    for (idx, slot) in hash.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[idx * 2])?;
        let lo = decode_hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some((agent_raw, KeyHash(hash)))
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Both resolvers' raw lookup results for `_hyperground-key.<domain>`, kept separate from hg
/// requests so nothing is sent to hg until both DNS services have answered completely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DualDnsAnswers {
    pub first_name: String,
    pub second_name: String,
    pub first: Result<DnsTxtAnswer, DohFetchError>,
    pub second: Result<DnsTxtAnswer, DohFetchError>,
}

struct DohEndpoint {
    label: String,
    origin: String,
    target: String,
}

impl DohEndpoint {
    fn url(&self) -> String {
        format!("{}{}", self.origin, self.target)
    }
}

fn production_endpoints(txt_name: &str) -> [DohEndpoint; 2] {
    [
        DohEndpoint {
            label: DOH_GOOGLE_HOST.to_string(),
            origin: format!("https://{DOH_GOOGLE_HOST}"),
            target: doh_txt_query_target(DOH_GOOGLE_PATH, txt_name),
        },
        DohEndpoint {
            label: DOH_CLOUDFLARE_HOST.to_string(),
            origin: format!("https://{DOH_CLOUDFLARE_HOST}"),
            target: doh_txt_query_target(DOH_CLOUDFLARE_PATH, txt_name),
        },
    ]
}

#[cfg(feature = "test-doubles")]
fn resolve_endpoints(txt_name: &str) -> Result<[DohEndpoint; 2], CliError> {
    let Some(raw) = std::env::var_os("HGY_TEST_DOH_URLS") else {
        return Ok(production_endpoints(txt_name));
    };
    let raw = raw.to_string_lossy();
    let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
    if parts.len() != 2 {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            "HGY_TEST_DOH_URLS must hold exactly two comma-separated loopback URLs",
        ));
    }
    let build = |base: &str, label: &str| -> Result<DohEndpoint, CliError> {
        let rest = base
            .strip_prefix("http://")
            .filter(|r| r.starts_with("127.0.0.1:") || r.starts_with("[::1]:"))
            .ok_or_else(|| {
                CliError::local(
                    ErrorCode::InvalidInput,
                    "HGY_TEST_DOH_URLS entries must use loopback http://127.0.0.1:<port>/... or http://[::1]:<port>/...",
                )
            })?;
        let (authority, path_part) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let sep = if path_part.contains('?') { '&' } else { '?' };
        Ok(DohEndpoint {
            label: label.to_string(),
            origin: format!("http://{authority}"),
            target: format!("{path_part}{sep}name={txt_name}&type=TXT"),
        })
    };
    Ok([
        build(parts[0], DOH_GOOGLE_HOST)?,
        build(parts[1], DOH_CLOUDFLARE_HOST)?,
    ])
}

#[cfg(not(feature = "test-doubles"))]
fn resolve_endpoints(txt_name: &str) -> Result<[DohEndpoint; 2], CliError> {
    Ok(production_endpoints(txt_name))
}

async fn fetch_one_resolver(
    http: &SharedHttpsClient,
    txt_name: &str,
    url: &str,
) -> Result<DnsTxtAnswer, DohFetchError> {
    let timeout = Duration::from_secs(DOH_REQUEST_TIMEOUT_SECS);
    let body = fetch_doh_json_bounded(http, url, timeout, MAX_DNS_ANSWER_BYTES)
        .await
        .map_err(|err| match err {
            DohTransportError::TimedOut => DohFetchError::TimedOut,
            DohTransportError::Transport => DohFetchError::Transport,
            DohTransportError::HttpStatus(code) => DohFetchError::HttpStatus(code),
            DohTransportError::TooLarge => DohFetchError::TooLarge,
        })?;
    parse_dns_json(txt_name, &body).ok_or(DohFetchError::Unreadable)
}

/// Ask both DNS-over-HTTPS services concurrently for `_hyperground-key.<domain>`, each with its
/// own 5-second timeout and 64 KiB body limit.
///
/// Screens the domain and both complete request targets with outbound DLP and runs the owner's
/// read-only accountless `[pre_send]` hook for BOTH origins before starting either GET (Rule 16),
/// and initializes the shared PQ-TLS client once on a blocking worker before polling the pair
/// (Rule 21).
pub(crate) async fn fetch_dual_dns_answers(
    opts: &GlobalOpts,
    domain: &str,
) -> Result<DualDnsAnswers, CliError> {
    let txt_name = key_txt_name(domain);
    let endpoints = resolve_endpoints(&txt_name)?;

    bba_safety::scan_outbound_dlp(domain)?;
    bba_safety::scan_outbound_dlp(DOH_ACCEPT_HEADER)?;
    for ep in &endpoints {
        bba_safety::scan_outbound_dlp(&ep.origin)?;
        bba_safety::scan_outbound_dlp(&ep.target)?;
        crate::hooks_runtime::enforce_accountless_http_pre_send_read_only(
            &ep.origin,
            "GET",
            &ep.target,
            opts.hooks_config.as_deref(),
            #[cfg(feature = "test-doubles")]
            &opts.floor_paths,
        )
        .await?;
    }

    let http = get_or_init_shared_https_client_async(opts)
        .await
        .map_err(|msg| {
            CliError::local(
                ErrorCode::InvalidInput,
                format!("cannot initialize HTTPS client for DNS check: {msg}"),
            )
        })?;

    let [first_ep, second_ep] = endpoints;
    let first_url = first_ep.url();
    let second_url = second_ep.url();
    let (first, second) = tokio::join!(
        fetch_one_resolver(&http, &txt_name, &first_url),
        fetch_one_resolver(&http, &txt_name, &second_url),
    );
    Ok(DualDnsAnswers {
        first_name: first_ep.label,
        second_name: second_ep.label,
        first,
        second,
    })
}

fn dns_unavailable_error(message: String, globals_prefix: &str) -> CliError {
    let mut err = CliError::local(ErrorCode::ServiceUnavailable, message).with_hint(format!(
        "Try again, or compare and paste the 40-digit key code by hand with `hgy {globals_prefix}keys confirm` (required in environments that only allow hyperground.net)."
    ));
    err.body.retryable = true;
    err
}

/// Verify that both DNS services returned complete answers (and at least one valid key record
/// exists if `require_any_record` is true). Used before talking to hg so a DNS outage or missing
/// record never sends any request to hg.
pub fn ensure_complete_answers(
    domain: &str,
    answers: &DualDnsAnswers,
    require_any_record: bool,
    globals_prefix: &str,
) -> Result<(), CliError> {
    let txt_name = key_txt_name(domain);
    match (&answers.first, &answers.second) {
        (Err(e1), Err(e2)) => {
            return Err(dns_unavailable_error(
                format!(
                    "Neither DNS service returned a complete answer for `{txt_name}`: {}; {}. Nothing was confirmed.",
                    e1.describe(&answers.first_name),
                    e2.describe(&answers.second_name),
                ),
                globals_prefix,
            ));
        }
        (Err(e1), Ok(_)) => {
            return Err(dns_unavailable_error(
                format!(
                    "Incomplete DNS check for `{txt_name}`: {}. Both DNS services (`{}` and `{}`) must answer completely. Nothing was confirmed.",
                    e1.describe(&answers.first_name),
                    answers.first_name,
                    answers.second_name,
                ),
                globals_prefix,
            ));
        }
        (Ok(_), Err(e2)) => {
            return Err(dns_unavailable_error(
                format!(
                    "Incomplete DNS check for `{txt_name}`: {}. Both DNS services (`{}` and `{}`) must answer completely. Nothing was confirmed.",
                    e2.describe(&answers.second_name),
                    answers.first_name,
                    answers.second_name,
                ),
                globals_prefix,
            ));
        }
        (Ok(a1), Ok(a2)) => {
            if require_any_record {
                let any1 = a1.records.iter().any(|r| parse_key_txt_record(r).is_some());
                let any2 = a2.records.iter().any(|r| parse_key_txt_record(r).is_some());
                if !any1 && !any2 {
                    return Err(CliError::local(
                        ErrorCode::NotFound,
                        format!(
                            "No Hyperground key record was found at `{txt_name}`. Nothing was confirmed."
                        ),
                    )
                    .with_hint(format!(
                        "Ask the domain's owner to publish the TXT record printed by `hgy keys show --domain {domain}`, or compare key codes by hand."
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Evaluate both DNS services' answers for `domain` and optional `target_agent`, returning the
/// single agreed `(agent_id, identity_hash, dnssec)` or a distinct, actionable error.
///
/// `globals_prefix` holds the caller's options for the commands that an error names. The command for the
/// domain's owner, who sits at another computer, never gets them.
pub fn evaluate_dns_answers(
    domain: &str,
    target_agent: Option<u64>,
    answers: &DualDnsAnswers,
    globals_prefix: &str,
) -> Result<ResolvedDnsKey, CliError> {
    ensure_complete_answers(domain, answers, false, globals_prefix)?;
    let (Ok(a1), Ok(a2)) = (&answers.first, &answers.second) else {
        return Err(dns_unavailable_error(
            format!(
                "Incomplete DNS check for `{}`. Nothing was confirmed.",
                key_txt_name(domain)
            ),
            globals_prefix,
        ));
    };
    let txt_name = key_txt_name(domain);
    let dnssec = a1.authentic_data && a2.authentic_data;
    let parsed1: Vec<(u64, KeyHash)> = a1
        .records
        .iter()
        .filter_map(|r| parse_key_txt_record(r))
        .collect();
    let parsed2: Vec<(u64, KeyHash)> = a2
        .records
        .iter()
        .filter_map(|r| parse_key_txt_record(r))
        .collect();

    let chosen_raw = match target_agent {
        Some(wanted) => wanted,
        None => {
            let agents1: BTreeSet<u64> = parsed1.iter().map(|(id, _)| *id).collect();
            let agents2: BTreeSet<u64> = parsed2.iter().map(|(id, _)| *id).collect();
            if agents1.is_empty() && agents2.is_empty() {
                return Err(CliError::local(
                    ErrorCode::NotFound,
                    format!(
                        "No Hyperground key record was found at `{txt_name}`. Nothing was confirmed."
                    ),
                )
                .with_hint(format!(
                    "Ask the domain's owner to publish the TXT record printed by `hgy keys show --domain {domain}`, or compare key codes by hand."
                )));
            }
            if agents1 != agents2 {
                return Err(dns_unavailable_error(
                    format!(
                        "The two DNS services (`{}` and `{}`) disagreed on the key records published at `{txt_name}`. Nothing was confirmed.",
                        answers.first_name, answers.second_name,
                    ),
                    globals_prefix,
                ));
            }
            if agents1.len() > 1 {
                let ids: Vec<String> = agents1
                    .iter()
                    .map(|id| format_typed_id(IdKind::Agent, *id))
                    .collect();
                return Err(CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "Found key records for multiple agents at `{txt_name}`: {}. Pass the agent to confirm and run the command again. Nothing was confirmed.",
                        ids.join(", ")
                    ),
                )
                .with_hint(format!(
                    "Run `hgy {globals_prefix}keys confirm --domain {domain} <agent_id>` with one of the listed IDs."
                )));
            }
            let Some(&only) = agents1.iter().next() else {
                return Err(CliError::local(
                    ErrorCode::NotFound,
                    format!(
                        "No Hyperground key record was found at `{txt_name}`. Nothing was confirmed."
                    ),
                ));
            };
            only
        }
    };

    let chosen_id = format_typed_id(IdKind::Agent, chosen_raw);
    let matches1: Vec<KeyHash> = parsed1
        .iter()
        .filter(|(id, _)| *id == chosen_raw)
        .map(|(_, h)| *h)
        .collect();
    let matches2: Vec<KeyHash> = parsed2
        .iter()
        .filter(|(id, _)| *id == chosen_raw)
        .map(|(_, h)| *h)
        .collect();

    if matches1.len() > 1 || matches2.len() > 1 {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!(
                "More than one key record for `{chosen_id}` was found at `{txt_name}`. Publish exactly one `key={chosen_id}:...` TXT record for that agent and run the command again. Nothing was confirmed."
            ),
        )
        .with_hint(format!(
            "Remove duplicate or older key records for `{chosen_id}` at `{txt_name}` so only one remains."
        )));
    }
    if matches1.is_empty() && matches2.is_empty() {
        return Err(CliError::local(
            ErrorCode::NotFound,
            format!(
                "No Hyperground key record for `{chosen_id}` was found at `{txt_name}`. Nothing was confirmed."
            ),
        )
        .with_hint(format!(
            "Ask the domain's owner to publish the TXT record printed by `hgy keys show --domain {domain}`, or compare key codes by hand."
        )));
    }
    if matches1.len() != 1 || matches2.len() != 1 || matches1[0] != matches2[0] {
        return Err(dns_unavailable_error(
            format!(
                "The two DNS services (`{}` and `{}`) disagreed on the key record for `{chosen_id}` at `{txt_name}`. Nothing was confirmed.",
                answers.first_name, answers.second_name,
            ),
            globals_prefix,
        ));
    }

    Ok(ResolvedDnsKey {
        agent_raw: chosen_raw,
        agent_id: chosen_id,
        identity_hash: matches1[0],
        dnssec,
    })
}
