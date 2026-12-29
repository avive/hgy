//! HTTP `CONNECT` proxy support for `hgy` (`docs/design/17-agent-computers.md` §2.2 H1).
//!
//! Security & behavior invariants:
//! - Reads `HTTPS_PROXY`/`https_proxy`, `ALL_PROXY`/`all_proxy`, and `NO_PROXY`/`no_proxy`
//!   explicitly (uppercase before lowercase; an uppercase variable set to `""` stops the search
//!   for its pair) and records which variable applied so diagnostics and `hgy version --check`
//!   report the exact source.
//! - Honors the CGI guard (`REQUEST_METHOD` set disables every proxy) and `NO_PROXY` rules via
//!   `hyper_util::client::proxy::matcher::Matcher::builder()`.
//! - Never proxies loopback destinations (`127.0.0.1`, `[::1]`, `localhost`, `*.localhost`) or
//!   plaintext `http://` destinations (which `hgy` allows only for loopback).
//! - Accepts only `http://` proxies (or bare `host[:port]` defaulting to `http://`). Any other
//!   scheme (`https://`, `socks4://`, `socks4a://`, `socks5://`, `socks5h://`, etc.) or malformed
//!   non-empty value on the selected variable fails closed with `INVALID_INPUT` (exit `2`) before
//!   opening any socket, never falls back to another variable or direct, and never echoes the
//!   variable's value.
//! - Writes its own `CONNECT <host>:<port> HTTP/1.1` handshake (with `Host` and optional
//!   `Proxy-Authorization: Basic` when the proxy URL carries credentials), caps the response head
//!   at 8 KiB within 15 seconds, preserves the exact HTTP status code, and hands the raw TCP
//!   stream back to `HttpsConnector` so strict PQ-only TLS 1.3 still runs end to end inside the
//!   tunnel.
//! - Never formats or logs proxy credentials in any error, `Debug` output, or inspection struct.

use super::{CliError, is_loopback_host};
use bba_proto::ErrorCode;
use http::Uri;
use http::header::HeaderValue;
use http::uri::Scheme;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::proxy::matcher::Matcher;
use hyper_util::rt::TokioIo;

type DirectConnectError = <HttpConnector as Service<Uri>>::Error;
use std::error::Error as StdError;
use std::ffi::OsString;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tower_service::Service;

/// Maximum time allowed to send the HTTP `CONNECT` request and read the proxy's response head
/// after TCP connection to the proxy succeeds.
pub(crate) const PROXY_CONNECT_RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum size of the HTTP `CONNECT` response head (`8 KiB`), matching `hyper-util`'s cap.
pub(crate) const MAX_PROXY_CONNECT_HEAD_BYTES: usize = 8 * 1024;

/// Typed classification for CLI-local network/transport errors shared across ordinary HTTP
/// requests, SSE streams (`hgy watch`), version probes (`hgy version --check`), and callers such
/// as `hgy signup` and `hgy watch` reconnect loops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkErrorKind {
    /// Active proxy environment variable uses a scheme other than `http://`.
    ProxySchemeUnsupported,
    /// Active proxy environment variable is non-empty but not a valid `http://` proxy URL.
    ProxyUrlInvalid,
    /// HTTP proxy answered a non-`200` status to `CONNECT` (e.g. `403`, `407`, `502`).
    ProxyRefused { status: u16 },
    /// HTTP proxy could not be reached or failed to return a valid `CONNECT` response head.
    ProxyUnreachable,
    /// TLS handshake through an HTTP proxy failed with an unknown peer certificate issuer
    /// (typically a TLS-intercepting egress proxy whose CA is not trusted via `HGY_TLS_CA_FILE`).
    TlsIntercepted,
}

impl NetworkErrorKind {
    /// Machine-readable snake_case hint token (`^[a-z0-9_]{1,64}$`), suitable for the last-error
    /// sidecar and structured error output.
    #[must_use]
    pub const fn hint(self) -> &'static str {
        match self {
            Self::ProxySchemeUnsupported => "proxy_scheme_unsupported",
            Self::ProxyUrlInvalid => "proxy_url_invalid",
            Self::ProxyRefused { .. } => "proxy_refused",
            Self::ProxyUnreachable => "proxy_unreachable",
            Self::TlsIntercepted => "tls_intercepted",
        }
    }

    /// Whether automatic retries (idempotent `GET` connect retries or continuous `hgy watch`
    /// reconnect loops) should retry this failure.
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        matches!(self, Self::ProxyUnreachable)
    }
}

/// Reason `hgy` connects directly without a proxy for a given destination URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyBypassReason {
    /// Neither `HTTPS_PROXY`/`https_proxy` nor `ALL_PROXY`/`all_proxy` is set.
    Unset,
    /// `NO_PROXY`/`no_proxy` matched the destination host.
    NoProxyMatch,
    /// Destination host is loopback (`127.0.0.1`, `[::1]`, `localhost`, or `*.localhost`).
    Loopback,
    /// A proxy variable was set to the empty string (`""`), disabling lookup for its pair.
    EmptyVariable,
    /// `REQUEST_METHOD` is set (CGI guard), disabling every proxy variable.
    CgiGuard,
}

impl ProxyBypassReason {
    /// Wire label used by `hgy version --check --json`'s `network.proxy.reason` field.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unset => "unset",
            Self::NoProxyMatch => "no_proxy_match",
            Self::Loopback => "loopback",
            Self::EmptyVariable => "empty_variable",
            Self::CgiGuard => "cgi_guard",
        }
    }
}

/// Outcome of resolving proxy environment settings for one destination URI (never holds secrets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyResolution {
    /// Connect directly without a proxy.
    Direct { reason: ProxyBypassReason },
    /// Tunnel through an `http://` proxy via HTTP `CONNECT`.
    UseProxy {
        env_var: &'static str,
        /// Sanitized `host[:port]` of the proxy, never containing userinfo/credentials.
        proxy_host: String,
    },
    /// Selected proxy variable specifies a non-`http://` scheme (refused before connecting).
    UnsupportedScheme { env_var: &'static str },
    /// Selected proxy variable is non-empty but malformed (refused before connecting).
    InvalidUrl { env_var: &'static str },
}

enum EnvPair {
    Set {
        env_var: &'static str,
        raw: OsString,
    },
    Empty,
    Unset,
}

enum SelectedProxy {
    None {
        reason: ProxyBypassReason,
    },
    UnsupportedScheme {
        env_var: &'static str,
    },
    InvalidUrl {
        env_var: &'static str,
    },
    Http {
        env_var: &'static str,
        proxy_uri: Uri,
        proxy_host: String,
        basic_auth: Option<HeaderValue>,
    },
}

impl fmt::Debug for SelectedProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None { reason } => f.debug_struct("None").field("reason", reason).finish(),
            Self::UnsupportedScheme { env_var } => f
                .debug_struct("UnsupportedScheme")
                .field("env_var", env_var)
                .finish(),
            Self::InvalidUrl { env_var } => f
                .debug_struct("InvalidUrl")
                .field("env_var", env_var)
                .finish(),
            Self::Http {
                env_var,
                proxy_host,
                basic_auth,
                ..
            } => f
                .debug_struct("Http")
                .field("env_var", env_var)
                .field("proxy_host", proxy_host)
                // Never format credentials or auth headers.
                .field("has_basic_auth", &basic_auth.is_some())
                .finish(),
        }
    }
}

#[derive(Debug)]
enum NoProxyHostTarget {
    Ip(IpAddr),
    /// Lowercased domain (without leading `.`); matches exact host or `.<domain>` suffix.
    Domain(String),
}

#[derive(Debug)]
struct NoProxyPortRule {
    target: NoProxyHostTarget,
    /// `None` matches any port (used for bracketed IPv6 without port); `Some(port)` requires the
    /// destination's effective port (`443` for `https://`, `80` for `http://` when omitted).
    port: Option<u16>,
}

#[derive(Debug)]
struct NoProxyRules {
    match_all: bool,
    port_rules: Vec<NoProxyPortRule>,
    matcher: Option<Matcher>,
}

impl NoProxyRules {
    fn parse(no_list: &str) -> Option<Self> {
        let mut match_all = false;
        let mut port_rules = Vec::new();
        let mut matcher_entries = Vec::new();

        for raw_entry in no_list.split(',') {
            let entry = raw_entry.trim();
            if entry.is_empty() {
                continue;
            }
            if entry == "*" {
                match_all = true;
                continue;
            }
            if let Some(after_open) = entry.strip_prefix('[') {
                let Some(close) = after_open.find(']') else {
                    continue;
                };
                let Ok(v6) = after_open[..close].parse::<Ipv6Addr>() else {
                    continue;
                };
                let tail = &after_open[close + 1..];
                if tail.is_empty() {
                    port_rules.push(NoProxyPortRule {
                        target: NoProxyHostTarget::Ip(IpAddr::V6(v6)),
                        port: None,
                    });
                } else if let Some(port_str) = tail.strip_prefix(':')
                    && !port_str.is_empty()
                    && port_str.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(port) = port_str.parse::<u16>()
                    && port > 0
                {
                    port_rules.push(NoProxyPortRule {
                        target: NoProxyHostTarget::Ip(IpAddr::V6(v6)),
                        port: Some(port),
                    });
                }
                continue;
            }
            if !entry.contains('/') && entry.bytes().filter(|&b| b == b':').count() == 1 {
                if let Some((host_part, port_str)) = entry.split_once(':')
                    && !port_str.is_empty()
                    && port_str.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(port) = port_str.parse::<u16>()
                    && port > 0
                {
                    if let Ok(ip) = host_part.parse::<IpAddr>() {
                        port_rules.push(NoProxyPortRule {
                            target: NoProxyHostTarget::Ip(ip),
                            port: Some(port),
                        });
                    } else {
                        let bare = host_part
                            .strip_prefix("*.")
                            .unwrap_or(host_part)
                            .trim_start_matches('.')
                            .to_ascii_lowercase();
                        if !bare.is_empty() {
                            port_rules.push(NoProxyPortRule {
                                target: NoProxyHostTarget::Domain(bare),
                                port: Some(port),
                            });
                        }
                    }
                }
                continue;
            }
            matcher_entries.push(entry);
        }

        let matcher = if matcher_entries.is_empty() {
            None
        } else {
            let joined = matcher_entries.join(",");
            Some(
                Matcher::builder()
                    .https("http://127.0.0.1:1")
                    .no(&joined)
                    .build(),
            )
        };

        if !match_all && port_rules.is_empty() && matcher.is_none() {
            None
        } else {
            Some(Self {
                match_all,
                port_rules,
                matcher,
            })
        }
    }

    fn matches(&self, dst: &Uri) -> bool {
        let Some(raw_host) = dst.host() else {
            return false;
        };
        if self.match_all {
            return true;
        }
        let dst_port = dst.port_u16().unwrap_or_else(|| {
            if dst.scheme_str() == Some("https") {
                443
            } else {
                80
            }
        });
        let host_unbracketed = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw_host)
            .to_ascii_lowercase();
        let dst_ip = host_unbracketed.parse::<IpAddr>().ok();

        for rule in &self.port_rules {
            if rule.port.is_some_and(|p| p != dst_port) {
                continue;
            }
            let host_matched = match &rule.target {
                NoProxyHostTarget::Ip(ip) => dst_ip == Some(*ip),
                NoProxyHostTarget::Domain(bare) => {
                    dst_ip.is_none()
                        && (host_unbracketed == *bare
                            || (host_unbracketed.len() > bare.len()
                                && host_unbracketed.ends_with(bare.as_str())
                                && host_unbracketed.as_bytes()
                                    [host_unbracketed.len() - bare.len() - 1]
                                    == b'.'))
                }
            };
            if host_matched {
                return true;
            }
        }

        // `self.matcher` is built with a placeholder `https` proxy and the non-port-qualified
        // `NO_PROXY` list; for an `https://` destination with a host, `intercept` returns `None`
        // iff `NO_PROXY` matched the destination host or CIDR.
        self.matcher
            .as_ref()
            .is_some_and(|m| m.intercept(dst).is_none())
    }
}

/// Parsed proxy environment configuration shared across requests on one CLI HTTP client.
#[derive(Debug)]
pub struct ProxyConfig {
    is_cgi: bool,
    no_proxy: Option<NoProxyRules>,
    selected: SelectedProxy,
}

impl ProxyConfig {
    /// Read proxy environment variables from the current process environment.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_env_reader(|name| std::env::var_os(name))
    }

    /// Read proxy environment variables from an injected lookup function (used in tests without
    /// mutating process environment).
    #[must_use]
    pub fn from_env_reader<F>(get: F) -> Self
    where
        F: Fn(&str) -> Option<OsString>,
    {
        if get("REQUEST_METHOD").is_some() {
            return Self {
                is_cgi: true,
                no_proxy: None,
                selected: SelectedProxy::None {
                    reason: ProxyBypassReason::CgiGuard,
                },
            };
        }

        let no_proxy = match read_env_pair(&get, "NO_PROXY", "no_proxy") {
            EnvPair::Set { raw, .. } => raw.to_str().and_then(NoProxyRules::parse),
            EnvPair::Empty | EnvPair::Unset => None,
        };

        let https_pair = read_env_pair(&get, "HTTPS_PROXY", "https_proxy");
        let all_pair = read_env_pair(&get, "ALL_PROXY", "all_proxy");

        let selected = match (https_pair, all_pair) {
            // When `HTTPS_PROXY`/`https_proxy` is set and non-empty, it is the selected variable:
            // never fall back silently to `ALL_PROXY` or direct if its value is malformed or uses
            // an unsupported scheme.
            (EnvPair::Set { env_var, raw }, _) => parse_selected_proxy(env_var, &raw),
            (_, EnvPair::Set { env_var, raw }) => parse_selected_proxy(env_var, &raw),
            (EnvPair::Empty, _) | (_, EnvPair::Empty) => SelectedProxy::None {
                reason: ProxyBypassReason::EmptyVariable,
            },
            (EnvPair::Unset, EnvPair::Unset) => SelectedProxy::None {
                reason: ProxyBypassReason::Unset,
            },
        };

        Self {
            is_cgi: false,
            no_proxy,
            selected,
        }
    }

    /// Decide whether `dst` connects directly, tunnels through a proxy, or fails proxy validation.
    #[must_use]
    pub fn resolve_for_uri(&self, dst: &Uri) -> ProxyResolution {
        if dst.host().is_some_and(is_loopback_host) {
            return ProxyResolution::Direct {
                reason: ProxyBypassReason::Loopback,
            };
        }
        if dst.scheme_str() != Some("https") {
            return ProxyResolution::Direct {
                reason: ProxyBypassReason::Unset,
            };
        }
        if self.is_cgi {
            return ProxyResolution::Direct {
                reason: ProxyBypassReason::CgiGuard,
            };
        }
        if let SelectedProxy::None { reason } = self.selected {
            return ProxyResolution::Direct { reason };
        }
        if self.no_proxy_matches(dst) {
            return ProxyResolution::Direct {
                reason: ProxyBypassReason::NoProxyMatch,
            };
        }
        match &self.selected {
            SelectedProxy::None { reason } => ProxyResolution::Direct { reason: *reason },
            SelectedProxy::UnsupportedScheme { env_var } => {
                ProxyResolution::UnsupportedScheme { env_var }
            }
            SelectedProxy::InvalidUrl { env_var } => ProxyResolution::InvalidUrl { env_var },
            SelectedProxy::Http {
                env_var,
                proxy_host,
                ..
            } => ProxyResolution::UseProxy {
                env_var,
                proxy_host: proxy_host.clone(),
            },
        }
    }

    fn no_proxy_matches(&self, dst: &Uri) -> bool {
        self.no_proxy
            .as_ref()
            .is_some_and(|rules| rules.matches(dst))
    }
}

fn read_env_pair<F>(get: &F, upper: &'static str, lower: &'static str) -> EnvPair
where
    F: Fn(&str) -> Option<OsString>,
{
    if let Some(val) = get(upper) {
        return if val.is_empty() {
            EnvPair::Empty
        } else {
            EnvPair::Set {
                env_var: upper,
                raw: val,
            }
        };
    }
    if let Some(val) = get(lower) {
        return if val.is_empty() {
            EnvPair::Empty
        } else {
            EnvPair::Set {
                env_var: lower,
                raw: val,
            }
        };
    }
    EnvPair::Unset
}

fn has_valid_percent_escapes(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return false;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    true
}

fn is_valid_proxy_host_port(hp: &str) -> bool {
    if hp.is_empty() {
        return false;
    }
    if hp.starts_with('[') {
        let Some(close) = hp.find(']') else {
            return false;
        };
        let inner = &hp[1..close];
        if inner.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        let tail = &hp[close + 1..];
        if tail.is_empty() {
            return true;
        }
        let Some(port_str) = tail.strip_prefix(':') else {
            return false;
        };
        return !port_str.is_empty()
            && port_str.bytes().all(|b| b.is_ascii_digit())
            && port_str.parse::<u16>().is_ok_and(|p| p > 0);
    }

    let (host, port_opt) = match hp.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (hp, None),
    };
    if host.is_empty()
        || host.contains(':')
        || host.contains('[')
        || host.contains(']')
        || !host.bytes().any(|b| b.is_ascii_alphanumeric())
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        return false;
    }
    if let Some(port_str) = port_opt
        && (port_str.is_empty()
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || !port_str.parse::<u16>().is_ok_and(|p| p > 0))
    {
        return false;
    }
    true
}

fn format_proxy_host(uri: &Uri) -> String {
    let host = uri.host().unwrap_or("");
    match uri.port_u16() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

fn parse_selected_proxy(env_var: &'static str, raw_os: &OsString) -> SelectedProxy {
    let Some(raw) = raw_os.to_str() else {
        return SelectedProxy::InvalidUrl { env_var };
    };
    // Validate raw input BEFORE `http::Uri` parsing: `http::Uri` silently drops `#fragment`
    // suffixes, which would turn `http://user:pass@wrong.test#tail@proxy.test:3128` into a valid
    // URI targeting `wrong.test` and send Basic credentials to the wrong host.
    if raw.is_empty()
        || raw.bytes().any(|b| b <= 0x20 || b == 0x7F)
        || raw.contains('#')
        || raw.contains('?')
        || raw.contains('\\')
    {
        return SelectedProxy::InvalidUrl { env_var };
    }

    let (normalized, expected_host_port) = if let Some((scheme, rest)) = raw.split_once("://") {
        if scheme.is_empty()
            || !scheme.as_bytes()[0].is_ascii_alphabetic()
            || !scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return SelectedProxy::InvalidUrl { env_var };
        }
        if !scheme.eq_ignore_ascii_case("http") {
            return SelectedProxy::UnsupportedScheme { env_var };
        }
        let authority_raw = rest.strip_suffix('/').unwrap_or(rest);
        if authority_raw.is_empty() || authority_raw.contains('/') {
            return SelectedProxy::InvalidUrl { env_var };
        }
        let host_port = match authority_raw.split_once('@') {
            Some((userinfo, hp)) => {
                if userinfo.is_empty()
                    || hp.is_empty()
                    || hp.contains('@')
                    || !has_valid_percent_escapes(userinfo)
                {
                    return SelectedProxy::InvalidUrl { env_var };
                }
                hp
            }
            None => authority_raw,
        };
        if !is_valid_proxy_host_port(host_port) {
            return SelectedProxy::InvalidUrl { env_var };
        }
        (format!("http://{authority_raw}"), host_port)
    } else {
        // Schemeless proxy values must be bare `host[:port]` only (require explicit `http://`
        // for credential-bearing URLs and reject paths/ambiguous authorities).
        if raw.contains('@') || raw.contains('/') || !is_valid_proxy_host_port(raw) {
            return SelectedProxy::InvalidUrl { env_var };
        }
        (format!("http://{raw}"), raw)
    };

    let Ok(uri) = normalized.parse::<Uri>() else {
        return SelectedProxy::InvalidUrl { env_var };
    };
    if uri.scheme() != Some(&Scheme::HTTP) {
        return SelectedProxy::InvalidUrl { env_var };
    }
    if uri.query().is_some() || !matches!(uri.path(), "" | "/") {
        return SelectedProxy::InvalidUrl { env_var };
    }
    let Some(authority) = uri.authority() else {
        return SelectedProxy::InvalidUrl { env_var };
    };
    let auth_str = authority.as_str();
    let uri_host_port = match auth_str.split_once('@') {
        Some((userinfo, hp)) => {
            if hp.is_empty() || hp.contains('@') || !has_valid_percent_escapes(userinfo) {
                return SelectedProxy::InvalidUrl { env_var };
            }
            hp
        }
        None => auth_str,
    };
    if !is_valid_proxy_host_port(uri_host_port)
        || !uri_host_port.eq_ignore_ascii_case(expected_host_port)
    {
        return SelectedProxy::InvalidUrl { env_var };
    }

    let probe = Uri::from_static("https://proxy-parse-probe.invalid/");
    let matcher = Matcher::builder().https(&normalized).build();
    let Some(intercept) = matcher.intercept(&probe) else {
        return SelectedProxy::InvalidUrl { env_var };
    };
    let proxy_uri = intercept.uri().clone();
    if proxy_uri
        .authority()
        .is_none_or(|a| a.as_str().contains('@'))
    {
        return SelectedProxy::InvalidUrl { env_var };
    }
    let proxy_host = format_proxy_host(&proxy_uri);
    if proxy_host.is_empty() || !proxy_host.eq_ignore_ascii_case(expected_host_port) {
        return SelectedProxy::InvalidUrl { env_var };
    }

    SelectedProxy::Http {
        env_var,
        proxy_uri,
        proxy_host,
        basic_auth: intercept.basic_auth().cloned(),
    }
}

/// Typed connector error returned by [`ProxyAwareConnector`]. Never carries credentials or raw
/// proxy environment values.
#[derive(Debug)]
pub(crate) enum ProxyConnectError {
    UnsupportedScheme {
        env_var: &'static str,
    },
    InvalidUrl {
        env_var: &'static str,
    },
    Refused {
        env_var: &'static str,
        proxy_host: String,
        target_host: String,
        status: u16,
    },
    Unreachable {
        env_var: &'static str,
        proxy_host: String,
        detail: &'static str,
    },
    DirectConnect(DirectConnectError),
    InvalidTargetHost,
}

impl ProxyConnectError {
    /// Map a proxy-specific connector failure into its structured [`CliError`] with the shared
    /// [`NetworkErrorKind`] classification. Returns `None` for non-proxy direct failures so the
    /// caller keeps its standard transport error wording.
    pub(crate) fn to_cli_error(&self, retry_suffix: &str) -> Option<CliError> {
        match self {
            Self::UnsupportedScheme { env_var } => {
                let kind = NetworkErrorKind::ProxySchemeUnsupported;
                let mut err = CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "unsupported proxy scheme in {env_var}: hgy only supports http:// proxies; set {env_var} to an http:// proxy URL, unset it, or add the host to NO_PROXY to connect directly"
                    ),
                );
                err.body.hint = Some(kind.hint().to_string());
                err.set_network_error(kind);
                Some(err)
            }
            Self::InvalidUrl { env_var } => {
                let kind = NetworkErrorKind::ProxyUrlInvalid;
                let mut err = CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "invalid proxy URL in {env_var}: set {env_var} to a valid http://host[:port] URL or unset it"
                    ),
                );
                err.body.hint = Some(kind.hint().to_string());
                err.set_network_error(kind);
                Some(err)
            }
            Self::Refused {
                env_var,
                proxy_host,
                target_host,
                status,
            } => {
                let kind = NetworkErrorKind::ProxyRefused { status: *status };
                let msg = if *status == 407 {
                    format!(
                        "proxy {proxy_host} (from {env_var}) refused CONNECT to {target_host} with HTTP 407: the proxy requires credentials in {env_var}'s URL"
                    )
                } else {
                    format!(
                        "proxy {proxy_host} (from {env_var}) refused CONNECT to {target_host} with HTTP {status}: the proxy refused {target_host}; the owner must allow {target_host} in the vendor's network settings (or add {target_host} to NO_PROXY to connect directly)"
                    )
                };
                let mut err = CliError::local(ErrorCode::ServiceUnavailable, msg);
                err.body.retryable = false;
                err.body.hint = Some(kind.hint().to_string());
                err.set_network_error(kind);
                Some(err)
            }
            Self::Unreachable {
                env_var,
                proxy_host,
                detail,
            } => {
                let kind = NetworkErrorKind::ProxyUnreachable;
                let mut err = CliError::local(
                    ErrorCode::ServiceUnavailable,
                    format!(
                        "could not reach proxy {proxy_host} (from {env_var}){retry_suffix}: {detail}"
                    ),
                );
                err.body.retryable = true;
                err.body.hint = Some(kind.hint().to_string());
                err.set_network_error(kind);
                Some(err)
            }
            Self::InvalidTargetHost => {
                let mut err = CliError::local(
                    ErrorCode::InvalidInput,
                    "HTTP request URI is missing a valid destination host",
                );
                err.body.retryable = false;
                Some(err)
            }
            Self::DirectConnect(_) => None,
        }
    }
}

impl fmt::Display for ProxyConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedScheme { env_var } => {
                write!(f, "unsupported proxy scheme in {env_var}")
            }
            Self::InvalidUrl { env_var } => {
                write!(f, "invalid proxy URL in {env_var}")
            }
            Self::Refused {
                env_var,
                proxy_host,
                target_host,
                status,
            } => write!(
                f,
                "proxy {proxy_host} (from {env_var}) refused CONNECT to {target_host} with HTTP {status}"
            ),
            Self::Unreachable {
                env_var,
                proxy_host,
                detail,
            } => write!(
                f,
                "could not reach proxy {proxy_host} (from {env_var}): {detail}"
            ),
            Self::DirectConnect(e) => write!(f, "{e}"),
            Self::InvalidTargetHost => write!(f, "invalid destination host for CONNECT tunnel"),
        }
    }
}

impl StdError for ProxyConnectError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::DirectConnect(e) => Some(e),
            _ => None,
        }
    }
}

/// Walk a transport error's `source()` chain and return the first proxy-specific
/// [`ProxyConnectError`], if any.
pub(crate) fn find_proxy_connect_error<'a>(
    err: &'a (dyn StdError + 'static),
) -> Option<&'a ProxyConnectError> {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(proxy_err) = e.downcast_ref::<ProxyConnectError>() {
            return match proxy_err {
                ProxyConnectError::DirectConnect(_) | ProxyConnectError::InvalidTargetHost => None,
                other => Some(other),
            };
        }
        cur = e.source();
    }
    None
}

/// Lock-free tracker distinguishing timeouts that fire during proxy TCP connect / HTTP `CONNECT`
/// from timeouts that fire later during PQ TLS or while waiting on the origin server.
#[derive(Debug, Default)]
pub(crate) struct ProxyPhaseTracker {
    in_proxy_connect: AtomicUsize,
    cancelled_in_proxy_connect: AtomicU64,
}

impl ProxyPhaseTracker {
    pub(crate) fn cancelled_count(&self) -> u64 {
        self.cancelled_in_proxy_connect.load(Ordering::SeqCst)
    }

    pub(crate) fn was_in_proxy_phase_since(&self, cancelled_before: u64) -> bool {
        self.in_proxy_connect.load(Ordering::SeqCst) > 0
            || self.cancelled_in_proxy_connect.load(Ordering::SeqCst) != cancelled_before
    }

    fn enter_proxy_connect(self: &Arc<Self>) -> ProxyConnectPhaseGuard {
        self.in_proxy_connect.fetch_add(1, Ordering::SeqCst);
        ProxyConnectPhaseGuard {
            tracker: Arc::clone(self),
            completed: false,
        }
    }
}

struct ProxyConnectPhaseGuard {
    tracker: Arc<ProxyPhaseTracker>,
    completed: bool,
}

impl ProxyConnectPhaseGuard {
    fn finish(&mut self) {
        if !self.completed {
            self.completed = true;
            self.tracker.in_proxy_connect.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl Drop for ProxyConnectPhaseGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.tracker.in_proxy_connect.fetch_sub(1, Ordering::SeqCst);
            self.tracker
                .cancelled_in_proxy_connect
                .fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// Tower `Service<Uri>` connector wrapping [`HttpConnector`] with HTTP `CONNECT` proxy tunneling
/// for non-loopback `https://` destinations.
#[derive(Clone, Debug)]
pub(crate) struct ProxyAwareConnector {
    direct: HttpConnector,
    config: Arc<ProxyConfig>,
    phase: Arc<ProxyPhaseTracker>,
}

impl ProxyAwareConnector {
    pub(crate) fn new(
        direct: HttpConnector,
        config: Arc<ProxyConfig>,
        phase: Arc<ProxyPhaseTracker>,
    ) -> Self {
        Self {
            direct,
            config,
            phase,
        }
    }
}

impl Service<Uri> for ProxyAwareConnector {
    type Response = TokioIo<TcpStream>;
    type Error = ProxyConnectError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.direct
            .poll_ready(cx)
            .map_err(ProxyConnectError::DirectConnect)
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        match self.config.resolve_for_uri(&dst) {
            ProxyResolution::Direct { .. } => {
                let fut = self.direct.call(dst);
                Box::pin(async move { fut.await.map_err(ProxyConnectError::DirectConnect) })
            }
            ProxyResolution::UnsupportedScheme { env_var } => {
                Box::pin(async move { Err(ProxyConnectError::UnsupportedScheme { env_var }) })
            }
            ProxyResolution::InvalidUrl { env_var } => {
                Box::pin(async move { Err(ProxyConnectError::InvalidUrl { env_var }) })
            }
            ProxyResolution::UseProxy { .. } => {
                let SelectedProxy::Http {
                    env_var,
                    proxy_uri,
                    proxy_host,
                    basic_auth,
                } = &self.config.selected
                else {
                    let fut = self.direct.call(dst);
                    return Box::pin(
                        async move { fut.await.map_err(ProxyConnectError::DirectConnect) },
                    );
                };
                let Some(target_host) = dst.host().map(str::to_string) else {
                    return Box::pin(async { Err(ProxyConnectError::InvalidTargetHost) });
                };
                if target_host.is_empty() || target_host.bytes().any(|b| b <= 0x20 || b == 0x7F) {
                    return Box::pin(async { Err(ProxyConnectError::InvalidTargetHost) });
                }
                let target_port = dst.port_u16().unwrap_or(443);
                let env_var = *env_var;
                let proxy_host = proxy_host.clone();
                let basic_auth = basic_auth.clone();
                let phase = Arc::clone(&self.phase);
                let connect_fut = self.direct.call(proxy_uri.clone());

                Box::pin(async move {
                    let mut phase_guard = phase.enter_proxy_connect();
                    let connect_res = connect_fut.await;
                    let io = match connect_res {
                        Ok(io) => io,
                        Err(_) => {
                            phase_guard.finish();
                            return Err(ProxyConnectError::Unreachable {
                                env_var,
                                proxy_host: proxy_host.clone(),
                                detail: "connection to proxy failed",
                            });
                        }
                    };
                    let tunnel_res = establish_connect_tunnel(
                        io.into_inner(),
                        &target_host,
                        target_port,
                        basic_auth.as_ref(),
                        env_var,
                        &proxy_host,
                    )
                    .await;
                    phase_guard.finish();
                    let stream = tunnel_res?;
                    Ok(TokioIo::new(stream))
                })
            }
        }
    }
}

async fn establish_connect_tunnel(
    mut stream: TcpStream,
    target_host: &str,
    target_port: u16,
    basic_auth: Option<&HeaderValue>,
    env_var: &'static str,
    proxy_host: &str,
) -> Result<TcpStream, ProxyConnectError> {
    let mut req = Vec::with_capacity(256);
    req.extend_from_slice(b"CONNECT ");
    req.extend_from_slice(target_host.as_bytes());
    req.push(b':');
    req.extend_from_slice(target_port.to_string().as_bytes());
    req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    req.extend_from_slice(target_host.as_bytes());
    req.push(b':');
    req.extend_from_slice(target_port.to_string().as_bytes());
    req.extend_from_slice(b"\r\n");
    if let Some(auth) = basic_auth {
        req.extend_from_slice(b"Proxy-Authorization: ");
        req.extend_from_slice(auth.as_bytes());
        req.extend_from_slice(b"\r\n");
    }
    req.extend_from_slice(b"\r\n");

    let head = tokio::time::timeout(PROXY_CONNECT_RESPONSE_TIMEOUT, async {
        stream
            .write_all(&req)
            .await
            .map_err(|_| ProxyConnectError::Unreachable {
                env_var,
                proxy_host: proxy_host.to_string(),
                detail: "failed to send CONNECT request",
            })?;
        stream
            .flush()
            .await
            .map_err(|_| ProxyConnectError::Unreachable {
                env_var,
                proxy_host: proxy_host.to_string(),
                detail: "failed to flush CONNECT request",
            })?;
        read_connect_response_head(&mut stream, env_var, proxy_host).await
    })
    .await
    .map_err(|_| ProxyConnectError::Unreachable {
        env_var,
        proxy_host: proxy_host.to_string(),
        detail: "timed out waiting for CONNECT response",
    })??;

    let Some(status) = parse_connect_response_status(&head) else {
        return Err(ProxyConnectError::Unreachable {
            env_var,
            proxy_host: proxy_host.to_string(),
            detail: "malformed CONNECT response status line",
        });
    };
    if status == 200 {
        return Ok(stream);
    }
    Err(ProxyConnectError::Refused {
        env_var,
        proxy_host: proxy_host.to_string(),
        target_host: target_host.to_string(),
        status,
    })
}

/// Read an HTTP response head up to [`MAX_PROXY_CONNECT_HEAD_BYTES`], stopping strictly at the
/// final byte of `\r\n\r\n` so no subsequent tunnel bytes are ever consumed into a temporary
/// buffer.
async fn read_connect_response_head(
    stream: &mut TcpStream,
    env_var: &'static str,
    proxy_host: &str,
) -> Result<Vec<u8>, ProxyConnectError> {
    let mut head = Vec::with_capacity(256);
    let mut peek_buf = [0u8; 2048];
    loop {
        let remaining = MAX_PROXY_CONNECT_HEAD_BYTES.saturating_sub(head.len());
        if remaining == 0 {
            return Err(ProxyConnectError::Unreachable {
                env_var,
                proxy_host: proxy_host.to_string(),
                detail: "CONNECT response headers exceeded 8 KiB",
            });
        }
        let max_peek = remaining.min(peek_buf.len());
        let n = stream.peek(&mut peek_buf[..max_peek]).await.map_err(|_| {
            ProxyConnectError::Unreachable {
                env_var,
                proxy_host: proxy_host.to_string(),
                detail: "I/O error reading CONNECT response",
            }
        })?;
        if n == 0 {
            return Err(ProxyConnectError::Unreachable {
                env_var,
                proxy_host: proxy_host.to_string(),
                detail: "proxy closed connection before CONNECT response",
            });
        }

        let prev_len = head.len();
        let tail_start = prev_len.saturating_sub(3);
        let mut window = Vec::with_capacity((prev_len - tail_start) + n);
        window.extend_from_slice(&head[tail_start..]);
        window.extend_from_slice(&peek_buf[..n]);

        if let Some(pos) = window.windows(4).position(|w| w == b"\r\n\r\n") {
            let end_in_combined = tail_start + pos + 4;
            let to_consume = end_in_combined.saturating_sub(prev_len);
            if to_consume > 0 {
                let mut exact = vec![0u8; to_consume];
                stream.read_exact(&mut exact).await.map_err(|_| {
                    ProxyConnectError::Unreachable {
                        env_var,
                        proxy_host: proxy_host.to_string(),
                        detail: "I/O error reading CONNECT response",
                    }
                })?;
                head.extend_from_slice(&exact);
            }
            return Ok(head);
        }

        let mut exact = vec![0u8; n];
        stream
            .read_exact(&mut exact)
            .await
            .map_err(|_| ProxyConnectError::Unreachable {
                env_var,
                proxy_host: proxy_host.to_string(),
                detail: "I/O error reading CONNECT response",
            })?;
        head.extend_from_slice(&exact);
    }
}

/// Parse the 3-digit HTTP/1.x status code from a `CONNECT` response head (`HTTP/1.0 <code> ...`
/// or `HTTP/1.1 <code> ...`).
pub(crate) fn parse_connect_response_status(head: &[u8]) -> Option<u16> {
    let line_end = head.windows(2).position(|w| w == b"\r\n")?;
    let line = &head[..line_end];
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))?;
    if rest.len() < 3 {
        return None;
    }
    let digits = &rest[..3];
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if rest.len() > 3 && rest[3] != b' ' {
        return None;
    }
    let code_str = std::str::from_utf8(digits).ok()?;
    let code: u16 = code_str.parse().ok()?;
    (100..=599).contains(&code).then_some(code)
}
