//! Standard Post-Quantum TLS 1.3 transport configuration built on `rustls` + `aws-lc-rs`.
//!
//! Enforces BBA's strict transport security invariants across `hgy`, `bba-server`'s outbound
//! connectors, and `bba-server`'s native inbound TLS 1.3 listener:
//! - Strictly **TLS 1.3 only** (TLS 1.2 is compiled out and excluded from protocol versions).
//! - Strictly **AES-256-GCM (`TLS13_AES_256_GCM_SHA384`)** for both strict PQ profiles
//!   (`StrictHybridPq`, `StrictPureMlKem1024`), with `TLS13_CHACHA20_POLY1305_SHA256` additionally
//!   allowed on `PreferPqTls13`; 128-bit ciphers are always excluded.
//! - Post-quantum key exchange via **`X25519MLKEM768`** (hybrid default) or **`MLKEM1024`**
//!   (CNSA 2.0 Level 5), with an explicit `PreferPqTls13` profile used by outbound connectors
//!   (offering PQ groups first in `ClientHello`) and available as an explicit inbound opt-in on
//!   `bba-server` (where `rustls` selects the first mutually supported group in the client's
//!   `supported_groups` order). `hgy` enforces strict PQ-only and refuses `PreferPqTls13`.

use crate::CryptoError;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as RustlsError, OtherError,
    RootCertStore, ServerConfig, SignatureScheme,
};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use std::error::Error as StdError;
use std::fmt;
use std::io::Read as _;
use std::path::Path;
use std::sync::{Arc, OnceLock};

/// Maximum allowed byte length for an operator-supplied custom TLS root CA PEM bundle
/// (server connectors and strict server callers — strictly unchanged at 64 KiB).
pub const MAX_TLS_CA_PEM_BYTES: u64 = 64 * 1024;

/// Maximum allowed byte length for a CLI-only custom TLS root CA PEM bundle (`HGY_TLS_CA_FILE`),
/// sized to load full system CA bundles such as Debian's `ca-certificates.crt` whole.
pub const MAX_CLI_TLS_CA_PEM_BYTES: u64 = 1024 * 1024;

/// Maximum allowed X.509 certificate count in a CLI-only custom TLS root CA PEM bundle.
pub const MAX_CLI_TLS_CA_CERTS: usize = 1_000;

/// Maximum ASCII-safe byte length for each sanitized leaf-certificate issuer field (`CN`, `O`).
pub const MAX_TLS_ISSUER_FIELD_BYTES: usize = 128;

/// Post-quantum TLS 1.3 key-exchange enforcement profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PqTlsProfile {
    /// Strict PQ-only hybrid default (`X25519MLKEM768` + `MLKEM1024`): refuses classical-only servers.
    #[default]
    StrictHybridPq,
    /// Strict CNSA 2.0 Level-5 pure PQ (`MLKEM1024` only + 256-bit AEAD).
    StrictPureMlKem1024,
    /// Enables PQ (`X25519MLKEM768`, `MLKEM1024`) alongside TLS 1.3 classical ECDHE (`X25519`,
    /// `SECP384R1`) and 256-bit AEAD (`TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`),
    /// while refusing TLS 1.2 and 128-bit ciphers.
    ///
    /// Outbound clients advertise PQ groups first in `ClientHello`; on an inbound `rustls` server
    /// listener (`bba-server --tls-profile prefer-pq`), `rustls` follows the client's
    /// `supported_groups` preference order among these four groups. `hgy` refuses this profile.
    PreferPqTls13,
}

impl PqTlsProfile {
    /// Parse profile from CLI/environment value (`hybrid`, `strict-pq`, `mlkem1024`, `prefer-pq`).
    pub fn parse_str(raw: &str) -> Result<Self, CryptoError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "hybrid" | "strict-pq" | "strict_pq" | "strict-hybrid-pq" | "strict_hybrid_pq"
            | "x25519mlkem768" => Ok(Self::StrictHybridPq),
            "mlkem1024"
            | "pure-pq"
            | "pure_pq"
            | "strict-pure-mlkem1024"
            | "strict_pure_mlkem1024"
            | "cnsa2" => Ok(Self::StrictPureMlKem1024),
            "prefer-pq" | "prefer_pq" | "prefer-pq-tls13" | "prefer_pq_tls13" => {
                Ok(Self::PreferPqTls13)
            }
            other => Err(CryptoError::Tls(format!(
                "unknown BBA TLS profile `{other}` (expected hybrid|mlkem1024|prefer-pq)"
            ))),
        }
    }
}

/// Build an `aws-lc-rs` `CryptoProvider` restricted strictly to approved TLS 1.3 cipher suites
/// (`TLS13_AES_256_GCM_SHA384` only for strict PQ profiles; 256-bit AEAD for `PreferPqTls13`)
/// and the selected post-quantum key-exchange profile.
pub fn build_pq_crypto_provider(profile: PqTlsProfile) -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.cipher_suites = match profile {
        PqTlsProfile::StrictHybridPq | PqTlsProfile::StrictPureMlKem1024 => {
            vec![cipher_suite::TLS13_AES_256_GCM_SHA384]
        }
        PqTlsProfile::PreferPqTls13 => vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
    };
    provider.kx_groups = match profile {
        PqTlsProfile::StrictHybridPq => vec![kx_group::X25519MLKEM768, kx_group::MLKEM1024],
        PqTlsProfile::StrictPureMlKem1024 => vec![kx_group::MLKEM1024],
        PqTlsProfile::PreferPqTls13 => vec![
            kx_group::X25519MLKEM768,
            kx_group::MLKEM1024,
            kx_group::X25519,
            kx_group::SECP384R1,
        ],
    };
    provider
}

/// Build a `rustls::ClientConfig` enforcing TLS 1.3 only, 256-bit AEAD only, and `profile`
/// key exchange, rooted in Mozilla's `webpki-roots` bundle plus optional extra PEM root CAs.
pub fn build_pq_tls_client_config(
    profile: PqTlsProfile,
    extra_root_pem: Option<&[u8]>,
) -> Result<ClientConfig, CryptoError> {
    let provider = Arc::new(build_pq_crypto_provider(profile));
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(pem) = extra_root_pem {
        let mut added = 0usize;
        for item in CertificateDer::pem_slice_iter(pem) {
            let cert = item.map_err(|e| CryptoError::Tls(format!("invalid root CA PEM: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| CryptoError::Tls(format!("add custom root CA: {e}")))?;
            added += 1;
        }
        if added == 0 {
            return Err(CryptoError::Tls(
                "custom root CA PEM contained zero X.509 certificates".into(),
            ));
        }
    }

    // Leave `alpn_protocols` empty so callers (such as `hyper_rustls::HttpsConnectorBuilder`)
    // can configure `h2` / `http/1.1` ALPN cleanly without tripping pre-defined ALPN assertions.
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CryptoError::Tls(format!("configure TLS 1.3 versions: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(cfg)
}

/// Build a `rustls::ServerConfig` enforcing TLS 1.3 only, 256-bit AEAD only, and `profile`
/// post-quantum key exchange from PEM-encoded certificate chain and private key bytes.
pub fn build_pq_tls_server_config(
    profile: PqTlsProfile,
    cert_chain_pem: &[u8],
    private_key_pem: &[u8],
) -> Result<ServerConfig, CryptoError> {
    let provider = Arc::new(build_pq_crypto_provider(profile));
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(cert_chain_pem) {
        let cert = item.map_err(|e| CryptoError::Tls(format!("invalid server cert PEM: {e}")))?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(CryptoError::Tls(
            "server certificate PEM contained zero certificates".into(),
        ));
    }
    let key = PrivateKeyDer::from_pem_slice(private_key_pem)
        .map_err(|e| CryptoError::Tls(format!("invalid server private key PEM: {e}")))?;

    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CryptoError::Tls(format!("configure TLS 1.3 server versions: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| CryptoError::Tls(format!("install server cert/key: {e}")))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Safely read a custom PEM CA bundle from disk (regular file, `<= 64 KiB`, zero symlinks).
/// Used by all server callers; strictly unchanged at `MAX_TLS_CA_PEM_BYTES`.
pub fn read_tls_ca_pem_file(path: &Path) -> Result<Vec<u8>, CryptoError> {
    read_tls_ca_pem_file_with_limit(path, MAX_TLS_CA_PEM_BYTES, false)
}

/// Safely read a CLI-only custom PEM CA bundle from disk (`HGY_TLS_CA_FILE`: regular file,
/// `<= 1 MiB`, zero symlinks).
pub fn read_cli_tls_ca_pem_file(path: &Path) -> Result<Vec<u8>, CryptoError> {
    read_tls_ca_pem_file_with_limit(path, MAX_CLI_TLS_CA_PEM_BYTES, false)
}

fn read_tls_ca_pem_file_with_limit(
    path: &Path,
    max_bytes: u64,
    follow_symlink_for_inspect: bool,
) -> Result<Vec<u8>, CryptoError> {
    let link_meta = std::fs::symlink_metadata(path)
        .map_err(|e| CryptoError::Tls(format!("stat TLS CA file {}: {e}", path.display())))?;
    let expected_meta = if link_meta.file_type().is_symlink() {
        if !follow_symlink_for_inspect {
            return Err(CryptoError::Tls(format!(
                "refusing symlink TLS CA file {}",
                path.display()
            )));
        }
        std::fs::metadata(path).map_err(|e| {
            CryptoError::Tls(format!(
                "stat TLS CA symlink target {}: {e}",
                path.display()
            ))
        })?
    } else {
        link_meta
    };
    if !expected_meta.file_type().is_file() {
        return Err(CryptoError::Tls(format!(
            "TLS CA path {} must be a regular file",
            path.display()
        )));
    }
    let file = std::fs::File::open(path)
        .map_err(|e| CryptoError::Tls(format!("open TLS CA file {}: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| CryptoError::Tls(format!("fstat TLS CA file {}: {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(CryptoError::Tls(format!(
            "TLS CA path {} must be a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.dev() != expected_meta.dev() || meta.ino() != expected_meta.ino() {
            return Err(CryptoError::Tls(format!(
                "TLS CA file {} changed during open",
                path.display()
            )));
        }
    }
    if meta.len() > max_bytes {
        return Err(CryptoError::Tls(format!(
            "TLS CA file {} exceeds maximum size ({max_bytes} bytes)",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| CryptoError::Tls(format!("read TLS CA file {}: {e}", path.display())))?;
    if buf.len() as u64 > max_bytes {
        return Err(CryptoError::Tls(format!(
            "TLS CA file {} exceeds maximum size ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(buf)
}

/// Sanitized, length-capped `CN` and `O` extracted from a peer leaf certificate's X.509 issuer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TlsLeafIssuer {
    pub common_name: Option<String>,
    pub organization: Option<String>,
}

impl TlsLeafIssuer {
    /// Human-readable ASCII-safe summary (`CN=..., O=...`, or `<unknown issuer>` if absent).
    #[must_use]
    pub fn display_summary(&self) -> String {
        match (self.common_name.as_deref(), self.organization.as_deref()) {
            (Some(cn), Some(org)) => format!("CN={cn}, O={org}"),
            (Some(cn), None) => format!("CN={cn}"),
            (None, Some(org)) => format!("O={org}"),
            (None, None) => "<unknown issuer>".to_string(),
        }
    }
}

/// Lock-free per-client slot capturing the verified peer leaf certificate's issuer on TLS success.
#[derive(Debug, Default)]
pub struct TlsIssuerSlot {
    verified: OnceLock<TlsLeafIssuer>,
}

impl TlsIssuerSlot {
    #[must_use]
    pub fn new() -> Self {
        Self {
            verified: OnceLock::new(),
        }
    }

    pub(crate) fn record_verified(&self, issuer: TlsLeafIssuer) {
        let _ = self.verified.set(issuer);
    }

    /// Return the verified peer leaf issuer observed on a successful TLS handshake, if any.
    #[must_use]
    pub fn verified_issuer(&self) -> Option<&TlsLeafIssuer> {
        self.verified.get()
    }
}

/// Typed `rustls` certificate error carrying the sanitized **unverified** leaf issuer when
/// WebPKI verification fails with `CertificateError::UnknownIssuer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsUnknownIssuerError {
    pub issuer: TlsLeafIssuer,
}

impl fmt::Display for TlsUnknownIssuerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unknown certificate issuer (unverified peer certificate issuer: {})",
            self.issuer.display_summary()
        )
    }
}

impl StdError for TlsUnknownIssuerError {}

/// Walk an error's `source()` chain (including `std::io::Error` and `rustls::Error` wrappers) and
/// return the [`TlsUnknownIssuerError`] emitted by the CLI verifier wrapper, if present.
pub fn find_tls_unknown_issuer_error<'a>(
    err: &'a (dyn StdError + 'static),
) -> Option<&'a TlsUnknownIssuerError> {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(found) = e.downcast_ref::<TlsUnknownIssuerError>() {
            return Some(found);
        }
        if let Some(RustlsError::InvalidCertificate(CertificateError::Other(other))) =
            e.downcast_ref::<RustlsError>()
            && let Some(found) = other.0.downcast_ref::<TlsUnknownIssuerError>()
        {
            return Some(found);
        }
        if let Some(io_err) = e.downcast_ref::<std::io::Error>()
            && let Some(inner) = io_err.get_ref()
            && let Some(found) = find_tls_unknown_issuer_error(inner)
        {
            return Some(found);
        }
        cur = e.source();
    }
    None
}

/// Result of inspecting a candidate local CA path (`SSL_CERT_FILE` / `CURL_CA_BUNDLE`) for H5
/// `tls_intercepted` diagnostic guidance without trusting or modifying it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCaBundleInspect {
    /// Regular non-symlink file passing the CLI 1 MiB / 1,000-cert / valid-PEM checks.
    RegularValid,
    /// Symlink whose resolved target is a regular file passing the same checks.
    SymlinkValid,
    /// Missing, unreadable, non-regular, broken symlink, over cap, or invalid PEM.
    Unusable(String),
}

/// Inspect a candidate CA bundle path (`SSL_CERT_FILE` / `CURL_CA_BUNDLE`) against the CLI's
/// exact 1 MiB / 1,000-certificate / valid-PEM checks without ever trusting it.
#[must_use]
pub fn inspect_cli_tls_ca_candidate(path: &Path) -> CliCaBundleInspect {
    let link_meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => return CliCaBundleInspect::Unusable(format!("cannot stat path: {e}")),
    };
    let is_symlink = link_meta.file_type().is_symlink();
    let pem = match read_tls_ca_pem_file_with_limit(path, MAX_CLI_TLS_CA_PEM_BYTES, is_symlink) {
        Ok(bytes) => bytes,
        Err(e) => return CliCaBundleInspect::Unusable(e.to_string()),
    };
    let mut roots = RootCertStore::empty();
    if let Err(e) = append_cli_root_certs(&mut roots, &pem) {
        return CliCaBundleInspect::Unusable(e.to_string());
    }
    if is_symlink {
        CliCaBundleInspect::SymlinkValid
    } else {
        CliCaBundleInspect::RegularValid
    }
}

/// Result of building a CLI-only PQ TLS 1.3 `ClientConfig`.
pub struct CliTlsClientBuild {
    pub config: ClientConfig,
    pub issuer_slot: Arc<TlsIssuerSlot>,
    /// Warnings for individual certificates inside the custom CA bundle that `rustls` skipped.
    pub skipped_cert_warnings: Vec<String>,
}

/// Build a CLI-only `rustls::ClientConfig` enforcing strict PQ TLS 1.3 (AES-256-GCM + PQ key
/// exchange), rooted in Mozilla's `webpki-roots` plus an optional CLI custom CA bundle (`<= 1 MiB`,
/// `<= 1,000` certificates, skipping individual unaddable certificates with a warning while
/// refusing bundles with zero addable certificates), and wrapped with the sanitizing leaf-issuer
/// recording [`ServerCertVerifier`].
///
/// Server callers MUST continue using [`build_pq_tls_client_config`] instead.
pub fn build_cli_pq_tls_client_config(
    profile: PqTlsProfile,
    extra_root_pem: Option<&[u8]>,
) -> Result<CliTlsClientBuild, CryptoError> {
    let provider = Arc::new(build_pq_crypto_provider(profile));
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let skipped_cert_warnings = if let Some(pem) = extra_root_pem {
        append_cli_root_certs(&mut roots, pem)?
    } else {
        Vec::new()
    };

    let webpki =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(|e| CryptoError::Tls(format!("build WebPKI server verifier: {e}")))?;
    let issuer_slot = Arc::new(TlsIssuerSlot::new());
    let verifier = Arc::new(IssuerRecordingVerifier {
        inner: webpki,
        issuer_slot: Arc::clone(&issuer_slot),
    });

    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CryptoError::Tls(format!("configure TLS 1.3 versions: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    Ok(CliTlsClientBuild {
        config,
        issuer_slot,
        skipped_cert_warnings,
    })
}

fn append_cli_root_certs(
    roots: &mut RootCertStore,
    pem: &[u8],
) -> Result<Vec<String>, CryptoError> {
    if pem.len() as u64 > MAX_CLI_TLS_CA_PEM_BYTES {
        return Err(CryptoError::Tls(format!(
            "TLS CA bundle exceeds maximum size ({MAX_CLI_TLS_CA_PEM_BYTES} bytes)"
        )));
    }
    let mut total = 0usize;
    let mut added = 0usize;
    let mut warnings = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem) {
        total += 1;
        if total > MAX_CLI_TLS_CA_CERTS {
            return Err(CryptoError::Tls(format!(
                "TLS CA bundle exceeds maximum certificate count ({MAX_CLI_TLS_CA_CERTS} certificates)"
            )));
        }
        let cert = item.map_err(|e| CryptoError::Tls(format!("invalid root CA PEM: {e}")))?;
        match roots.add(cert) {
            Ok(()) => added += 1,
            Err(e) => warnings.push(format!(
                "skipped unaddable certificate #{total} in custom TLS CA bundle: {e}"
            )),
        }
    }
    if added == 0 {
        return Err(CryptoError::Tls(
            "custom root CA PEM contained zero usable X.509 certificates".into(),
        ));
    }
    Ok(warnings)
}

fn is_unsafe_issuer_char(ch: char) -> bool {
    ch.is_control()
        || !ch.is_ascii()
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Sanitize attacker-controlled X.509 issuer text into ASCII-safe output capped at
/// [`MAX_TLS_ISSUER_FIELD_BYTES`] (128 bytes), escaping control chars, ANSI escapes, CR/LF,
/// bidi controls, and non-ASCII characters.
#[must_use]
pub fn sanitize_tls_issuer_field(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut pieces: Vec<String> = Vec::new();
    for ch in trimmed.chars() {
        if !is_unsafe_issuer_char(ch) {
            pieces.push(ch.to_string());
        } else if ch == '\r' {
            pieces.push("\\r".to_string());
        } else if ch == '\n' {
            pieces.push("\\n".to_string());
        } else if ch == '\t' {
            pieces.push("\\t".to_string());
        } else if (ch as u32) <= 0xFF {
            pieces.push(format!("\\x{:02x}", ch as u32));
        } else {
            pieces.push(format!("\\u{{{:04x}}}", ch as u32));
        }
    }
    let total_len: usize = pieces.iter().map(String::len).sum();
    if total_len <= MAX_TLS_ISSUER_FIELD_BYTES {
        return Some(pieces.concat());
    }
    let budget = MAX_TLS_ISSUER_FIELD_BYTES.saturating_sub(3);
    let mut out = String::with_capacity(MAX_TLS_ISSUER_FIELD_BYTES);
    for piece in pieces {
        if out.len() + piece.len() > budget {
            break;
        }
        out.push_str(&piece);
    }
    out.push_str("...");
    Some(out)
}

fn extract_sanitized_leaf_issuer(end_entity: &CertificateDer<'_>) -> TlsLeafIssuer {
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(end_entity.as_ref()) else {
        return TlsLeafIssuer::default();
    };
    let issuer = cert.issuer();
    let common_name = issuer
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .and_then(sanitize_tls_issuer_field);
    let organization = issuer
        .iter_organization()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .and_then(sanitize_tls_issuer_field);
    TlsLeafIssuer {
        common_name,
        organization,
    }
}

#[derive(Debug)]
struct IssuerRecordingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    issuer_slot: Arc<TlsIssuerSlot>,
}

impl ServerCertVerifier for IssuerRecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(verified) => {
                self.issuer_slot
                    .record_verified(extract_sanitized_leaf_issuer(end_entity));
                Ok(verified)
            }
            Err(RustlsError::InvalidCertificate(CertificateError::UnknownIssuer)) => {
                let issuer = extract_sanitized_leaf_issuer(end_entity);
                Err(RustlsError::InvalidCertificate(CertificateError::Other(
                    OtherError(Arc::new(TlsUnknownIssuerError { issuer })),
                )))
            }
            Err(other) => Err(other),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}
