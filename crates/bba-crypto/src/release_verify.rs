//! Offline ML-DSA-87 release checksum signing & verification primitives (`bba-release-checksums-v1`).
//!
//! Binds a release `version_tag` (e.g. `"v1.0.0"`) and the exact raw bytes of `SHA384SUMS` under
//! a domain-separated ML-DSA-87 signature so release tarballs and `SKILL.md` can be verified
//! completely offline with zero network calls and zero home-brew cryptography.

use crate::backup_ops::Sha384Hasher;
use crate::signing_primitives::{push_hdr, push_lp};
use crate::{
    CryptoError, ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, PROTOCOL_VERSION,
    RootIdentity, ct_eq, verify_ml_dsa_87,
};
use bba_proto::{CipherSuiteId, b64_decode};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read as _;
use std::path::Path;
use thiserror::Error;

/// Canonical ML-DSA-87 domain label for signed release `SHA384SUMS` manifests.
pub const RELEASE_CHECKSUMS_DOMAIN: &str = "bba-release-checksums-v1";

/// Maximum accepted size of a `SHA384SUMS` manifest file (`256 KiB`).
pub const MAX_SHA384SUMS_BYTES: usize = 256 * 1024;

/// Maximum accepted size of a release ML-DSA-87 signature file (`16 KiB`).
pub const MAX_RELEASE_SIG_FILE_BYTES: usize = 16 * 1024;

/// Maximum accepted size of a release ML-DSA-87 public key file (`16 KiB`).
pub const MAX_RELEASE_PUBKEY_FILE_BYTES: usize = 16 * 1024;

/// Streaming file read buffer size (`64 KiB`) so multi-megabyte release tarballs are never
/// buffered whole in memory.
const SHA384_STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// A validated single entry from a canonical `SHA384SUMS` manifest (`<96-hex>  <filename>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseChecksumEntry {
    pub sha384_hex: String,
    pub filename: String,
}

/// Typed errors emitted by release checksum parsing and offline ML-DSA-87 verification.
#[derive(Debug, Error)]
pub enum ReleaseVerifyError {
    #[error("invalid release version tag: {0}")]
    InvalidVersionTag(String),
    #[error("invalid ML-DSA-87 release public key: {0}")]
    InvalidPubkey(String),
    #[error("invalid ML-DSA-87 release signature encoding: {0}")]
    InvalidSignatureEncoding(String),
    #[error("ML-DSA-87 release checksum signature verification failed")]
    InvalidSignature,
    #[error("invalid SHA384SUMS manifest: {0}")]
    InvalidChecksumsFormat(String),
    #[error("file verification I/O error: {0}")]
    Io(String),
    #[error("file `{0}` is not listed in SHA384SUMS")]
    FileNotListed(String),
    #[error("SHA-384 mismatch for `{filename}`: expected {expected}, got {actual}")]
    HashMismatch {
        filename: String,
        expected: String,
        actual: String,
    },
}

/// Validate a release version tag bound into `bba-release-checksums-v1` (non-empty, `<= 64` bytes,
/// printable ASCII only with no whitespace or control characters).
pub fn validate_release_version_tag(version_tag: &str) -> Result<(), ReleaseVerifyError> {
    if version_tag.is_empty()
        || version_tag.len() > 64
        || !version_tag.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(ReleaseVerifyError::InvalidVersionTag(
            "version tag must be 1..=64 printable ASCII non-whitespace characters (e.g. v1.0.0)"
                .into(),
        ));
    }
    Ok(())
}

/// Build the domain-separated canonical byte sequence signed by the offline release ML-DSA-87 key:
/// ```text
/// HDR("bba-release-checksums-v1", v=1, MlDsa87)
///   || LP(version_tag_utf8)
///   || LP(sha384sums_utf8_bytes)
/// ```
#[must_use]
pub fn canonical_release_checksums_v1_bytes(version_tag: &str, sha384sums_bytes: &[u8]) -> Vec<u8> {
    let mut out = push_hdr(
        RELEASE_CHECKSUMS_DOMAIN,
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
    );
    push_lp(&mut out, version_tag.as_bytes());
    push_lp(&mut out, sha384sums_bytes);
    out
}

/// Sign `SHA384SUMS` raw bytes bound to `version_tag` using an ML-DSA-87 [`RootIdentity`].
pub fn sign_release_checksums_v1(
    identity: &RootIdentity,
    version_tag: &str,
    sha384sums_bytes: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let msg = canonical_release_checksums_v1_bytes(version_tag, sha384sums_bytes);
    identity.sign_bytes(&msg)
}

/// Verify an ML-DSA-87 release checksum signature bound to `version_tag` and exact `sha384sums_bytes`.
pub fn verify_release_checksums_v1(
    pubkey: &[u8],
    version_tag: &str,
    sha384sums_bytes: &[u8],
    signature: &[u8],
) -> Result<(), ReleaseVerifyError> {
    validate_release_version_tag(version_tag)?;
    if sha384sums_bytes.len() > MAX_SHA384SUMS_BYTES {
        return Err(ReleaseVerifyError::InvalidChecksumsFormat(format!(
            "SHA384SUMS exceeds {MAX_SHA384SUMS_BYTES} byte limit"
        )));
    }
    if pubkey.len() != ML_DSA_87_PUBLIC_KEY_BYTES {
        return Err(ReleaseVerifyError::InvalidPubkey(format!(
            "expected {ML_DSA_87_PUBLIC_KEY_BYTES} bytes, got {}",
            pubkey.len()
        )));
    }
    if signature.len() != ML_DSA_87_SIGNATURE_BYTES {
        return Err(ReleaseVerifyError::InvalidSignatureEncoding(format!(
            "expected {ML_DSA_87_SIGNATURE_BYTES} bytes, got {}",
            signature.len()
        )));
    }
    let msg = canonical_release_checksums_v1_bytes(version_tag, sha384sums_bytes);
    verify_ml_dsa_87(pubkey, &msg, signature).map_err(|_| ReleaseVerifyError::InvalidSignature)
}

/// Decode a release ML-DSA-87 public key from either exact raw 2,592-byte binary form or UTF-8
/// standard base64 text (ignoring blank lines, `#` comment lines, and optional `-----BEGIN/END`
/// PEM header/footer lines).
pub fn parse_release_signing_pubkey(raw: &[u8]) -> Result<Vec<u8>, ReleaseVerifyError> {
    if raw.len() > MAX_RELEASE_PUBKEY_FILE_BYTES {
        return Err(ReleaseVerifyError::InvalidPubkey(format!(
            "public key file exceeds {MAX_RELEASE_PUBKEY_FILE_BYTES} byte limit"
        )));
    }
    if raw.len() == ML_DSA_87_PUBLIC_KEY_BYTES {
        return Ok(raw.to_vec());
    }
    let text = std::str::from_utf8(raw).map_err(|_| {
        ReleaseVerifyError::InvalidPubkey(
            "file is neither raw 2592-byte key nor valid UTF-8 base64".into(),
        )
    })?;
    let mut b64_compact = String::with_capacity(text.len());
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || (trimmed.starts_with("-----BEGIN ") && trimmed.ends_with("-----"))
            || (trimmed.starts_with("-----END ") && trimmed.ends_with("-----"))
        {
            continue;
        }
        b64_compact.push_str(trimmed);
    }
    if b64_compact.is_empty() {
        return Err(ReleaseVerifyError::InvalidPubkey(
            "no base64 key payload found".into(),
        ));
    }
    let decoded = b64_decode(&b64_compact)
        .map_err(|e| ReleaseVerifyError::InvalidPubkey(format!("invalid base64: {e}")))?;
    if decoded.len() != ML_DSA_87_PUBLIC_KEY_BYTES {
        return Err(ReleaseVerifyError::InvalidPubkey(format!(
            "decoded key must be {ML_DSA_87_PUBLIC_KEY_BYTES} bytes, got {}",
            decoded.len()
        )));
    }
    Ok(decoded)
}

/// Decode a release ML-DSA-87 signature from either exact raw 4,627-byte binary form or UTF-8
/// standard base64 text (ignoring ASCII whitespace).
pub fn parse_release_signature_bytes(raw: &[u8]) -> Result<Vec<u8>, ReleaseVerifyError> {
    if raw.len() > MAX_RELEASE_SIG_FILE_BYTES {
        return Err(ReleaseVerifyError::InvalidSignatureEncoding(format!(
            "signature file exceeds {MAX_RELEASE_SIG_FILE_BYTES} byte limit"
        )));
    }
    if raw.len() == ML_DSA_87_SIGNATURE_BYTES {
        return Ok(raw.to_vec());
    }
    let text = std::str::from_utf8(raw).map_err(|_| {
        ReleaseVerifyError::InvalidSignatureEncoding(
            "file is neither raw 4627-byte signature nor valid UTF-8 base64".into(),
        )
    })?;
    let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact.is_empty() {
        return Err(ReleaseVerifyError::InvalidSignatureEncoding(
            "empty signature payload".into(),
        ));
    }
    let decoded = b64_decode(&compact).map_err(|e| {
        ReleaseVerifyError::InvalidSignatureEncoding(format!("invalid base64: {e}"))
    })?;
    if decoded.len() != ML_DSA_87_SIGNATURE_BYTES {
        return Err(ReleaseVerifyError::InvalidSignatureEncoding(format!(
            "decoded signature must be {ML_DSA_87_SIGNATURE_BYTES} bytes, got {}",
            decoded.len()
        )));
    }
    Ok(decoded)
}

/// Strictly parse canonical `SHA384SUMS` lines (`<96-lowercase-hex-sha384>  <filename>\n`).
///
/// Rejects path separators (`/` or `\`), path traversal (`..`), control/whitespace characters in
/// filenames, uppercase/truncated hashes, blank lines, CR line endings, duplicate filenames, and
/// empty manifests.
pub fn parse_sha384sums(raw: &[u8]) -> Result<Vec<ReleaseChecksumEntry>, ReleaseVerifyError> {
    if raw.is_empty() {
        return Err(ReleaseVerifyError::InvalidChecksumsFormat(
            "SHA384SUMS is empty".into(),
        ));
    }
    if raw.len() > MAX_SHA384SUMS_BYTES {
        return Err(ReleaseVerifyError::InvalidChecksumsFormat(format!(
            "SHA384SUMS exceeds {MAX_SHA384SUMS_BYTES} byte limit"
        )));
    }
    let text = std::str::from_utf8(raw).map_err(|_| {
        ReleaseVerifyError::InvalidChecksumsFormat("SHA384SUMS must be valid UTF-8".into())
    })?;
    if text.contains('\r') {
        return Err(ReleaseVerifyError::InvalidChecksumsFormat(
            "SHA384SUMS must use LF line endings only".into(),
        ));
    }

    let trimmed_trailing = text.strip_suffix('\n').unwrap_or(text);
    let mut entries = Vec::new();
    let mut seen_names = BTreeSet::new();

    for (idx, line) in trimmed_trailing.split('\n').enumerate() {
        let line_no = idx + 1;
        let Some((hex, filename)) = line.split_once("  ") else {
            return Err(ReleaseVerifyError::InvalidChecksumsFormat(format!(
                "line {line_no}: expected `<96-hex-sha384>  <filename>`"
            )));
        };
        if hex.len() != 96 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(ReleaseVerifyError::InvalidChecksumsFormat(format!(
                "line {line_no}: digest must be 96 lowercase hex characters"
            )));
        }
        if !is_safe_release_filename(filename) {
            return Err(ReleaseVerifyError::InvalidChecksumsFormat(format!(
                "line {line_no}: unsafe or invalid release filename `{filename}`"
            )));
        }
        if !seen_names.insert(filename) {
            return Err(ReleaseVerifyError::InvalidChecksumsFormat(format!(
                "line {line_no}: duplicate filename `{filename}`"
            )));
        }
        entries.push(ReleaseChecksumEntry {
            sha384_hex: hex.to_string(),
            filename: filename.to_string(),
        });
    }

    if entries.is_empty() {
        return Err(ReleaseVerifyError::InvalidChecksumsFormat(
            "SHA384SUMS contains zero entries".into(),
        ));
    }
    Ok(entries)
}

#[must_use]
fn is_safe_release_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && name.bytes().all(|b| b.is_ascii_graphic())
}

/// Stream-hash a regular non-symlink file on disk into a 96-character lowercase SHA-384 hex string.
pub fn sha384_file_hex(path: &Path) -> Result<String, ReleaseVerifyError> {
    let lmeta = std::fs::symlink_metadata(path)
        .map_err(|e| ReleaseVerifyError::Io(format!("stat {}: {e}", path.display())))?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(ReleaseVerifyError::Io(format!(
            "{} must be a regular non-symlink file",
            path.display()
        )));
    }
    let mut file = File::open(path)
        .map_err(|e| ReleaseVerifyError::Io(format!("open {}: {e}", path.display())))?;
    let fmeta = file
        .metadata()
        .map_err(|e| ReleaseVerifyError::Io(format!("fstat {}: {e}", path.display())))?;
    if !fmeta.is_file() {
        return Err(ReleaseVerifyError::Io(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(ReleaseVerifyError::Io(format!(
                "{} changed concurrently during open",
                path.display()
            )));
        }
    }

    let mut hasher = Sha384Hasher::new();
    let mut buf = vec![0u8; SHA384_STREAM_CHUNK_BYTES];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| ReleaseVerifyError::Io(format!("read {}: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(&hasher.finish()))
}

/// Verify a single artifact file on disk against its expected 96-char lowercase SHA-384 hex digest
/// using constant-time byte comparison.
pub fn verify_file_sha384(
    path: &Path,
    filename: &str,
    expected_sha384_hex: &str,
) -> Result<String, ReleaseVerifyError> {
    let actual = sha384_file_hex(path)?;
    if !ct_eq(actual.as_bytes(), expected_sha384_hex.as_bytes()) {
        return Err(ReleaseVerifyError::HashMismatch {
            filename: filename.to_string(),
            expected: expected_sha384_hex.to_string(),
            actual,
        });
    }
    Ok(actual)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
