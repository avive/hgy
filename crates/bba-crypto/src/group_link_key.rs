//! Group direct-join invite link secret text form and deterministic ML-DSA-87 key derivation.
//!
//! A direct-join group invite link is split into two values that travel separately: the server's
//! bearer token (`grpinv_...`) and a 32-byte secret made locally in `hgy` that never reaches the
//! server. Neither secret prefix starts with `grpinv_`, so an older `hgy` refuses a secret pasted
//! where a token is expected before sending anything on the wire.
//!
//! The secret carries one of two prefixes:
//! - `grpsecn_`: a **named link**, made in a group with a roles statement in force whose signed
//!   join rule named this link's derived public key hash in a committed epoch.
//! - `grpsecu_`: an **unnamed link**, made where no roles statement was in force or whose join
//!   rule commit did not land when the link was created.
//!
//! From `(secret, group_id, group_owner_identity_hash)`, RFC 5869 HKDF-SHA-384 derives the 32-byte
//! FIPS 204 ML-DSA-87 seed (`salt = b"bba-group-link-key-v1"`, `info = group_id_be8 ||
//! group_owner_identity_hash_48`, `L = 32`). Binding the group owner's identity hash ensures a
//! copy of a group under another owner derives a different public key hash that does not match the
//! real link's entry in the join rule.
//!
//! The derivation parameters and the two text prefixes are final once released: links created by
//! one release must verify under every later release. A future change requires a new salt and
//! prefix.

use crate::{
    CryptoError, HkdfOutputLen, ML_DSA_87_SEED_BYTES, RootIdentity, ct_eq, random_bytes, sha384,
};
use aws_lc_rs::hkdf;
use bba_proto::{b64url_decode, b64url_encode};
use std::fmt;
use thiserror::Error;
use zeroize::Zeroizing;

/// Raw byte length of a group invite link secret.
pub const GROUP_INVITE_SECRET_BYTES: usize = 32;

/// Text prefix of a named group invite link secret (named in a committed signed join rule).
pub const GROUP_INVITE_SECRET_NAMED_PREFIX: &str = "grpsecn_";

/// Text prefix of an unnamed group invite link secret.
pub const GROUP_INVITE_SECRET_UNNAMED_PREFIX: &str = "grpsecu_";

/// Domain-separated RFC 5869 HKDF-SHA-384 salt for deriving a group invite link's ML-DSA-87 seed.
pub const GROUP_LINK_KEY_HKDF_SALT: &[u8] = b"bba-group-link-key-v1";

/// Exact canonical base64url (no padding) character length for 32 raw bytes (`ceil(32 * 4 / 3)`).
const GROUP_INVITE_SECRET_BODY_LEN: usize = 43;

/// Server-minted group invite bearer token prefix, detected here to give a clear swapped-argument
/// error when passed where a link secret is expected.
const GROUP_INVITE_TOKEN_PREFIX: &str = "grpinv_";

/// Upper bound on raw untrusted input accepted by [`parse_group_invite_secret`] before trimming or
/// decoding.
const MAX_GROUP_INVITE_SECRET_RAW_BYTES: usize = 128;

/// Validation failures when parsing a group invite link secret from CLI or user text.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GroupInviteSecretError {
    /// Input exceeds the maximum bounded byte length.
    #[error(
        "invite secret is too long (expected `{GROUP_INVITE_SECRET_NAMED_PREFIX}<43 chars>` or `{GROUP_INVITE_SECRET_UNNAMED_PREFIX}<43 chars>`)"
    )]
    TooLong,
    /// Input is empty or whitespace-only.
    #[error("invite secret must not be empty")]
    Empty,
    /// Caller passed a server invite bearer token (`grpinv_...`) where a link secret was expected.
    #[error(
        "expected an invite secret (`{GROUP_INVITE_SECRET_NAMED_PREFIX}...` or `{GROUP_INVITE_SECRET_UNNAMED_PREFIX}...`), got an invite token (`grpinv_...`); pass the token with `--invite-token` and the secret with `--invite-secret`"
    )]
    SwappedInviteToken,
    /// Prefix is neither `grpsecn_` nor `grpsecu_`.
    #[error(
        "invite secret must start with `{GROUP_INVITE_SECRET_NAMED_PREFIX}` (named link) or `{GROUP_INVITE_SECRET_UNNAMED_PREFIX}` (unnamed link)"
    )]
    UnknownPrefix,
    /// Encoded secret body is not 43 canonical base64url (no-padding) characters decoding to 32 bytes.
    #[error(
        "invite secret has invalid encoding (expected 43 base64url characters without padding after the prefix)"
    )]
    InvalidEncoding,
}

/// Parsed group invite link secret carrying its named/unnamed bit and zeroizing 32-byte key material.
pub struct ParsedGroupInviteSecret {
    named: bool,
    secret: Zeroizing<[u8; GROUP_INVITE_SECRET_BYTES]>,
}

impl ParsedGroupInviteSecret {
    /// Returns `true` for a named link (`grpsecn_`), `false` for an unnamed link (`grpsecu_`).
    #[must_use]
    pub const fn is_named(&self) -> bool {
        self.named
    }

    /// Borrow the raw 32-byte secret material.
    #[must_use]
    pub fn secret_bytes(&self) -> &[u8; GROUP_INVITE_SECRET_BYTES] {
        &self.secret
    }
}

impl PartialEq for ParsedGroupInviteSecret {
    fn eq(&self, other: &Self) -> bool {
        self.named == other.named && ct_eq(self.secret.as_slice(), other.secret.as_slice())
    }
}

impl Eq for ParsedGroupInviteSecret {}

impl fmt::Debug for ParsedGroupInviteSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedGroupInviteSecret")
            .field("named", &self.named)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Deterministic FIPS 204 ML-DSA-87 keypair derived from a group invite link secret, bound to one
/// group ID and one group owner's identity hash.
pub struct GroupLinkKeypair {
    keypair: RootIdentity,
    pubkey_sha384: [u8; 48],
}

impl GroupLinkKeypair {
    /// Raw 2,592-byte FIPS 204 ML-DSA-87 public key.
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        self.keypair.public_key_bytes()
    }

    /// SHA-384 digest of [`Self::public_key_bytes`], used to name the link in a signed join rule.
    #[must_use]
    pub const fn pubkey_sha384(&self) -> &[u8; 48] {
        &self.pubkey_sha384
    }

    /// Sign exact canonical bytes with the derived ML-DSA-87 keypair.
    pub fn sign_bytes(&self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.keypair.sign_bytes(data)
    }
}

impl fmt::Debug for GroupLinkKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut hash_hex = String::with_capacity(96);
        for b in self.pubkey_sha384 {
            let _ = fmt::Write::write_fmt(&mut hash_hex, format_args!("{b:02x}"));
        }
        f.debug_struct("GroupLinkKeypair")
            .field("seed", &"<redacted>")
            .field("pubkey_len", &self.public_key_bytes().len())
            .field("pubkey_sha384", &hash_hex)
            .finish()
    }
}

/// Generate a fresh 32-byte group invite link secret from the OS CSPRNG (`getrandom`).
pub fn generate_group_invite_secret()
-> Result<Zeroizing<[u8; GROUP_INVITE_SECRET_BYTES]>, CryptoError> {
    let raw = random_bytes::<GROUP_INVITE_SECRET_BYTES>()?;
    Ok(Zeroizing::new(raw))
}

/// Derive the deterministic ML-DSA-87 keypair for a direct-join group invite link:
/// `seed = HKDF-SHA-384(ikm = secret, salt = b"bba-group-link-key-v1", info = group_id_be8 ||
/// group_owner_identity_hash_48, L = 32)`.
pub fn derive_group_link_keypair(
    secret: &[u8; GROUP_INVITE_SECRET_BYTES],
    group_id: u64,
    group_owner_identity_hash: &[u8; 48],
) -> Result<GroupLinkKeypair, CryptoError> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA384, GROUP_LINK_KEY_HKDF_SALT);
    let prk = salt.extract(secret);
    let mut info = [0u8; 8 + 48];
    info[..8].copy_from_slice(&group_id.to_be_bytes());
    info[8..].copy_from_slice(group_owner_identity_hash);
    let info_slices = [info.as_slice()];
    let okm = prk
        .expand(&info_slices, HkdfOutputLen::<ML_DSA_87_SEED_BYTES>)
        .map_err(|_| CryptoError::MlDsaKeygen)?;
    let mut seed = Zeroizing::new([0u8; ML_DSA_87_SEED_BYTES]);
    okm.fill(&mut *seed).map_err(|_| CryptoError::MlDsaKeygen)?;
    let keypair = RootIdentity::from_seed(*seed)?;
    let pubkey_sha384 = sha384(keypair.public_key_bytes());
    Ok(GroupLinkKeypair {
        keypair,
        pubkey_sha384,
    })
}

/// Format a 32-byte group invite link secret as `grpsecn_<43 base64url chars>` (named) or
/// `grpsecu_<43 base64url chars>` (unnamed).
#[must_use]
pub fn format_group_invite_secret(
    secret: &[u8; GROUP_INVITE_SECRET_BYTES],
    named: bool,
) -> Zeroizing<String> {
    let prefix = if named {
        GROUP_INVITE_SECRET_NAMED_PREFIX
    } else {
        GROUP_INVITE_SECRET_UNNAMED_PREFIX
    };
    let encoded = Zeroizing::new(b64url_encode(secret));
    let mut out = Zeroizing::new(String::with_capacity(prefix.len() + encoded.len()));
    out.push_str(prefix);
    out.push_str(&encoded);
    out
}

/// Parse and strictly validate a group invite link secret (`grpsecn_...` or `grpsecu_...`).
///
/// Rejects oversized inputs before decoding, distinguishes a swapped server invite token
/// (`grpinv_...`) with [`GroupInviteSecretError::SwappedInviteToken`], and requires exact 43-char
/// canonical base64url (no padding, zero trailing bits) decoding to 32 bytes.
pub fn parse_group_invite_secret(
    raw: &str,
) -> Result<ParsedGroupInviteSecret, GroupInviteSecretError> {
    if raw.len() > MAX_GROUP_INVITE_SECRET_RAW_BYTES {
        return Err(GroupInviteSecretError::TooLong);
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(GroupInviteSecretError::Empty);
    }
    if trimmed
        .get(..GROUP_INVITE_TOKEN_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(GROUP_INVITE_TOKEN_PREFIX))
    {
        return Err(GroupInviteSecretError::SwappedInviteToken);
    }
    let (named, body) = if let Some(rest) = trimmed.strip_prefix(GROUP_INVITE_SECRET_NAMED_PREFIX) {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix(GROUP_INVITE_SECRET_UNNAMED_PREFIX) {
        (false, rest)
    } else {
        return Err(GroupInviteSecretError::UnknownPrefix);
    };
    if body.len() != GROUP_INVITE_SECRET_BODY_LEN
        || !body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(GroupInviteSecretError::InvalidEncoding);
    }
    let decoded =
        Zeroizing::new(b64url_decode(body).map_err(|_| GroupInviteSecretError::InvalidEncoding)?);
    let mut secret = Zeroizing::new([0u8; GROUP_INVITE_SECRET_BYTES]);
    if decoded.len() != GROUP_INVITE_SECRET_BYTES {
        return Err(GroupInviteSecretError::InvalidEncoding);
    }
    secret.copy_from_slice(&decoded);
    Ok(ParsedGroupInviteSecret { named, secret })
}

/// Returns `true` when `raw` (trimmed, within bounds) starts with either group invite link secret
/// prefix (`grpsecn_` or `grpsecu_`, case-insensitive), so `--invite-token` validators can report
/// a clear swapped-argument error when a secret is passed where a token is expected.
#[must_use]
pub fn is_group_invite_secret_prefix(raw: &str) -> bool {
    if raw.len() > MAX_GROUP_INVITE_SECRET_RAW_BYTES {
        return false;
    }
    let trimmed = raw.trim();
    trimmed
        .get(..GROUP_INVITE_SECRET_NAMED_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(GROUP_INVITE_SECRET_NAMED_PREFIX))
        || trimmed
            .get(..GROUP_INVITE_SECRET_UNNAMED_PREFIX.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(GROUP_INVITE_SECRET_UNNAMED_PREFIX))
}
