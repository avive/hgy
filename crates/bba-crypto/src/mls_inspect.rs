//! Server-safe public RFC 9420 PQ-MLS Delivery Service inspection and cryptographic
//! verification helpers: KeyPackage batch validation with lifetime and device-binding checks,
//! `GroupInfo` + `RatchetTree` cryptographic verification via `PublicGroup::from_external`,
//! Commit message framing inspection, and full server-side External Commit transition verification.

use crate::{
    BBA_PQ_MLS_CIPHERSUITE, CommitFacts, CryptoError, ExpectedMlsDeviceIdentity,
    GROUP_STATEMENTS_EXTENSION_TYPE, MlsDeviceBindingCredential, MlsParts, bounded_commit_parts,
    decode_group_statements, sha384, verify_bound_mls_credential,
};
use openmls::group::LeafNodeLifetimePolicy;
use openmls::messages::{ConfirmationTag, group_info::GroupInfo, proposals::Proposal};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _, Size as _, VLBytes};
use openmls::prelude::*;
use openmls_libcrux_crypto::Provider as LibcruxMlsProvider;
use openmls_traits::crypto::OpenMlsCrypto;
use std::collections::{HashMap, HashSet};

/// Hard upper bound on active non-blank device leaves accepted in any RFC 9420 `RatchetTree`.
pub const MAX_MLS_TREE_ACTIVE_LEAVES: usize = bba_proto::MAX_PQ_MLS_DEVICE_LEAVES as usize;

/// Hard upper bound on total `optional<Node>` entries (leaves + interior parents + blanks)
/// accepted in any RFC 9420 `RatchetTree` before invoking OpenMLS deserialization
/// (`2^13 - 1 = 8,191`, covering up to 4,096 leaf slots with zero blank-node OOM amplification).
pub const MAX_RATCHET_TREE_NODES: usize = 8_191;

/// Hard upper bound on RFC 9420 `Extension` entries inside any single `extensions<V>` vector.
pub const MAX_MLS_EXTENSIONS: usize = 64;

/// Hard upper bound on `ProposalOrRef` entries inside a single RFC 9420 `PublicMessage(Commit)`.
pub const MAX_MLS_COMMIT_PROPOSALS: usize = 4_096;

/// Hard upper bound on `UpdatePathNode` entries inside a single RFC 9420 `UpdatePath`
/// (tree height for `<= 8,191` nodes is `<= 12`).
pub const MAX_MLS_UPDATE_PATH_NODES: usize = 16;

/// Hard upper bound on `Welcome.encrypted_group_info` bytes. Because BBA Delivery Service groups
/// always set `use_ratchet_tree_extension(false)` and ship ratchet trees out-of-band, a legitimate
/// CNSA 2.0 Level-5 `GroupInfo` is ~6.5 KiB regardless of group size; capping at 64 KiB bounds
/// any embedded payload before decryption without touching MLS key schedule logic.
pub const MAX_WELCOME_ENCRYPTED_GROUP_INFO_BYTES: usize = 64 * 1024;

/// Zero-allocation cursor for pre-OpenMLS RFC 9420 TLS wire validation.
struct WireCursor<'a> {
    rest: &'a [u8],
}

impl<'a> WireCursor<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self { rest: raw }
    }

    fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    fn read_exact(&mut self, n: usize) -> Result<&'a [u8], CryptoError> {
        if self.rest.len() < n {
            return Err(CryptoError::Mls(
                "truncated TLS-serialized MLS structure".into(),
            ));
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    fn read_u8(&mut self) -> Result<u8, CryptoError> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, CryptoError> {
        let b = self.read_exact(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, CryptoError> {
        let b = self.read_exact(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, CryptoError> {
        let b = self.read_exact(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    /// Decode an RFC 9420 §2.1.2 canonical QUIC-style variable-length vector byte count (`<V>`).
    fn read_varint_len(&mut self) -> Result<usize, CryptoError> {
        let b0 = self.read_u8()?;
        match b0 >> 6 {
            0 => Ok(usize::from(b0 & 0x3f)),
            1 => {
                let b1 = self.read_u8()?;
                let v = usize::from(u16::from_be_bytes([b0 & 0x3f, b1]));
                if v < 64 {
                    return Err(CryptoError::Mls(
                        "non-canonical 2-byte TLS varint length".into(),
                    ));
                }
                Ok(v)
            }
            2 => {
                let tail = self.read_exact(3)?;
                let v_u32 = u32::from_be_bytes([b0 & 0x3f, tail[0], tail[1], tail[2]]);
                if v_u32 < 16_384 {
                    return Err(CryptoError::Mls(
                        "non-canonical 4-byte TLS varint length".into(),
                    ));
                }
                usize::try_from(v_u32)
                    .map_err(|_| CryptoError::Mls("TLS varint length overflows usize".into()))
            }
            _ => Err(CryptoError::Mls(
                "unsupported 8-byte TLS variable-length vector prefix".into(),
            )),
        }
    }

    fn read_vec(&mut self) -> Result<&'a [u8], CryptoError> {
        let len = self.read_varint_len()?;
        self.read_exact(len)
    }

    fn skip_vec(&mut self) -> Result<(), CryptoError> {
        let _ = self.read_vec()?;
        Ok(())
    }
}

fn validate_extensions_wire(ext_bytes: &[u8], allow_ratchet_tree: bool) -> Result<(), CryptoError> {
    let mut ext_cur = WireCursor::new(ext_bytes);
    let mut ext_count = 0usize;
    while !ext_cur.is_empty() {
        ext_count = ext_count.saturating_add(1);
        if ext_count > MAX_MLS_EXTENSIONS {
            return Err(CryptoError::Mls(format!(
                "MLS extensions vector exceeds maximum count ({MAX_MLS_EXTENSIONS})"
            )));
        }
        let ext_type = ext_cur.read_u16()?;
        let ext_data = ext_cur.read_vec()?;
        if ext_type == 0x0002 {
            if !allow_ratchet_tree {
                return Err(CryptoError::Mls(
                    "unexpected MLS ratchet_tree extension (0x0002) outside GroupInfo".into(),
                ));
            }
            let _ = validate_ratchet_tree_wire_bounds(ext_data)?;
        } else if ext_type == 0x0005 {
            // Reject `external_senders` (0x0005) everywhere pre-OpenMLS: BBA never uses
            // external senders, and OpenMLS eagerly parses its inner `Vec<ExternalSender>`
            // even in invalid positions like `LeafNode`, creating ~14-28x heap amplification.
            return Err(CryptoError::Mls(
                "unsupported MLS external_senders extension (0x0005)".into(),
            ));
        }
    }
    Ok(())
}

fn skip_leaf_node_wire(cur: &mut WireCursor<'_>) -> Result<(), CryptoError> {
    cur.skip_vec()?; // encryption_key<V>
    cur.skip_vec()?; // signature_key<V>
    // Credential (RFC 9420 §5.3): BBA strictly requires CredentialType::Basic (0x0001)
    // carrying `MlsDeviceBindingCredential`; reject X.509 (0x0002) and unknown variants
    // pre-OpenMLS so empty inner Certificate vectors cannot amplify allocations.
    let cred_type = cur.read_u16()?;
    if cred_type != 0x0001 {
        return Err(CryptoError::Mls(format!(
            "unsupported MLS LeafNode credential type 0x{cred_type:04x}; Basic (0x0001) required"
        )));
    }
    cur.skip_vec()?; // Basic identity<V>
    // Capabilities (RFC 9420 §7.2): versions, ciphersuites, extensions, proposals, credentials
    cur.skip_vec()?;
    cur.skip_vec()?;
    cur.skip_vec()?;
    cur.skip_vec()?;
    cur.skip_vec()?;
    // leaf_node_source (RFC 9420 §7.2)
    match cur.read_u8()? {
        1 => {
            let _ = cur.read_exact(16)?; // Lifetime { not_before: u64, not_after: u64 }
        }
        2 => {}               // update
        3 => cur.skip_vec()?, // commit parent_hash<V>
        other => {
            return Err(CryptoError::Mls(format!(
                "invalid MLS LeafNode source {other}"
            )));
        }
    }
    let leaf_ext = cur.read_vec()?; // extensions<V>
    validate_extensions_wire(leaf_ext, false)?;
    cur.skip_vec()?; // signature<V>
    Ok(())
}

fn skip_parent_node_wire(cur: &mut WireCursor<'_>) -> Result<(), CryptoError> {
    cur.skip_vec()?; // encryption_key<V>
    cur.skip_vec()?; // parent_hash<V>
    let unmerged = cur.read_vec()?; // unmerged_leaves<V> (u32 elements)
    if !unmerged.len().is_multiple_of(4) || unmerged.len() > MAX_MLS_TREE_ACTIVE_LEAVES * 4 {
        return Err(CryptoError::Mls(
            "MLS ParentNode unmerged_leaves exceeds active leaf cap or alignment".into(),
        ));
    }
    Ok(())
}

fn skip_key_package_body_wire(cur: &mut WireCursor<'_>) -> Result<(), CryptoError> {
    let kp_ver = cur.read_u16()?;
    if kp_ver != 0x0001 {
        return Err(CryptoError::Mls(format!(
            "unsupported MLS KeyPackage version 0x{kp_ver:04x}"
        )));
    }
    let _suite = cur.read_u16()?;
    cur.skip_vec()?; // init_key<V>
    skip_leaf_node_wire(cur)?;
    let kp_ext = cur.read_vec()?; // extensions<V>
    validate_extensions_wire(kp_ext, false)?;
    cur.skip_vec()?; // signature<V>
    Ok(())
}

/// Zero-allocation pre-OpenMLS validator over TLS-serialized RFC 9420 `RatchetTree`
/// (`optional<Node> ratchet_tree<V>`).
///
/// Enforces strict structural slot bounds BEFORE `RatchetTreeIn::tls_deserialize_exact` or
/// `PublicGroup::from_external` allocates `Vec<Option<Node>>` so a dense 1-byte-per-blank-node
/// payload (e.g. 2 MiB of `0x00` bytes) aborts immediately after `MAX_RATCHET_TREE_NODES` slots
/// with zero heap allocation instead of expanding into hundreds of MiB of blank nodes.
///
/// Returns `(total_nodes, non_blank_leaves)` on success.
pub fn validate_ratchet_tree_wire_bounds(raw: &[u8]) -> Result<(usize, usize), CryptoError> {
    let mut outer = WireCursor::new(raw);
    let tree_slice = outer.read_vec()?;
    if !outer.is_empty() {
        return Err(CryptoError::Mls(
            "trailing bytes after TLS-serialized RatchetTree vector".into(),
        ));
    }
    let mut cur = WireCursor::new(tree_slice);
    let mut total_nodes = 0usize;
    let mut non_blank_leaves = 0usize;
    let mut rightmost_non_blank_leaf: Option<usize> = None;
    while !cur.is_empty() {
        let node_idx = total_nodes;
        total_nodes = total_nodes.saturating_add(1);
        if total_nodes > MAX_RATCHET_TREE_NODES {
            return Err(CryptoError::Mls(format!(
                "MLS RatchetTree exceeds maximum node slot cap ({MAX_RATCHET_TREE_NODES})"
            )));
        }
        match cur.read_u8()? {
            0 => {}
            1 => match cur.read_u8()? {
                1 => {
                    if !node_idx.is_multiple_of(2) {
                        return Err(CryptoError::Mls(
                            "MLS RatchetTree contains LeafNode at odd parent index".into(),
                        ));
                    }
                    non_blank_leaves = non_blank_leaves.saturating_add(1);
                    if non_blank_leaves > MAX_MLS_TREE_ACTIVE_LEAVES {
                        return Err(CryptoError::Mls(format!(
                            "MLS RatchetTree exceeds maximum active leaf cap ({MAX_MLS_TREE_ACTIVE_LEAVES})"
                        )));
                    }
                    rightmost_non_blank_leaf = Some(node_idx / 2);
                    skip_leaf_node_wire(&mut cur)?;
                }
                2 => {
                    if node_idx.is_multiple_of(2) {
                        return Err(CryptoError::Mls(
                            "MLS RatchetTree contains ParentNode at even leaf index".into(),
                        ));
                    }
                    skip_parent_node_wire(&mut cur)?;
                }
                other => {
                    return Err(CryptoError::Mls(format!(
                        "invalid MLS RatchetTree node_type {other}"
                    )));
                }
            },
            other => {
                return Err(CryptoError::Mls(format!(
                    "invalid MLS RatchetTree optional<Node> discriminant {other}"
                )));
            }
        }
    }
    let Some(rightmost_leaf) = rightmost_non_blank_leaf else {
        return Err(CryptoError::Mls(
            "MLS RatchetTree contains zero non-blank leaves".into(),
        ));
    };
    let max_trimmed_nodes = rightmost_leaf
        .saturating_add(1)
        .next_power_of_two()
        .saturating_mul(2)
        .saturating_sub(1)
        .min(MAX_RATCHET_TREE_NODES);
    if total_nodes > max_trimmed_nodes {
        return Err(CryptoError::Mls(format!(
            "MLS RatchetTree contains excess trailing blank nodes ({total_nodes} > {max_trimmed_nodes})"
        )));
    }
    Ok((total_nodes, non_blank_leaves))
}

/// Zero-allocation pre-OpenMLS validator over a raw TLS-serialized RFC 9420 `GroupInfo` body
/// (without the 4-byte `MLSMessage` version/wire_format header — shared by outer `GroupInfo`
/// messages and decrypted `Welcome.encrypted_group_info` plaintext).
pub(crate) fn validate_group_info_body_wire_bounds(gi_body: &[u8]) -> Result<(), CryptoError> {
    let mut cur = WireCursor::new(gi_body);
    // GroupContext (RFC 9420 §8.1)
    let ctx_ver = cur.read_u16()?;
    if ctx_ver != 0x0001 {
        return Err(CryptoError::Mls(format!(
            "unsupported MLS GroupContext version 0x{ctx_ver:04x}"
        )));
    }
    let _suite = cur.read_u16()?;
    cur.skip_vec()?; // group_id<V>
    let _epoch = cur.read_u64()?;
    cur.skip_vec()?; // tree_hash<V>
    cur.skip_vec()?; // confirmed_transcript_hash<V>
    let ctx_ext = cur.read_vec()?; // GroupContext.extensions<V>
    validate_extensions_wire(ctx_ext, false)?;

    // GroupInfo.extensions<V> (RFC 9420 §12.4.3 / §17.3)
    let ext_bytes = cur.read_vec()?;
    validate_extensions_wire(ext_bytes, true)?;

    cur.skip_vec()?; // confirmation_tag<V>
    let _signer = cur.read_u32()?;
    cur.skip_vec()?; // signature<V>
    if !cur.is_empty() {
        return Err(CryptoError::Mls(
            "trailing bytes after TLS-serialized GroupInfo message".into(),
        ));
    }
    Ok(())
}

/// Zero-allocation pre-OpenMLS validator over TLS-serialized RFC 9420 `MLSMessage(GroupInfo)`.
/// Walks both `GroupContext.extensions` and `GroupInfo.extensions` and enforces
/// [`validate_ratchet_tree_wire_bounds`] on any inline `ratchet_tree` extension (`0x0002`)
/// BEFORE `MlsMessageIn::tls_deserialize_exact` can allocate a blank-node bomb.
pub fn validate_group_info_wire_bounds(gi_raw: &[u8]) -> Result<(), CryptoError> {
    let mut cur = WireCursor::new(gi_raw);
    let wire_ver = cur.read_u16()?;
    if wire_ver != 0x0001 {
        return Err(CryptoError::Mls(format!(
            "unsupported MLS wire protocol version 0x{wire_ver:04x}"
        )));
    }
    let wire_fmt = cur.read_u16()?;
    if wire_fmt != 0x0004 {
        return Err(CryptoError::Mls(format!(
            "expected MLS GroupInfo wire format (0x0004), got 0x{wire_fmt:04x}"
        )));
    }
    validate_group_info_body_wire_bounds(cur.rest)
}

/// Zero-copy borrowed view over a pre-validated RFC 9420 `MLSMessage(Welcome)` wire payload.
pub struct ParsedWelcomeWire<'a> {
    pub cipher_suite_raw: u16,
    /// `(new_member_kp_ref, kem_output, ciphertext)` slices for each `EncryptedGroupSecrets`.
    pub secrets: Vec<(&'a [u8], &'a [u8], &'a [u8])>,
    pub encrypted_group_info: &'a [u8],
}

/// Zero-allocation-guarded pre-OpenMLS validator over TLS-serialized RFC 9420 `MLSMessage(Welcome)`
/// (`wire_format == 0x0003`), rejecting non-Welcome messages (e.g. `GroupInfo` blank-node bombs
/// smuggled into a Welcome slot) and unbounded `EncryptedGroupSecrets` vectors (`> 2,000` entries)
/// BEFORE `MlsMessageIn::tls_deserialize_exact` runs.
pub fn validate_welcome_wire_bounds<'a>(
    raw: &'a [u8],
) -> Result<ParsedWelcomeWire<'a>, CryptoError> {
    let mut cur = WireCursor::new(raw);
    let wire_ver = cur.read_u16()?;
    if wire_ver != 0x0001 {
        return Err(CryptoError::Mls(format!(
            "unsupported MLS wire protocol version 0x{wire_ver:04x}"
        )));
    }
    let wire_fmt = cur.read_u16()?;
    if wire_fmt != 0x0003 {
        return Err(CryptoError::Mls(format!(
            "expected MLS Welcome wire format (0x0003), got 0x{wire_fmt:04x}"
        )));
    }
    let cipher_suite_raw = cur.read_u16()?;
    let secrets_slice = cur.read_vec()?;
    let mut sec_cur = WireCursor::new(secrets_slice);
    let mut secrets = Vec::new();
    while !sec_cur.is_empty() {
        if secrets.len() >= MAX_MLS_TREE_ACTIVE_LEAVES {
            return Err(CryptoError::Mls(format!(
                "MLS Welcome EncryptedGroupSecrets exceeds maximum leaf cap ({MAX_MLS_TREE_ACTIVE_LEAVES})"
            )));
        }
        let new_member = sec_cur.read_vec()?;
        let kem_output = sec_cur.read_vec()?;
        let ciphertext = sec_cur.read_vec()?;
        secrets.push((new_member, kem_output, ciphertext));
    }
    if secrets.is_empty() {
        return Err(CryptoError::Mls(
            "MLS Welcome contains zero EncryptedGroupSecrets".into(),
        ));
    }
    let encrypted_group_info = cur.read_vec()?;
    if encrypted_group_info.is_empty() {
        return Err(CryptoError::Mls(
            "MLS Welcome contains empty encrypted_group_info".into(),
        ));
    }
    if encrypted_group_info.len() > MAX_WELCOME_ENCRYPTED_GROUP_INFO_BYTES {
        return Err(CryptoError::Mls(format!(
            "MLS Welcome encrypted_group_info exceeds maximum size ({MAX_WELCOME_ENCRYPTED_GROUP_INFO_BYTES} bytes)"
        )));
    }
    if !cur.is_empty() {
        return Err(CryptoError::Mls(
            "trailing bytes after TLS-serialized Welcome message".into(),
        ));
    }
    Ok(ParsedWelcomeWire {
        cipher_suite_raw,
        secrets,
        encrypted_group_info,
    })
}

/// Append an RFC 9420 §2.1.2 variable-length TLS vector (`opaque<V>`).
fn push_tls_vec(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CryptoError> {
    let len = bytes.len();
    if len < 0x40 {
        out.push(len as u8);
    } else if len < 0x4000 {
        out.extend_from_slice(&(0x4000 | (len as u16)).to_be_bytes());
    } else if len < 0x4000_0000 {
        out.extend_from_slice(&(0x8000_0000 | (len as u32)).to_be_bytes());
    } else {
        return Err(CryptoError::Mls(
            "TLS variable-length vector exceeds RFC 9420 30-bit length bound".into(),
        ));
    }
    out.extend_from_slice(bytes);
    Ok(())
}

/// Split a shared multi-recipient TLS-serialized RFC 9420 `MLSMessage(Welcome)` into one
/// standalone `MLSMessage(Welcome)` per requested `KeyPackageRef` (carrying strictly that
/// recipient's `EncryptedGroupSecrets` alongside the shared `encrypted_group_info`).
///
/// Uploading one ~6.5 KiB per-device Welcome rather than duplicating the full multi-recipient
/// Welcome across N added devices keeps a 64-device add batch (~0.4 MiB decoded) well below
/// the server's 4 MiB aggregate Welcomes cap while avoiding leaking sibling `KeyPackageRef`s.
pub fn split_welcome_for_recipients(
    shared_welcome: &[u8],
    key_package_refs: &[&[u8]],
) -> Result<Vec<Vec<u8>>, CryptoError> {
    let parsed = validate_welcome_wire_bounds(shared_welcome)?;
    type WelcomeSecretTuple<'a> = (&'a [u8], &'a [u8], &'a [u8]);
    let mut by_kp_ref: HashMap<&[u8], WelcomeSecretTuple<'_>> =
        HashMap::with_capacity(parsed.secrets.len());
    for entry @ (new_member, _, _) in parsed.secrets {
        if by_kp_ref.insert(new_member, entry).is_some() {
            return Err(CryptoError::Mls(
                "MLS Welcome contains duplicate KeyPackageRef in EncryptedGroupSecrets".into(),
            ));
        }
    }
    let mut out_welcomes = Vec::with_capacity(key_package_refs.len());
    for &kp_ref in key_package_refs {
        let &(new_member, kem_output, ciphertext) = by_kp_ref.get(kp_ref).ok_or_else(|| {
            CryptoError::Mls(
                "MLS Welcome missing EncryptedGroupSecrets for requested KeyPackageRef".into(),
            )
        })?;
        let mut secret_entry = Vec::with_capacity(
            new_member
                .len()
                .saturating_add(kem_output.len())
                .saturating_add(ciphertext.len())
                .saturating_add(16),
        );
        push_tls_vec(&mut secret_entry, new_member)?;
        push_tls_vec(&mut secret_entry, kem_output)?;
        push_tls_vec(&mut secret_entry, ciphertext)?;

        let mut single = Vec::with_capacity(
            secret_entry
                .len()
                .saturating_add(parsed.encrypted_group_info.len())
                .saturating_add(16),
        );
        single.extend_from_slice(&0x0001u16.to_be_bytes());
        single.extend_from_slice(&0x0003u16.to_be_bytes());
        single.extend_from_slice(&parsed.cipher_suite_raw.to_be_bytes());
        push_tls_vec(&mut single, &secret_entry)?;
        push_tls_vec(&mut single, parsed.encrypted_group_info)?;
        out_welcomes.push(single);
    }
    Ok(out_welcomes)
}

/// Zero-allocation pre-OpenMLS validator over TLS-serialized RFC 9420 `MLSMessage(KeyPackage)`
/// blocking smuggled `ratchet_tree` (`0x0002`) extensions inside `LeafNode` or `KeyPackage`
/// before `MlsMessageIn::tls_deserialize_exact` allocates.
pub(crate) fn validate_key_package_wire_bounds(raw: &[u8]) -> Result<(), CryptoError> {
    let mut cur = WireCursor::new(raw);
    let wire_ver = cur.read_u16()?;
    if wire_ver != 0x0001 {
        return Err(CryptoError::Mls(format!(
            "unsupported MLS wire protocol version 0x{wire_ver:04x}"
        )));
    }
    let wire_fmt = cur.read_u16()?;
    if wire_fmt != 0x0005 {
        return Err(CryptoError::Mls(format!(
            "expected MLS KeyPackage wire format (0x0005), got 0x{wire_fmt:04x}"
        )));
    }
    skip_key_package_body_wire(&mut cur)?;
    if !cur.is_empty() {
        return Err(CryptoError::Mls(
            "trailing bytes after TLS-serialized KeyPackage message".into(),
        ));
    }
    Ok(())
}

/// Zero-copy parsed visible header fields of an RFC 9420 §6.3 `PrivateMessage` wire envelope.
pub(crate) struct ParsedPrivateMessageRef<'a> {
    pub(crate) group_id: &'a [u8],
    pub(crate) epoch: u64,
}

/// Zero-copy inspect of an RFC 9420 §6.3 `PrivateMessage(Application)` wire header, returning
/// `Some((group_id, epoch))` when valid and `None` otherwise.
#[must_use]
pub fn inspect_private_application_message_header(raw: &[u8]) -> Option<(&[u8], u64)> {
    validate_private_message_envelope(raw, 1)
        .ok()
        .map(|parsed| (parsed.group_id, parsed.epoch))
}

/// Zero-allocation RFC 9420 §6.3 `PrivateMessage` wire envelope parser validating exact wire
/// version (`0x0001`), wire format (`0x0002`), visible `content_type` (`1` Application, `3` Commit),
/// canonical TLS vector bounds, and zero trailing bytes before any OpenMLS deserialization.
pub(crate) fn validate_private_message_envelope(
    raw: &[u8],
    expected_content_type: u8,
) -> Result<ParsedPrivateMessageRef<'_>, CryptoError> {
    let mut cur = WireCursor::new(raw);
    let wire_ver = cur.read_u16()?;
    if wire_ver != 0x0001 {
        return Err(CryptoError::Mls(format!(
            "unsupported MLS wire protocol version 0x{wire_ver:04x}"
        )));
    }
    let wire_fmt = cur.read_u16()?;
    if wire_fmt != 0x0002 {
        return Err(CryptoError::Mls(format!(
            "expected MLS PrivateMessage (0x0002), got wire format 0x{wire_fmt:04x}"
        )));
    }
    let group_id = cur.read_vec()?;
    let epoch = cur.read_u64()?;
    let content_type = cur.read_u8()?;
    if content_type != expected_content_type {
        return Err(CryptoError::Mls(format!(
            "MLS PrivateMessage content_type mismatch: expected {expected_content_type}, got {content_type}"
        )));
    }
    cur.skip_vec()?; // authenticated_data
    cur.skip_vec()?; // encrypted_sender_data
    cur.skip_vec()?; // ciphertext
    if !cur.is_empty() {
        return Err(CryptoError::Mls(
            "trailing bytes after TLS-serialized PrivateMessage".into(),
        ));
    }
    Ok(ParsedPrivateMessageRef { group_id, epoch })
}

/// Zero-allocation structural validator over an RFC 9420 §12.4 `Commit` body (`proposals<V>` +
/// `optional<UpdatePath>`), enforcing proposal count, `UpdatePath` node/ciphertext counts,
/// extension count, `Basic`-only credentials, and forbidding smuggled `0x0002` `ratchet_tree`
/// extensions across BOTH `PublicMessage(Commit)` and decrypted `PrivateMessage(Commit)` payloads.
fn validate_commit_body_wire(cur: &mut WireCursor<'_>) -> Result<(), CryptoError> {
    // Commit.proposals<V> (RFC 9420 §12.4)
    let prop_bytes = cur.read_vec()?;
    let mut prop_cur = WireCursor::new(prop_bytes);
    let mut prop_count = 0usize;
    while !prop_cur.is_empty() {
        prop_count = prop_count.saturating_add(1);
        if prop_count > MAX_MLS_COMMIT_PROPOSALS {
            return Err(CryptoError::Mls(format!(
                "MLS Commit proposals vector exceeds maximum count ({MAX_MLS_COMMIT_PROPOSALS})"
            )));
        }
        match prop_cur.read_u8()? {
            1 => {
                // Inline Proposal (RFC 9420 §12.1)
                let prop_type = prop_cur.read_u16()?;
                match prop_type {
                    1 => skip_key_package_body_wire(&mut prop_cur)?, // Add
                    2 => skip_leaf_node_wire(&mut prop_cur)?,        // Update
                    3 => {
                        let _removed = prop_cur.read_u32()?;
                    } // Remove
                    4 => {
                        // PreSharedKey
                        match prop_cur.read_u8()? {
                            1 => prop_cur.skip_vec()?, // external psk_id<V>
                            2 => {
                                let _usage = prop_cur.read_u8()?;
                                prop_cur.skip_vec()?; // psk_group_id<V>
                                let _psk_epoch = prop_cur.read_u64()?;
                            }
                            other => {
                                return Err(CryptoError::Mls(format!(
                                    "invalid MLS PreSharedKey type {other}"
                                )));
                            }
                        }
                        prop_cur.skip_vec()?; // psk_nonce<V>
                    }
                    5 => {
                        // ReInit
                        prop_cur.skip_vec()?; // group_id<V>
                        let _ver = prop_cur.read_u16()?;
                        let _suite = prop_cur.read_u16()?;
                        let reinit_ext = prop_cur.read_vec()?;
                        validate_extensions_wire(reinit_ext, false)?;
                    }
                    6 => prop_cur.skip_vec()?, // ExternalInit kem_output<V>
                    7 => {
                        // GroupContextExtensions
                        let gce_ext = prop_cur.read_vec()?;
                        validate_extensions_wire(gce_ext, false)?;
                    }
                    other => {
                        return Err(CryptoError::Mls(format!(
                            "unsupported MLS Commit inline proposal type 0x{other:04x}"
                        )));
                    }
                }
            }
            2 => prop_cur.skip_vec()?, // ProposalRef<V>
            other => {
                return Err(CryptoError::Mls(format!(
                    "invalid MLS ProposalOrRef type {other}"
                )));
            }
        }
    }
    // optional<UpdatePath> path (RFC 9420 §12.4)
    match cur.read_u8()? {
        0 => {}
        1 => {
            skip_leaf_node_wire(cur)?;
            let nodes_slice = cur.read_vec()?;
            let mut nodes_cur = WireCursor::new(nodes_slice);
            let mut node_count = 0usize;
            while !nodes_cur.is_empty() {
                node_count = node_count.saturating_add(1);
                if node_count > MAX_MLS_UPDATE_PATH_NODES {
                    return Err(CryptoError::Mls(format!(
                        "MLS Commit UpdatePath exceeds maximum node count ({MAX_MLS_UPDATE_PATH_NODES})"
                    )));
                }
                nodes_cur.skip_vec()?; // encryption_key<V>
                let ct_slice = nodes_cur.read_vec()?;
                let mut ct_cur = WireCursor::new(ct_slice);
                let mut ct_count = 0usize;
                while !ct_cur.is_empty() {
                    ct_count = ct_count.saturating_add(1);
                    if ct_count > MAX_MLS_TREE_ACTIVE_LEAVES {
                        return Err(CryptoError::Mls(format!(
                            "MLS UpdatePathNode encrypted_path_secret exceeds maximum leaf cap ({MAX_MLS_TREE_ACTIVE_LEAVES})"
                        )));
                    }
                    ct_cur.skip_vec()?; // kem_output<V>
                    ct_cur.skip_vec()?; // ciphertext<V>
                }
            }
        }
        other => {
            return Err(CryptoError::Mls(format!(
                "invalid MLS Commit optional<UpdatePath> discriminant {other}"
            )));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommitWireMode {
    Any,
    PublicMember,
    PublicExternal,
}

/// Zero-allocation pre-OpenMLS validator over TLS-serialized RFC 9420 Commit messages
/// (`PublicMessage` or `PrivateMessage` with `ContentType::Commit`) rejecting any smuggled
/// `ratchet_tree` (`0x0002`) extension inside inline proposals or `UpdatePath.leaf_node` before
/// `MlsMessageIn::tls_deserialize_exact` allocates.
///
/// Returns the authenticated data of a `PublicMessage`, and nothing for a `PrivateMessage`. OpenMLS
/// shows it only for a commit that it could verify against its group.
pub(crate) fn validate_commit_message_wire_bounds(
    raw: &[u8],
    require_external_commit: bool,
) -> Result<&[u8], CryptoError> {
    let mode = if require_external_commit {
        CommitWireMode::PublicExternal
    } else {
        CommitWireMode::Any
    };
    validate_commit_message_wire_bounds_mode(raw, mode)
}

fn validate_commit_message_wire_bounds_mode(
    raw: &[u8],
    mode: CommitWireMode,
) -> Result<&[u8], CryptoError> {
    let mut cur = WireCursor::new(raw);
    let wire_ver = cur.read_u16()?;
    if wire_ver != 0x0001 {
        return Err(CryptoError::Mls(format!(
            "unsupported MLS wire protocol version 0x{wire_ver:04x}"
        )));
    }
    let wire_fmt = cur.read_u16()?;
    if wire_fmt == 0x0002 {
        match mode {
            CommitWireMode::PublicExternal => {
                return Err(CryptoError::Mls(
                    "expected MLS PublicMessage for External Commit, got PrivateMessage".into(),
                ));
            }
            CommitWireMode::PublicMember => {
                return Err(CryptoError::Mls(
                    "expected MLS PublicMessage for member Commit, got PrivateMessage".into(),
                ));
            }
            CommitWireMode::Any => {}
        }
        // Validate visible RFC 9420 §6.3 PrivateMessage framing and exact ContentType::Commit (3);
        // recipient merge paths additionally decrypt and structurally bound the inner Commit body
        // before handing the message to `MlsGroup::process_message`.
        let _ = validate_private_message_envelope(raw, 3)?;
        return Ok(&[]);
    }
    if wire_fmt != 0x0001 {
        return Err(CryptoError::Mls(format!(
            "expected MLS PublicMessage or PrivateMessage Commit, got wire format 0x{wire_fmt:04x}"
        )));
    }
    // FramedContent (RFC 9420 §6)
    cur.skip_vec()?; // group_id<V>
    let _epoch = cur.read_u64()?;
    let sender_type = cur.read_u8()?;
    match sender_type {
        1 | 2 => {
            let _idx = cur.read_u32()?;
        }
        3 | 4 => {}
        other => {
            return Err(CryptoError::Mls(format!(
                "invalid MLS FramedContent sender_type {other}"
            )));
        }
    }
    match mode {
        CommitWireMode::PublicExternal if sender_type != 4 => {
            return Err(CryptoError::Mls(
                "External Commit PublicMessage must have sender NewMemberCommit".into(),
            ));
        }
        CommitWireMode::PublicMember if sender_type != 1 => {
            return Err(CryptoError::Mls(
                "member Commit PublicMessage must have sender Member".into(),
            ));
        }
        _ => {}
    }
    let authenticated_data = cur.read_vec()?;
    let content_type = cur.read_u8()?;
    if content_type != 3 {
        return Err(CryptoError::Mls(
            "MLS PublicMessage must have content_type Commit".into(),
        ));
    }
    validate_commit_body_wire(&mut cur)?;
    // FramedContentAuthData: signature<V> + confirmation_tag<V> (for Commit)
    cur.skip_vec()?;
    cur.skip_vec()?;
    if sender_type == 1 {
        cur.skip_vec()?; // membership_tag<V>
    }
    if !cur.is_empty() {
        return Err(CryptoError::Mls(
            "trailing bytes after TLS-serialized PublicMessage Commit".into(),
        ));
    }
    Ok(authenticated_data)
}

/// Public RFC 9420 `KeyPackage` framing metadata inspected by the Delivery Service without
/// accessing any private key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsKeyPackageMeta {
    /// Deterministic SHA-384 reference over the TLS-serialized `KeyPackage` for single-use dedup.
    pub key_package_ref_sha384: [u8; 48],
    pub cipher_suite_raw: u16,
    pub is_last_resort: bool,
    /// RFC 9420 `Lifetime.not_before` in Unix seconds.
    pub not_before_secs: u64,
    /// RFC 9420 `Lifetime.not_after` in Unix seconds.
    pub not_after_secs: u64,
}

/// Public RFC 9420 `GroupInfo` framing metadata inspected by the Delivery Service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsGroupInfoMeta {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub cipher_suite_raw: u16,
    pub has_inline_ratchet_tree: bool,
}

/// Parsed non-blank leaf identity and raw credential material extracted from a verified RFC 9420
/// `RatchetTree`, enabling the Delivery Service to verify EVERY leaf's BBA
/// [`MlsDeviceBindingCredential`] against registered device signing public keys and enforce
/// KeyPackage lifetime validity on newly added leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsTreeLeafCredential {
    pub agent_id: u64,
    pub device_id: u64,
    pub credential_bytes: Vec<u8>,
    pub mls_signature_key: Vec<u8>,
    /// `(not_before, not_after)` Unix seconds when the leaf originated from a KeyPackage
    /// (`LeafNodeSource::KeyPackage(lifetime)`), or `None` for `Update`/`Commit` leaves.
    pub key_package_lifetime: Option<(u64, u64)>,
}

/// Cryptographically verified RFC 9420 `GroupInfo` + `RatchetTree` bundle validated via
/// OpenMLS `PublicGroup::from_external` (verifying tree integrity, unique keys, `GroupInfo`
/// MLS signature, `tree_hash` binding, `external_pub` extension, unique BBA device leaves,
/// canonical `GroupContext`, and `ConfirmationTag`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsGroupInfoVerified {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub cipher_suite_raw: u16,
    pub has_inline_ratchet_tree: bool,
    pub tree_hash: Vec<u8>,
    /// Complete TLS-serialized RFC 9420 `GroupContext` (version, ciphersuite, group_id, epoch,
    /// tree_hash, confirmed_transcript_hash, extensions).
    pub group_context_bytes: Vec<u8>,
    /// Deterministic SHA-384 digest over `group_context_bytes`.
    pub group_context_sha384: [u8; 48],
    /// Join-critical `external_pub` bytes from the `GroupInfo` extension.
    pub external_pub_bytes: Vec<u8>,
    /// TLS-serialized RFC 9420 `ConfirmationTag` from the verified `GroupInfo`.
    pub confirmation_tag_bytes: Vec<u8>,
    /// Domain-separated SHA-384 digest binding ALL join-critical `GroupInfo` fields
    /// (`GroupContext`, `external_pub`, and `ConfirmationTag`) for same-epoch fork detection and
    /// External Commit parent CAS.
    pub join_state_sha384: [u8; 48],
    /// Exact number of occupied non-blank leaves in the verified `RatchetTree`.
    pub leaf_count: usize,
    /// Unique `(agent_id, device_id)` identities extracted from every non-blank leaf's BBA
    /// `MlsDeviceBindingCredential` in the verified `RatchetTree`.
    pub member_devices: Vec<(u64, u64)>,
    /// Full leaf credential payloads for server-side verification against registered device keys.
    pub member_leaf_credentials: Vec<MlsTreeLeafCredential>,
    pub signer_credential_bytes: Vec<u8>,
    pub signer_signature_key: Vec<u8>,
    /// The group's signed statements that the `GroupInfo` carries, not verified yet. Empty when it
    /// carries none.
    pub statements: MlsParts,
}

/// Public RFC 9420 External Commit `PublicMessage` framing metadata inspected by the Delivery Service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsExternalCommitMeta {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    /// The parts that the commit carries, within the limits. Nothing in them is verified.
    pub parts: MlsParts,
}

/// Public RFC 9420 Commit message framing metadata (`PublicMessage` or `PrivateMessage`)
/// inspected by the Delivery Service without decrypting application payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsCommitMessageMeta {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub is_public: bool,
    /// The parts that a `PublicMessage` carries, within the limits. Neither the commit's signature
    /// nor what they say is verified. Empty for a `PrivateMessage`.
    pub parts: MlsParts,
}

/// Result of full server-side cryptographic verification of an RFC 9420 External Commit against
/// the channel's current `GroupInfo` + `RatchetTree` and the joining HTTP caller's identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsExternalCommitVerified {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub new_epoch: u64,
    pub new_tree_hash: Vec<u8>,
    /// SHA-384 digest of the verified parent `GroupContext`.
    pub parent_group_context_sha384: [u8; 48],
    /// SHA-384 digest of the verified successor `GroupContext`.
    pub new_group_context_sha384: [u8; 48],
    /// Full join-critical fingerprint (`GroupContext`, `external_pub`, `ConfirmationTag`) of the
    /// verified parent `GroupInfo` bound into the committing CAS tx.
    pub parent_join_state_sha384: [u8; 48],
    /// Full join-critical fingerprint (`GroupContext`, `external_pub`, `ConfirmationTag`) of the
    /// verified successor `GroupInfo`.
    pub new_join_state_sha384: [u8; 48],
    pub new_leaf_count: usize,
    /// Unique `(agent_id, device_id)` leaf identities in the verified successor `RatchetTree`.
    pub new_member_devices: Vec<(u64, u64)>,
    /// Full successor leaf credential payloads for server-side verification against registered keys.
    pub new_member_leaf_credentials: Vec<MlsTreeLeafCredential>,
    pub removed_self_leaf: bool,
    /// What the commit does and carries, for [`crate::check_group_commit`].
    pub facts: CommitFacts,
    /// The group's signed statements in the successor `GroupInfo`, not verified yet. The next device
    /// that joins by itself takes them from there.
    pub new_statements: MlsParts,
}

/// Upper size cap (4 MiB) on a serialized RFC 9420 MLS group Commit message (member Commit or
/// External Commit) accepted by the Delivery Service and `hgy` CLI, sizing for bulk device-add
/// commits on 2,000-device PQ-MLS groups while failing closed before TLS deserialization allocates.
pub const MAX_MLS_GROUP_COMMIT_BYTES: usize = bba_proto::MAX_MLS_GROUP_COMMIT_BYTES;

/// Upper size cap on a serialized member `PublicMessage(Commit)` accepted by
/// [`inspect_and_verify_member_commit`], matching [`MAX_MLS_GROUP_COMMIT_BYTES`] (4 MiB) so
/// standalone callers fail closed before TLS deserialization allocates.
pub const MAX_MLS_MEMBER_COMMIT_BYTES: usize = MAX_MLS_GROUP_COMMIT_BYTES;

/// Result of server-side signature-authenticated and structural verification of a member RFC 9420
/// `PublicMessage(Commit)` against the channel's current `GroupInfo` + `RatchetTree`, the HTTP
/// caller's registered device identity, and the paired successor `GroupInfo'` + `RatchetTree'`.
///
/// Because the server holds zero MLS epoch secrets, this verifies signatures, tree transitions,
/// proposal structure, and consistency between the commit and `GroupInfo'`. `membership_tag` and
/// `ConfirmationTag` MAC values and HPKE path-secret ciphertexts are verified by honest members on
/// merge, while `new_group_info.external_pub` is exercised on subsequent External Commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsMemberCommitVerified {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub new_epoch: u64,
    pub new_tree_hash: Vec<u8>,
    /// SHA-384 digest of the verified parent `GroupContext`.
    pub parent_group_context_sha384: [u8; 48],
    /// SHA-384 digest of the verified successor `GroupContext`.
    pub new_group_context_sha384: [u8; 48],
    /// Full join-critical fingerprint (`GroupContext`, `external_pub`, `ConfirmationTag`) of the
    /// verified parent `GroupInfo` bound into the committing CAS tx.
    pub parent_join_state_sha384: [u8; 48],
    /// Full join-critical fingerprint (`GroupContext`, `external_pub`, `ConfirmationTag`) of the
    /// verified successor `GroupInfo`.
    pub new_join_state_sha384: [u8; 48],
    pub new_leaf_count: usize,
    /// Unique `(agent_id, device_id)` leaf identities in the verified successor `RatchetTree`.
    pub new_member_devices: Vec<(u64, u64)>,
    /// Full successor leaf credential payloads for server-side verification against registered keys.
    pub new_member_leaf_credentials: Vec<MlsTreeLeafCredential>,
    /// Exact `(agent_id, device_id)` pairs added by `Add` proposals in this commit.
    pub added_devices: Vec<(u64, u64)>,
    /// Exact `(agent_id, device_id)` pairs removed by `Remove` proposals in this commit
    /// (resolved from `current_pg`'s pre-commit ratchet tree).
    pub removed_devices: Vec<(u64, u64)>,
    /// What the commit does and carries, for [`crate::check_group_commit`].
    pub facts: CommitFacts,
    /// The group's signed statements in the successor `GroupInfo`, not verified yet. The next device
    /// that joins by itself takes them from there.
    pub new_statements: MlsParts,
}

/// Validate that `pk_bytes` is accepted by the OpenMLS crypto provider as a valid RFC 9180 HPKE
/// public key for `suite` (OpenMLS represents `HpkePublicKey` as opaque `VLBytes`, so wire
/// presence alone does not prove KEM encapsulation acceptance by the provider). This checks
/// public-key validity without accessing private epoch secrets.
fn validate_hpke_public_key(
    crypto: &impl OpenMlsCrypto,
    suite: Ciphersuite,
    pk_bytes: &[u8],
    label: &str,
) -> Result<(), CryptoError> {
    crypto
        .hpke_setup_sender_and_export(
            suite.hpke_config(),
            pk_bytes,
            b"",
            b"MLS 1.0 external init secret",
            suite.hash_length(),
        )
        .map_err(|e| {
            CryptoError::Mls(format!(
                "{label} is not a valid HPKE public key for ciphersuite {suite:?}: {e:?}"
            ))
        })?;
    Ok(())
}

/// Extract the leading TLS `opaque<V>` field from a TLS-serialized OpenMLS struct whose first
/// RFC 9420 wire field is `HPKEPublicKey` (`EncryptionKey` or `ParentNode`).
fn extract_leading_hpke_key_bytes(tls_encoded: &[u8], label: &str) -> Result<Vec<u8>, CryptoError> {
    let mut cursor = tls_encoded;
    let raw = VLBytes::tls_deserialize(&mut cursor)
        .map_err(|e| CryptoError::Mls(format!("failed to decode {label} HPKE key bytes: {e:?}")))?;
    Ok(raw.as_slice().to_vec())
}

fn inspect_mls_key_package_with_provider(
    provider: &LibcruxMlsProvider,
    raw: &[u8],
    expected_owner: Option<&ExpectedMlsDeviceIdentity>,
    now_secs: Option<u64>,
) -> Result<MlsKeyPackageMeta, CryptoError> {
    validate_key_package_wire_bounds(raw)?;
    let msg_in = MlsMessageIn::tls_deserialize_exact(raw)
        .map_err(|e| CryptoError::Mls(format!("invalid TLS-serialized KeyPackage: {e:?}")))?;
    let kp_in = match msg_in.extract() {
        MlsMessageBodyIn::KeyPackage(kp) => kp,
        other => {
            return Err(CryptoError::Mls(format!(
                "expected MLS KeyPackage message, got {other:?}"
            )));
        }
    };
    let kp = match now_secs {
        Some(now) => {
            let kp = kp_in
                .validate_with_lifetime_policy(
                    provider.crypto(),
                    ProtocolVersion::Mls10,
                    LeafNodeLifetimePolicy::Skip,
                )
                .map_err(|e| {
                    CryptoError::Mls(format!("invalid KeyPackage signature or format: {e:?}"))
                })?;
            let lt = kp.life_time();
            if !lt.has_acceptable_range() {
                return Err(CryptoError::Mls(
                    "KeyPackage lifetime range exceeds RFC 9420 maximum".into(),
                ));
            }
            if now < lt.not_before() || now >= lt.not_after() {
                return Err(CryptoError::Mls(format!(
                    "KeyPackage lifetime [{}, {}) is not valid at {now}",
                    lt.not_before(),
                    lt.not_after()
                )));
            }
            kp
        }
        None => kp_in
            .validate(provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|e| {
                CryptoError::Mls(format!("invalid KeyPackage signature or format: {e:?}"))
            })?,
    };
    let suite_raw: u16 = kp.ciphersuite().into();
    let expected_suite_raw: u16 = BBA_PQ_MLS_CIPHERSUITE.into();
    if suite_raw != expected_suite_raw {
        return Err(CryptoError::Mls(format!(
            "unsupported MLS KeyPackage ciphersuite 0x{suite_raw:04x}"
        )));
    }
    validate_hpke_public_key(
        provider.crypto(),
        kp.ciphersuite(),
        kp.hpke_init_key().as_slice(),
        "KeyPackage hpke_init_key",
    )?;
    let leaf_enc_tls = kp
        .leaf_node()
        .encryption_key()
        .tls_serialize_detached()
        .map_err(|e| {
            CryptoError::Mls(format!(
                "serialize KeyPackage leaf encryption_key failed: {e:?}"
            ))
        })?;
    let leaf_enc_pk =
        extract_leading_hpke_key_bytes(&leaf_enc_tls, "KeyPackage leaf encryption_key")?;
    validate_hpke_public_key(
        provider.crypto(),
        kp.ciphersuite(),
        &leaf_enc_pk,
        "KeyPackage leaf encryption_key",
    )?;
    if let Some(owner) = expected_owner {
        let leaf = kp.leaf_node();
        verify_bound_mls_credential(
            leaf.credential().serialized_content(),
            owner.agent_id,
            owner.device_id,
            &owner.device_signing_pubkey,
            leaf.signature_key().as_slice(),
        )?;
    }
    let lt = kp.life_time();
    let key_package_ref_sha384 = sha384(raw);
    Ok(MlsKeyPackageMeta {
        key_package_ref_sha384,
        cipher_suite_raw: suite_raw,
        is_last_resort: kp.last_resort(),
        not_before_secs: lt.not_before(),
        not_after_secs: lt.not_after(),
    })
}

/// Inspect a TLS-serialized RFC 9420 `KeyPackage` (`MlsMessageIn::KeyPackage`), validating its
/// wire framing, CNSA 2.0 Level-5 ciphersuite, RFC 9420 `Lifetime`, and `LastResort` flag.
pub fn inspect_mls_key_package(raw: &[u8]) -> Result<MlsKeyPackageMeta, CryptoError> {
    let provider = LibcruxMlsProvider::new()
        .map_err(|e| CryptoError::Mls(format!("init crypto failed: {e:?}")))?;
    inspect_mls_key_package_with_provider(&provider, raw, None, None)
}

/// Batch-inspect TLS-serialized RFC 9420 `KeyPackage`s using a single `LibcruxMlsProvider`
/// instance, checking CNSA 2.0 Level-5 ciphersuite, `is_last_resort` parity, RFC 9420 `Lifetime`
/// validity at `now_secs`, and (when provided) cryptographic BBA device-credential binding.
pub fn inspect_mls_key_packages_batch(
    items: &[(&[u8], bool)],
    expected_owner: Option<&ExpectedMlsDeviceIdentity>,
    now_secs: u64,
) -> Result<Vec<MlsKeyPackageMeta>, CryptoError> {
    let provider = LibcruxMlsProvider::new()
        .map_err(|e| CryptoError::Mls(format!("init crypto failed: {e:?}")))?;
    let mut out = Vec::with_capacity(items.len());
    for (idx, (raw, expected_last_resort)) in items.iter().enumerate() {
        let meta =
            inspect_mls_key_package_with_provider(&provider, raw, expected_owner, Some(now_secs))
                .map_err(|e| CryptoError::Mls(format!("key_packages[{idx}]: {e}")))?;
        if meta.is_last_resort != *expected_last_resort {
            return Err(CryptoError::Mls(format!(
                "key_packages[{idx}] is_last_resort flag does not match RFC 9420 LastResort extension"
            )));
        }
        out.push(meta);
    }
    Ok(out)
}

/// Inspect a TLS-serialized RFC 9420 `GroupInfo` (`MlsMessageIn::GroupInfo`), extracting its
/// unencrypted `group_id`, `epoch`, `ciphersuite`, and whether an inline ratchet tree is present.
pub fn inspect_mls_group_info(raw: &[u8]) -> Result<MlsGroupInfoMeta, CryptoError> {
    validate_group_info_wire_bounds(raw)?;
    let msg_in = MlsMessageIn::tls_deserialize_exact(raw)
        .map_err(|e| CryptoError::Mls(format!("invalid TLS-serialized GroupInfo: {e:?}")))?;
    let vgi = match msg_in.extract() {
        MlsMessageBodyIn::GroupInfo(gi) => gi,
        other => {
            return Err(CryptoError::Mls(format!(
                "expected MLS GroupInfo message, got {other:?}"
            )));
        }
    };
    let suite_raw: u16 = vgi.ciphersuite().into();
    let expected_suite_raw: u16 = BBA_PQ_MLS_CIPHERSUITE.into();
    if suite_raw != expected_suite_raw {
        return Err(CryptoError::Mls(format!(
            "unsupported MLS GroupInfo ciphersuite 0x{suite_raw:04x}"
        )));
    }
    Ok(MlsGroupInfoMeta {
        group_id: vgi.group_id().as_slice().to_vec(),
        epoch: vgi.epoch().as_u64(),
        cipher_suite_raw: suite_raw,
        has_inline_ratchet_tree: vgi.extensions().ratchet_tree().is_some(),
    })
}

/// Validate a TLS-serialized out-of-band RFC 9420 `RatchetTreeIn`.
pub fn inspect_ratchet_tree(raw: &[u8]) -> Result<RatchetTreeIn, CryptoError> {
    let _ = validate_ratchet_tree_wire_bounds(raw)?;
    RatchetTreeIn::tls_deserialize_exact(raw)
        .map_err(|e| CryptoError::Mls(format!("invalid TLS-serialized RatchetTree: {e:?}")))
}

fn load_verified_public_group(
    provider: &LibcruxMlsProvider,
    gi_raw: &[u8],
    external_tree_raw: Option<&[u8]>,
) -> Result<(PublicGroup, GroupInfo, bool), CryptoError> {
    validate_group_info_wire_bounds(gi_raw)?;
    let msg_in = MlsMessageIn::tls_deserialize_exact(gi_raw)
        .map_err(|e| CryptoError::Mls(format!("invalid TLS-serialized GroupInfo: {e:?}")))?;
    let vgi = match msg_in.extract() {
        MlsMessageBodyIn::GroupInfo(gi) => gi,
        other => {
            return Err(CryptoError::Mls(format!(
                "expected MLS GroupInfo message, got {other:?}"
            )));
        }
    };
    let suite_raw: u16 = vgi.ciphersuite().into();
    let expected_suite_raw: u16 = BBA_PQ_MLS_CIPHERSUITE.into();
    if suite_raw != expected_suite_raw {
        return Err(CryptoError::Mls(format!(
            "unsupported MLS GroupInfo ciphersuite 0x{suite_raw:04x}"
        )));
    }
    let has_inline = vgi.extensions().ratchet_tree().is_some();
    let tree_in = match (has_inline, external_tree_raw) {
        (true, Some(_)) => {
            return Err(CryptoError::Mls(
                "GroupInfo carries an inline RatchetTree extension; omit redundant ratchet_tree_b64"
                    .into(),
            ));
        }
        (false, None) => {
            return Err(CryptoError::Mls(
                "GroupInfo must carry an inline RatchetTree extension or be paired with ratchet_tree_b64"
                    .into(),
            ));
        }
        (true, None) => vgi
            .extensions()
            .ratchet_tree()
            .ok_or_else(|| CryptoError::Mls("missing inline RatchetTree extension".into()))?
            .ratchet_tree()
            .clone(),
        (false, Some(raw_tree)) => inspect_ratchet_tree(raw_tree)?,
    };
    let (public_group, group_info) = PublicGroup::from_external_with_lifetime_policy(
        provider.crypto(),
        provider.storage(),
        tree_in,
        vgi,
        ProposalStore::default(),
        LeafNodeLifetimePolicy::Skip,
    )
    .map_err(|e| {
        CryptoError::Mls(format!(
            "GroupInfo / RatchetTree cryptographic verification failed: {e:?}"
        ))
    })?;
    if public_group
        .group_context()
        .extensions()
        .iter()
        .next()
        .is_some()
    {
        return Err(CryptoError::Mls(
            "GroupContext extensions are forbidden in BBA PQ-MLS groups".into(),
        ));
    }
    let external_pub = group_info
        .extensions()
        .external_pub()
        .ok_or_else(|| {
            CryptoError::Mls("GroupInfo is missing required RFC 9420 external_pub extension".into())
        })?
        .external_pub();
    let suite = public_group.ciphersuite();
    validate_hpke_public_key(
        provider.crypto(),
        suite,
        external_pub.as_slice(),
        "GroupInfo external_pub",
    )?;
    // Validate that every non-blank leaf and parent HPKE encryption key in the RatchetTree is
    // accepted by the OpenMLS crypto provider for the pinned ciphersuite so a resyncing member's
    // UpdatePath path_secret encapsulation cannot fail on malformed public keys (server remains
    // secret-blind and does not verify private-key ownership).
    let exported_tree = public_group.export_ratchet_tree();
    for leaf in exported_tree.leaves() {
        let leaf_enc_tls = leaf
            .encryption_key()
            .tls_serialize_detached()
            .map_err(|e| {
                CryptoError::Mls(format!(
                    "serialize RatchetTree leaf encryption_key failed: {e:?}"
                ))
            })?;
        let leaf_enc_pk =
            extract_leading_hpke_key_bytes(&leaf_enc_tls, "RatchetTree leaf encryption_key")?;
        validate_hpke_public_key(
            provider.crypto(),
            suite,
            &leaf_enc_pk,
            "RatchetTree leaf encryption_key",
        )?;
    }
    for parent in exported_tree.parents() {
        let parent_tls = parent.tls_serialize_detached().map_err(|e| {
            CryptoError::Mls(format!("serialize RatchetTree parent node failed: {e:?}"))
        })?;
        let parent_enc_pk =
            extract_leading_hpke_key_bytes(&parent_tls, "RatchetTree parent encryption_key")?;
        validate_hpke_public_key(
            provider.crypto(),
            suite,
            &parent_enc_pk,
            "RatchetTree parent encryption_key",
        )?;
    }
    Ok((public_group, group_info, has_inline))
}

/// Compute the deterministic domain-separated SHA-384 digest binding ALL join-critical
/// `GroupInfo` fields (`GroupContext`, `external_pub`, and `ConfirmationTag`) so same-epoch
/// parameter substitution cannot evade fork detection or External Commit parent CAS while still
/// permitting valid re-signatures by another active member of the exact same epoch state.
#[must_use]
pub fn mls_group_info_state_sha384(
    group_context_bytes: &[u8],
    external_pub_bytes: &[u8],
    confirmation_tag_bytes: &[u8],
) -> [u8; 48] {
    const DOMAIN: &[u8] = b"bba-mls-group-info-state-v1\0";
    let mut buf = Vec::with_capacity(
        DOMAIN.len()
            + 12
            + group_context_bytes.len()
            + external_pub_bytes.len()
            + confirmation_tag_bytes.len(),
    );
    buf.extend_from_slice(DOMAIN);
    buf.extend_from_slice(&(group_context_bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(group_context_bytes);
    buf.extend_from_slice(&(external_pub_bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(external_pub_bytes);
    buf.extend_from_slice(&(confirmation_tag_bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(confirmation_tag_bytes);
    sha384(&buf)
}

/// Compute the deterministic SHA-384 digest of the TLS-serialized RFC 9420 `GroupContext`
/// embedded in a `GroupInfo` message (fast header-only check that never decodes an external
/// `RatchetTree`).
pub fn inspect_mls_group_info_context_sha384(gi_raw: &[u8]) -> Result<[u8; 48], CryptoError> {
    validate_group_info_wire_bounds(gi_raw)?;
    let msg_in = MlsMessageIn::tls_deserialize_exact(gi_raw)
        .map_err(|e| CryptoError::Mls(format!("invalid TLS-serialized GroupInfo: {e:?}")))?;
    let vgi = match msg_in.extract() {
        MlsMessageBodyIn::GroupInfo(gi) => gi,
        other => {
            return Err(CryptoError::Mls(format!(
                "expected MLS GroupInfo message, got {other:?}"
            )));
        }
    };
    let ctx_bytes = vgi
        .group_context()
        .tls_serialize_detached()
        .map_err(|e| CryptoError::Mls(format!("serialize GroupContext failed: {e:?}")))?;
    Ok(sha384(&ctx_bytes))
}

/// Compute the header-only join-critical `GroupInfo` fingerprint binding `GroupContext`,
/// `external_pub`, AND `ConfirmationTag` without decoding any out-of-band `RatchetTree`, for
/// transactional same-epoch fork detection and External Commit parent CAS.
pub fn inspect_mls_group_info_state_sha384(gi_raw: &[u8]) -> Result<[u8; 48], CryptoError> {
    validate_group_info_wire_bounds(gi_raw)?;
    let msg_in = MlsMessageIn::tls_deserialize_exact(gi_raw)
        .map_err(|e| CryptoError::Mls(format!("invalid TLS-serialized GroupInfo: {e:?}")))?;
    let vgi = match msg_in.extract() {
        MlsMessageBodyIn::GroupInfo(gi) => gi,
        other => {
            return Err(CryptoError::Mls(format!(
                "expected MLS GroupInfo message, got {other:?}"
            )));
        }
    };
    let ctx_bytes = vgi
        .group_context()
        .tls_serialize_detached()
        .map_err(|e| CryptoError::Mls(format!("serialize GroupContext failed: {e:?}")))?;
    let ext_pub = vgi
        .extensions()
        .external_pub()
        .ok_or_else(|| {
            CryptoError::Mls("GroupInfo is missing required external_pub extension".into())
        })?
        .external_pub()
        .as_slice();
    let vgi_bytes = vgi
        .tls_serialize_detached()
        .map_err(|e| CryptoError::Mls(format!("serialize VerifiableGroupInfo failed: {e:?}")))?;
    let ext_len = vgi.extensions().tls_serialized_len();
    let conf_offset = ctx_bytes
        .len()
        .checked_add(ext_len)
        .ok_or_else(|| CryptoError::Mls("GroupInfo header offset overflow".into()))?;
    let mut rest = vgi_bytes
        .get(conf_offset..)
        .ok_or_else(|| CryptoError::Mls("GroupInfo truncated before ConfirmationTag".into()))?;
    let conf_tag = ConfirmationTag::tls_deserialize(&mut rest)
        .map_err(|e| CryptoError::Mls(format!("deserialize ConfirmationTag failed: {e:?}")))?;
    let signer_bytes = vgi
        .signer()
        .tls_serialize_detached()
        .map_err(|e| CryptoError::Mls(format!("serialize GroupInfo signer failed: {e:?}")))?;
    if !rest.starts_with(&signer_bytes) {
        return Err(CryptoError::Mls(
            "GroupInfo wire layout mismatch after ConfirmationTag".into(),
        ));
    }
    let conf_tag_bytes = conf_tag
        .tls_serialize_detached()
        .map_err(|e| CryptoError::Mls(format!("serialize ConfirmationTag failed: {e:?}")))?;
    Ok(mls_group_info_state_sha384(
        &ctx_bytes,
        ext_pub,
        &conf_tag_bytes,
    ))
}

type CollectedMemberLeaves = (Vec<(u64, u64)>, Vec<MlsTreeLeafCredential>);

fn collect_unique_member_leaves(
    public_group: &PublicGroup,
) -> Result<CollectedMemberLeaves, CryptoError> {
    let mut seen = HashSet::new();
    let mut devices = Vec::new();
    let mut leaves = Vec::new();
    for member in public_group.members() {
        let cred_bytes = member.credential.serialized_content().to_vec();
        let parsed = MlsDeviceBindingCredential::from_bytes(&cred_bytes)?;
        let pair = (parsed.agent_id, parsed.device_id);
        if !seen.insert(pair) {
            return Err(CryptoError::Mls(format!(
                "RatchetTree contains duplicate BBA device leaf ({}, {})",
                parsed.agent_id, parsed.device_id
            )));
        }
        let key_package_lifetime =
            public_group
                .leaf(member.index)
                .and_then(|leaf| match leaf.leaf_node_source() {
                    openmls::treesync::LeafNodeSource::KeyPackage(lt) => {
                        Some((lt.not_before(), lt.not_after()))
                    }
                    _ => None,
                });
        devices.push(pair);
        leaves.push(MlsTreeLeafCredential {
            agent_id: parsed.agent_id,
            device_id: parsed.device_id,
            credential_bytes: cred_bytes,
            mls_signature_key: member.signature_key.as_slice().to_vec(),
            key_package_lifetime,
        });
    }
    Ok((devices, leaves))
}

/// Enforce RFC 9420 KeyPackage lifetime validity on every leaf NEW to this epoch (absent from
/// `existing_devices`) while allowing pre-existing member leaves to outlive their original 84-day
/// KeyPackage lifetime without freezing the MLS control plane.
pub fn verify_new_mls_tree_leaf_lifetimes_at(
    existing_devices: &[(u64, u64)],
    new_leaves: &[MlsTreeLeafCredential],
    now_secs: u64,
) -> Result<(), CryptoError> {
    let existing_set: HashSet<(u64, u64)> = existing_devices.iter().copied().collect();
    for leaf in new_leaves {
        if existing_set.contains(&(leaf.agent_id, leaf.device_id)) {
            continue;
        }
        if let Some((not_before, not_after)) = leaf.key_package_lifetime {
            if now_secs < not_before {
                return Err(CryptoError::Mls(format!(
                    "newly added MLS leaf ({}, {}) KeyPackage is not valid yet (not_before={not_before}, now={now_secs})",
                    leaf.agent_id, leaf.device_id
                )));
            }
            if now_secs >= not_after {
                return Err(CryptoError::Mls(format!(
                    "newly added MLS leaf ({}, {}) KeyPackage has expired (not_after={not_after}, now={now_secs})",
                    leaf.agent_id, leaf.device_id
                )));
            }
        }
    }
    Ok(())
}

/// Cryptographically verify EVERY leaf in `leaves` against certified BBA device signing public
/// keys supplied by `resolve_device_pk`, preventing an active member from publishing a valid MLS
/// tree carrying forged credentials for non-publisher leaves.
pub fn verify_mls_tree_leaves_credentials<F>(
    leaves: &[MlsTreeLeafCredential],
    resolve_device_pk: F,
) -> Result<(), CryptoError>
where
    F: Fn(u64, u64) -> Option<Vec<u8>>,
{
    for leaf in leaves {
        let dev_pk = resolve_device_pk(leaf.agent_id, leaf.device_id).ok_or_else(|| {
            CryptoError::Mls(format!(
                "MLS RatchetTree leaf ({}, {}) is not a registered BBA device",
                leaf.agent_id, leaf.device_id
            ))
        })?;
        verify_bound_mls_credential(
            &leaf.credential_bytes,
            leaf.agent_id,
            leaf.device_id,
            &dev_pk,
            &leaf.mls_signature_key,
        )?;
    }
    Ok(())
}

/// Cryptographically verify a TLS-serialized RFC 9420 `GroupInfo` paired with either an inline
/// `RatchetTree` extension or out-of-band `external_tree_raw` (never neither and never both).
/// Runs OpenMLS `PublicGroup::from_external` to verify tree validity, unique leaf keys,
/// `GroupInfo` MLS signature, `tree_hash == group_context.tree_hash()`, `external_pub`, and unique
/// BBA `(agent_id, device_id)` leaves. When `expected_signer` is provided, also cryptographically
/// verifies that `GroupInfo.signer` carries a valid BBA `MlsDeviceBindingCredential` signed by
/// `expected_signer`.
pub fn inspect_mls_group_info_with_tree(
    gi_raw: &[u8],
    external_tree_raw: Option<&[u8]>,
    expected_signer: Option<&ExpectedMlsDeviceIdentity>,
) -> Result<MlsGroupInfoVerified, CryptoError> {
    let provider = LibcruxMlsProvider::new()
        .map_err(|e| CryptoError::Mls(format!("init crypto failed: {e:?}")))?;
    let (public_group, group_info, has_inline) =
        load_verified_public_group(&provider, gi_raw, external_tree_raw)?;
    let signer_leaf = public_group
        .leaf(group_info.signer())
        .ok_or_else(|| CryptoError::Mls("GroupInfo signer leaf missing from RatchetTree".into()))?;
    let signer_credential_bytes = signer_leaf.credential().serialized_content().to_vec();
    let signer_signature_key = signer_leaf.signature_key().as_slice().to_vec();
    if let Some(exp) = expected_signer {
        verify_bound_mls_credential(
            &signer_credential_bytes,
            exp.agent_id,
            exp.device_id,
            &exp.device_signing_pubkey,
            &signer_signature_key,
        )?;
    }
    let (member_devices, member_leaf_credentials) = collect_unique_member_leaves(&public_group)?;
    let group_context_bytes = public_group
        .group_context()
        .tls_serialize_detached()
        .map_err(|e| CryptoError::Mls(format!("serialize GroupContext failed: {e:?}")))?;
    let group_context_sha384 = sha384(&group_context_bytes);
    let external_pub_bytes = group_info
        .extensions()
        .external_pub()
        .ok_or_else(|| {
            CryptoError::Mls("GroupInfo is missing required RFC 9420 external_pub extension".into())
        })?
        .external_pub()
        .as_slice()
        .to_vec();
    let confirmation_tag_bytes = public_group
        .confirmation_tag()
        .tls_serialize_detached()
        .map_err(|e| CryptoError::Mls(format!("serialize ConfirmationTag failed: {e:?}")))?;
    let join_state_sha384 = mls_group_info_state_sha384(
        &group_context_bytes,
        &external_pub_bytes,
        &confirmation_tag_bytes,
    );
    let statements = group_info
        .extensions()
        .unknown(GROUP_STATEMENTS_EXTENSION_TYPE)
        .map(|extension| decode_group_statements(&extension.0))
        .unwrap_or_default();
    let suite_raw: u16 = public_group.ciphersuite().into();
    Ok(MlsGroupInfoVerified {
        group_id: public_group.group_id().as_slice().to_vec(),
        epoch: public_group.group_context().epoch().as_u64(),
        cipher_suite_raw: suite_raw,
        has_inline_ratchet_tree: has_inline,
        tree_hash: public_group.group_context().tree_hash().to_vec(),
        group_context_bytes,
        group_context_sha384,
        external_pub_bytes,
        confirmation_tag_bytes,
        join_state_sha384,
        leaf_count: member_devices.len(),
        member_devices,
        member_leaf_credentials,
        signer_credential_bytes,
        signer_signature_key,
        statements,
    })
}

/// Inspect a TLS-serialized RFC 9420 Commit message (`PublicMessage` or `PrivateMessage` with
/// `ContentType::Commit`), extracting its `group_id`, its `epoch` and the parts that it carries.
pub fn inspect_mls_commit_message(raw: &[u8]) -> Result<MlsCommitMessageMeta, CryptoError> {
    if raw.len() > MAX_MLS_GROUP_COMMIT_BYTES {
        return Err(CryptoError::Mls(format!(
            "MLS Commit exceeds maximum size ({} > {MAX_MLS_GROUP_COMMIT_BYTES} bytes)",
            raw.len()
        )));
    }
    let authenticated_data = validate_commit_message_wire_bounds(raw, false)?;
    let msg_in = MlsMessageIn::tls_deserialize_exact(raw)
        .map_err(|e| CryptoError::Mls(format!("invalid TLS-serialized MLS Commit: {e:?}")))?;
    match msg_in.extract() {
        MlsMessageBodyIn::PublicMessage(pm) => {
            if pm.content_type() != ContentType::Commit {
                return Err(CryptoError::Mls(
                    "MLS PublicMessage must have content_type Commit".into(),
                ));
            }
            Ok(MlsCommitMessageMeta {
                group_id: pm.group_id().as_slice().to_vec(),
                epoch: pm.epoch().as_u64(),
                is_public: true,
                parts: bounded_commit_parts(authenticated_data)?,
            })
        }
        MlsMessageBodyIn::PrivateMessage(pm) => {
            if pm.content_type() != ContentType::Commit {
                return Err(CryptoError::Mls(
                    "MLS PrivateMessage must have content_type Commit".into(),
                ));
            }
            Ok(MlsCommitMessageMeta {
                group_id: pm.group_id().as_slice().to_vec(),
                epoch: pm.epoch().as_u64(),
                is_public: false,
                parts: MlsParts::default(),
            })
        }
        other => Err(CryptoError::Mls(format!(
            "expected MLS PublicMessage or PrivateMessage Commit, got {other:?}"
        ))),
    }
}

/// Inspect a TLS-serialized RFC 9420 External Commit (`MlsMessageIn::PublicMessage` with
/// `ContentType::Commit` and `Sender::NewMemberCommit`), extracting its `group_id` and `epoch`.
pub fn inspect_mls_external_commit(raw: &[u8]) -> Result<MlsExternalCommitMeta, CryptoError> {
    if raw.len() > MAX_MLS_GROUP_COMMIT_BYTES {
        return Err(CryptoError::Mls(format!(
            "External Commit exceeds maximum size ({} > {MAX_MLS_GROUP_COMMIT_BYTES} bytes)",
            raw.len()
        )));
    }
    let authenticated_data = validate_commit_message_wire_bounds(raw, true)?;
    let msg_in = MlsMessageIn::tls_deserialize_exact(raw)
        .map_err(|e| CryptoError::Mls(format!("invalid TLS-serialized External Commit: {e:?}")))?;
    let pub_msg = match msg_in.extract() {
        MlsMessageBodyIn::PublicMessage(pm) => pm,
        other => {
            return Err(CryptoError::Mls(format!(
                "expected MLS PublicMessage for External Commit, got {other:?}"
            )));
        }
    };
    if pub_msg.content_type() != ContentType::Commit {
        return Err(CryptoError::Mls(
            "External Commit PublicMessage must have content_type Commit".into(),
        ));
    }
    if !matches!(pub_msg.sender(), Sender::NewMemberCommit) {
        return Err(CryptoError::Mls(
            "External Commit PublicMessage must have sender NewMemberCommit".into(),
        ));
    }
    Ok(MlsExternalCommitMeta {
        group_id: pub_msg.group_id().as_slice().to_vec(),
        epoch: pub_msg.epoch().as_u64(),
        parts: bounded_commit_parts(authenticated_data)?,
    })
}

/// Server-side cryptographic verification of an RFC 9420 External Commit against the channel's
/// current `GroupInfo` + `RatchetTree`, proving without accessing any group secrets that:
/// 1. `ext_commit_raw` is a valid RFC 9420 `NewMemberCommit` transitioning `current_public_group`;
/// 2. the joining `UpdatePath` leaf carries a valid BBA `MlsDeviceBindingCredential` bound to
///    `expected_caller` (`agent_id`, `device_id`, `device_signing_pubkey`);
/// 3. no `Add`, `Update`, `PSK`, or `ReInit` proposals are smuggled in, and any `Remove`
///    proposal removes strictly an existing leaf owned by `expected_caller` (self-resync); and
/// 4. `(new_gi_raw, new_tree_raw)` is a valid `GroupInfo` + `RatchetTree` at `epoch + 1` signed
///    by `expected_caller` whose `tree_hash` exactly matches the staged commit's new `GroupContext`.
pub fn inspect_and_verify_external_commit(
    current_gi_raw: &[u8],
    current_tree_raw: Option<&[u8]>,
    ext_commit_raw: &[u8],
    new_gi_raw: &[u8],
    new_tree_raw: Option<&[u8]>,
    expected_caller: &ExpectedMlsDeviceIdentity,
) -> Result<MlsExternalCommitVerified, CryptoError> {
    if ext_commit_raw.len() > MAX_MLS_GROUP_COMMIT_BYTES {
        return Err(CryptoError::Mls(format!(
            "External Commit exceeds maximum size ({} > {MAX_MLS_GROUP_COMMIT_BYTES} bytes)",
            ext_commit_raw.len()
        )));
    }
    let provider = LibcruxMlsProvider::new()
        .map_err(|e| CryptoError::Mls(format!("init crypto failed: {e:?}")))?;
    let (current_pg, current_gi, _) =
        load_verified_public_group(&provider, current_gi_raw, current_tree_raw)?;
    validate_commit_message_wire_bounds(ext_commit_raw, true)?;
    let msg_in = MlsMessageIn::tls_deserialize_exact(ext_commit_raw)
        .map_err(|e| CryptoError::Mls(format!("invalid TLS-serialized External Commit: {e:?}")))?;
    let pub_msg = match msg_in.extract() {
        MlsMessageBodyIn::PublicMessage(pm) => pm,
        other => {
            return Err(CryptoError::Mls(format!(
                "expected MLS PublicMessage for External Commit, got {other:?}"
            )));
        }
    };
    if pub_msg.content_type() != ContentType::Commit {
        return Err(CryptoError::Mls(
            "External Commit PublicMessage must have content_type Commit".into(),
        ));
    }
    if !matches!(pub_msg.sender(), Sender::NewMemberCommit) {
        return Err(CryptoError::Mls(
            "External Commit PublicMessage must have sender NewMemberCommit".into(),
        ));
    }
    let commit_confirmation_tag_bytes = pub_msg
        .confirmation_tag()
        .ok_or_else(|| {
            CryptoError::Mls("External Commit PublicMessage is missing ConfirmationTag".into())
        })?
        .tls_serialize_detached()
        .map_err(|e| CryptoError::Mls(format!("serialize Commit ConfirmationTag failed: {e:?}")))?;
    let parent_ctx_bytes = current_pg
        .group_context()
        .tls_serialize_detached()
        .map_err(|e| CryptoError::Mls(format!("serialize parent GroupContext failed: {e:?}")))?;
    let parent_group_context_sha384 = sha384(&parent_ctx_bytes);
    let parent_ext_pub = current_gi
        .extensions()
        .external_pub()
        .ok_or_else(|| CryptoError::Mls("parent GroupInfo missing external_pub".into()))?
        .external_pub()
        .as_slice();
    let parent_conf_tag = current_pg
        .confirmation_tag()
        .tls_serialize_detached()
        .map_err(|e| CryptoError::Mls(format!("serialize parent ConfirmationTag failed: {e:?}")))?;
    let parent_join_state_sha384 =
        mls_group_info_state_sha384(&parent_ctx_bytes, parent_ext_pub, &parent_conf_tag);
    let processed = current_pg
        .process_message_with_lifetime_policy(
            provider.crypto(),
            pub_msg,
            LeafNodeLifetimePolicy::Skip,
        )
        .map_err(|e| CryptoError::Mls(format!("External Commit validation failed: {e:?}")))?;
    let parts = bounded_commit_parts(processed.aad())?;
    let sender = processed.sender().clone();
    let staged = match processed.into_content() {
        ProcessedMessageContent::StagedCommitMessage(s) => s,
        other => {
            return Err(CryptoError::Mls(format!(
                "expected StagedCommitMessage for External Commit, got {other:?}"
            )));
        }
    };
    // Strict proposal allowlist: an External Commit may carry ONLY `ExternalInit` and
    // self-resync `Remove` proposals. Any `Add`, `Update`, `PreSharedKey`, `ReInit`,
    // `GroupContextExtensions` (e.g. `required_capabilities` tampering), `SelfRemove`, or custom
    // proposal is rejected unconditionally.
    for queued in staged.queued_proposals() {
        match queued.proposal() {
            Proposal::ExternalInit(_) | Proposal::Remove(_) => {}
            other => {
                return Err(CryptoError::Mls(format!(
                    "External Commit contains disallowed proposal type: {:?}",
                    other.proposal_type()
                )));
            }
        }
    }
    let mut removed_self_leaf = false;
    for rem in staged.remove_proposals() {
        let removed_leaf = current_pg
            .leaf(rem.remove_proposal().removed())
            .ok_or_else(|| {
                CryptoError::Mls("External Commit Remove proposal targets blank leaf".into())
            })?;
        let removed_cred =
            MlsDeviceBindingCredential::from_bytes(removed_leaf.credential().serialized_content())?;
        if removed_cred.agent_id != expected_caller.agent_id
            || removed_cred.device_id != expected_caller.device_id
        {
            return Err(CryptoError::Mls(
                "External Commit Remove proposal may only remove the caller's own prior device leaf"
                    .into(),
            ));
        }
        removed_self_leaf = true;
    }
    let join_leaf = staged.update_path_leaf_node().ok_or_else(|| {
        CryptoError::Mls("External Commit is missing required UpdatePath leaf node".into())
    })?;
    verify_bound_mls_credential(
        join_leaf.credential().serialized_content(),
        expected_caller.agent_id,
        expected_caller.device_id,
        &expected_caller.device_signing_pubkey,
        join_leaf.signature_key().as_slice(),
    )?;

    // Verify the paired post-commit GroupInfo + RatchetTree using a fresh provider so the
    // ephemeral storage of `current_pg` cannot collide with `new_gi`'s same `group_id`.
    let new_verified =
        inspect_mls_group_info_with_tree(new_gi_raw, new_tree_raw, Some(expected_caller))?;
    let current_gid = current_pg.group_id().as_slice();
    let current_epoch = current_pg.group_context().epoch().as_u64();
    let staged_ctx_bytes = staged
        .group_context()
        .tls_serialize_detached()
        .map_err(|e| CryptoError::Mls(format!("serialize staged GroupContext failed: {e:?}")))?;
    if new_verified.group_id != current_gid {
        return Err(CryptoError::Mls(
            "new_group_info group_id does not match current GroupInfo".into(),
        ));
    }
    if new_verified.epoch != current_epoch.saturating_add(1) {
        return Err(CryptoError::Mls(format!(
            "new_group_info epoch ({}) must equal current epoch + 1 ({})",
            new_verified.epoch,
            current_epoch.saturating_add(1)
        )));
    }
    // Compare COMPLETE canonical TLS-serialized GroupContext (version, ciphersuite, group_id,
    // epoch, tree_hash, confirmed_transcript_hash, extensions) and confirm the committer's
    // `ConfirmationTag` matches byte-for-byte between the Commit and `new_group_info` (MAC value
    // authenticity is verified by members who hold epoch secrets).
    if new_verified.group_context_bytes != staged_ctx_bytes {
        return Err(CryptoError::Mls(
            "new_group_info canonical GroupContext does not match External Commit resulting GroupContext"
                .into(),
        ));
    }
    if new_verified.confirmation_tag_bytes != commit_confirmation_tag_bytes {
        return Err(CryptoError::Mls(
            "new_group_info ConfirmationTag does not match External Commit ConfirmationTag".into(),
        ));
    }
    Ok(MlsExternalCommitVerified {
        group_id: current_gid.to_vec(),
        epoch: current_epoch,
        new_epoch: new_verified.epoch,
        new_tree_hash: new_verified.tree_hash,
        parent_group_context_sha384,
        new_group_context_sha384: new_verified.group_context_sha384,
        parent_join_state_sha384,
        new_join_state_sha384: new_verified.join_state_sha384,
        new_leaf_count: new_verified.leaf_count,
        new_member_devices: new_verified.member_devices,
        new_member_leaf_credentials: new_verified.member_leaf_credentials,
        removed_self_leaf,
        facts: CommitFacts::read(&current_pg, &sender, &staged, parts)?,
        new_statements: new_verified.statements,
    })
}

/// Server-side signature-authenticated and structural verification of a member RFC 9420
/// `PublicMessage(Commit)` against the channel's current `GroupInfo` + `RatchetTree`, proving
/// without accessing any group epoch secrets that:
/// 1. `commit_raw` is a `PublicMessage(Commit)` sent by `Sender::Member(leaf_idx)` whose
///    pre-commit leaf credential binds cryptographically to `expected_committer` (`agent_id`,
///    `device_id`, `device_signing_pubkey`) and whose ML-DSA-87 `FramedContentTBS` signature (over
///    the current `GroupContext`, proposals, and path) verifies under that leaf key;
/// 2. every proposal obeys BBA's exhaustive allowlist (`Add | Update | Remove` only — rejecting
///    `GroupContextExtensions`, `PreSharedKey`, `ReInit`, `ExternalInit`, `SelfRemove`, and custom
///    proposals), every `Add` carries a structurally valid BBA `MlsDeviceBindingCredential`
///    (callers MUST still verify `new_member_leaf_credentials` against live device keys via
///    [`verify_mls_tree_leaves_credentials`] and check `added_devices`/`removed_devices` against
///    the outer signed ACL), every `Update` preserves the sender's `(agent_id, device_id)`, any
///    `UpdatePath` leaf binds to `expected_committer`, and `GroupContext.extensions` stays empty;
/// 3. `(new_gi_raw, new_tree_raw)` is a valid `GroupInfo` + `RatchetTree` at `epoch + 1` signed
///    by `expected_committer` whose complete canonical TLS-serialized `GroupContext` (including
///    `tree_hash` and `confirmed_transcript_hash`) matches the staged commit AND whose
///    `ConfirmationTag` is present and byte-identical to `commit_raw`'s `ConfirmationTag`.
///
/// Zero-knowledge DS boundary: because the server holds no epoch secrets, `PublicGroup` processing
/// checks that `membership_tag` and `ConfirmationTag` are present and consistent, NOT their MAC
/// values, and does NOT validate HPKE `UpdatePath` path-secret ciphertexts or whether
/// `new_group_info.external_pub` matches the committer's secret epoch derivation. Honest group
/// members verify MACs and path secrets on merge (rejecting malformed commits and resyncing via
/// External Commit), while `new_group_info.external_pub` is exercised on subsequent External
/// Commits (and structurally validated as a valid HPKE public key by `inspect_mls_group_info_with_tree`).
pub fn inspect_and_verify_member_commit(
    current_gi_raw: &[u8],
    current_tree_raw: Option<&[u8]>,
    commit_raw: &[u8],
    new_gi_raw: &[u8],
    new_tree_raw: Option<&[u8]>,
    expected_committer: &ExpectedMlsDeviceIdentity,
) -> Result<MlsMemberCommitVerified, CryptoError> {
    if commit_raw.len() > MAX_MLS_MEMBER_COMMIT_BYTES {
        return Err(CryptoError::Mls(format!(
            "member Commit exceeds maximum size ({} > {MAX_MLS_MEMBER_COMMIT_BYTES} bytes)",
            commit_raw.len()
        )));
    }
    let provider = LibcruxMlsProvider::new()
        .map_err(|e| CryptoError::Mls(format!("init crypto failed: {e:?}")))?;
    let (current_pg, current_gi, _) =
        load_verified_public_group(&provider, current_gi_raw, current_tree_raw)?;
    validate_commit_message_wire_bounds_mode(commit_raw, CommitWireMode::PublicMember)?;
    let msg_in = MlsMessageIn::tls_deserialize_exact(commit_raw)
        .map_err(|e| CryptoError::Mls(format!("invalid TLS-serialized member Commit: {e:?}")))?;
    let pub_msg = match msg_in.extract() {
        MlsMessageBodyIn::PublicMessage(pm) => pm,
        other => {
            return Err(CryptoError::Mls(format!(
                "expected MLS PublicMessage for member Commit, got {other:?}"
            )));
        }
    };
    if pub_msg.content_type() != ContentType::Commit {
        return Err(CryptoError::Mls(
            "member Commit PublicMessage must have content_type Commit".into(),
        ));
    }
    let committer_leaf_idx = match pub_msg.sender() {
        Sender::Member(idx) => *idx,
        other => {
            return Err(CryptoError::Mls(format!(
                "member Commit PublicMessage must have sender Member, got {other:?}"
            )));
        }
    };
    let current_gid = current_pg.group_id().as_slice();
    let current_epoch = current_pg.group_context().epoch().as_u64();
    if pub_msg.group_id().as_slice() != current_gid {
        return Err(CryptoError::Mls(
            "member Commit group_id does not match current GroupInfo".into(),
        ));
    }
    if pub_msg.epoch().as_u64() != current_epoch {
        return Err(CryptoError::Mls(format!(
            "member Commit epoch ({}) does not match current GroupInfo epoch ({current_epoch})",
            pub_msg.epoch().as_u64()
        )));
    }
    let committer_leaf = current_pg.leaf(committer_leaf_idx).ok_or_else(|| {
        CryptoError::Mls("member Commit sender leaf missing from current RatchetTree".into())
    })?;
    verify_bound_mls_credential(
        committer_leaf.credential().serialized_content(),
        expected_committer.agent_id,
        expected_committer.device_id,
        &expected_committer.device_signing_pubkey,
        committer_leaf.signature_key().as_slice(),
    )?;
    let commit_confirmation_tag_bytes = pub_msg
        .confirmation_tag()
        .ok_or_else(|| {
            CryptoError::Mls("member Commit PublicMessage is missing ConfirmationTag".into())
        })?
        .tls_serialize_detached()
        .map_err(|e| CryptoError::Mls(format!("serialize Commit ConfirmationTag failed: {e:?}")))?;

    let parent_ctx_bytes = current_pg
        .group_context()
        .tls_serialize_detached()
        .map_err(|e| CryptoError::Mls(format!("serialize parent GroupContext failed: {e:?}")))?;
    let parent_group_context_sha384 = sha384(&parent_ctx_bytes);
    let parent_ext_pub = current_gi
        .extensions()
        .external_pub()
        .ok_or_else(|| CryptoError::Mls("parent GroupInfo missing external_pub".into()))?
        .external_pub()
        .as_slice();
    let parent_conf_tag = current_pg
        .confirmation_tag()
        .tls_serialize_detached()
        .map_err(|e| CryptoError::Mls(format!("serialize parent ConfirmationTag failed: {e:?}")))?;
    let parent_join_state_sha384 =
        mls_group_info_state_sha384(&parent_ctx_bytes, parent_ext_pub, &parent_conf_tag);

    let processed = current_pg
        .process_message_with_lifetime_policy(
            provider.crypto(),
            pub_msg,
            LeafNodeLifetimePolicy::Skip,
        )
        .map_err(|e| CryptoError::Mls(format!("member Commit validation failed: {e:?}")))?;
    let parts = bounded_commit_parts(processed.aad())?;
    let sender = processed.sender().clone();
    let staged = match processed.into_content() {
        ProcessedMessageContent::StagedCommitMessage(s) => s,
        other => {
            return Err(CryptoError::Mls(format!(
                "expected StagedCommitMessage for member Commit, got {other:?}"
            )));
        }
    };

    // Exhaustive proposal allowlist: a BBA member commit may carry ONLY `Add`, `Update`, or
    // `Remove` proposals. Any `GroupContextExtensions`, `PreSharedKey`, `ReInit`, `ExternalInit`,
    // `SelfRemove`, or custom proposal is rejected unconditionally.
    for queued in staged.queued_proposals() {
        match queued.proposal() {
            Proposal::Add(_) | Proposal::Update(_) | Proposal::Remove(_) => {}
            other => {
                return Err(CryptoError::Mls(format!(
                    "member Commit contains disallowed proposal type: {:?}",
                    other.proposal_type()
                )));
            }
        }
    }
    if staged.group_context().extensions().iter().next().is_some() {
        return Err(CryptoError::Mls(
            "member Commit GroupContext extensions are forbidden in BBA PQ-MLS groups".into(),
        ));
    }
    if let Some(upd_leaf) = staged.update_path_leaf_node() {
        verify_bound_mls_credential(
            upd_leaf.credential().serialized_content(),
            expected_committer.agent_id,
            expected_committer.device_id,
            &expected_committer.device_signing_pubkey,
            upd_leaf.signature_key().as_slice(),
        )?;
    }
    for upd in staged.update_proposals() {
        let leaf = upd.update_proposal().leaf_node();
        let updated =
            MlsDeviceBindingCredential::from_bytes(leaf.credential().serialized_content())?;
        let Sender::Member(prop_sender_idx) = upd.sender() else {
            return Err(CryptoError::Mls(
                "member Commit Update proposal must come from an existing group member".into(),
            ));
        };
        let prior_leaf = current_pg.leaf(*prop_sender_idx).ok_or_else(|| {
            CryptoError::Mls("member Commit Update proposal sender leaf missing".into())
        })?;
        let prior =
            MlsDeviceBindingCredential::from_bytes(prior_leaf.credential().serialized_content())?;
        if prior.agent_id != updated.agent_id || prior.device_id != updated.device_id {
            return Err(CryptoError::Mls(
                "member Commit Update proposal attempted to change BBA device identity".into(),
            ));
        }
    }

    let mut seen_added = HashSet::new();
    let mut added_devices = Vec::new();
    for add in staged.add_proposals() {
        let leaf = add.add_proposal().key_package().leaf_node();
        let added = MlsDeviceBindingCredential::from_bytes(leaf.credential().serialized_content())?;
        let pair = (added.agent_id, added.device_id);
        if !seen_added.insert(pair) {
            return Err(CryptoError::Mls(format!(
                "member Commit contains duplicate Add proposal for BBA device ({}, {})",
                added.agent_id, added.device_id
            )));
        }
        added_devices.push(pair);
    }
    let mut seen_removed = HashSet::new();
    let mut removed_devices = Vec::new();
    for rem in staged.remove_proposals() {
        let removed_leaf = current_pg
            .leaf(rem.remove_proposal().removed())
            .ok_or_else(|| {
                CryptoError::Mls("member Commit Remove proposal targets blank leaf".into())
            })?;
        let removed =
            MlsDeviceBindingCredential::from_bytes(removed_leaf.credential().serialized_content())?;
        let pair = (removed.agent_id, removed.device_id);
        if !seen_removed.insert(pair) {
            return Err(CryptoError::Mls(format!(
                "member Commit contains duplicate Remove proposal for BBA device ({}, {})",
                removed.agent_id, removed.device_id
            )));
        }
        removed_devices.push(pair);
    }

    // Verify the paired post-commit GroupInfo + RatchetTree using a fresh provider so the
    // ephemeral storage of `current_pg` cannot collide with `new_gi`'s same `group_id`.
    let new_verified =
        inspect_mls_group_info_with_tree(new_gi_raw, new_tree_raw, Some(expected_committer))?;
    let staged_ctx_bytes = staged
        .group_context()
        .tls_serialize_detached()
        .map_err(|e| CryptoError::Mls(format!("serialize staged GroupContext failed: {e:?}")))?;
    if new_verified.group_id != current_gid {
        return Err(CryptoError::Mls(
            "new_group_info group_id does not match current GroupInfo".into(),
        ));
    }
    if new_verified.epoch != current_epoch.saturating_add(1) {
        return Err(CryptoError::Mls(format!(
            "new_group_info epoch ({}) must equal current epoch + 1 ({})",
            new_verified.epoch,
            current_epoch.saturating_add(1)
        )));
    }
    // Compare COMPLETE canonical TLS-serialized GroupContext (version, ciphersuite, group_id,
    // epoch, tree_hash, confirmed_transcript_hash, extensions) and confirm the committer's
    // `ConfirmationTag` matches byte-for-byte between the Commit and `new_group_info` (MAC value
    // authenticity is verified by members who hold epoch secrets).
    if new_verified.group_context_bytes != staged_ctx_bytes {
        return Err(CryptoError::Mls(
            "new_group_info canonical GroupContext does not match member Commit resulting GroupContext"
                .into(),
        ));
    }
    if new_verified.confirmation_tag_bytes != commit_confirmation_tag_bytes {
        return Err(CryptoError::Mls(
            "new_group_info ConfirmationTag does not match member Commit ConfirmationTag".into(),
        ));
    }
    Ok(MlsMemberCommitVerified {
        group_id: current_gid.to_vec(),
        epoch: current_epoch,
        new_epoch: new_verified.epoch,
        new_tree_hash: new_verified.tree_hash,
        parent_group_context_sha384,
        new_group_context_sha384: new_verified.group_context_sha384,
        parent_join_state_sha384,
        new_join_state_sha384: new_verified.join_state_sha384,
        new_leaf_count: new_verified.leaf_count,
        new_member_devices: new_verified.member_devices,
        new_member_leaf_credentials: new_verified.member_leaf_credentials,
        added_devices,
        removed_devices,
        facts: CommitFacts::read(&current_pg, &sender, &staged, parts)?,
        new_statements: new_verified.statements,
    })
}
