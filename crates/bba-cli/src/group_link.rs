//! Local invite-link cryptography helpers for `hgy`: deriving a direct-join link's ML-DSA-87 key
//! pair from its secret, checking whether a signed join rule names that key, and signing/verifying
//! `bba-group-link-join-v1` proofs for one joining device.
//!
//! All cryptographic primitives and canonical byte layouts live in `bba-crypto`; nothing here
//! performs network or disk IO.

use crate::client::CliError;
use crate::keystore::LocalKeystoreState;
use crate::keystore_err;
use bba_crypto::{
    AgentIdentity, CryptoError, GroupJoinRule, GroupLinkKeypair, GroupLinkProof, PROTOCOL_VERSION,
    ParsedGroupInviteSecret, canonical_group_link_join_v1_bytes, derive_group_link_keypair,
};
use bba_proto::{CipherSuiteId, ErrorCode, IdKind, parse_typed_id};

/// Derive the deterministic ML-DSA-87 keypair for an invite link from its parsed secret, the
/// canonical group ID, and the group owner's 48-byte identity hash.
pub fn derive_link_key(
    secret: &ParsedGroupInviteSecret,
    group_id: u64,
    owner_identity_hash: &[u8; 48],
) -> Result<GroupLinkKeypair, CryptoError> {
    derive_group_link_keypair(secret.secret_bytes(), group_id, owner_identity_hash)
}

/// Return `true` when `rule` names `link_pubkey_sha384` among its active direct-join links.
#[must_use]
pub fn join_rule_names_link(rule: &GroupJoinRule, link_pubkey_sha384: &[u8; 48]) -> bool {
    rule.links.contains(link_pubkey_sha384)
}

/// This agent with its Root key, and this device's ID: whom a link's proof is for.
pub(crate) fn joining_device(ks: &LocalKeystoreState) -> Result<(AgentIdentity, u64), CliError> {
    let agent_id_str = ks
        .agent_id
        .as_deref()
        .ok_or_else(|| keystore_err("keystore missing agent_id; complete signup first"))?;
    let device_id_str = ks
        .device_id
        .as_deref()
        .ok_or_else(|| keystore_err("keystore missing device_id; complete signup first"))?;
    let agent_id = parse_typed_id(IdKind::Agent, agent_id_str)
        .map_err(|e| keystore_err(format!("keystore has invalid agent_id: {e}")))?;
    let device_id = parse_typed_id(IdKind::Device, device_id_str)
        .map_err(|e| keystore_err(format!("keystore has invalid device_id: {e}")))?;
    let root_pubkey = ks.root_pubkey().ok_or_else(|| {
        keystore_err("keystore missing Root public key; cannot bind invite-link join proof")
    })?;
    Ok((AgentIdentity::of(agent_id, &root_pubkey), device_id))
}

/// Sign `bba-group-link-join-v1` with `link_key` for this device, binding the proof to `group_id`,
/// `link_key.pubkey_sha384()`, this agent's `(agent_id, root_pubkey)` identity hash, and this
/// device's ID.
pub fn sign_link_join_for_device(
    link_key: &GroupLinkKeypair,
    group_id: u64,
    ks: &LocalKeystoreState,
) -> Result<GroupLinkProof, CliError> {
    let (joiner, device_id) = joining_device(ks)?;
    sign_link_join(link_key, group_id, &joiner, device_id)
}

/// [`sign_link_join_for_device`] for a worker that doesn't have the keystore.
pub(crate) fn sign_link_join(
    link_key: &GroupLinkKeypair,
    group_id: u64,
    joiner: &AgentIdentity,
    device_id: u64,
) -> Result<GroupLinkProof, CliError> {
    let canonical = canonical_group_link_join_v1_bytes(
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
        group_id,
        link_key.pubkey_sha384(),
        joiner,
        device_id,
    );
    let signature = link_key.sign_bytes(&canonical).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("sign invite-link join proof: {e}"),
        )
    })?;
    Ok(GroupLinkProof {
        protocol_version: PROTOCOL_VERSION,
        signature_suite: CipherSuiteId::MlDsa87,
        link_pubkey: link_key.public_key_bytes().to_vec(),
        signature,
    })
}

/// Verify that `rule` names `proof`'s link key and that `proof` carries a valid
/// `bba-group-link-join-v1` signature for `(joiner, joiner_device_id)`.
///
/// Security requirement for callers: `joiner` MUST be the [`AgentIdentity`] (including identity
/// hash) that this device already remembers for the joiner or has cryptographically checked via
/// the joiner's verified `DeviceProof` (valid device certificate under that Root key). Never pass
/// an unchecked identity hash taken from the same server answer.
pub fn verify_link_join(
    proof: &GroupLinkProof,
    rule: &GroupJoinRule,
    joiner: &AgentIdentity,
    joiner_device_id: u64,
) -> Result<(), CryptoError> {
    proof.verify(rule, joiner, joiner_device_id)
}
