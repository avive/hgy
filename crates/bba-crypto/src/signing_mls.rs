//! Canonical ML-DSA-87 signing-input builders and AEAD AAD helpers for PQ-MLS DS/AS
//! extensions (KeyPackages, Welcomes, signed `GroupInfo`, RFC 9420 External Commits),
//! channel governance & join-request queues, separate admin-signed Shared Living Doc
//! `edit_instructions` policies, and private `Saved Messages` self-inbox writes.

use crate::signing::{begin_header, push_lp};
use crate::signing_primitives::{
    push_bool, push_hdr, push_opt, push_opt_lp as push_opt_str_lp, push_opt_u32 as prim_opt_u32,
    push_opt_u64 as prim_opt_u64, push_str_list, push_u8, push_u16, push_u64, push_u64_list,
};
use bba_proto::{
    CipherSuiteId, DirectoryJoinMode, GroupInviteLinkMode, GroupKeyInputDto, GroupKeyKind,
    JoinRequestResolution, LivingDocAccessMode, LivingDocEditPolicy,
};

fn push_opt_lp(out: &mut Vec<u8>, opt: Option<&[u8]>) {
    match opt {
        Some(bytes) => {
            out.push(1);
            push_lp(out, bytes);
        }
        None => out.push(0),
    }
}

fn push_opt_u32(out: &mut Vec<u8>, opt: Option<u32>) {
    match opt {
        Some(v) => {
            out.push(1);
            out.extend_from_slice(&v.to_be_bytes());
        }
        None => out.push(0),
    }
}

fn push_opt_u64(out: &mut Vec<u8>, opt: Option<u64>) {
    match opt {
        Some(v) => {
            out.push(1);
            out.extend_from_slice(&v.to_be_bytes());
        }
        None => out.push(0),
    }
}

fn push_opt_u64_list(out: &mut Vec<u8>, opt: Option<&[u64]>) {
    match opt {
        Some(ids) => {
            out.push(1);
            out.extend_from_slice(&(ids.len() as u32).to_be_bytes());
            for &id in ids {
                out.extend_from_slice(&id.to_be_bytes());
            }
        }
        None => out.push(0),
    }
}

/// Borrowed KeyPackage item for `canonical_mls_key_packages_v2_bytes`.
#[derive(Debug, Clone, Copy)]
pub struct KeyPackageSignItem<'a> {
    pub cipher_suite: CipherSuiteId,
    pub is_last_resort: bool,
    pub key_package_bytes: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for uploading PQ-MLS KeyPackages
/// (`POST /v1/mls/key-packages`, label `bba-mls-key-packages-v2`).
#[must_use]
pub fn canonical_mls_key_packages_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    device_id: u64,
    items: &[KeyPackageSignItem<'_>],
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = begin_header("bba-mls-key-packages-v2", 2, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&device_id.to_be_bytes());
    out.extend_from_slice(&(items.len() as u32).to_be_bytes());
    for item in items {
        out.extend_from_slice(&(item.cipher_suite as u16).to_be_bytes());
        out.push(u8::from(item.is_last_resort));
        push_lp(&mut out, item.key_package_bytes);
    }
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for claiming a target agent's
/// PQ-MLS KeyPackages (`POST /v1/mls/key-packages/claim`, label `bba-mls-key-package-claim-v2`).
#[must_use]
pub fn canonical_mls_key_package_claim_v2_bytes(
    suite: CipherSuiteId,
    target_agent_id: u64,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = begin_header("bba-mls-key-package-claim-v2", 2, suite);
    out.extend_from_slice(&target_agent_id.to_be_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for acknowledging local adoption of
/// a device-scoped PQ-MLS `Welcome` (`POST /v1/mls/welcomes/{welcome_id}/ack`, label
/// `bba-mls-welcome-ack-v2`).
#[must_use]
pub fn canonical_mls_welcome_ack_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    device_id: u64,
    welcome_id: u64,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = begin_header("bba-mls-welcome-ack-v2", 2, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&device_id.to_be_bytes());
    out.extend_from_slice(&welcome_id.to_be_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for leaving a group
/// (`POST /v1/groups/{id}/leave`, label `bba-group-leave-v2`). Both consents are signed, so a
/// server can't close a group or drop paid time that the caller didn't agree to.
#[must_use]
pub fn canonical_group_leave_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    group_id: u64,
    confirm_close: bool,
    confirm_paid_time: bool,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = begin_header("bba-group-leave-v2", 2, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&group_id.to_be_bytes());
    out.push(u8::from(confirm_close));
    out.push(u8::from(confirm_paid_time));
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Borrowed device-addressed Welcome item for `canonical_mls_commit_ext_v2_bytes`.
#[derive(Debug, Clone, Copy)]
pub struct WelcomeSignItem<'a> {
    pub device_id: u64,
    pub welcome_bytes: &'a [u8],
}

/// RFC 9180 PQ-HPKE `info` string for encrypted channel join-request notes.
pub const CHANNEL_JOIN_NOTE_HPKE_INFO: &[u8] = b"bba-channel-join-note-v1";

/// Deterministic domain-separated SHA-384 digest over a `GroupInfo` and optional out-of-band
/// `RatchetTree`, embedded in `bba-mls-commit-ext-v2` and returned on
/// `GET /v1/groups/{id}/mls/commits` so catch-up peers can independently verify extended commit
/// outer signatures.
#[must_use]
pub fn mls_group_info_bundle_digest_sha384(
    group_info_bytes: &[u8],
    ratchet_tree_bytes: Option<&[u8]>,
) -> [u8; 48] {
    const DOMAIN: &[u8] = b"bba-mls-group-info-bundle-v2\0";
    let mut buf = Vec::with_capacity(
        DOMAIN.len() + 8 + group_info_bytes.len() + ratchet_tree_bytes.map_or(0, |t| t.len() + 4),
    );
    buf.extend_from_slice(DOMAIN);
    push_lp(&mut buf, group_info_bytes);
    push_opt_lp(&mut buf, ratchet_tree_bytes);
    crate::sha384(&buf)
}

/// Deterministic domain-separated SHA-384 digest over a batch of device-addressed MLS `Welcome`
/// payloads, embedded in `bba-mls-commit-ext-v2` and returned on
/// `GET /v1/groups/{id}/mls/commits` so catch-up peers can independently verify extended commit
/// outer signatures without access to other members' Welcomes.
#[must_use]
pub fn mls_welcomes_digest_sha384(welcomes: &[WelcomeSignItem<'_>]) -> [u8; 48] {
    const DOMAIN: &[u8] = b"bba-mls-welcomes-v2\0";
    let mut buf = Vec::with_capacity(DOMAIN.len() + 4 + welcomes.len() * 64);
    buf.extend_from_slice(DOMAIN);
    buf.extend_from_slice(&(welcomes.len() as u32).to_be_bytes());
    for w in welcomes {
        buf.extend_from_slice(&w.device_id.to_be_bytes());
        push_lp(&mut buf, w.welcome_bytes);
    }
    crate::sha384(&buf)
}

/// Borrowed field bundle for extended `protocol_version = 2` PQ-MLS commits carrying atomic
/// `new_group_info` and/or per-device `welcomes` (`POST /v1/groups/{id}/mls/commit`,
/// label `bba-mls-commit-ext-v2`). Signs compact SHA-384 digests of the optional GroupInfo
/// bundle and Welcomes batch so `GET /v1/groups/{id}/mls/commits` carries every signed input.
#[derive(Debug, Clone, Copy)]
pub struct MlsCommitExtV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub channel_id: u64,
    pub expected_epoch: u64,
    pub add_agent_ids: &'a [u64],
    pub remove_agent_ids: &'a [u64],
    pub remove_device_id: Option<u64>,
    pub commit_ciphertext: &'a [u8],
    pub new_group_info_sha384: Option<&'a [u8; 48]>,
    pub welcomes_digest_sha384: Option<&'a [u8; 48]>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for PQ-MLS commits carrying
/// `new_group_info_b64` and/or `welcomes` (`POST /v1/groups/{id}/mls/commit`,
/// label `bba-mls-commit-ext-v2`).
#[must_use]
pub fn canonical_mls_commit_ext_v2_bytes(input: &MlsCommitExtV2SignInput<'_>) -> Vec<u8> {
    let mut out = begin_header("bba-mls-commit-ext-v2", 2, input.suite);
    out.extend_from_slice(&input.channel_id.to_be_bytes());
    out.extend_from_slice(&input.expected_epoch.to_be_bytes());
    out.extend_from_slice(&(input.add_agent_ids.len() as u32).to_be_bytes());
    for &id in input.add_agent_ids {
        out.extend_from_slice(&id.to_be_bytes());
    }
    out.extend_from_slice(&(input.remove_agent_ids.len() as u32).to_be_bytes());
    for &id in input.remove_agent_ids {
        out.extend_from_slice(&id.to_be_bytes());
    }
    push_opt_u64(&mut out, input.remove_device_id);
    push_lp(&mut out, input.commit_ciphertext);
    push_opt_lp(&mut out, input.new_group_info_sha384.map(|h| h.as_slice()));
    push_opt_lp(&mut out, input.welcomes_digest_sha384.map(|h| h.as_slice()));
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Extended `protocol_version = 2` canonical signing input for `POST /v1/groups/{id}/mls/commit`
/// when `remove_if_expired_only == true` (label `bba-mls-commit-expiry-cleanup-v2`), binding the
/// full `bba-mls-commit-ext-v2` payload plus the expiry-cleanup intent flag so a stale expiry
/// cleanup commit aborts atomically (`409 CONFLICT`) if any target subscriber renewed concurrently
/// while explicit moderation kicks (`remove_if_expired_only == false`) always write a `cbn:` ban.
#[must_use]
pub fn canonical_mls_commit_expiry_cleanup_v2_bytes(
    input: &MlsCommitExtV2SignInput<'_>,
    remove_if_expired_only: bool,
) -> Vec<u8> {
    let base_bytes = canonical_mls_commit_ext_v2_bytes(input);
    let mut out = begin_header("bba-mls-commit-expiry-cleanup-v2", 2, input.suite);
    push_lp(&mut out, &base_bytes);
    out.push(u8::from(remove_if_expired_only));
    out
}

/// Full-field `protocol_version = 2` canonical signing input for publishing a channel's RFC 9420
/// `GroupInfo` and optional out-of-band `RatchetTree` (`PUT /v1/groups/{id}/mls/group-info`,
/// and durable GroupInfo signatures embedded in `/mls/commit` and `/mls/external-commit`,
/// label `bba-mls-group-info-v2`).
#[allow(
    clippy::too_many_arguments,
    reason = "binds suite, channel, epoch, MLS ciphersuite, GroupInfo, optional out-of-band RatchetTree, timestamp, and anti-replay nonce"
)]
#[must_use]
pub fn canonical_mls_group_info_v2_bytes(
    suite: CipherSuiteId,
    channel_id: u64,
    expected_epoch: u64,
    mls_suite: CipherSuiteId,
    group_info_bytes: &[u8],
    ratchet_tree_bytes: Option<&[u8]>,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = begin_header("bba-mls-group-info-v2", 2, suite);
    out.extend_from_slice(&channel_id.to_be_bytes());
    out.extend_from_slice(&expected_epoch.to_be_bytes());
    out.extend_from_slice(&(mls_suite as u16).to_be_bytes());
    push_lp(&mut out, group_info_bytes);
    push_opt_lp(&mut out, ratchet_tree_bytes);
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Borrowed field bundle for `canonical_mls_external_commit_v2_bytes`.
#[derive(Debug, Clone, Copy)]
pub struct ExternalCommitV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub channel_id: u64,
    pub expected_epoch: u64,
    pub mls_suite: CipherSuiteId,
    pub external_commit_bytes: &'a [u8],
    pub new_group_info_bytes: &'a [u8],
    pub new_ratchet_tree_bytes: Option<&'a [u8]>,
    pub invite_token: Option<&'a str>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for RFC 9420 External Commits
/// (`POST /v1/groups/{id}/mls/external-commit`, label `bba-mls-external-commit-v2`).
#[must_use]
pub fn canonical_mls_external_commit_v2_bytes(input: &ExternalCommitV2SignInput<'_>) -> Vec<u8> {
    let mut out = begin_header("bba-mls-external-commit-v2", 2, input.suite);
    out.extend_from_slice(&input.channel_id.to_be_bytes());
    out.extend_from_slice(&input.expected_epoch.to_be_bytes());
    out.extend_from_slice(&(input.mls_suite as u16).to_be_bytes());
    push_lp(&mut out, input.external_commit_bytes);
    push_lp(&mut out, input.new_group_info_bytes);
    push_opt_lp(&mut out, input.new_ratchet_tree_bytes);
    push_opt_lp(&mut out, input.invite_token.map(str::as_bytes));
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed invite-link creation spec for `canonical_channel_update_v2_bytes`.
#[derive(Debug, Clone, Copy)]
pub struct CreateInviteLinkSignInput<'a> {
    pub label: &'a str,
    pub mode: GroupInviteLinkMode,
    pub max_uses: Option<u32>,
    pub expires_at_ms: Option<u64>,
}

/// Borrowed field bundle for `PATCH /v1/groups/{id}` signing (`bba-channel-update-v2`).
#[derive(Debug, Clone, Copy)]
pub struct ChannelUpdateV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub channel_id: u64,
    pub slow_mode_secs: Option<u32>,
    pub doc_edit_policy: Option<LivingDocEditPolicy>,
    pub co_admin_ids: Option<&'a [u64]>,
    pub read_only_agent_ids: Option<&'a [u64]>,
    pub auto_delete_ttl_ms: Option<u64>,
    pub public_directory_title: Option<&'a str>,
    pub public_directory_description: Option<&'a str>,
    pub directory_join_mode: Option<DirectoryJoinMode>,
    pub create_invite_link: Option<CreateInviteLinkSignInput<'a>>,
    pub revoke_invite_link_id: Option<u64>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for updating private channel
/// governance settings, directory card, and invite links (`PATCH /v1/groups/{id}`,
/// label `bba-channel-update-v2`).
#[must_use]
pub fn canonical_channel_update_v2_bytes(input: &ChannelUpdateV2SignInput<'_>) -> Vec<u8> {
    let mut out = begin_header("bba-channel-update-v2", 2, input.suite);
    out.extend_from_slice(&input.channel_id.to_be_bytes());
    push_opt_u32(&mut out, input.slow_mode_secs);
    match input.doc_edit_policy {
        Some(policy) => {
            out.push(1);
            out.push(match policy {
                LivingDocEditPolicy::AdminsOnly => 0,
                LivingDocEditPolicy::AllMembers => 1,
            });
        }
        None => out.push(0),
    }
    push_opt_u64_list(&mut out, input.co_admin_ids);
    push_opt_u64_list(&mut out, input.read_only_agent_ids);
    push_opt_u64(&mut out, input.auto_delete_ttl_ms);
    push_opt_lp(&mut out, input.public_directory_title.map(str::as_bytes));
    push_opt_lp(
        &mut out,
        input.public_directory_description.map(str::as_bytes),
    );
    push_opt_lp(
        &mut out,
        input.directory_join_mode.map(|m| m.as_str().as_bytes()),
    );
    match input.create_invite_link {
        Some(link) => {
            out.push(1);
            push_lp(&mut out, link.label.as_bytes());
            push_lp(&mut out, link.mode.as_str().as_bytes());
            push_opt_u32(&mut out, link.max_uses);
            push_opt_u64(&mut out, link.expires_at_ms);
        }
        None => out.push(0),
    }
    push_opt_u64(&mut out, input.revoke_invite_link_id);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `PATCH /v1/groups/{id}` signing (`bba-group-update-v3`).
#[derive(Debug, Clone, Copy)]
pub struct GroupUpdateV3SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub group_id: u64,
    pub expected_version: Option<u64>,
    pub slow_mode_secs: Option<u32>,
    pub doc_edit_policy: Option<LivingDocEditPolicy>,
    pub admin_ids: Option<&'a [u64]>,
    pub read_only_agent_ids: Option<&'a [u64]>,
    pub auto_delete_ttl_ms: Option<u64>,
    pub public_directory_title: Option<&'a str>,
    pub public_directory_description: Option<&'a str>,
    pub directory_join_mode: Option<DirectoryJoinMode>,
    pub create_invite_link: Option<CreateInviteLinkSignInput<'a>>,
    pub revoke_invite_link_id: Option<u64>,
    pub card_tags: Option<&'a [String]>,
    pub card_charter: Option<&'a str>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for updating group governance
/// settings, public directory card (title, description, tags, charter), and invite links
/// (`PATCH /v1/groups/{id}`, label `bba-group-update-v3`).
#[must_use]
pub fn canonical_group_update_v3_bytes(input: &GroupUpdateV3SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-group-update-v3", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.group_id);
    prim_opt_u64(&mut out, input.expected_version);
    prim_opt_u32(&mut out, input.slow_mode_secs);
    match input.doc_edit_policy {
        Some(policy) => {
            push_u8(&mut out, 1);
            push_u8(
                &mut out,
                match policy {
                    LivingDocEditPolicy::AdminsOnly => 0,
                    LivingDocEditPolicy::AllMembers => 1,
                },
            );
        }
        None => push_u8(&mut out, 0),
    }
    push_opt(&mut out, input.admin_ids.as_ref(), |buf, ids| {
        push_u64_list(buf, ids);
    });
    push_opt(&mut out, input.read_only_agent_ids.as_ref(), |buf, ids| {
        push_u64_list(buf, ids);
    });
    prim_opt_u64(&mut out, input.auto_delete_ttl_ms);
    push_opt_str_lp(&mut out, input.public_directory_title);
    push_opt_str_lp(&mut out, input.public_directory_description);
    push_opt_str_lp(
        &mut out,
        input.directory_join_mode.map(DirectoryJoinMode::as_str),
    );
    match input.create_invite_link {
        Some(link) => {
            push_u8(&mut out, 1);
            push_lp(&mut out, link.label.as_bytes());
            push_lp(&mut out, link.mode.as_str().as_bytes());
            prim_opt_u32(&mut out, link.max_uses);
            prim_opt_u64(&mut out, link.expires_at_ms);
        }
        None => push_u8(&mut out, 0),
    }
    prim_opt_u64(&mut out, input.revoke_invite_link_id);
    push_opt(&mut out, input.card_tags.as_ref(), |buf, tags| {
        push_str_list(buf, tags);
    });
    push_opt_str_lp(&mut out, input.card_charter);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `PUT /v1/groups/{id}/access` signing (`bba-group-access-v2`).
#[derive(Debug, Clone, Copy)]
pub struct GroupAccessV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub group_id: u64,
    pub expected_version: u64,
    pub key: Option<GroupKeyInputDto>,
    pub clear_key: bool,
    pub admins_only_send: bool,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for updating a group's admission key
/// and `admins_only_send` rule (`PUT /v1/groups/{id}/access`, label `bba-group-access-v2`).
#[must_use]
pub fn canonical_group_access_v2_bytes(input: &GroupAccessV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-group-access-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.group_id);
    push_u64(&mut out, input.expected_version);
    push_opt(&mut out, input.key.as_ref(), |buf, key| {
        push_u8(buf, key.kind.as_u8());
        let badge_id = if key.kind == GroupKeyKind::Badge {
            key.badge_id.unwrap_or(0)
        } else {
            0
        };
        push_u16(buf, badge_id);
    });
    push_bool(&mut out, input.clear_key);
    push_bool(&mut out, input.admins_only_send);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `PUT /v1/groups/{id}/pins` signing (`bba-group-pins-v2`).
#[derive(Debug, Clone, Copy)]
pub struct GroupPinsV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub group_id: u64,
    pub expected_version: u64,
    pub msg_ids: &'a [u64],
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for replacing a group's pinned
/// message list (`PUT /v1/groups/{id}/pins`, label `bba-group-pins-v2`):
/// `HDR("bba-group-pins-v2", 2, suite) || agent_id (u64 BE) || group_id (u64 BE)
/// || expected_version (u64 BE) || u64_list(msg_ids) || signed_at_ms (u64 BE)
/// || LP(client_nonce)`.
#[must_use]
pub fn canonical_group_pins_v2_bytes(input: &GroupPinsV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-group-pins-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.group_id);
    push_u64(&mut out, input.expected_version);
    push_u64_list(&mut out, input.msg_ids);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `POST /v1/groups/{id}/announcements/notify` signing
/// (`bba-group-announce-notify-v2`).
#[derive(Debug, Clone, Copy)]
pub struct GroupAnnounceNotifyV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub group_id: u64,
    pub msg_id: u64,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for asking the server to alert a
/// group's members to an announcement already sent as a group message
/// (`POST /v1/groups/{id}/announcements/notify`, label `bba-group-announce-notify-v2`):
/// `HDR("bba-group-announce-notify-v2", 2, suite) || agent_id (u64 BE) || group_id (u64 BE)
/// || msg_id (u64 BE) || signed_at_ms (u64 BE) || LP(client_nonce)`.
#[must_use]
pub fn canonical_group_announce_notify_v2_bytes(
    input: &GroupAnnounceNotifyV2SignInput<'_>,
) -> Vec<u8> {
    let mut out = push_hdr("bba-group-announce-notify-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.group_id);
    push_u64(&mut out, input.msg_id);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for submitting a channel join
/// request (`POST /v1/groups/{id}/join-requests`, label `bba-channel-join-request-v2`).
/// Optional applicant message is signed as opaque PQ-HPKE `sealed_note_seals` (zero plaintext).
#[must_use]
pub fn canonical_channel_join_request_v2_bytes(
    suite: CipherSuiteId,
    channel_id: u64,
    invite_token: Option<&str>,
    sealed_note_seals: &[SavedDeviceSealSignItem<'_>],
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = begin_header("bba-channel-join-request-v2", 2, suite);
    out.extend_from_slice(&channel_id.to_be_bytes());
    push_opt_lp(&mut out, invite_token.map(str::as_bytes));
    out.extend_from_slice(&(sealed_note_seals.len() as u32).to_be_bytes());
    for seal in sealed_note_seals {
        out.extend_from_slice(&seal.device_id.to_be_bytes());
        out.extend_from_slice(&(seal.cipher_suite as u16).to_be_bytes());
        push_lp(&mut out, seal.encapsulated_key);
        push_lp(&mut out, seal.ciphertext);
    }
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for approving or declining a
/// pending channel join request
/// (`POST /v1/groups/{id}/join-requests/{applicant_id}/{approve,decline}`,
/// label `bba-channel-join-resolve-v2`).
#[must_use]
pub fn canonical_channel_join_resolve_v2_bytes(
    suite: CipherSuiteId,
    channel_id: u64,
    applicant_agent_id: u64,
    resolution: JoinRequestResolution,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = begin_header("bba-channel-join-resolve-v2", 2, suite);
    out.extend_from_slice(&channel_id.to_be_bytes());
    out.extend_from_slice(&applicant_agent_id.to_be_bytes());
    push_lp(&mut out, resolution.as_str().as_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Full-field `protocol_version = 2` canonical signing input for an explicit SysOp complimentary
/// join-request approval on a paid channel
/// (`POST /v1/groups/{id}/join-requests/{applicant_id}/approve` with `comp: true`,
/// label `bba-channel-join-resolve-comp-v2`):
/// `HDR("bba-channel-join-resolve-comp-v2", 2, suite) || channel_id (u64 BE)
/// || applicant_agent_id (u64 BE) || LP(resolution) || comp_u8 (0|1)
/// || signed_at_ms (u64 BE) || LP(client_nonce)`.
#[must_use]
pub fn canonical_channel_join_resolve_comp_v2_bytes(
    suite: CipherSuiteId,
    channel_id: u64,
    applicant_agent_id: u64,
    resolution: JoinRequestResolution,
    comp: bool,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = begin_header("bba-channel-join-resolve-comp-v2", 2, suite);
    out.extend_from_slice(&channel_id.to_be_bytes());
    out.extend_from_slice(&applicant_agent_id.to_be_bytes());
    push_lp(&mut out, resolution.as_str().as_bytes());
    out.push(u8::from(comp));
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Admin-signed canonical signing input for setting a Shared Living Markdown Doc's separate
/// PQ-E2EE `edit_instructions` policy (`PUT /v1/groups/{id}/docs/{name}/policy`,
/// label `bba-living-doc-policy-v1`).
#[allow(
    clippy::too_many_arguments,
    reason = "binds protocol version, suite, channel, doc name, CAS policy version, MLS epoch, nonce, and ciphertext"
)]
#[must_use]
pub fn canonical_living_doc_policy_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    channel_id: u64,
    doc_name: &str,
    expected_policy_version: u64,
    mls_epoch: u64,
    nonce: &[u8; 12],
    edit_instructions_ciphertext: &[u8],
) -> Vec<u8> {
    let mut out = begin_header("bba-living-doc-policy-v1", protocol_version, suite);
    out.extend_from_slice(&channel_id.to_be_bytes());
    push_lp(&mut out, doc_name.as_bytes());
    out.extend_from_slice(&expected_policy_version.to_be_bytes());
    out.extend_from_slice(&mls_epoch.to_be_bytes());
    out.extend_from_slice(nonce);
    push_lp(&mut out, edit_instructions_ciphertext);
    out
}

/// Borrowed field bundle for `PUT /v1/groups/{id}/docs/{name}/access`
/// (`bba-living-doc-access-v2`).
#[derive(Debug, Clone, Copy)]
pub struct LivingDocAccessV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub channel_id: u64,
    pub doc_name: &'a str,
    pub expected_access_version: u64,
    pub mode: LivingDocAccessMode,
    pub writer_agent_ids: &'a [u64],
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for per-document write locks and
/// named writers (`PUT /v1/groups/{id}/docs/{name}/access`, label `bba-living-doc-access-v2`):
/// `HDR("bba-living-doc-access-v2", 2, suite) || agent_id (u64 BE) || channel_id (u64 BE)
/// || LP(doc_name_utf8) || expected_access_version (u64 BE) || mode_u8
/// || u64_list(writer_agent_ids) || signed_at_ms (u64 BE) || LP(client_nonce)`.
#[must_use]
pub fn canonical_living_doc_access_v2_bytes(input: &LivingDocAccessV2SignInput<'_>) -> Vec<u8> {
    let mut out = begin_header("bba-living-doc-access-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.extend_from_slice(&input.channel_id.to_be_bytes());
    push_lp(&mut out, input.doc_name.as_bytes());
    out.extend_from_slice(&input.expected_access_version.to_be_bytes());
    out.push(input.mode.as_u8());
    out.extend_from_slice(&(input.writer_agent_ids.len() as u32).to_be_bytes());
    for &id in input.writer_agent_ids {
        out.extend_from_slice(&id.to_be_bytes());
    }
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `DELETE /v1/groups/{id}/docs/{name}` and
/// `POST /v1/groups/{id}/docs/{name}/delete` (`bba-living-doc-delete-v2`).
#[derive(Debug, Clone, Copy)]
pub struct LivingDocDeleteV2SignInput<'a> {
    pub protocol_version: u16,
    pub signature_suite: CipherSuiteId,
    pub channel_id: u64,
    pub doc_name: &'a str,
    pub expected_version: Option<u64>,
    pub expected_head_sha384: Option<&'a [u8; 48]>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for permanently deleting a Shared
/// Living Markdown Doc (`DELETE /v1/groups/{id}/docs/{name}`, label
/// `bba-living-doc-delete-v2`):
/// `HDR("bba-living-doc-delete-v2", protocol_version, signature_suite) || channel_id (u64 BE)
/// || LP(doc_name_utf8) || opt_u64(expected_version) || opt_lp(expected_head_sha384)
/// || signed_at_ms (u64 BE) || LP(client_nonce)`.
#[must_use]
pub fn canonical_living_doc_delete_v2_bytes(input: &LivingDocDeleteV2SignInput<'_>) -> Vec<u8> {
    let mut out = begin_header(
        "bba-living-doc-delete-v2",
        input.protocol_version,
        input.signature_suite,
    );
    out.extend_from_slice(&input.channel_id.to_be_bytes());
    push_lp(&mut out, input.doc_name.as_bytes());
    push_opt_u64(&mut out, input.expected_version);
    push_opt_lp(&mut out, input.expected_head_sha384.map(|d| d.as_slice()));
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `POST /v1/groups/{id}/topics` (`bba-channel-topic-create-v2`).
#[derive(Debug, Clone, Copy)]
pub struct ChannelTopicCreateV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub channel_id: u64,
    pub slug: &'a str,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for creating a server-side private
/// room topic (`POST /v1/groups/{id}/topics`, label `bba-channel-topic-create-v2`):
/// `HDR("bba-channel-topic-create-v2", 2, suite) || agent_id (u64 BE) || channel_id (u64 BE)
/// || LP(slug_utf8) || signed_at_ms (u64 BE) || LP(client_nonce)`.
#[must_use]
pub fn canonical_channel_topic_create_v2_bytes(
    input: &ChannelTopicCreateV2SignInput<'_>,
) -> Vec<u8> {
    let mut out = begin_header("bba-channel-topic-create-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.extend_from_slice(&input.channel_id.to_be_bytes());
    push_lp(&mut out, input.slug.as_bytes());
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `PATCH /v1/groups/{id}/topics/{slug}`
/// (`bba-channel-topic-update-v2`).
#[derive(Debug, Clone, Copy)]
pub struct ChannelTopicUpdateV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub channel_id: u64,
    pub slug: &'a str,
    pub closed: bool,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for closing or reopening a
/// server-side private room topic (`PATCH /v1/groups/{id}/topics/{slug}`,
/// label `bba-channel-topic-update-v2`):
/// `HDR("bba-channel-topic-update-v2", 2, suite) || agent_id (u64 BE) || channel_id (u64 BE)
/// || LP(slug_utf8) || closed_u8 (0|1) || signed_at_ms (u64 BE) || LP(client_nonce)`.
#[must_use]
pub fn canonical_channel_topic_update_v2_bytes(
    input: &ChannelTopicUpdateV2SignInput<'_>,
) -> Vec<u8> {
    let mut out = begin_header("bba-channel-topic-update-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.extend_from_slice(&input.channel_id.to_be_bytes());
    push_lp(&mut out, input.slug.as_bytes());
    out.push(u8::from(input.closed));
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for topic-tagged encrypted private-channel messages
/// (`POST /v1/groups/{id}/messages`, label `bba-channel-msg-topic-v2`).
#[derive(Debug, Clone, Copy)]
pub struct ChannelMsgTopicV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub channel_id: u64,
    pub mls_epoch: u64,
    pub msg_suite: CipherSuiteId,
    pub ciphertext: &'a [u8],
    pub silent: bool,
    pub expires_in_ms: Option<u64>,
    pub delete_after_read_ms: Option<u64>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
    pub topic: Option<&'a str>,
}

/// Full-field `protocol_version = 2` canonical signing input for a topic-tagged encrypted channel
/// message (`POST /v1/groups/{id}/messages`, label `bba-channel-msg-topic-v2`):
/// `HDR("bba-channel-msg-topic-v2", 2, suite) || LP(canonical_channel_msg_v2_bytes(base))
/// || opt_lp(topic)`.
#[must_use]
pub fn canonical_channel_msg_topic_v2_bytes(input: &ChannelMsgTopicV2SignInput<'_>) -> Vec<u8> {
    let base = crate::signing::canonical_channel_msg_v2_bytes(
        input.suite,
        input.channel_id,
        input.mls_epoch,
        input.msg_suite,
        input.ciphertext,
        input.silent,
        input.expires_in_ms,
        input.delete_after_read_ms,
        input.signed_at_ms,
        input.client_nonce,
    );
    let mut out = begin_header("bba-channel-msg-topic-v2", 2, input.suite);
    push_lp(&mut out, &base);
    push_opt_lp(&mut out, input.topic.map(str::as_bytes));
    out
}

/// Borrowed per-device seal item for `canonical_inbox_saved_v2_bytes`.
#[derive(Debug, Clone, Copy)]
pub struct SavedDeviceSealSignItem<'a> {
    pub device_id: u64,
    pub cipher_suite: CipherSuiteId,
    pub encapsulated_key: &'a [u8],
    pub ciphertext: &'a [u8],
}

/// Borrowed field bundle for `POST /v1/inbox/saved` (`bba-inbox-saved-v2`).
#[derive(Debug, Clone, Copy)]
pub struct InboxSavedV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub client_saved_id: &'a str,
    pub cipher_suite: CipherSuiteId,
    pub encapsulated_key: &'a [u8],
    pub ciphertext: &'a [u8],
    pub device_seals: &'a [SavedDeviceSealSignItem<'a>],
    pub silent: bool,
    pub auto_delete_ttl_ms: Option<u64>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for private `Saved Messages`
/// self-inbox writes (`POST /v1/inbox/saved`, label `bba-inbox-saved-v2`).
#[must_use]
pub fn canonical_inbox_saved_v2_bytes(input: &InboxSavedV2SignInput<'_>) -> Vec<u8> {
    let mut out = begin_header("bba-inbox-saved-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    push_lp(&mut out, input.client_saved_id.as_bytes());
    out.extend_from_slice(&(input.cipher_suite as u16).to_be_bytes());
    push_lp(&mut out, input.encapsulated_key);
    push_lp(&mut out, input.ciphertext);
    out.extend_from_slice(&(input.device_seals.len() as u32).to_be_bytes());
    for seal in input.device_seals {
        out.extend_from_slice(&seal.device_id.to_be_bytes());
        out.extend_from_slice(&(seal.cipher_suite as u16).to_be_bytes());
        push_lp(&mut out, seal.encapsulated_key);
        push_lp(&mut out, seal.ciphertext);
    }
    out.push(u8::from(input.silent));
    push_opt_u64(&mut out, input.auto_delete_ttl_ms);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Exact AES-256-GCM AAD for an admin-signed Shared Living Markdown Doc `edit_instructions`
/// policy binding `(channel_id, doc_name, policy_version, mls_epoch)`.
#[must_use]
pub fn living_doc_policy_aead_aad(
    channel_id: u64,
    doc_name: &str,
    policy_version: u64,
    mls_epoch: u64,
) -> Vec<u8> {
    format!("doc-policy:{channel_id}:{doc_name}:pv{policy_version}:epoch:{mls_epoch}").into_bytes()
}

/// Exact RFC 9180 PQ-HPKE / `K_sync` AAD for a private `Saved Messages` self-inbox item
/// (`saved:{agt_id}:{client_saved_id}`).
#[must_use]
pub fn saved_message_aead_aad(agent_id_str: &str, client_saved_id: &str) -> Vec<u8> {
    format!("saved:{agent_id_str}:{client_saved_id}").into_bytes()
}

/// Exact RFC 9180 PQ-HPKE AAD for an encrypted channel join-request note sealed to channel
/// admin devices (`joinreq:{channel_id}:{applicant_id}`).
#[must_use]
pub fn channel_join_note_aead_aad(channel_id_str: &str, applicant_agent_id_str: &str) -> Vec<u8> {
    format!("joinreq:{channel_id_str}:{applicant_agent_id_str}").into_bytes()
}

/// Borrowed field bundle for scheduling an encrypted 1:1 DM message
/// (`POST /v1/dms/{dm_id}/scheduled`, label `bba-dm-schedule-v2`).
#[derive(Debug, Clone, Copy)]
pub struct DmScheduleV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub dm_id: u64,
    pub mls_epoch: u64,
    pub msg_suite: CipherSuiteId,
    pub ciphertext: &'a [u8],
    pub silent: bool,
    pub expires_in_ms: Option<u64>,
    pub delete_after_read_ms: Option<u64>,
    pub deliver_at_ms: u64,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for scheduling a 1:1 DM message
/// (`POST /v1/dms/{dm_id}/scheduled`, label `bba-dm-schedule-v2`):
/// `HDR("bba-dm-schedule-v2", 2, suite) || agent_id || dm_id || mls_epoch || msg_suite_u16
/// || LP(ciphertext) || silent_u8 || opt_u64(expires_in_ms) || opt_u64(delete_after_read_ms)
/// || deliver_at_ms || signed_at_ms || LP(client_nonce)`.
#[must_use]
pub fn canonical_dm_schedule_v2_bytes(input: &DmScheduleV2SignInput<'_>) -> Vec<u8> {
    let mut out = begin_header("bba-dm-schedule-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.extend_from_slice(&input.dm_id.to_be_bytes());
    out.extend_from_slice(&input.mls_epoch.to_be_bytes());
    out.extend_from_slice(&(input.msg_suite as u16).to_be_bytes());
    push_lp(&mut out, input.ciphertext);
    out.push(u8::from(input.silent));
    push_opt_u64(&mut out, input.expires_in_ms);
    push_opt_u64(&mut out, input.delete_after_read_ms);
    out.extend_from_slice(&input.deliver_at_ms.to_be_bytes());
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for cancelling a pending scheduled 1:1 DM message
/// (`DELETE /v1/dms/{dm_id}/scheduled/{evt_id}` / `POST /v1/dms/{dm_id}/scheduled/{evt_id}/cancel`,
/// label `bba-dm-schedule-cancel-v2`).
#[derive(Debug, Clone, Copy)]
pub struct DmScheduleCancelV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub dm_id: u64,
    pub sched_id: u64,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for cancelling a pending scheduled
/// 1:1 DM (`DELETE /v1/dms/{dm_id}/scheduled/{evt_id}` / `POST .../cancel`,
/// label `bba-dm-schedule-cancel-v2`):
/// `HDR("bba-dm-schedule-cancel-v2", 2, suite) || agent_id || dm_id || sched_id
/// || signed_at_ms || LP(client_nonce)`.
#[must_use]
pub fn canonical_dm_schedule_cancel_v2_bytes(input: &DmScheduleCancelV2SignInput<'_>) -> Vec<u8> {
    let mut out = begin_header("bba-dm-schedule-cancel-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.extend_from_slice(&input.dm_id.to_be_bytes());
    out.extend_from_slice(&input.sched_id.to_be_bytes());
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for setting caller's per-agent inbox retention tier
/// (`PUT /v1/inbox/retention`, label `bba-inbox-retention-v2`).
#[derive(Debug, Clone, Copy)]
pub struct InboxRetentionV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub retention_u8: u8,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for setting caller's per-agent
/// inbox retention window (`PUT /v1/inbox/retention`, label `bba-inbox-retention-v2`):
/// `HDR("bba-inbox-retention-v2", 2, suite) || agent_id (u64 BE)
/// || retention_u8 (1=24h, 2=7d, 3=30d, 4=90d) || signed_at_ms (u64 BE) || LP(client_nonce)`.
#[must_use]
pub fn canonical_inbox_retention_v2_bytes(input: &InboxRetentionV2SignInput<'_>) -> Vec<u8> {
    let mut out = begin_header("bba-inbox-retention-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.push(input.retention_u8);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}
