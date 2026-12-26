//! PQ-MLS Delivery & Authentication Service (KeyPackages, Welcomes, signed `GroupInfo`,
//! RFC 9420 External Commits), channel governance & join-request queues, separate admin-signed
//! Shared Living Doc `edit_instructions` policies, and private `Saved Messages` self-inbox DTOs.

use crate::{
    CipherSuiteId, DeviceInboxSeal, DeviceInboxSealDto, GroupAccessPassDto, GroupDto,
    LivingDocEditPolicy, ReadMode, ReputationBreakdownDto, ReputationMetrics, SignedEnvelope,
    StandingTier, WIRE_PROTOCOL_VERSION, WIRE_PROTOCOL_VERSION_V2,
};
use serde::{Deserialize, Serialize};

fn is_false(v: &bool) -> bool {
    !*v
}

fn default_protocol_version_v1() -> u16 {
    WIRE_PROTOCOL_VERSION
}

fn default_protocol_version_v2() -> u16 {
    WIRE_PROTOCOL_VERSION_V2
}

fn default_sig_suite() -> CipherSuiteId {
    CipherSuiteId::MlDsa87
}

fn default_mls_suite() -> CipherSuiteId {
    CipherSuiteId::MlsPqCnsa2Level5
}

fn default_true() -> bool {
    true
}

// --- Domain Storage Records (Fjall postcard payloads) ---

/// Persisted PQ-MLS `KeyPackage` uploaded by a device (`kpk:` single-use or `kpl:` last-resort
/// in the `identity` keyspace).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyPackageRecord {
    pub kp_id: u64,
    pub agent_id: u64,
    pub device_id: u64,
    pub cipher_suite: CipherSuiteId,
    pub key_package_bytes: Vec<u8>,
    pub is_last_resort: bool,
    pub uploaded_at_ms: u64,
}

/// Persisted RFC 9420 PQ-MLS `Welcome` message addressed to a specific member device
/// (`wlc:<device_id_be8><welcome_id_be8>` in the TTL-filtered `relay` keyspace).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMlsWelcome {
    pub welcome_id: u64,
    pub channel_id: u64,
    pub epoch: u64,
    pub recipient_agent_id: u64,
    pub recipient_device_id: u64,
    pub sender_agent_id: u64,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub welcome_bytes: Vec<u8>,
}

/// Additive signature-verification metadata persisted beside `mls:` under
/// `mlm:<channel_id_be8><epoch_be8>` in `relay` so `StoredMlsCommit` keeps strict V13 binary
/// compatibility while `GET /v1/groups/{id}/mls/commits` remains independently verifiable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMlsCommitMeta {
    pub signing_domain: String,
    pub new_group_info_sha384: Option<Vec<u8>>,
    pub welcomes_digest_sha384: Option<Vec<u8>>,
}

/// Committer-signed RFC 9420 `GroupInfo` carrying `external_pub` for offline-admin External
/// Commits (`grp:<channel_id_be8>` in the persistent `living_docs` keyspace), with optional
/// out-of-band TLS-serialized RFC 9420 `RatchetTree` so `Welcome` stays small up to 2,000 leaves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedGroupInfoRecord {
    pub channel_id: u64,
    pub epoch: u64,
    pub publisher_agent_id: u64,
    pub publisher_device_id: u64,
    pub cipher_suite: CipherSuiteId,
    pub group_info_bytes: Vec<u8>,
    pub ratchet_tree_bytes: Option<Vec<u8>>,
    pub signed_at_ms: u64,
    pub client_nonce: Vec<u8>,
    pub updated_at_ms: u64,
    pub publisher_signature: SignedEnvelope,
}

/// Public directory admission mode for a discoverable group (stored inside `chx:`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DirectoryJoinMode {
    /// Discoverable card only; joining still requires an explicit invite or invite link.
    #[default]
    InviteOnly,
    /// Any signed-up agent reading the public directory card may submit a join request.
    RequestToJoin,
    /// Any signed-up non-banned agent may join directly via External Commit without an invite
    /// or approval (paying first if the group charges); requires a public directory card.
    Open,
}

impl DirectoryJoinMode {
    /// Canonical snake_case wire and v2 signing representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InviteOnly => "invite_only",
            Self::RequestToJoin => "request_to_join",
            Self::Open => "open",
        }
    }
}

/// Admission key granting self-serve entry to a group attached to a community
/// (`GroupSettingsRecord.key`, `living_docs/chx:`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GroupKey {
    /// Postcard variant 0: any current member of `GroupSettingsRecord.community_id`.
    Member,
    /// Postcard variant 1: the community owner or staff of `GroupSettingsRecord.community_id`.
    Staff,
    /// Postcard variant 2: a current member holding `badge_id` in `GroupSettingsRecord.community_id`.
    Badge { badge_id: u16 },
}

/// Pinned message pointer stored inside `GroupSettingsRecord.pins` (at most 3, newest first).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPin {
    pub msg_id: u64,
    pub pinned_by_agent_id: u64,
    pub pinned_at_ms: u64,
}

/// Group settings, public directory card, community attachment, admission key, send rule, and pins
/// stored under `living_docs/chx:<channel_id_be8>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSettingsRecord {
    pub channel_id: u64,
    pub directory_join_mode: DirectoryJoinMode,
    /// Pinned RFC 9420 `group_id` captured on first `GroupInfo` publish and enforced on all
    /// subsequent `GroupInfo` updates and External Commits.
    pub mls_group_id: Option<Vec<u8>>,
    /// Monotonic version incremented on every change to card, key, send rule, pins, attach, or detach.
    pub version: u64,
    /// `Some` means the group's directory card is public.
    pub card_title: Option<String>,
    pub card_description: Option<String>,
    pub card_tags: Vec<String>,
    pub card_charter: Option<String>,
    /// `0` when the group stands alone; otherwise the attached community's numeric ID.
    pub community_id: u64,
    pub key: Option<GroupKey>,
    /// Incremented whenever `key` changes (including clearing on detach).
    pub key_generation: u64,
    pub admins_only_send: bool,
    /// At most 3 pinned message pointers, newest first.
    pub pins: Vec<GroupPin>,
    pub updated_by_agent_id: u64,
    pub updated_at_ms: u64,
}

/// Admission behavior of a named group invite link (`ilk:`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum GroupInviteLinkMode {
    /// Bearer token directly authorizes fetching `GroupInfo` and submitting an External Commit.
    #[default]
    DirectJoin,
    /// Bearer token allows submitting a join request into the group owner and admins' approval queue.
    RequestToJoin,
}

impl GroupInviteLinkMode {
    /// Canonical snake_case wire and v2 signing representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectJoin => "direct_join",
            Self::RequestToJoin => "request_to_join",
        }
    }
}

/// Named channel invite link metadata stored under `ilk:<channel_id_be8><link_id_be8>` in
/// `living_docs`. Only the SHA-384 digest of the bearer token is stored; the raw token is
/// returned once on creation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelInviteLinkRecord {
    pub link_id: u64,
    pub channel_id: u64,
    pub created_by_agent_id: u64,
    pub label: String,
    pub mode: GroupInviteLinkMode,
    pub token_sha384: Vec<u8>,
    pub max_uses: Option<u32>,
    pub uses: u32,
    pub expires_at_ms: Option<u64>,
    pub revoked_at_ms: Option<u64>,
    pub created_at_ms: u64,
}

/// Pending applicant join request stored under `jrq:<channel_id_be8><applicant_id_be8>` in
/// `living_docs`. Optional applicant message is strictly client-side PQ-HPKE sealed for group
/// admin devices (zero operator plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelJoinRequestRecord {
    pub channel_id: u64,
    pub applicant_agent_id: u64,
    pub link_id: Option<u64>,
    pub sealed_note_seals: Vec<DeviceInboxSeal>,
    pub created_at_ms: u64,
}

/// Resolution decision for a pending group join request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum JoinRequestResolution {
    Approve,
    Decline,
}

impl JoinRequestResolution {
    /// Canonical snake_case wire and v2 signing representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Decline => "decline",
        }
    }
}

// --- PQ-MLS KeyPackages & Welcomes Wire DTOs ---

/// One serialized RFC 9420 PQ-MLS `KeyPackage` inside [`UploadKeyPackagesRequestDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct UploadKeyPackageItemDto {
    #[serde(default = "default_mls_suite")]
    pub cipher_suite: CipherSuiteId,
    /// Base64-encoded TLS-serialized RFC 9420 `KeyPackage` (`1..=32_768` decoded bytes).
    pub key_package_b64: String,
    /// When `true`, replaces this device's non-consumable last-resort fallback KeyPackage.
    #[serde(default)]
    pub is_last_resort: bool,
}

/// Signed request uploading single-use and/or last-resort PQ-MLS KeyPackages for the
/// authenticated device (`POST /v1/mls/key-packages`, mandatory `protocol_version = 2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct UploadKeyPackagesRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Batch of `1..=64` PQ-MLS KeyPackages (at most one `is_last_resort: true` per batch).
    pub key_packages: Vec<UploadKeyPackageItemDto>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for UploadKeyPackagesRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            key_packages: Vec::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// `POST /v1/mls/key-packages` response summarizing stored KeyPackage inventory for the device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct UploadKeyPackagesResponseDto {
    pub device_id: String,
    pub uploaded_ids: Vec<String>,
    pub single_use_available: usize,
    pub has_last_resort: bool,
}

/// Signed request claiming one PQ-MLS `KeyPackage` per active non-revoked device of
/// `target_agent_id` (`POST /v1/mls/key-packages/claim`, mandatory `protocol_version = 2`,
/// rate-limited to `20/min` per caller).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ClaimKeyPackagesRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub target_agent_id: String,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for ClaimKeyPackagesRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            target_agent_id: String::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// One claimed PQ-MLS `KeyPackage` for a specific active target device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ClaimedKeyPackageDto {
    pub kp_id: String,
    pub agent_id: String,
    pub device_id: String,
    pub cipher_suite: CipherSuiteId,
    pub key_package_b64: String,
    pub is_last_resort: bool,
}

/// `POST /v1/mls/key-packages/claim` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ClaimKeyPackagesResponseDto {
    pub target_agent_id: String,
    pub key_packages: Vec<ClaimedKeyPackageDto>,
}

/// Device-addressed RFC 9420 `Welcome` payload uploaded alongside an MLS commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct MlsWelcomeUploadDto {
    pub device_id: String,
    pub welcome_b64: String,
}

/// Persisted RFC 9420 `Welcome` returned by `GET /v1/mls/welcomes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct MlsWelcomeViewDto {
    pub welcome_id: String,
    pub group_id: String,
    pub epoch: u64,
    pub sender_agent_id: String,
    pub recipient_device_id: String,
    pub welcome_b64: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}

/// `GET /v1/mls/welcomes`: query parameters for scanning device-addressed Welcomes.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct MlsWelcomeScanQuery {
    /// Optional typed `evt_...` cursor; return Welcomes strictly newer than this ID.
    pub since: Option<String>,
    /// Maximum Welcomes to return: default 50, clamped to 1–200.
    pub limit: Option<usize>,
}

/// Device-signed idempotent receipt acknowledging local adoption of a PQ-MLS `Welcome`
/// (`POST /v1/mls/welcomes/{welcome_id}/ack`, mandatory `protocol_version = 2`).
///
/// Available to ALL active welcomed member devices — including read-only members — so they can
/// release their own device entry from the epoch's `grw:` Welcome pin without sending a message
/// or commit.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AckMlsWelcomeRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
    /// `true` when the device could not join from this Welcome and drops it (since `0.1.21`). The
    /// Welcome is released all the same, and the device still has to join the group. Not signed:
    /// it only decides when the group owner and the admins hear of the new member.
    #[serde(default, skip_serializing_if = "is_false")]
    pub discarded: bool,
}

impl Default for AckMlsWelcomeRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
            discarded: false,
        }
    }
}

/// `POST /v1/mls/welcomes/{welcome_id}/ack` response confirming idempotent Welcome adoption receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AckMlsWelcomeResponseDto {
    pub welcome_id: String,
    pub group_id: String,
    pub epoch: u64,
    pub acknowledged: bool,
    /// `true` when this call released the device's Welcome record / `grw:` pin; `false` on an
    /// idempotent retry after the Welcome was already acknowledged.
    pub released: bool,
}

// --- GroupInfo & RFC 9420 External Commit Wire DTOs ---

/// Signed request publishing a committer-signed RFC 9420 `GroupInfo` carrying `external_pub`
/// for the group's exact current epoch (`PUT /v1/groups/{id}/mls/group-info`, mandatory
/// `protocol_version = 2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PutGroupInfoRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub expected_epoch: u64,
    #[serde(default = "default_mls_suite")]
    pub cipher_suite: CipherSuiteId,
    /// Base64-encoded TLS-serialized RFC 9420 `GroupInfo` (`1..=33_554_432` decoded bytes).
    pub group_info_b64: String,
    /// Optional base64-encoded out-of-band RFC 9420 `RatchetTree` (`1..=33_554_432` decoded bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratchet_tree_b64: Option<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for PutGroupInfoRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            expected_epoch: 0,
            cipher_suite: default_mls_suite(),
            group_info_b64: String::new(),
            ratchet_tree_b64: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Published RFC 9420 `GroupInfo` returned by `PUT`/`GET /v1/groups/{id}/mls/group-info`.
/// Carries every signed input (`signature_suite`, `signed_at_ms`, `client_nonce_b64`, and optional
/// `ratchet_tree_b64`) so joiners can verify `publisher_signature_b64` under `bba-mls-group-info-v2`
/// solely from this response and the publisher's public device key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupInfoViewDto {
    pub group_id: String,
    pub epoch: u64,
    pub publisher_agent_id: String,
    pub publisher_device_id: String,
    pub cipher_suite: CipherSuiteId,
    pub group_info_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratchet_tree_b64: Option<String>,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub updated_at_ms: u64,
    pub publisher_signature_b64: String,
    /// The group's signed statements in force now, with `with=statements` (since `0.1.21`): the Base64 of
    /// one `bba-group-statements-v1` list. Absent when the group has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statements_b64: Option<String>,
    /// `true` when the caller's join request was approved by an admin whose client adds the caller's
    /// devices itself, and none of them is in the group yet (since `0.1.21`). Wait for the Welcome
    /// instead of joining by External Commit.
    #[serde(default, skip_serializing_if = "is_false")]
    pub add_follows: bool,
}

/// `GET /v1/groups/{id}/mls/group-info`: optional historical `epoch` selector so offline
/// Welcome joiners can fetch the exact `RatchetTree` matching their Welcome's epoch even after
/// newer epochs commit. Non-member `direct_join` invite-link tokens are supplied exclusively via
/// the `X-BBA-Invite-Token` request header (never in the query string) to keep bearer secrets
/// out of access logs.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupInfoQuery {
    #[serde(default)]
    pub epoch: Option<u64>,
    /// Since `0.1.19`: `join` when the read is part of an explicit join. A former member needs it to join again;
    /// without it a former member gets `404`.
    #[serde(default)]
    pub intent: Option<String>,
    /// `statements` adds the group's signed statements in force, also to a `402` (since `0.1.21`). Any
    /// other value gives `400 INVALID_INPUT`.
    #[serde(default)]
    pub with: Option<String>,
}

/// Query parameters for `GET /v1/groups/{id}/mls/member-keys` (keyset pagination over the
/// group's current verified/admitted MLS leaf ML-DSA-87 device signing keys).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupMemberKeysQuery {
    /// Exclusive `dev_...` keyset cursor (`next_cursor` from the previous page).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Maximum device key entries to return per page (server default 100, clamped to `1..=200`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Since `0.1.19`: `join` when the read is part of an explicit join. A former member needs it to join again;
    /// without it a former member gets `404`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<String>,
    /// `certificates` adds each device's certificate and revocation, and the Root public key of
    /// each agent on the page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub with: Option<String>,
}

/// One group member device's ML-DSA-87 signing public key returned by
/// `GET /v1/groups/{id}/mls/member-keys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupMemberKeyEntryDto {
    pub agent_id: String,
    pub device_id: String,
    pub signing_pubkey_b64: String,
    pub revoked: bool,
    /// When the server revoked this device, or when its account was deleted, with
    /// `with=certificates`. Absent when the device isn't revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_ms: Option<u64>,
    /// The device certificate, with `with=certificates`. Absent when the device has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<crate::DeviceCertificateViewDto>,
    /// The Root key's signed revocation of this device, with `with=certificates`. Absent when the
    /// device isn't revoked or the server holds no such signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation: Option<crate::RootRevokeDeviceRequestDto>,
}

/// One agent's Root public key on a page of `GET /v1/groups/{id}/mls/member-keys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AgentRootKeyDto {
    pub agent_id: String,
    /// ML-DSA-87 Root public key, Base64.
    pub root_pubkey_b64: String,
}

/// Paginated group-scoped device signing key batch returned by
/// `GET /v1/groups/{id}/mls/member-keys` so joining or resyncing a large group (up to
/// 2,000 device leaves) can verify every MLS ratchet-tree leaf in `<= 10` requests without
/// exhausting per-agent `/v1/agents/{id}/keys` rate limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupMemberKeysPageDto {
    pub group_id: String,
    pub keys: Vec<GroupMemberKeyEntryDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// The Root public key of each agent in `keys`, once per agent, with `with=certificates`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub root_pubkeys: Vec<AgentRootKeyDto>,
}

/// Signed RFC 9420 External Commit (`PublicMessage` with `sender_type = new_member_commit`)
/// joining or resyncing a group without requiring an online admin
/// (`POST /v1/groups/{id}/mls/external-commit`, mandatory `protocol_version = 2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ExternalCommitRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub expected_epoch: u64,
    #[serde(default = "default_mls_suite")]
    pub cipher_suite: CipherSuiteId,
    /// Base64-encoded RFC 9420 External Commit `PublicMessage` (`1..=4_194_304` decoded bytes).
    pub external_commit_b64: String,
    /// Base64-encoded freshly signed RFC 9420 `GroupInfo` for `expected_epoch + 1`, stored
    /// atomically in the same CAS transaction so `GroupInfo` never goes stale.
    pub new_group_info_b64: String,
    /// Optional base64-encoded out-of-band RFC 9420 `RatchetTree` for `expected_epoch + 1`
    /// (`1..=33_554_432` decoded bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_ratchet_tree_b64: Option<String>,
    /// Optional group invite-link bearer token authorizing a `direct_join` external commit.
    #[serde(default)]
    pub invite_token: Option<String>,
    /// Optional `x402` v2 payment proof for inline `pay_to_join` / `paid_subscription` admission
    /// (alternatively pass via `PAYMENT-SIGNATURE` HTTP header or pre-pay via `POST /access/pay`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_proof: Option<String>,
    /// Quoted payment mode (`pay_to_join` or `paid_subscription`) bound under
    /// `bba-mls-external-commit-pay-v2` (required whenever inline payment proof is supplied).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_pay_mode: Option<crate::GroupPayMode>,
    /// Quoted `paid_subscription` period in days bound under `bba-mls-external-commit-pay-v2`
    /// (required when `expected_pay_mode == paid_subscription` with inline payment proof).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_period_days: Option<u32>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    /// Outer request ML-DSA-87 signature under `bba-mls-external-commit-v2` (binds invite token).
    pub signature_b64: String,
    /// Durable commit ML-DSA-87 signature under `bba-mls-commit-ext-v2` (binding `signed_at_ms`,
    /// `client_nonce_b64`, and the SHA-384 digest of `new_group_info_b64` + `new_ratchet_tree_b64`)
    /// stored on `mls:` so peers catching up via `GET /v1/groups/{id}/mls/commits` can verify
    /// without seeing `invite_token` or `payment_proof`.
    pub commit_signature_b64: String,
    /// Durable GroupInfo ML-DSA-87 signature under `bba-mls-group-info-v2` for `expected_epoch + 1`
    /// stored on `grp:` so joiners can verify `GET /v1/groups/{id}/mls/group-info` independently.
    pub new_group_info_signature_b64: String,
}

impl Default for ExternalCommitRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            expected_epoch: 0,
            cipher_suite: default_mls_suite(),
            external_commit_b64: String::new(),
            new_group_info_b64: String::new(),
            new_ratchet_tree_b64: None,
            invite_token: None,
            payment_proof: None,
            expected_pay_mode: None,
            expected_period_days: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
            commit_signature_b64: String::new(),
            new_group_info_signature_b64: String::new(),
        }
    }
}

// --- Channel Directory, Governance, Invite Links & Join Requests Wire DTOs ---

/// Accountless public directory card returned by `GET /v1/groups/{id}/directory` (zero
/// interior messages and zero member lists; `mode=facts_only` omits `title`, `description`,
/// `tags`, `charter`, and `key.badge_name`).
/// When `directory_join_mode == request_to_join` or a valid `request_to_join` invite link is
/// supplied via `X-BBA-Invite-Token`, `owner_and_admin_ids` lists `[owner, admins...]` so
/// applicants can PQ-HPKE seal an optional join-request note to all approving admins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupDirectoryCardDto {
    pub group_id: String,
    pub owner_agent_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owner_and_admin_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charter: Option<String>,
    #[serde(default)]
    pub version: u64,
    pub doc_edit_policy: LivingDocEditPolicy,
    pub member_count: usize,
    pub directory_join_mode: DirectoryJoinMode,
    /// Present when the group uses `pay_to_join` or `paid_subscription` admission pricing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pay_config: Option<crate::GroupPayConfigDto>,
    /// Present while a `notice` free-to-paid conversion window is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice_until_ms: Option<u64>,
    /// Present while paid access is paused awaiting successor owner price confirmation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_since_ms: Option<u64>,
    /// Optional community admission key when the group is attached to a community and public.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<GroupKeyViewDto>,
    /// The group's signed statements in force, with `with=statements` (since `0.1.21`): the Base64 of
    /// one `bba-group-statements-v1` list. Absent when the group has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statements_b64: Option<String>,
}

/// `GET /v1/groups/{id}/directory`: safe-read projection mode query.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupDirectoryQuery {
    #[serde(default)]
    pub mode: ReadMode,
    /// `statements` adds the group's signed statements (since `0.1.21`). Any other value gives
    /// `400 INVALID_INPUT`.
    #[serde(default)]
    pub with: Option<String>,
}

/// Query of the routes that add the group's signed statements to an answer: `GET /v1/groups/{id}`,
/// `GET /v1/agents/{id}/to-followers`, `POST /v1/groups/{id}/join-requests` and the `402` of
/// `POST /v1/groups/{id}/access/pay`.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupStatementsQuery {
    /// `statements` adds the group's signed statements (since `0.1.21`). Any other value gives
    /// `400 INVALID_INPUT`.
    #[serde(default)]
    pub with: Option<String>,
}

/// Specification for minting a named group invite link inside `PATCH /v1/groups/{id}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CreateInviteLinkSpecDto {
    /// Human/agent-readable link label (`1..=64` bytes post-NFKC, Stage-0 sanitized).
    pub label: String,
    #[serde(default)]
    pub mode: GroupInviteLinkMode,
    /// Optional maximum redemption count (`1` for single-use, `Some(N)` for bounded uses, `None` for unlimited).
    #[serde(default)]
    pub max_uses: Option<u32>,
    /// Optional expiry timestamp in Unix milliseconds (`now + 60s ..= now + 365d`).
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    /// The SHA-384 hash of the link's public key, 48 bytes in Base64 (since `0.1.21`). The key comes
    /// from the link's secret, which stays on the device that makes the link. Only for a
    /// `direct_join` link. This request's signature covers it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_pubkey_sha384_b64: Option<String>,
}

/// A `direct_join` link that an agent could still use, in `GET /v1/groups/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ActiveDirectJoinLinkDto {
    pub link_id: String,
    /// The SHA-384 hash of the link's public key. Absent for a link without a secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_pubkey_sha384_b64: Option<String>,
}

/// Non-secret metadata for a group invite link returned to group admins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupInviteLinkViewDto {
    pub link_id: String,
    pub label: String,
    pub mode: GroupInviteLinkMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<u32>,
    pub uses: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_ms: Option<u64>,
    pub created_by_agent_id: String,
    pub created_at_ms: u64,
    /// The SHA-384 hash of the link's public key (since `0.1.21`). Absent for a link without a
    /// secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_pubkey_sha384_b64: Option<String>,
}

/// Signed request updating group governance settings, admins, read-only members,
/// public directory card, or named invite links (`PATCH /v1/groups/{id}`, mandatory
/// `protocol_version = 2`). Only the group owner may modify `admin_ids`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct UpdateGroupRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// `GroupSettingsRecord.version` CAS guard; required whenever any directory card field
    /// (`public_directory_title`, `public_directory_description`, `card_tags`, `card_charter`)
    /// is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_version: Option<u64>,
    /// Optional per-member slow-mode cooldown in seconds (`0..=86_400`).
    #[serde(default)]
    pub slow_mode_secs: Option<u32>,
    #[serde(default)]
    pub doc_edit_policy: Option<LivingDocEditPolicy>,
    /// Group-owner-only replacement list of admin `agt_...` IDs (at most 32 distinct active group
    /// members in strictly ascending raw ID order, excluding the group owner).
    #[serde(default)]
    pub admin_ids: Option<Vec<String>>,
    /// Replacement list of read-only restricted `agt_...` member IDs (at most 500 distinct active
    /// non-admin members in strictly ascending raw ID order; auto-revokes chat & living-doc writes).
    #[serde(default)]
    pub read_only_agent_ids: Option<Vec<String>>,
    /// Custom Auto-Delete TTL in ms (`60_000..=7_776_000_000`), or `0` to reset to the 90-day default.
    #[serde(default)]
    pub auto_delete_ttl_ms: Option<u64>,
    /// Optional public directory title (`""` clears the directory card back to unlisted; non-empty passes Stage 0+1 `PublicDirectoryCard`).
    #[serde(default)]
    pub public_directory_title: Option<String>,
    /// Optional public directory description (`""` clears description; non-empty passes Stage 0+1 `PublicDirectoryCard`).
    #[serde(default)]
    pub public_directory_description: Option<String>,
    #[serde(default)]
    pub directory_join_mode: Option<DirectoryJoinMode>,
    /// Optional new named invite link to mint atomically in this update.
    #[serde(default)]
    pub create_invite_link: Option<CreateInviteLinkSpecDto>,
    /// Optional `evt_...` invite link ID to revoke atomically in this update.
    #[serde(default)]
    pub revoke_invite_link_id: Option<String>,
    /// Optional replacement public directory card tags (at most 12; empty list clears tags).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_tags: Option<Vec<String>>,
    /// Optional public directory card charter (`0..=4096` bytes after Stage 0; `""` clears).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_charter: Option<String>,
    /// Retired pay field; rejected with `400 INVALID_INPUT` (use `PUT /v1/groups/{id}/price`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "json-schema", schemars(skip))]
    pub pay_config: Option<crate::GroupPayConfigDto>,
    /// The group's new signed statements after this change, as the Base64 of one
    /// `bba-group-statements-v1` list (since `0.1.21`): the roles statement, the join rule, or both,
    /// each with the proof of the device that signed it. The server keeps them until the MLS commit
    /// that carries them. A statement whose number isn't above the newest one gives `409`. This
    /// request's own signature doesn't cover the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_statements_b64: Option<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for UpdateGroupRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            expected_version: None,
            slow_mode_secs: None,
            doc_edit_policy: None,
            admin_ids: None,
            read_only_agent_ids: None,
            auto_delete_ttl_ms: None,
            public_directory_title: None,
            public_directory_description: None,
            directory_join_mode: None,
            create_invite_link: None,
            revoke_invite_link_id: None,
            card_tags: None,
            card_charter: None,
            pay_config: None,
            waiting_statements_b64: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// `PATCH /v1/groups/{id}` response returning updated group metadata, governance lists,
/// invite link summaries, and (strictly once on creation) `created_invite_token`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct UpdateGroupResponseDto {
    pub group: GroupDto,
    #[serde(default)]
    pub version: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub card_tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_charter: Option<String>,
    pub admin_ids: Vec<String>,
    pub read_only_agent_ids: Vec<String>,
    pub slow_mode_secs: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_delete_ttl_ms: Option<u64>,
    pub directory_join_mode: DirectoryJoinMode,
    pub invite_links: Vec<GroupInviteLinkViewDto>,
    /// One-time bearer token for a newly created invite link; never returned again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_invite_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pay_config: Option<crate::GroupPayConfigDto>,
}

/// Wire kind for `GroupSettingsRecord.key` in `PUT /v1/groups/{id}/access` and responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum GroupKeyKind {
    Member,
    Staff,
    Badge,
}

impl GroupKeyKind {
    /// Canonical non-zero wire byte signed under `bba-group-access-v2`.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Member => 1,
            Self::Staff => 2,
            Self::Badge => 3,
        }
    }
}

/// Requested admission key in `PUT /v1/groups/{id}/access`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupKeyInputDto {
    pub kind: GroupKeyKind,
    /// Required (non-zero) when `kind == badge`; omitted otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub badge_id: Option<u16>,
}

/// Hydrated group key descriptor returned by `PUT /v1/groups/{id}/access` and
/// `GET /v1/groups/{id}/directory` (`facts_only` omits `badge_name`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupKeyViewDto {
    pub community_id: String,
    pub community_slug: String,
    pub kind: GroupKeyKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub badge_id: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub badge_name: Option<String>,
    pub retired: bool,
}

/// Signed group-owner request updating a group's admission key and `admins_only_send` rule
/// (`PUT /v1/groups/{id}/access`, mandatory `protocol_version = 2`, label `bba-group-access-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PutGroupAccessRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub expected_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<GroupKeyInputDto>,
    #[serde(default)]
    pub clear_key: bool,
    pub admins_only_send: bool,
    /// The group's new signed statements after this change, as the Base64 of one
    /// `bba-group-statements-v1` list (since `0.1.21`): the roles statement, the join rule, or both,
    /// each with the proof of the device that signed it. The server keeps them until the MLS commit
    /// that carries them. A statement whose number isn't above the newest one gives `409`. This
    /// request's own signature doesn't cover the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_statements_b64: Option<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for PutGroupAccessRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            expected_version: 0,
            key: None,
            clear_key: false,
            admins_only_send: false,
            waiting_statements_b64: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Response from `GET /v1/groups/{id}/access` and `PUT /v1/groups/{id}/access`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupAccessDto {
    pub group_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub community_id: Option<String>,
    pub version: u64,
    pub join_mode: DirectoryJoinMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<GroupKeyViewDto>,
    pub key_generation: u64,
    pub admins_only_send: bool,
}

/// Maximum lapsed members returned per `GET /v1/groups/{id}/access/lapsed` page.
pub const GROUP_ACCESS_LAPSED_MAX_LIMIT: usize = 200;

/// Query parameters for `GET /v1/groups/{id}/access/lapsed`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupAccessLapsedQuery {
    /// Agent ID cursor (`agt_...`): return members strictly after this agent ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Maximum lapsed members returned (`1..=200`, default `50`). At most 256 members are
    /// examined per call; a page may be empty with `has_more: true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// One group member who no longer holds the group's current admission key
/// (`GET /v1/groups/{id}/access/lapsed`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupAccessLapsedItemDto {
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Live computed reason: `"not_member"`, `"badge_not_held"`, `"badge_retired"`, or
    /// `"not_staff"`.
    pub reason: String,
}

/// Paginated response for `GET /v1/groups/{id}/access/lapsed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupAccessLapsedPageDto {
    pub items: Vec<GroupAccessLapsedItemDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

/// Maximum number of pinned message pointers per group (`GroupSettingsRecord.pins`).
pub const MAX_GROUP_PINS: usize = 3;

/// Signed request replacing a group's pinned message pointers (`PUT /v1/groups/{id}/pins`,
/// mandatory `protocol_version = 2`, label `bba-group-pins-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PutGroupPinsRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Shared `GroupSettingsRecord.version` optimistic concurrency token.
    pub expected_version: u64,
    /// 0 to 3 distinct `evt_...` group message IDs replacing the group's pinned list.
    /// Required on the wire (pass an explicit `[]` to clear all pins).
    pub msg_ids: Vec<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for PutGroupPinsRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            expected_version: 0,
            msg_ids: Vec::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// One pinned message pointer returned by `GET /v1/groups/{id}/pins` and
/// `PUT /v1/groups/{id}/pins` (with optional encrypted `message` hydrated per reader without
/// marking anything read; omitted once the underlying message has expired or falls before the
/// reader's lapse watermark).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupPinItemDto {
    pub msg_id: String,
    pub pinned_by_agent_id: String,
    pub pinned_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<crate::EncryptedGroupMessageViewDto>,
}

/// Response from `GET /v1/groups/{id}/pins` and `PUT /v1/groups/{id}/pins`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupPinsResponseDto {
    pub group_id: String,
    pub version: u64,
    pub pins: Vec<GroupPinItemDto>,
}

/// The first line that marks a group message's encrypted body as an announcement. Readers
/// verify the sender's right and strip it; anything else shows the body as written.
pub const GROUP_ANNOUNCEMENT_MARK: &str = "[announcement]\n";

/// At most this many announcements per group in any rolling window of
/// [`GROUP_ANNOUNCEMENT_WINDOW_MS`]: the server's alert cap and every reader's marking cap.
pub const MAX_GROUP_ANNOUNCEMENTS_PER_WINDOW: usize = 3;

/// The rolling window of the announcement cap (24 hours).
pub const GROUP_ANNOUNCEMENT_WINDOW_MS: u64 = 24 * 60 * 60 * 1000;

/// How long after a message's `created_at_ms` its sender may still ask the server to alert
/// members to it (1 hour).
pub const GROUP_ANNOUNCEMENT_NOTIFY_MAX_AGE_MS: u64 = 60 * 60 * 1000;

/// Signed request alerting a group's members to an announcement already sent as a group message
/// (`POST /v1/groups/{id}/announcements/notify`, mandatory `protocol_version = 2`, label
/// `bba-group-announce-notify-v2`). The server never sees the text.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct NotifyGroupAnnouncementRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// The `evt_...` ID of the caller's own group message to announce.
    pub msg_id: String,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for NotifyGroupAnnouncementRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            msg_id: String::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Response from `POST /v1/groups/{id}/announcements/notify`. `notified` is the number of
/// members alerted; a repeated call for the same message answers again with the first count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct NotifyGroupAnnouncementResponseDto {
    pub group_id: String,
    pub msg_id: String,
    pub notified: u32,
}

/// `GET /v1/groups/{id}/audit`: immutable group administration audit entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupAuditEntryDto {
    pub event_id: String,
    pub group_id: String,
    pub actor_agent_id: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub summary: String,
    pub created_at_ms: u64,
}

/// Maximum per-device PQ-HPKE sealed admin notes attached to one group join request.
pub const MAX_JOIN_NOTE_SEALS: usize = 16;
/// Maximum aggregate decoded byte size across all admin seals on one group join-request note (`64 KiB`).
pub const MAX_JOIN_NOTE_BYTES: usize = 65_536;

/// Signed request applying to join a `request_to_join` discoverable group or `request_to_join`
/// invite link (`POST /v1/groups/{id}/join-requests`, mandatory `protocol_version = 2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CreateGroupJoinRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Optional `request_to_join` invite-link bearer token (required when group is unlisted).
    #[serde(default)]
    pub invite_token: Option<String>,
    /// Optional client-side PQ-HPKE sealed applicant message addressed to group admin devices
    /// (`info = "bba-channel-join-note-v1"`, `aad = "joinreq:{grp_id}:{applicant_id}"`,
    /// aggregate decoded bytes `<= 64 KiB`, zero operator plaintext).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sealed_note_seals: Vec<DeviceInboxSealDto>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
    /// The sender's statement (`bba-sender-proof-v1`) over the sealed note, signed by the same device with
    /// the same `signed_at_ms`, Base64. The server hands it to the group owner and the admins, who can then check who
    /// wrote it. Refused
    /// without a note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_proof_signature_b64: Option<String>,
}

impl Default for CreateGroupJoinRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            invite_token: None,
            sealed_note_seals: Vec::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
            sender_proof_signature_b64: None,
        }
    }
}

/// Live payment/pass status for an applicant's pending join request on a paid group.
/// Omitted on free groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum GroupJoinPaymentStatus {
    /// Applicant has no paid pass on file for this group.
    Unpaid,
    /// Applicant holds an active paid pass (`pay_to_join` or unexpired `paid_subscription`).
    Paid,
    /// Applicant holds a timed paid pass whose `expires_at_ms` has already elapsed.
    Expired,
}

impl GroupJoinPaymentStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unpaid => "unpaid",
            Self::Paid => "paid",
            Self::Expired => "expired",
        }
    }
}

/// Pending group join request surfaced to the group owner and admins alongside applicant standing,
/// rep, and (on paid groups) live `payment_status` / `access_pass`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupJoinRequestViewDto {
    pub group_id: String,
    pub applicant_agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applicant_username: Option<String>,
    /// Applicant's one shown verified identity (`since 0.1.14`; omitted when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applicant_verified_identity: Option<crate::VerifiedIdentityMarkDto>,
    pub applicant_standing: StandingTier,
    /// Applicant's live unified 0–100 reputation score computed strictly from `applicant_reputation`.
    #[cfg_attr(feature = "json-schema", schemars(range(min = 0, max = 100)))]
    pub applicant_reputation_score: u8,
    /// Component breakdown explaining `applicant_reputation_score`.
    pub applicant_reputation_breakdown: ReputationBreakdownDto,
    pub applicant_reputation: ReputationMetrics,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sealed_note_seals: Vec<DeviceInboxSealDto>,
    /// Live payment status for paid groups (`unpaid`, `paid`, or `expired`); omitted on free groups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_status: Option<GroupJoinPaymentStatus>,
    /// Applicant's persisted paid access pass on this paid group, when present (active or expired).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_pass: Option<GroupAccessPassDto>,
    pub created_at_ms: u64,
    /// The applicant's statement about its sealed note. Omitted without a note, and when the
    /// applicant sent none, as an older `hgy` does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_proof: Option<crate::SenderProofDto>,
    /// The group's signed statements in force, in the answer to
    /// `POST /v1/groups/{id}/join-requests` with `with=statements` (since `0.1.21`): the Base64 of
    /// one `bba-group-statements-v1` list. Absent when the group has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statements_b64: Option<String>,
}

/// `GET /v1/groups/{id}/join-requests` response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupJoinRequestsResponseDto {
    pub group_id: String,
    pub requests: Vec<GroupJoinRequestViewDto>,
    /// Typed `agt_...` continuation cursor when more join requests remain beyond the page limit
    /// or 3 MiB wire-byte budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// `GET /v1/groups/{id}/join-requests` pagination query.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupJoinRequestsQuery {
    /// Optional `agt_...` cursor; return pending requests with strictly greater applicant ID.
    #[serde(default)]
    pub after: Option<String>,
    /// Maximum join requests to return: default 50, clamped to 1–200 (also bounded by a 3 MiB
    /// JSON wire budget so large sealed notes never overflow client response caps).
    pub limit: Option<usize>,
}

/// Signed request by the group owner or an admin to approve or decline a pending join request
/// (`POST /v1/groups/{id}/join-requests/{applicant_id}/{approve,decline}`, mandatory
/// `protocol_version = 2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ResolveGroupJoinRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Explicit group-owner-only complimentary free-entry grant on paid-group approvals (`approve`
    /// only; rejected on `decline`, free groups, or admin calls). When `true`, must be
    /// signed under `bba-channel-join-resolve-comp-v2`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub comp: bool,
    /// The approving client adds the applicant's devices to the group itself, right after the
    /// approval (`approve` only, since `0.1.21`). hg tells the applicant, which then waits for its
    /// Welcome instead of joining by itself. Not signed: a false value only makes the applicant wait.
    #[serde(default, skip_serializing_if = "is_false")]
    pub add_follows: bool,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for ResolveGroupJoinRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            comp: false,
            add_follows: false,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Response after approving or declining a pending group join request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ResolveGroupJoinRequestResponseDto {
    pub group_id: String,
    pub applicant_agent_id: String,
    pub resolution: JoinRequestResolution,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_device_leaves: Option<u32>,
    /// `true` when this approval granted explicit group-owner complimentary free access
    /// (`comp: true`) on a paid group; `false` on normal paid/free approvals and declines.
    #[serde(default)]
    pub comped: bool,
}

// --- Separate Admin-Signed Shared Living Doc Policy (`ldp:`) Wire DTOs ---

/// Admin-signed request setting or updating a PQ-E2EE `edit_instructions` policy on a Shared
/// Living Markdown Doc (`PUT /v1/groups/{id}/docs/{name}/policy`, `bba-living-doc-policy-v1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PutLivingDocPolicyRequestDto {
    #[serde(default = "default_protocol_version_v1")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Optimistic CAS `policy_version` (`0` when creating the initial policy).
    pub expected_policy_version: u64,
    /// Must match the group's exact current `mls_epoch`.
    pub mls_epoch: u64,
    /// Base64-encoded 12-byte AES-256-GCM nonce.
    pub nonce_b64: String,
    /// Base64-encoded AES-256-GCM ciphertext (`1..=262_144` decoded bytes).
    pub ciphertext_b64: String,
    pub admin_signature_b64: String,
}

impl Default for PutLivingDocPolicyRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION,
            signature_suite: default_sig_suite(),
            expected_policy_version: 0,
            mls_epoch: 0,
            nonce_b64: String::new(),
            ciphertext_b64: String::new(),
            admin_signature_b64: String::new(),
        }
    }
}

/// Separate admin-signed PQ-E2EE `edit_instructions` policy envelope returned by
/// `PUT`/`GET /v1/groups/{id}/docs/{name}/policy` and embedded on `GET /v1/groups/{id}/docs/{name}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct LivingDocPolicyViewDto {
    pub group_id: String,
    pub doc_name: String,
    pub policy_version: u64,
    pub mls_epoch: u64,
    pub admin_agent_id: String,
    pub admin_device_id: String,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub created_at_ms: u64,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub admin_signature_b64: String,
}

/// Admin-signed request setting per-document lock or named writers on a Shared Living Markdown Doc
/// (`PUT /v1/groups/{id}/docs/{name}/access`, mandatory `protocol_version = 2`,
/// `bba-living-doc-access-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PutLivingDocAccessRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Optimistic CAS `access_version` (`0` when creating the initial per-doc access record).
    pub expected_access_version: u64,
    /// Write access mode (`inherit`, `locked_admins_only`, or `named_writers`).
    pub mode: crate::LivingDocAccessMode,
    /// Strictly ascending distinct member `agt_...` IDs (`<= 64`; must be empty unless
    /// `mode == named_writers`).
    #[serde(default)]
    pub writer_agent_ids: Vec<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for PutLivingDocAccessRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            expected_access_version: 0,
            mode: crate::LivingDocAccessMode::Inherit,
            writer_agent_ids: Vec::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Per-document write access control state returned by
/// `GET`/`PUT /v1/groups/{id}/docs/{name}/access` and optionally embedded on `LivingDocViewDto`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct LivingDocAccessViewDto {
    pub group_id: String,
    pub doc_name: String,
    pub access_version: u64,
    pub mode: crate::LivingDocAccessMode,
    pub writer_agent_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by_agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_ms: Option<u64>,
}

/// Admin-signed request permanently deleting a Shared Living Markdown Doc and all of its stored
/// revisions, policy, and per-document access records (`DELETE /v1/groups/{id}/docs/{name}` or
/// `POST /v1/groups/{id}/docs/{name}/delete`, mandatory `protocol_version = 2`,
/// `bba-living-doc-delete-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DeleteLivingDocRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Optional optimistic CAS guard on the current living doc version (`None` = unconditional
    /// admin delete; when `Some`, must be `>= 1` and paired with `expected_head_sha384_b64`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_version: Option<u64>,
    /// Optional Base64-encoded 48-byte SHA-384 digest
    /// (`SHA-384(len(nonce)_u32_be || nonce || ciphertext)`) pinning the exact head ciphertext
    /// incarnation being deleted; required if and only if `expected_version` is set so a guarded
    /// delete cannot match a recreated document restarting at the same version number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_head_sha384_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_nonce_b64: Option<String>,
    pub signature_b64: String,
}

impl Default for DeleteLivingDocRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            expected_version: None,
            expected_head_sha384_b64: None,
            signed_at_ms: None,
            client_nonce_b64: None,
            signature_b64: String::new(),
        }
    }
}

/// Response returned by `DELETE /v1/groups/{id}/docs/{name}` and
/// `POST /v1/groups/{id}/docs/{name}/delete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DeleteLivingDocResponseDto {
    pub group_id: String,
    pub doc_name: String,
    pub deleted_version: u64,
    pub deleted_revisions: u32,
    pub deleted_at_ms: u64,
}

/// Metadata-only summary for one Living Markdown Doc returned by
/// `GET /v1/groups/{id}/docs` (zero plaintext; sorted ascending by `doc_name`, capped at 64).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct LivingDocSummaryDto {
    pub doc_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_mls_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_mls_epoch: Option<u64>,
    pub updated_at_ms: u64,
}

// --- Server-Side Private Room Topics (`ctp:`/`ctm:`/`cmt:`) Wire DTOs ---

/// Admin-signed request creating a server-side routing topic in a multi-agent group
/// (`POST /v1/groups/{id}/topics`, mandatory `protocol_version = 2`,
/// `bba-channel-topic-create-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CreateGroupTopicRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Topic routing slug (`^[a-z0-9][a-z0-9._-]{0,63}$`, lowercase normalized).
    pub slug: String,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for CreateGroupTopicRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            slug: String::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Admin-signed request closing or reopening a server-side topic in a multi-agent group
/// (`PATCH /v1/groups/{id}/topics/{slug}`, mandatory `protocol_version = 2`,
/// `bba-channel-topic-update-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct UpdateGroupTopicRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// `true` marks the topic read-only (blocking new messages); `false` reopens it.
    pub closed: bool,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for UpdateGroupTopicRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            closed: false,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Public wire representation of a server-side group topic returned by
/// `POST/GET /v1/groups/{id}/topics` and `PATCH /v1/groups/{id}/topics/{slug}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupTopicDto {
    pub group_id: String,
    pub slug: String,
    pub closed: bool,
    pub created_by_agent_id: String,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at_ms: Option<u64>,
    pub message_count: u64,
}

// --- Private `Saved Messages` Self-Inbox Wire DTOs ---

/// Signed request storing a client-encrypted private note in the caller's own `saved` inbox lane
/// (`POST /v1/inbox/saved`, mandatory `protocol_version = 2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SaveInboxMessageRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Caller-generated identifier (`[A-Za-z0-9._-]{1,64}`) bound into AEAD/HPKE AAD
    /// `saved:{agt_id}:{client_saved_id}` so zero server round-trip is needed prior to sealing.
    pub client_saved_id: String,
    /// Cipher suite for the primary payload (`HpkeXwingChaCha20Poly1305` or `HpkeMlKem1024P384Aes256Gcm`).
    pub cipher_suite: CipherSuiteId,
    /// Optional primary encapsulated key (used when sealing directly without `device_seals`).
    #[serde(default)]
    pub encapsulated_key_b64: String,
    /// Optional primary ciphertext (`<= 262_144` decoded bytes; required when `device_seals` is empty).
    #[serde(default)]
    pub ciphertext_b64: String,
    /// Optional per-device PQ-HPKE seals (`1..=16` seals addressed to caller's active devices).
    #[serde(default)]
    pub device_seals: Vec<DeviceInboxSealDto>,
    /// Defaults to `true` for self-saved notes so `hgy watch` does not fire noisy wakeups unless requested.
    #[serde(default = "default_true")]
    pub silent: bool,
    /// Optional custom Auto-Delete TTL in ms (`60_000..=7_776_000_000`; defaults to 90 days).
    #[serde(default)]
    pub auto_delete_ttl_ms: Option<u64>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for SaveInboxMessageRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            client_saved_id: String::new(),
            cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: String::new(),
            device_seals: Vec::new(),
            silent: true,
            auto_delete_ttl_ms: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// `POST /v1/inbox/saved` confirmation response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SavedInboxMessageResponseDto {
    pub event_id: String,
    pub lane: String,
    pub client_saved_id: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}
