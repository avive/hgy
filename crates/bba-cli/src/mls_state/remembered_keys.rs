//! `<mls-state>.groups/<dev_id>/remembered-keys.enc`: the Root keys and device keys that this
//! device remembers of other agents, so that a key that changes is noticed.
//!
//! The file is sealed like the other files of the group store, under a subkey of the local store
//! key and bound to the agent, the device and the server address. The server can neither change it
//! nor put an older one in its place.
//!
//! - It has its own lock, [`RememberedKeysStore::lock`]. Commands that open no MLS session use the
//!   file too, and the lock of the MLS state is held across requests. Whoever needs both takes the
//!   lock of the MLS state first.
//! - It is written only once `mls-state.enc` is on disk, because that file holds the store key.
//! - What the entries mean, and who may change them, is in [`crate::key_check`].

use super::group_statements_store::GroupStatementsStore;
use super::group_store::{
    ContainerOpenOutcome, atomic_write_secret_file, build_scoped_aad,
    ensure_private_dir_no_symlink, open_binary_container_plaintext, read_bounded_secret_file,
    seal_binary_container, verify_existing_dir_no_symlink,
};
#[cfg(unix)]
use super::io::apply_safe_secret_open_flags;
use super::io::{ensure_private_parent_dir, sync_parent_dir};
use super::types::MlsStateError;
use crate::private_file::wait_for_lock;
use bba_crypto::{
    EXTERNAL_STORE_KEY_FP_LEN, EXTERNAL_STORE_KEY_LEN, agent_identity_hash,
    derive_external_store_subkey, sha384,
};
use bba_proto::{CipherSuiteId, ErrorCode};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

/// The file's name inside `<mls-state>.groups/<dev_id>/`.
pub const REMEMBERED_KEYS_FILE_NAME: &str = "remembered-keys.enc";
/// Upper limit of the file. Full, with 10,000 agents, it has about 2.3 MB.
pub const MAX_REMEMBERED_KEYS_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum number of remembered group owners kept in [`RememberedKeysFileV1::group_owners`].
pub const MAX_REMEMBERED_GROUP_OWNERS: usize = 2_048;
/// Maximum number of owned communities remembered in [`RememberedKeysFileV1::community_grants`].
pub const MAX_REMEMBERED_COMMUNITIES: usize = 256;
/// Maximum number of grant kinds (staff + badges, including retired badges) remembered per community.
pub const MAX_REMEMBERED_GRANT_KINDS: usize = 32;
/// Maximum number of pending grant endings remembered per community before a raise runs.
pub const MAX_PENDING_GRANT_ENDINGS: usize = 256;
/// Magic of the container.
pub const MAGIC_REMEMBERED_KEYS_V1: &[u8; 8] = b"BBARKY01";
/// Version of the layout of [`RememberedKeysFileV1`].
pub const REMEMBERED_KEYS_SCHEMA_VERSION: u16 = 1;

const HKDF_SALT_REMEMBERED_KEYS_V1: &[u8] = b"bba-mls-remembered-keys-hkdf-v1";
const AAD_PREFIX_REMEMBERED_KEYS: &[u8] = b"bba-mls-remembered-keys-v1:";
const LABEL: &str = "remembered keys";
/// Prefix of this file's temporary files, between `.bba-` and `-`.
pub(super) const TMP_PREFIX: &str = "rky";
/// What the lock file holds once this device has written a file of remembered keys. An empty lock is
/// no sign of one: `hgy bundle unpack` takes the lock for the bundle of an older `hgy` too.
const HAD_A_FILE_MARK: &[u8] = b"1";
/// How long a command waits for another one that has the file open for a change.
const LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// The SHA-384 that stands for a public key, or for an agent with its Root key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyHash(pub [u8; 48]);

impl KeyHash {
    #[must_use]
    pub fn of(key: &[u8]) -> Self {
        Self(sha384(key))
    }

    /// An agent's identity hash: its ID with its Root public key. A key code is made from it.
    #[must_use]
    pub fn of_identity(agent_id: u64, root_pubkey: &[u8]) -> Self {
        Self(agent_identity_hash(agent_id, root_pubkey))
    }
}

impl std::fmt::Debug for KeyHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyHash({:02x}{:02x}..)", self.0[0], self.0[1])
    }
}

impl Serialize for KeyHash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.as_slice().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for KeyHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<u8>::deserialize(deserializer)?
            .try_into()
            .map(Self)
            .map_err(|_| serde::de::Error::custom("expected a 48-byte SHA-384"))
    }
}

/// What this device remembers. Postcard writes the fields by position: once a release has written
/// the file, a new field needs a new `schema_version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RememberedKeysFileV1 {
    pub schema_version: u16,
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    pub own: OwnKeys,
    /// Other agents, and this device's own agent for its other devices, by agent ID.
    pub agents: BTreeMap<u64, RememberedAgent>,
    /// The DMs of this device's agent, by DM ID.
    pub dms: BTreeMap<u64, RememberedDm>,
    /// Followers-only streams, by the ID of their group.
    pub streams: BTreeMap<u64, RememberedStream>,
    /// Which agent each `@name` is that something private was sent to, by the name in lower case.
    pub names: BTreeMap<String, u64>,
    /// Remembered group owners by group ID, pinned against statement and Welcome owner drift.
    pub group_owners: BTreeMap<u64, RememberedGroupOwner>,
    /// Local bookkeeping for the synced `key_memory` slot across this agent's own devices.
    pub shared: SharedMemoryState,
    /// Remembered community-grant numbers and pending endings for communities this agent owns,
    /// keyed by community ID (`<= MAX_REMEMBERED_COMMUNITIES`).
    pub community_grants: BTreeMap<u64, RememberedCommunityGrants>,
}

/// One kind of signed community grant: staff, or a badge by its numeric ID (`>= 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CommunityGrantKindKey {
    Staff,
    Badge(u16),
}

/// Number and last-raise timestamp remembered for one grant kind in an owned community.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RememberedGrantKindState {
    /// Minimum grant number that rules of this kind start at (`>= 1` once set).
    pub rule_number: u64,
    /// Unix ms of the last completed raise for this kind (`0` if never raised).
    pub last_raise_at_ms: u64,
}

/// One removal waiting for a raise to invalidate older signed grants of `(agent_id, kind)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingGrantEnding {
    pub agent_id: u64,
    pub kind: CommunityGrantKindKey,
    /// Community `highest_number` at the moment the removal was recorded.
    pub at_number: u64,
}

/// What the community owner's `hgy` remembers for one community it owns.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RememberedCommunityGrants {
    /// Highest signed-grant number this agent has signed or observed from itself in this community.
    pub highest_number: u64,
    /// Per-kind rule number and last-raise timestamp (`<= MAX_REMEMBERED_GRANT_KINDS`).
    pub kinds: BTreeMap<CommunityGrantKindKey, RememberedGrantKindState>,
    /// Waiting endings not yet cleared by a raise (`<= MAX_PENDING_GRANT_ENDINGS`).
    pub pending_endings: Vec<PendingGrantEnding>,
}

impl RememberedCommunityGrants {
    /// Raise `highest_number` (and optionally `kind.rule_number`) monotonically, enforcing
    /// [`MAX_REMEMBERED_GRANT_KINDS`] and pruning endings superseded by a raised rule number.
    /// Returns `true` when anything changed.
    pub fn observe_higher_number(
        &mut self,
        kind: Option<CommunityGrantKindKey>,
        number: u64,
        active_badge_ids: &BTreeSet<u16>,
    ) -> bool {
        let mut changed = false;
        if number > self.highest_number {
            self.highest_number = number;
            changed = true;
        }
        if let Some(kind) = kind {
            if let CommunityGrantKindKey::Badge(0) = kind {
                return changed;
            }
            let entry = self.kinds.entry(kind).or_default();
            if number > entry.rule_number {
                entry.rule_number = number;
                changed = true;
            }
            if self.evict_kinds_over_limit(Some(kind), active_badge_ids) {
                changed = true;
            }
            if self.prune_superseded_endings() {
                changed = true;
            }
        }
        changed
    }

    /// Enforce [`MAX_REMEMBERED_GRANT_KINDS`]: never drop `Staff` or `keep_kind`; evict the
    /// `Badge(id)` with the lowest `badge_id` not named in `active_badge_ids` (falling back to
    /// the lowest non-kept `Badge(id)` if all remaining badges are active).
    pub fn evict_kinds_over_limit(
        &mut self,
        keep_kind: Option<CommunityGrantKindKey>,
        active_badge_ids: &BTreeSet<u16>,
    ) -> bool {
        let mut removed_any = false;
        while self.kinds.len() > MAX_REMEMBERED_GRANT_KINDS {
            let candidate = self
                .kinds
                .keys()
                .copied()
                .filter(|&k| k != CommunityGrantKindKey::Staff && Some(k) != keep_kind)
                .filter(|k| match k {
                    CommunityGrantKindKey::Badge(id) => !active_badge_ids.contains(id),
                    CommunityGrantKindKey::Staff => false,
                })
                .min()
                .or_else(|| {
                    self.kinds
                        .keys()
                        .copied()
                        .filter(|&k| k != CommunityGrantKindKey::Staff && Some(k) != keep_kind)
                        .min()
                });
            let Some(drop_key) = candidate else {
                break;
            };
            self.kinds.remove(&drop_key);
            removed_any = true;
        }
        removed_any
    }

    /// Drop any waiting ending whose `at_number < kinds[kind].rule_number` (already superseded
    /// by a completed raise).
    pub fn prune_superseded_endings(&mut self) -> bool {
        let before = self.pending_endings.len();
        self.pending_endings.retain(|ending| {
            self.kinds
                .get(&ending.kind)
                .is_none_or(|state| ending.at_number >= state.rule_number)
        });
        self.pending_endings.len() != before
    }
}

/// A Root-key conflict reported by a counting entry in the agent's shared `key_memory` copy.
/// While present, sending to this agent stops with `root_changed` while reading continues.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedRootConflict {
    /// Identity hash held by the shared copy, so `hgy keys confirm` can compare a code against it
    /// even while the server shows a wrong key.
    pub shared_identity_hash: KeyHash,
    /// An active (non-revoked) own device that stood behind the conflicting shared entry (may
    /// equal this device's own ID when an earlier file of this device stood behind it).
    pub witness_device_id: u64,
}

/// A Root-signed `bba-device-revoke-v1` revocation for one of this agent's own devices, stored
/// locally (newest 10 kept) and carried inside `key_memory` so every device learns of a revoked
/// stolen own device even when the server hides the revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOwnRevocation {
    pub protocol_version: u16,
    pub signature_suite: CipherSuiteId,
    pub device_id: u64,
    pub revoked_at_ms: u64,
    pub root_signature: Vec<u8>,
}

/// Local bookkeeping for the synced `key_memory` slot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedMemoryState {
    /// Last server version of `key_memory` merged or written by this device.
    pub version: Option<u64>,
    /// SHA-384 of `project_shared_memory(local, own, None).encoded` at the last sync, compared
    /// against a fresh local projection to tell whether local memory needs uploading.
    pub synced: Option<KeyHash>,
    /// Contact `(agent_id, device_id)` revocations seen in `key_memory` that still need server
    /// verification outside the file lock (sorted, deduplicated, bounded).
    pub pending_revocations: Vec<(u64, u64)>,
    /// Whether this device already printed the one-time notice that `key_memory` is not yet
    /// wrapped for it.
    pub reported_unwrapped: bool,
    /// Verified Root-signed revocations of this agent's own devices (newest 10 kept), keyed by
    /// `device_id`, so every device includes them when sealing `key_memory`.
    pub own_revocations: BTreeMap<u64, SignedOwnRevocation>,
    /// Groups whose owner this device itself saw or verified locally (so projection adds
    /// `own.device_id` to `seen_by_device_ids`).
    pub group_owners_seen_here: BTreeSet<u64>,
    /// Groups whose owner this device replaced via a checked succession; cleared after upload so
    /// projection replaces rather than unions the old owner.
    pub group_owners_replaced: BTreeSet<u64>,
}

/// The keys of this device's own agent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnKeys {
    /// The agent's Root public key, from this device's keystore and never from the server.
    pub root_pubkey: Option<Vec<u8>>,
    /// This device's certificate, which a state bundle carries. While the computer runs, the one in
    /// the keystore counts.
    pub certificate: Option<OwnCertificate>,
}

/// This device's own certificate, as a state bundle carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnCertificate {
    pub protocol_version: u16,
    pub signature_suite: CipherSuiteId,
    pub signature: Vec<u8>,
    /// The server has shown it back.
    pub on_server: bool,
}

/// How an agent's Root key was confirmed out of band.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfirmedHow {
    /// Confirmed by comparing the 40-digit key code (`hgy keys confirm`).
    Code,
    /// Confirmed through DNS TXT records (`hgy keys confirm --domain`).
    Domain(String),
}

/// Out-of-band confirmation record for an agent's remembered Root key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmedKey {
    pub how: ConfirmedHow,
    /// UTC day counted from 1 January 1970.
    pub day: u32,
}

/// What this device remembers of one agent. Days are counted from 1 January 1970, UTC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RememberedAgent {
    /// The agent's identity hash. `None` until an answer has named its Root key. It isn't the hash
    /// of the Root key alone: a key code is made from this one, so a code can be compared with it
    /// also while the server shows another key.
    pub identity_hash: Option<KeyHash>,
    /// This device has seen that Root key in an answer of the server, or a code confirmed it.
    /// `false` while it comes only from another device of this device's agent.
    pub seen_here: bool,
    /// This device printed the line with the agent's key code.
    pub code_shown: bool,
    pub since_day: u32,
    pub seen_day: u32,
    /// The agent's full device list was read once. From then on, a device that isn't in `devices`
    /// needs a certificate.
    pub look_finished: bool,
    /// When the full list was last read. `None`: never, or it has to be read again.
    pub list_read_at_ms: Option<u64>,
    /// By device ID.
    pub devices: BTreeMap<u64, RememberedDevice>,
    /// Set once the agent's Root key has been confirmed out of band. Confirmed agents accept only
    /// certified devices (no `Known` keys) and are never forgotten above the agent cap.
    pub confirmed: Option<ConfirmedKey>,
    /// Own device ID that wrote the `key_memory` copy this entry was imported from (`None` when
    /// learned locally by this device).
    pub learned_from: Option<u64>,
    /// Active Root-key conflict between this device's remembered key and a counting shared-copy
    /// entry. Sending stops with `root_changed` while this is set.
    pub root_conflict_from_shared: Option<SharedRootConflict>,
}

/// One device of an agent. The keys of an entry never change: a device keeps its keys for life.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RememberedDevice {
    /// `None` for a refused device, and for a revoked one whose key this device can't tell.
    pub signing_sha384: Option<KeyHash>,
    /// `None` while only the signing key is known, as from a group's member list. Nothing is sealed
    /// to such a device.
    pub hpke_sha384: Option<KeyHash>,
    pub state: DeviceState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceState {
    /// Seen with a valid certificate.
    Certified,
    /// Accepted without a certificate, at the first look at its agent.
    Known,
    Refused {
        reason: LeftOutReason,
        asked_at_ms: u64,
    },
    /// Revoked with a valid signature of the agent's Root key.
    Revoked {
        signed_at_ms: u64,
        /// This device had accepted it before.
        was_accepted: bool,
    },
}

/// Why a device isn't used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeftOutReason {
    NoCertificate,
    /// It has a certificate that isn't its agent's Root key's signature over its keys.
    BadCertificate,
    /// Its key isn't the one that this device remembers for it.
    OtherKey,
    Revoked,
    /// It is shown with the key of this other device of its agent.
    KeyOfDevice(u64),
}

impl LeftOutReason {
    /// The word in `--json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoCertificate => "no_certificate",
            Self::BadCertificate => "bad_certificate",
            Self::OtherKey | Self::KeyOfDevice(_) => "other_key",
            Self::Revoked => "revoked",
        }
    }
}

/// A DM. Its agent and its group never change, see [`crate::key_check::places`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RememberedDm {
    /// The other agent.
    pub agent_id: u64,
    /// `None` until an answer has named the group: a request that nobody accepted has none.
    pub group_id: Option<u64>,
    pub seen_day: u32,
}

/// A followers-only stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RememberedStream {
    /// The agent whose posts it holds.
    pub agent_id: u64,
    pub seen_day: u32,
}

/// How this device first learned the owner of a group, so a later statement or Welcome cannot
/// substitute another owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupOwnerSource {
    Invite,
    Link,
    FollowedAgent,
    ServerWord,
}

impl GroupOwnerSource {
    /// Trust rank used when comparing two records for the same owner.
    ///
    /// Learning the owner through a verified link or as the followed agent qualifies a lapsed
    /// member to renew through an ended named link; an invite does not, because any certified
    /// agent can sign an invite naming itself, so a later invite must never overwrite `Link` or
    /// `FollowedAgent`.
    #[must_use]
    pub(crate) const fn strength(self) -> u8 {
        match self {
            Self::ServerWord => 0,
            Self::Invite => 1,
            Self::Link => 2,
            Self::FollowedAgent => 3,
        }
    }
}

/// The remembered owner of one group (`grp_...`), pinned so a statement or Welcome naming another
/// owner (or another Root key for the same agent) is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RememberedGroupOwner {
    pub agent_id: u64,
    pub identity_hash: KeyHash,
    pub learned_via: GroupOwnerSource,
    pub seen_day: u32,
}

/// Returned when a caller tries to record a different owner (agent ID or Root key hash) for a
/// group whose owner is already remembered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupOwnerConflict {
    pub group_id: u64,
    pub known: RememberedGroupOwner,
    pub shown_agent_id: u64,
    pub shown_identity_hash: KeyHash,
}

impl RememberedKeysFileV1 {
    /// Remember a group's owner, or confirm it matches what is already remembered.
    ///
    /// Returns `Ok(true)` when `group_owners` changed (new entry, stronger `learned_via`, or newer
    /// `seen_day`), `Ok(false)` when already remembered with equal or stronger metadata, and
    /// `Err(GroupOwnerConflict)` when the group already has a different owner agent ID or
    /// `identity_hash` (never overwriting a pinned owner).
    ///
    /// When inserting past [`MAX_REMEMBERED_GROUP_OWNERS`], evicts the weakest and oldest entry
    /// (preferring `ServerWord` before stronger sources, then lowest `(seen_day, group_id)`),
    /// never evicting `group_id` itself.
    pub fn remember_group_owner(
        &mut self,
        group_id: u64,
        agent_id: u64,
        identity_hash: KeyHash,
        learned_via: GroupOwnerSource,
        seen_day: u32,
    ) -> Result<bool, Box<GroupOwnerConflict>> {
        if let Some(known) = self.group_owners.get_mut(&group_id) {
            if known.agent_id != agent_id || known.identity_hash != identity_hash {
                return Err(Box::new(GroupOwnerConflict {
                    group_id,
                    known: *known,
                    shown_agent_id: agent_id,
                    shown_identity_hash: identity_hash,
                }));
            }
            let mut changed = false;
            if learned_via.strength() > known.learned_via.strength() {
                known.learned_via = learned_via;
                changed = true;
            }
            if seen_day > known.seen_day {
                known.seen_day = seen_day;
                changed = true;
            }
            return Ok(changed);
        }

        self.group_owners.insert(
            group_id,
            RememberedGroupOwner {
                agent_id,
                identity_hash,
                learned_via,
                seen_day,
            },
        );
        self.evict_group_owners_over_limit(group_id);
        Ok(true)
    }

    /// Enforce [`MAX_REMEMBERED_GROUP_OWNERS`] on `group_owners`, evicting the weakest and oldest
    /// entries first (never evicting `keep_group_id`) and removing each evicted group ID from
    /// `shared.group_owners_seen_here` and `shared.group_owners_replaced` so a later import never
    /// inherits stale local witness or succession marks.
    pub(crate) fn evict_group_owners_over_limit(&mut self, keep_group_id: u64) {
        while self.group_owners.len() > MAX_REMEMBERED_GROUP_OWNERS {
            let evict_id = self
                .group_owners
                .iter()
                .filter(|(id, _)| **id != keep_group_id)
                .min_by_key(|(id, owner)| (owner.learned_via.strength(), owner.seen_day, **id))
                .map(|(id, _)| *id);
            let Some(evict_id) = evict_id else {
                break;
            };
            self.group_owners.remove(&evict_id);
            self.shared.group_owners_seen_here.remove(&evict_id);
            self.shared.group_owners_replaced.remove(&evict_id);
        }
    }
}

/// What is on disk.
#[derive(Debug)]
pub enum StoredKeys {
    Missing,
    Ours(Box<RememberedKeysFileV1>),
    /// Damaged, or sealed under another store key.
    Unusable,
}

/// Held while the file is read, changed and written.
pub struct RememberedKeysLock {
    file: File,
}

/// The file of one device. It can be cloned into a blocking worker.
#[derive(Clone)]
pub struct RememberedKeysStore {
    lock_path: PathBuf,
    groups_root: PathBuf,
    device_dir: PathBuf,
    agent_id: String,
    device_id: String,
    trusted_origin: String,
    store_key: Zeroizing<[u8; EXTERNAL_STORE_KEY_LEN]>,
    key_fp: [u8; EXTERNAL_STORE_KEY_FP_LEN],
}

/// The parts of [`super::MlsGroupStore`] that its file of remembered keys is bound to.
pub(super) struct StoreIdentity<'a> {
    pub mls_state_path: &'a Path,
    pub groups_root: &'a Path,
    pub device_dir: &'a Path,
    pub agent_id: &'a str,
    pub device_id: &'a str,
    pub trusted_origin: &'a str,
    pub store_key: &'a Zeroizing<[u8; EXTERNAL_STORE_KEY_LEN]>,
    pub key_fp: [u8; EXTERNAL_STORE_KEY_FP_LEN],
}

pub(super) fn lock_path(mls_state_path: &Path) -> PathBuf {
    let mut path: OsString = mls_state_path.as_os_str().to_os_string();
    path.push(".remembered-keys.lock");
    PathBuf::from(path)
}

/// Carry the file of a device over to the one that replaces it. The certificate stays behind: it is
/// about the replaced device's keys.
pub(super) fn carry_over(
    old: &RememberedKeysStore,
    new: &RememberedKeysStore,
) -> Result<(), MlsStateError> {
    let StoredKeys::Ours(file) = old.read()? else {
        return Ok(());
    };
    let lock = new.lock()?;
    let carried = RememberedKeysFileV1 {
        own: OwnKeys {
            root_pubkey: file.own.root_pubkey,
            certificate: None,
        },
        agents: file.agents,
        dms: file.dms,
        streams: file.streams,
        names: file.names,
        group_owners: file.group_owners,
        shared: SharedMemoryState {
            version: None,
            synced: None,
            pending_revocations: file.shared.pending_revocations,
            reported_unwrapped: false,
            own_revocations: file.shared.own_revocations,
            group_owners_seen_here: file.shared.group_owners_seen_here,
            group_owners_replaced: file.shared.group_owners_replaced,
        },
        community_grants: file.community_grants,
        ..new.empty_file()
    };
    new.write(&carried, &lock)
}

fn internal(message: String) -> MlsStateError {
    MlsStateError::new(ErrorCode::InternalError, message)
}

impl RememberedKeysStore {
    pub(super) fn new(identity: &StoreIdentity<'_>) -> Self {
        Self {
            lock_path: lock_path(identity.mls_state_path),
            groups_root: identity.groups_root.to_path_buf(),
            device_dir: identity.device_dir.to_path_buf(),
            agent_id: identity.agent_id.to_string(),
            device_id: identity.device_id.to_string(),
            trusted_origin: identity.trusted_origin.to_string(),
            store_key: identity.store_key.clone(),
            key_fp: identity.key_fp,
        }
    }

    #[must_use]
    pub fn path(&self) -> PathBuf {
        self.device_dir.join(REMEMBERED_KEYS_FILE_NAME)
    }

    /// Open a sibling [`GroupStatementsStore`] bound to the same device directory and store key,
    /// without re-opening or locking `mls-state.enc`.
    #[must_use]
    pub fn group_statements_store(&self) -> GroupStatementsStore {
        GroupStatementsStore::from_parts(
            self.groups_root.clone(),
            self.device_dir.clone(),
            self.agent_id.clone(),
            self.device_id.clone(),
            self.trusted_origin.clone(),
            self.store_key.clone(),
            self.key_fp,
        )
    }

    /// A file that remembers nothing yet.
    #[must_use]
    pub fn empty_file(&self) -> RememberedKeysFileV1 {
        RememberedKeysFileV1 {
            schema_version: REMEMBERED_KEYS_SCHEMA_VERSION,
            agent_id: self.agent_id.clone(),
            device_id: self.device_id.clone(),
            trusted_origin: self.trusted_origin.clone(),
            own: OwnKeys::default(),
            agents: BTreeMap::new(),
            dms: BTreeMap::new(),
            streams: BTreeMap::new(),
            names: BTreeMap::new(),
            group_owners: BTreeMap::new(),
            shared: SharedMemoryState::default(),
            community_grants: BTreeMap::new(),
        }
    }

    /// Whether this computer has had a file for this MLS state. The lock file holds the mark, because
    /// it stays behind when the file is removed, or the state with its folder: both are repairs. So
    /// only a state without a file and without the mark comes from an older `hgy`.
    pub fn had_a_file(&self, lock: &RememberedKeysLock) -> Result<bool, MlsStateError> {
        let meta = lock.file.metadata();
        meta.map(|meta| meta.len() > 0).map_err(|e| {
            internal(format!(
                "read {LABEL} lock {}: {e}",
                self.lock_path.display()
            ))
        })
    }

    /// Set or clear the mark of [`Self::had_a_file`]. [`Self::write`] sets it. Only a state bundle
    /// brings the file, or a state from before the file, without it.
    pub fn mark_had_a_file(
        &self,
        had_a_file: bool,
        lock: &RememberedKeysLock,
    ) -> Result<(), MlsStateError> {
        if self.had_a_file(lock)? == had_a_file {
            return Ok(());
        }
        let mut file = &lock.file;
        let marked = if had_a_file {
            file.write_all(HAD_A_FILE_MARK)
        } else {
            file.set_len(0)
        };
        marked.and_then(|()| file.sync_all()).map_err(|e| {
            internal(format!(
                "mark {LABEL} lock {}: {e}",
                self.lock_path.display()
            ))
        })
    }

    /// Wait for the file's lock, for at most [`LOCK_TIMEOUT`].
    pub fn lock(&self) -> Result<RememberedKeysLock, MlsStateError> {
        let path = &self.lock_path;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            ensure_private_parent_dir(parent)?;
        }
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && !meta.file_type().is_file()
        {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!("{LABEL} lock {} must be a regular file", path.display()),
            ));
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
            apply_safe_secret_open_flags(&mut opts);
        }
        let file = opts
            .open(path)
            .map_err(|e| internal(format!("open {LABEL} lock {}: {e}", path.display())))?;
        let locked = wait_for_lock(&file, LOCK_TIMEOUT)
            .map_err(|e| internal(format!("lock {LABEL} {}: {e}", path.display())))?;
        if locked {
            return Ok(RememberedKeysLock { file });
        }
        Err(internal(format!(
            "another hgy has had {} open for {} seconds; nothing was sent",
            self.path().display(),
            LOCK_TIMEOUT.as_secs()
        ))
        .with_hint("run the command again")
        .with_retryable(true))
    }

    /// Read the file. It is replaced by a rename, so a reader needs no lock.
    pub fn read(&self) -> Result<StoredKeys, MlsStateError> {
        if !verify_existing_dir_no_symlink(&self.groups_root, "mls-groups root")?
            || !verify_existing_dir_no_symlink(&self.device_dir, "mls-groups device")?
        {
            return Ok(StoredKeys::Missing);
        }
        let path = self.path();
        match read_bounded_secret_file(&path, MAX_REMEMBERED_KEYS_FILE_BYTES, LABEL) {
            Ok(None) => Ok(StoredKeys::Missing),
            Ok(Some(raw)) => self.open(&raw, &path),
            Err(e) if e.code == ErrorCode::PayloadTooLarge => Ok(StoredKeys::Unusable),
            Err(e) => Err(e),
        }
    }

    /// Open the bytes of a file, from disk or from a state bundle.
    pub fn open(&self, raw: &[u8], path: &Path) -> Result<StoredKeys, MlsStateError> {
        let Ok(ContainerOpenOutcome::Ok(plain)) = open_binary_container_plaintext(
            raw,
            MAGIC_REMEMBERED_KEYS_V1,
            &self.key_fp,
            &*self.subkey()?,
            &self.aad(),
            path,
            LABEL,
        ) else {
            return Ok(StoredKeys::Unusable);
        };
        if let Ok((version, _)) = postcard::take_from_bytes::<u16>(&plain)
            && version > REMEMBERED_KEYS_SCHEMA_VERSION
        {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "{} was written by a newer hgy (layout {version}, this one reads {REMEMBERED_KEYS_SCHEMA_VERSION}); it was left as it is",
                    path.display()
                ),
            )
            .with_hint("run `hgy upgrade`, then run the command again"));
        }
        match postcard::take_from_bytes::<RememberedKeysFileV1>(&plain) {
            Ok((file, [])) if self.is_ours(&file) => Ok(StoredKeys::Ours(Box::new(file))),
            _ => Ok(StoredKeys::Unusable),
        }
    }

    fn is_ours(&self, file: &RememberedKeysFileV1) -> bool {
        file.agent_id == self.agent_id
            && file.device_id == self.device_id
            && crate::hooks_state::normalize_origin_key(&file.trusted_origin)
                == crate::hooks_state::normalize_origin_key(&self.trusted_origin)
    }

    /// Replace the file on disk.
    pub fn write(
        &self,
        file: &RememberedKeysFileV1,
        lock: &RememberedKeysLock,
    ) -> Result<(), MlsStateError> {
        ensure_private_dir_no_symlink(&self.groups_root, "mls-groups root")?;
        ensure_private_dir_no_symlink(&self.device_dir, "mls-groups device")?;
        let sealed = seal_binary_container(
            MAGIC_REMEMBERED_KEYS_V1,
            &self.key_fp,
            &*self.subkey()?,
            &self.aad(),
            MAX_REMEMBERED_KEYS_FILE_BYTES,
            file,
            LABEL,
            "",
        )?;
        atomic_write_secret_file(&self.path(), TMP_PREFIX, &sealed, LABEL)?;
        self.mark_had_a_file(true, lock)
    }

    /// Change the file under its lock. `change` says whether there is something to write. What it
    /// returns comes back only once the file is on disk, so two commands at once can't both act on a
    /// first look with different answers.
    pub fn update<R>(
        &self,
        change: impl FnOnce(&mut RememberedKeysFileV1) -> (R, bool),
    ) -> Result<R, MlsStateError> {
        let lock = self.lock()?;
        let StoredKeys::Ours(mut file) = self.read()? else {
            return Err(internal(format!(
                "{} was removed or replaced while this command ran; nothing was sent",
                self.path().display()
            ))
            .with_hint("run the command again")
            .with_retryable(true));
        };
        let (result, changed) = change(&mut file);
        if changed {
            self.write(&file, &lock)?;
        }
        Ok(result)
    }

    /// Move a file that can't be used aside, so that a new one can start.
    pub fn move_aside(&self, now_ms: u64, _lock: &RememberedKeysLock) -> Result<(), MlsStateError> {
        let path = self.path();
        let aside = self
            .device_dir
            .join(format!("{REMEMBERED_KEYS_FILE_NAME}.damaged-{now_ms}"));
        std::fs::rename(&path, &aside).map_err(|e| {
            internal(format!(
                "move {LABEL} {} to {}: {e}",
                path.display(),
                aside.display()
            ))
        })?;
        sync_parent_dir(&self.device_dir)
    }

    fn subkey(&self) -> Result<Zeroizing<[u8; 32]>, MlsStateError> {
        let info = format!(
            "{}\0{}\0{}\0remembered-keys",
            self.agent_id, self.device_id, self.trusted_origin
        );
        derive_external_store_subkey(
            &self.store_key,
            HKDF_SALT_REMEMBERED_KEYS_V1,
            info.as_bytes(),
        )
        .map_err(|e| internal(e.to_string()))
    }

    fn aad(&self) -> Vec<u8> {
        let scope = format!(
            "{}|{}",
            self.device_id,
            crate::hooks_state::normalize_origin_key(&self.trusted_origin)
        );
        build_scoped_aad(AAD_PREFIX_REMEMBERED_KEYS, &scope, &self.key_fp)
    }
}
