//! Encrypted local `~/.hgy/mls-state.enc` (`schema_version = 2`) and sibling per-group encrypted
//! MLS store (`<mls-state-filename>.groups/<canonical_device_id>/{index.enc,<grp_id>{,.secrets,.pending,.reset}.enc}`),
//! exclusive advisory OS file locking, single-device identity verification, and forward-secret
//! Shared Living Doc rollback cache.
//!
//! Security & forward-secrecy invariants:
//! - `mls-state.enc` is encrypted at rest with Argon2id (64 MiB, t=3, p=1) + AES-256-GCM under
//!   domain-separated `aad = b"bba-mls-state-v1"` (`bba_crypto::seal_mls_state` / `open_mls_state`)
//!   so keystore and MLS-state ciphertexts can never be substituted for each other.
//! - Per-group MLS files under `<mls-state-filename>.groups/<canonical_device_id>/` are encrypted
//!   with HKDF-SHA-384 subkeys derived from `LocalMlsStateV2::external_store_key` + AES-256-GCM
//!   with constant-time 16-byte header `key_fp` verification prior to AEAD decryption and strict
//!   cross-file monotonic write ordering (`<grp>{,.secrets}.enc` -> `index.enc` -> `mls-state.enc`).
//! - Regular files `0o600` inside `0o700` non-symlink directories, opened with
//!   `O_NOFOLLOW | O_NONBLOCK`, serialized via exclusive OS advisory lock on sibling
//!   `.bba-mls-state.lock` across the entire OpenMLS operation + server commit + atomic temp-file
//!   write cycle so concurrent `hgy` processes never fork ratchet state.
//! - Strictly verifies `(agent_id, device_id, trusted_origin)` AND cryptographic MLS leaf
//!   credential binding against the loaded device keystore on every load, failing closed with
//!   exit code `2` on any cross-device copy, cross-origin copy, rollback, or unsupported older
//!   schema version.
//! - Stores strictly current-epoch OpenMLS group state (`max_past_epochs(0)`); zero historical
//!   chat epoch keys are ever retained. Living-doc rollback snapshots are strictly bounded
//!   (`<= 64` docs/group, `<= 10` versions/doc, `<= 12 MiB` aggregate UTF-8).

pub mod bundle;
mod bundle_cli;
mod bundle_guard;
mod burned_spool;
mod caches;
pub mod commitment_pins;
pub mod group_log_cache;
mod group_log_outbox;
mod group_statements_store;
mod group_store;
mod io;
mod remembered_keys;
mod types;

pub use burned_spool::{
    BurnedSpoolError, BurnedWatchSpoolEntry, MAX_BURNED_WATCH_SPOOL_ENTRIES,
    MAX_BURNED_WATCH_SPOOL_FILE_BYTES, MAX_BURNED_WATCH_SPOOL_PLAIN_BYTES,
    append_burned_watch_spool_entry, append_burned_watch_spool_entry_with_caps,
    append_burned_watch_spool_filtered_entry, burned_watch_spool_lock_path,
    burned_watch_spool_path, preflight_burned_watch_spool,
    prune_expired_burned_watch_spool_entries, remove_burned_watch_spool_entries,
    remove_burned_watch_spool_filtered_entries,
};
pub(crate) use burned_spool::{
    absorb_burned_watch_spool_into_state, count_unabsorbed_burned_usage_by_channel,
    has_ciphertext_only_staged_burned_for_channel,
    import_live_burned_inbox_recovery_for_epoch_within_caps,
    materialize_staged_burned_rows_from_snapshot, no_room_for_waiting_messages,
    remove_burned_watch_pending_entries, remove_burned_watch_spool_entries_both_strict,
    remove_quarantined_mls_entries,
};
pub(crate) use caches::max_cached_mls_messages;
pub use caches::{
    BURNED_INBOX_FILTERED_SIGNING_DOMAIN, BURNED_INBOX_SIGNING_DOMAIN, BURNED_WATCH_SIGNING_DOMAIN,
    PreparedPendingMlsEntry, hard_expiry_local_deadline_ms, hard_expiry_server_deadline_ms,
    is_burned_inbox_kept_wire, is_burned_inbox_pending_entry, is_burned_inbox_signing_domain,
    is_burned_watch_pending_entry, is_burned_watch_signing_domain,
    is_dto_hard_or_wire_expired_on_server, is_kept_pending_entry_expired,
    is_past_gen_unreadable_pending_entry, is_staged_burned_kept_wire,
    is_staged_burned_pending_entry, is_staged_burned_signing_domain, prepare_pending_mls_entry,
    reconstructed_unclamped_dar0_hard_local_deadline_ms, should_promote_staged_hook_deferred_row,
};
pub use commitment_pins::{
    COMMITMENT_PINS_FILE_NAME, CommitmentCachePinsState, CommitmentPinAdmission,
    CommitmentPinRecord, CommitmentPinRequest, CommitmentPinsFileV1, HKDF_SALT_COMMITMENT_PINS_V1,
    MAGIC_COMMITMENT_PINS_V1, MAX_COMMITMENT_CACHE_PINNED_BYTES, MAX_COMMITMENT_CACHE_PINS,
    MAX_COMMITMENT_PINS_FILE_BYTES, MAX_COMMITMENT_PINS_PER_SENDER,
    MAX_TRACKED_UNPINNED_COMMITMENTS, UnpinnedCommitmentRecord, eligible_dm_commitment_pin_request,
    eligible_dm_commitment_pin_request_from_decoded,
};
pub use group_log_cache::{
    GroupLogCacheEntryV1, GroupLogCacheFileV1, HKDF_SALT_GROUP_LOG_CACHE_V1,
    MAGIC_GROUP_LOG_CACHE_V1, MAX_GROUP_LOG_CACHE_FILE_BYTES,
};
pub use group_log_outbox::{
    GroupLogOutboxEntry, GroupLogOutboxFileV1, GroupLogOutboxStore, HINT_GROUP_LOG_OUTBOX_CORRUPT,
    HINT_GROUP_LOG_OUTBOX_FULL, HINT_GROUP_LOG_OUTBOX_NEWER_VERSION,
    any_device_has_any_group_log_outbox_fast, any_device_has_group_log_outbox_fast,
    has_group_log_outbox_fast, list_group_log_outbox_ids_fast,
};
pub use group_statements_store::{
    GroupStatementsRecord, GroupStatementsStore, HINT_GROUP_STATEMENTS_CORRUPT,
    HINT_GROUP_STATEMENTS_NEWER_VERSION,
};
pub(crate) use group_store::has_pinned_messages_blocking;
pub use group_store::{
    BUNDLE_CLAIM_FILE_NAME, MlsGroupStore, PersistPlan, RecognizedGroupStoreFile,
    canonical_device_id, canonical_group_id, classify_recognized_group_store_file,
    device_groups_dir, groups_root_dir,
};
pub use io::{
    LoadedMlsState, MlsStateLock, MlsStateWipeReport, acquire_mls_state_lock,
    acquire_mls_state_lock_within, bundle_unpack_journal_path, check_bundle_unpack_not_in_progress,
    load_or_init_mls_state, resolve_mls_state_path, rotate_mls_state_for_device_recovery,
    run_with_mls_lock, save_mls_state_locked, wipe_mls_state_if_owned,
};
pub(crate) use io::{
    LockWait, StateOwner, StateRecoveryGlobals, acquire_mls_state_lock_as,
    check_bundle_unpack_not_in_progress_with_globals, decode_mls_state_plain,
    is_mls_state_of_other_device_or_origin, load_or_init_mls_state_with_globals,
    open_remembered_keys, read_remembered_keys_readonly, save_mls_state_locked_with_globals,
};
pub use remembered_keys::{
    CommunityGrantKindKey, ConfirmedHow, ConfirmedKey, DeviceState, GroupOwnerConflict,
    GroupOwnerSource, KeyHash, LeftOutReason, MAX_PENDING_GRANT_ENDINGS,
    MAX_REMEMBERED_COMMUNITIES, MAX_REMEMBERED_GRANT_KINDS, MAX_REMEMBERED_GROUP_OWNERS,
    MAX_REMEMBERED_KEYS_FILE_BYTES, OwnKeys, PendingGrantEnding, REMEMBERED_KEYS_FILE_NAME,
    RememberedAgent, RememberedCommunityGrants, RememberedDevice, RememberedDm,
    RememberedGrantKindState, RememberedGroupOwner, RememberedKeysFileV1, RememberedKeysLock,
    RememberedKeysStore, RememberedStream, SharedMemoryState, SharedRootConflict,
    SignedOwnRevocation, StoredKeys,
};
pub use types::{
    BUNDLE_CLAIM_SCHEMA_VERSION, BUNDLE_COMPRESSION_RAW, BUNDLE_FORMAT_VERSION_V1,
    BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MAX, BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MIN,
    BUNDLE_UNPACK_IN_PROGRESS_FILENAME, BundleClaimStateV1, BundleEntryV1, BundlePayloadV1,
    BundlePublicHeaderV1, BundleSlotV1, CachedMlsMessage, ChannelGroupIndexEntry,
    ChannelGroupIndexFileV1, ChannelGroupStateFileV1, ChannelMessageSecretsFileV1,
    ChannelMlsResetFileV1, ChannelPendingCommitFileV1, CoreStateTxFileV1, CoreTxGroupTarget,
    DmOpeningsReadFileV1, DocCacheOverflowReason, EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
    FeedCachePinsFileV1, FeedPinAttempt, GroupAnnouncementVerdict, GroupAnnouncementVerdictsFileV1,
    GroupNameRecordFileV1, GroupStatementsFileV1, GroupStop, HKDF_SALT_BUNDLE_CLAIM_V1,
    HKDF_SALT_CORE_TX_V1, HKDF_SALT_DM_OPENINGS_V1, HKDF_SALT_GROUP_INDEX_V1,
    HKDF_SALT_GROUP_LOG_OUTBOX_V1, HKDF_SALT_GROUP_PENDING_COMMIT_V1, HKDF_SALT_GROUP_RESET_V1,
    HKDF_SALT_GROUP_SECRETS_V1, HKDF_SALT_GROUP_STATE_V1, HKDF_SALT_GROUP_STATEMENTS_V1,
    IrreplaceablePendingUsage, LocalDocPolicySnapshot, LocalDocRollbackSnapshot,
    LocalFileWipeOutcome, LocalMlsStateV2, MAGIC_BUNDLE_CLAIM_V1, MAGIC_CORE_TX_V1,
    MAGIC_DM_OPENINGS_V1, MAGIC_GROUP_INDEX_V1, MAGIC_GROUP_LOG_OUTBOX_V1,
    MAGIC_GROUP_PENDING_COMMIT_V1, MAGIC_GROUP_RESET_V1, MAGIC_GROUP_SECRETS_V1,
    MAGIC_GROUP_STATE_V1, MAGIC_GROUP_STATEMENTS_V1, MAX_BUNDLE_CLAIM_FILE_BYTES,
    MAX_BUNDLE_ENTRIES, MAX_BUNDLE_FILE_BYTES, MAX_CACHED_MLS_MESSAGE_BYTES,
    MAX_CACHED_MLS_MESSAGES, MAX_CORE_TX_FILE_BYTES, MAX_DM_OPENINGS_FILE_BYTES,
    MAX_DM_OPENINGS_READ, MAX_FEED_CACHE_PINS, MAX_FORWARD_DISTANCE_PENDING_PER_CHANNEL,
    MAX_GROUP_INDEX_FILE_BYTES, MAX_GROUP_LOG_OUTBOX_ENTRIES, MAX_GROUP_LOG_OUTBOX_ENTRY_BYTES,
    MAX_GROUP_LOG_OUTBOX_FILE_BYTES, MAX_GROUP_LOG_OUTBOX_MERGED_ENTRIES,
    MAX_GROUP_PENDING_COMMIT_FILE_BYTES, MAX_GROUP_RESET_FILE_BYTES, MAX_GROUP_SECRETS_FILE_BYTES,
    MAX_GROUP_STATE_FILE_BYTES, MAX_GROUP_STATEMENTS_FILE_BYTES, MAX_LOCAL_DOC_DOCS,
    MAX_LOCAL_DOC_TOTAL_BYTES, MAX_LOCAL_SNAPSHOTS_PER_DOC, MAX_MLS_STATE_FILE_BYTES,
    MAX_PENDING_REJOIN_CHANNELS, MAX_PENDING_SCHEDULED_DM_REQUESTS,
    MAX_PENDING_UNDECRYPTED_PER_CHANNEL, MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES,
    MAX_PENDING_UNDECRYPTED_TOTAL_BYTES, MAX_TOPIC_RECEIVE_SNAPSHOTS,
    MAX_TOPIC_RECEIVE_SNAPSHOTS_TOTAL_BYTES, MAX_TRACKED_WELCOME_FAILURES,
    MAX_UNFILTERED_READ_WATERMARKS, MLS_STATE_LOCK_TIMEOUT, MLS_STATE_SCHEMA_VERSION,
    MlsStateError, MlsStateRotationOutcome, NORMAL_MLS_STATE_FILE_BYTES,
    PENDING_SCHEDULED_DM_TTL_MS, PENDING_UNDECRYPTED_RETRY_TTL_MS, PendingCommitReplayPayload,
    PendingKeyPackagesUploadV1, PendingLocalMlsCommit, PendingScheduledDmRequest,
    PersistedMlsGroupState, PersistedPendingUndecryptedMessage, PersistedTopicReceiveState,
    SERVER_MAX_MESSAGES_PAGE_BYTES, SOFT_BUNDLE_WARN_BYTES, StopReason, TOPIC_READ_RESERVED_BYTES,
    TOPIC_READ_RESERVED_SLOTS, UnfilteredReadWatermark, WELCOME_TRANSIENT_ACK_THRESHOLD,
    WORST_CASE_PENDING_MSG_JSON_BYTES, living_doc_envelope_b64_sha384, living_doc_envelope_sha384,
};
