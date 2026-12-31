//! A group's private name (design doc 16): the head of the reserved Living Document
//! [`GROUP_NAME_DOC`], locked to the group owner and admins, end-to-end encrypted like any
//! Living Document. The operator never sees the name; every write is the same 144 bytes of
//! ciphertext ([`GROUP_NAME_BODY_BYTES`] of plaintext).
//!
//! This module owns:
//! - the body codec (§1.2) and the name rules (§2.3);
//! - the reader's trust check (§2.1): a head counts only when the doc was locked before the head
//!   was written, or when its author is the current group owner or a current admin;
//! - `hgy group rename` and the name write at `hgy group create` (§2.2, §3.1);
//! - reading the name for `group read` (a live, verified fetch) and for every other command (the
//!   local snapshot cache, which only ever holds trusted heads).

use crate::blocking_io::load_keystore_async;
use crate::client::{AuthedGetSpec, BbaHttpClient, CliError, CliResultExt as _, percent_encode};
use crate::cmd_doc_mls::ResolvedDocKey;
use crate::ctx::Ctx;
use crate::keystore::LocalKeystoreState;
use crate::mls_state::{
    GroupNameRecordFileV1, MlsGroupStore, living_doc_envelope_b64_sha384,
    living_doc_envelope_sha384,
};
use crate::mls_sync::{
    BootstrapPolicy, BundleWritePreflight, CommitCatchUpMode, MlsSession,
    bundle_epoch_conflict_error, is_mls_epoch_conflict, now_unix_ms,
};
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    CmdArgRef::*, GlobalOpts, bad_input, frame_untrusted_field, keystore_err, next_cmd_arg,
    next_str, print_json,
};
use bba_crypto::{
    LivingDocAccessContext, LivingDocContext, aes256_gcm_open, aes256_gcm_seal, living_doc_aead_aad,
};
use bba_proto::{
    ErrorCode, GroupAdminRightsResponseDto, GroupDto, IdKind, LivingDocAccessMode,
    LivingDocAccessViewDto, LivingDocPolicyViewDto, LivingDocViewDto, PutLivingDocAccessRequestDto,
    PutLivingDocRequestDto, b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use bba_safety::{
    sanitize_pure_text, sanitize_pure_text_for_read, scan_local_prompt_injection, scan_outbound_dlp,
};
use serde_json::{Value, json};
use std::path::Path;
use zeroize::Zeroizing;

/// The reserved Living Document that holds a group's name.
pub(crate) const GROUP_NAME_DOC: &str = ".hg/group-name";

/// Doc names under this prefix are hg's own: `hgy doc` refuses to write them.
pub(crate) const RESERVED_DOC_PREFIX: &str = ".hg/";

/// The fixed plaintext size of every name write: the name, one `\n`, then ASCII spaces. Every
/// write is therefore the same ciphertext size, so the operator can't learn the name's length.
pub const GROUP_NAME_BODY_BYTES: usize = 128;

/// The most bytes a name may hold after Stage-0 sanitization and trimming.
pub const MAX_GROUP_NAME_BYTES: usize = 64;

/// The admin right that may rename a group (with the group owner).
const MANAGE_SPACES: &str = "manage_spaces";

/// Whether `name` is one of hg's reserved Living Document names (`.hg/…`).
#[must_use]
pub fn is_reserved_doc_name(name: &str) -> bool {
    name.starts_with(RESERVED_DOC_PREFIX)
}

/// Refuse a `hgy doc` write to a reserved name, pointing to `hgy group rename`.
pub(crate) async fn refuse_reserved_doc_write(
    opts: &GlobalOpts,
    name: &str,
    action: &str,
) -> Result<(), CliError> {
    if !is_reserved_doc_name(name) || allow_reserved_doc_write_for_tests() {
        return Ok(());
    }
    let cmd_globals = crate::cmd_doctor::ResolvedCommandGlobals::resolve_async(opts).await?;
    cmd_globals.warn_if_omitted();
    let rename_cmd = cmd_globals.format_cmd("group rename <grp_id> --name <name>");
    Err(CliError::local(
        ErrorCode::InvalidInput,
        format!(
            "`hgy doc {action}` can't change `{RESERVED_DOC_PREFIX}…` docs: they are hg's own; to name a group, run `{rename_cmd}`"
        ),
    )
    .with_hint("reserved_doc_name"))
}

/// Whether `hgy doc get` caches a doc it read: never a reserved one, which only its own reader
/// caches after checking who wrote it (§2.1).
pub(crate) fn doc_get_caches(name: &str) -> bool {
    !is_reserved_doc_name(name) || allow_reserved_doc_write_for_tests()
}

/// Whether a pre-advance capture checks the name doc's author first (§1.1). Test builds can turn
/// it off with the 0.1.9 switch below, to leave a never-trusted head cached at an older epoch the
/// way an older release's advance could, so a suite can show the re-seal retry refusing it.
pub(crate) fn capture_checks_name_author() -> bool {
    !allow_reserved_doc_write_for_tests()
}

/// Test builds only: the reserved docs behave as `hgy` 0.1.9's doc commands treated them,
/// written by `doc put` and cached by `doc get`, so suites can cover a member's squat on a group
/// created before release 0.1.10 and an older release's cache of it (design doc 16 §2.1, §4).
#[cfg(feature = "test-doubles")]
fn allow_reserved_doc_write_for_tests() -> bool {
    std::env::var("HGY_TEST_ALLOW_RESERVED_DOC_WRITE").is_ok_and(|v| v == "1")
}

#[cfg(not(feature = "test-doubles"))]
const fn allow_reserved_doc_write_for_tests() -> bool {
    false
}

fn invalid_name(hint: &'static str, message: String) -> CliError {
    CliError::local(ErrorCode::InvalidInput, message).with_hint(hint)
}

/// A character that may not appear in a name: a line break or any other control (C0, C1,
/// U+2028, U+2029).
fn is_forbidden_name_char(c: char) -> bool {
    c.is_control() || c == '\u{2028}' || c == '\u{2029}'
}

/// Validate and normalize a name the caller wants to set (§2.3): Stage-0 sanitization (NFKC,
/// deceptive controls stripped, image embeds and `data:` URIs refused), trimmed, one line, 1 to
/// [`MAX_GROUP_NAME_BYTES`] bytes, then the outbound DLP scan. Runs before any request.
pub fn validate_group_name(raw: &str) -> Result<String, CliError> {
    if raw.trim().is_empty() {
        return Err(invalid_name(
            "group_name_empty",
            "a group name can't be empty; to remove the name, run `hgy group rename <grp_id> --clear`".to_string(),
        ));
    }
    if raw.chars().any(is_forbidden_name_char) {
        return Err(invalid_name(
            "group_name_multiline",
            "a group name is one line: no line breaks or control characters".to_string(),
        ));
    }
    let clean = sanitize_pure_text(raw)?;
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return Err(invalid_name(
            "group_name_empty",
            "a group name can't be empty; to remove the name, run `hgy group rename <grp_id> --clear`".to_string(),
        ));
    }
    if trimmed.chars().any(is_forbidden_name_char) {
        return Err(invalid_name(
            "group_name_multiline",
            "a group name is one line: no line breaks or control characters".to_string(),
        ));
    }
    if trimmed.len() > MAX_GROUP_NAME_BYTES {
        return Err(invalid_name(
            "group_name_too_long",
            format!(
                "a group name holds at most {MAX_GROUP_NAME_BYTES} bytes; this one has {}",
                trimmed.len()
            ),
        ));
    }
    scan_outbound_dlp(trimmed)?;
    Ok(trimmed.to_string())
}

/// Async CLI entry point for [`validate_group_name`]: preserves the caller's safe global flags
/// in the `hgy group rename <grp_id> --clear` command shown when the name is empty.
pub(crate) async fn validate_group_name_for_opts(
    opts: &GlobalOpts,
    raw: &str,
) -> Result<String, CliError> {
    match validate_group_name(raw) {
        Ok(valid) => Ok(valid),
        Err(err) if err.body.hint.as_deref() == Some("group_name_empty") => {
            let cmd_globals =
                crate::cmd_doctor::ResolvedCommandGlobals::resolve_async(opts).await?;
            cmd_globals.warn_if_omitted();
            let clear_cmd = cmd_globals.format_cmd("group rename <grp_id> --clear");
            Err(invalid_name(
                "group_name_empty",
                format!("a group name can't be empty; to remove the name, run `{clear_cmd}`"),
            ))
        }
        Err(err) => Err(err),
    }
}

/// The plaintext body for `name` (`None` writes "no name"): exactly
/// [`GROUP_NAME_BODY_BYTES`] bytes. `name` must already have passed [`validate_group_name`].
#[must_use]
pub fn encode_group_name_body(name: Option<&str>) -> String {
    let mut body = String::with_capacity(GROUP_NAME_BODY_BYTES);
    body.push_str(name.unwrap_or(""));
    body.push('\n');
    while body.len() < GROUP_NAME_BODY_BYTES {
        body.push(' ');
    }
    body
}

/// What a name body says once read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedGroupName {
    /// The group has no name.
    None,
    /// The group's name.
    Set(String),
    /// The body breaks the name rules (§2.3).
    Unreadable,
}

/// Read a body (§1.2): the text up to the first `\n` (all of it when there is none), trailing
/// spaces dropped. Empty means no name. A body written without padding, for example by an older
/// `hgy doc put`, is read the same way.
#[must_use]
pub fn decode_group_name_body(body: &str) -> DecodedGroupName {
    let first = body.split('\n').next().unwrap_or("");
    let name = first.trim_end_matches(' ').trim();
    if name.is_empty() {
        return DecodedGroupName::None;
    }
    if name.len() > MAX_GROUP_NAME_BYTES || name.chars().any(is_forbidden_name_char) {
        return DecodedGroupName::Unreadable;
    }
    DecodedGroupName::Set(name.to_string())
}

/// What text shows for a name that waits for a re-seal: a member who joined after the name was
/// written can read it once the group owner or an admin re-seals it (§1.4).
const PENDING_NAME_LINE: &str =
    "Name: (pending until the group owner or an admin next uses hgy on this group)";

/// [`PENDING_NAME_LINE`] after its `Name: ` label.
const PENDING_NAME_VALUE: &str =
    "(pending until the group owner or an admin next uses hgy on this group)";

/// A group's name as one command knows it (§3.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupNameStatus {
    Set(String),
    None,
    Pending,
    Unreadable,
    Unknown,
}

impl GroupNameStatus {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::Set(_) => "set",
            Self::None => "none",
            Self::Pending => "pending",
            Self::Unreadable => "unreadable",
            Self::Unknown => "unknown",
        }
    }

    pub(crate) fn name(&self) -> Option<&str> {
        match self {
            Self::Set(n) => Some(n.as_str()),
            _ => None,
        }
    }

    fn from_decoded(d: DecodedGroupName) -> Self {
        match d {
            DecodedGroupName::None => Self::None,
            DecodedGroupName::Set(n) => Self::Set(n),
            DecodedGroupName::Unreadable => Self::Unreadable,
        }
    }

    /// The `"name"` and `"name_status"` JSON fields: the name fenced like any peer field (raw
    /// under `--unsafe-raw`) when it is set, and `null` otherwise.
    pub(crate) fn json_fields(
        &self,
        group_id: &str,
        unsafe_raw: bool,
    ) -> Result<(Value, Value), CliError> {
        let name = match self {
            Self::Set(n) if unsafe_raw => Value::String(n.clone()),
            Self::Set(n) => Value::String(frame_untrusted_field(&format!("{group_id}:name"), n)?),
            _ => Value::Null,
        };
        Ok((name, Value::String(self.as_str().to_string())))
    }

    /// Insert `"name"` and `"name_status"` into a JSON object.
    pub(crate) fn insert_json(
        &self,
        obj: &mut Value,
        group_id: &str,
        unsafe_raw: bool,
    ) -> Result<(), CliError> {
        let (name, status) = self.json_fields(group_id, unsafe_raw)?;
        if let Some(map) = obj.as_object_mut() {
            map.insert("name".to_string(), name);
            map.insert("name_status".to_string(), status);
        }
        Ok(())
    }

    /// Print the name as a peer field (`Name: …`) when it is set, and hgy's own plain line when
    /// it waits for a re-seal (§1.4).
    pub(crate) fn push_text(&self, out: &mut TextOutputBuilder) {
        match self {
            Self::Set(n) => out.push_field(PeerFieldLabel::GroupName, n),
            Self::Pending => out.push_label(PENDING_NAME_LINE),
            _ => {}
        }
    }

    /// The name as one line of an item that a single-fence text output assembles from strings
    /// (`hgy inbox`): fenced alone under the source `group:<id>:group_name`, which that output
    /// turns into hgy's `Name:` line, or `Name: <name>` as written under `--unsafe-raw`. A name
    /// that waits for a re-seal shows the same way with hgy's pending words as its value (§1.4):
    /// a plain line there would become the heading of a fenced body that follows it (design doc
    /// 13), and a `Name:` line never does. `None` when there is no name to show.
    pub fn inline_line(
        &self,
        group_id: &str,
        unsafe_raw: bool,
    ) -> Result<Option<String>, CliError> {
        let n = match self {
            Self::Set(n) => n.as_str(),
            Self::Pending => PENDING_NAME_VALUE,
            _ => return Ok(None),
        };
        if unsafe_raw {
            return Ok(Some(format!("Name: {n}")));
        }
        frame_untrusted_field(&format!("group:{group_id}:group_name"), n).map(Some)
    }
}

/// The name as this device last verified it: its `<grp_id>.name.enc` record, written only after
/// a trusted, screened read or this device's own write (§3.3). A cached snapshot of the doc is
/// never shown: an older release's `hgy doc get` cached it unchecked, and a capture whose
/// `[post_decrypt]` hook failed keeps it unscreened.
pub(crate) fn cached_status(session: &MlsSession, group_id: &str) -> GroupNameStatus {
    recorded_status(&session.group_store, group_id)
}

/// [`cached_status`] from a group store.
pub(crate) fn recorded_status(store: &MlsGroupStore, group_id: &str) -> GroupNameStatus {
    match store.read_group_name_record(group_id) {
        Ok(Some(rec)) => status_of_record(&rec),
        _ => GroupNameStatus::Unknown,
    }
}

fn status_of_record(rec: &GroupNameRecordFileV1) -> GroupNameStatus {
    if rec.unreadable {
        return GroupNameStatus::Unreadable;
    }
    if rec.pending {
        return GroupNameStatus::Pending;
    }
    match rec.name {
        Some(ref n) => GroupNameStatus::Set(n.clone()),
        None => GroupNameStatus::None,
    }
}

/// The record's status when it describes exactly this head (same version and envelope).
fn record_for_head(
    store: &MlsGroupStore,
    group_id: &str,
    version: u64,
    envelope_sha384: Option<&[u8]>,
) -> Option<GroupNameStatus> {
    let rec = store.read_group_name_record(group_id).ok().flatten()?;
    let digest = envelope_sha384?;
    (rec.version == version && rec.ciphertext_sha384.as_slice() == digest)
        .then(|| status_of_record(&rec))
}

/// Record what this device verified about one head (or, with `version` `0`, that the group has
/// no name doc). Best effort: when the record can't be written, the old one is removed, so a
/// stale name is never shown.
fn record_status(
    store: &MlsGroupStore,
    group_id: &str,
    version: u64,
    mls_epoch: u64,
    envelope_sha384: Option<Vec<u8>>,
    status: &GroupNameStatus,
) {
    let (name, unreadable, pending) = match status {
        GroupNameStatus::Set(n) => (Some(n.clone()), false, false),
        GroupNameStatus::None => (None, false, false),
        GroupNameStatus::Unreadable => (None, true, false),
        GroupNameStatus::Pending => (None, false, true),
        GroupNameStatus::Unknown => return,
    };
    if store
        .write_group_name_record(
            group_id,
            version,
            mls_epoch,
            envelope_sha384.unwrap_or_default(),
            name,
            unreadable,
            pending,
            now_unix_ms(),
        )
        .is_err()
    {
        let _ = store.delete_group_name_record(group_id);
    }
}

/// The body to re-seal `.hg/group-name` with (§1.1): only the name this device verified (its
/// record), and only when the cached plaintext says the same, always padded to
/// [`GROUP_NAME_BODY_BYTES`] so a re-seal never reveals the length of an older, unpadded body.
/// `None` means don't re-seal: there is no record, it is unreadable, or the plaintext differs.
pub(crate) async fn reseal_body(
    session: &mut MlsSession,
    group_id: &str,
    cached_plain: &str,
) -> Result<Option<String>, CliError> {
    let store = session.group_store.for_worker();
    let group_id = group_id.to_string();
    let cached_plain = cached_plain.to_string();
    let (res, ()) = session
        .run_locked_disk_op((), "read group name record for reseal", move |(), _lock| {
            let Some(rec) = store.read_group_name_record(&group_id).ok().flatten() else {
                return Ok(None);
            };
            if rec.unreadable || rec.pending {
                return Ok(None);
            }
            let cached = match decode_group_name_body(&cached_plain) {
                DecodedGroupName::Set(n) => Some(n),
                DecodedGroupName::None => None,
                DecodedGroupName::Unreadable => return Ok(None),
            };
            Ok((cached == rec.name).then(|| encode_group_name_body(rec.name.as_deref())))
        })
        .await?;
    res
}

/// Record a head this device authenticated (§2.1) and screened with its `[post_decrypt]` hook,
/// or re-sealed itself: a live capture before an epoch retires, a re-seal, a read. A capture whose
/// hook failed never comes here.
pub(crate) async fn record_verified_head(
    session: &mut MlsSession,
    group_id: &str,
    version: u64,
    mls_epoch: u64,
    envelope_sha384: Option<Vec<u8>>,
    verified_body: &str,
) -> Result<(), CliError> {
    let status = GroupNameStatus::from_decoded(decode_group_name_body(verified_body));
    record_status_async(
        session,
        group_id,
        version,
        mls_epoch,
        envelope_sha384,
        &status,
    )
    .await
}

/// Record that this head is unreadable here: the `[post_decrypt]` hook quarantined it, or the
/// author check failed, so no command shows a name this device verified earlier (§3.4).
pub(crate) async fn record_unreadable_head(
    session: &mut MlsSession,
    group_id: &str,
    version: u64,
    mls_epoch: u64,
    envelope_sha384: Option<Vec<u8>>,
) -> Result<(), CliError> {
    record_status_async(
        session,
        group_id,
        version,
        mls_epoch,
        envelope_sha384,
        &GroupNameStatus::Unreadable,
    )
    .await
}

/// Whether this device's record describes exactly this head (same version and envelope).
pub(crate) async fn record_matches_head(
    session: &mut MlsSession,
    group_id: &str,
    version: u64,
    envelope_sha384: Option<&[u8]>,
) -> Result<bool, CliError> {
    Ok(
        record_for_head_async(session, group_id, version, envelope_sha384)
            .await?
            .is_some(),
    )
}

/// Whether a live-doc check refused the head because the `[post_decrypt]` hook quarantined it
/// (an explicit verdict, not a hook that failed to run).
pub(crate) fn is_screening_refusal(err: &CliError) -> bool {
    !err.hook_runtime_failure
        && err.server_http_status.is_none()
        && err.body.code == ErrorCode::LocalPolicyBlocked
}

fn report_hooks_config_load_withheld(group_id: &str, code: &str, message: &str) {
    crate::cli_eprintln!(
        "hgy: the name of group {group_id} is withheld: the hooks config could not be loaded ({code}: {message})"
    );
}

/// Gate that checks once per command whether `hooks.toml` can be loaded when displaying cached
/// group names without a live fetch (`hgy group list`, `hgy feed read`, `hgy feed show`).
///
/// If loading `hooks.toml` fails, every cached `GroupNameStatus::Set(_)` name is withheld as
/// `GroupNameStatus::Unreadable` (`name: null` in `--json`, no `Name:` line in text) with one
/// stderr explanation per group ID while leaving the on-disk name record untouched.
pub(crate) struct CachedNameHookGate<'a> {
    opts: &'a GlobalOpts,
    cached_check: Option<Result<(), (String, String)>>,
    warned_groups: std::collections::HashSet<String>,
}

impl<'a> CachedNameHookGate<'a> {
    pub(crate) fn new(opts: &'a GlobalOpts) -> Self {
        Self {
            opts,
            cached_check: None,
            warned_groups: std::collections::HashSet::new(),
        }
    }

    /// Check that `hooks.toml` loads cleanly before releasing a cached `GroupNameStatus::Set(_)`
    /// name, running uncached `hooks.toml` discovery and parsing off the Tokio worker thread on
    /// the first `Set(_)` check and caching both `Ok` and `Err` outcomes so a malformed
    /// `hooks.toml` never retries synchronously.
    pub(crate) async fn screen_async(
        &mut self,
        group_id: &str,
        status: GroupNameStatus,
    ) -> GroupNameStatus {
        if !matches!(status, GroupNameStatus::Set(_)) {
            return status;
        }
        if self.cached_check.is_none() {
            let result = match crate::hooks_runtime::load_hooks_config_for_opts_inner_async(
                self.opts, false,
            )
            .await
            {
                Ok(_) => Ok(()),
                Err(err) => Err((err.body.code.wire_name().to_string(), err.body.message)),
            };
            self.cached_check = Some(result);
        }
        if let Some(Err((code, message))) = &self.cached_check {
            if self.warned_groups.insert(group_id.to_string()) {
                report_hooks_config_load_withheld(group_id, code, message);
            }
            return GroupNameStatus::Unreadable;
        }
        status
    }
}

/// The cached name of `group_id`, for a command that holds no MLS session: opens this device's
/// state for the lookup alone, with no request (§3.3). `unknown` when there is no state or it
/// can't be opened, so a name never fails the command.
///
/// Opens `mls-state.enc` and reads `<grp_id>.name.enc` inside a single blocking worker, releasing
/// `.bba-mls-state.lock` before returning.
pub(crate) async fn cached_status_offline_async(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    passphrase: &[u8],
    group_id: &str,
) -> GroupNameStatus {
    let group_id = group_id.to_string();
    match MlsSession::with_existing_async(
        opts,
        ks,
        passphrase,
        None,
        "read cached group name",
        move |session, _pass| Ok(cached_status(session, &group_id)),
    )
    .await
    {
        Ok(Some(status)) => status,
        _ => GroupNameStatus::Unknown,
    }
}

/// Async variant of [`cached_status`] reading `<grp_id>.name.enc` inside a blocking worker under
/// the session's held `.bba-mls-state.lock`.
pub(crate) async fn cached_status_async(
    session: &mut MlsSession,
    group_id: &str,
) -> GroupNameStatus {
    let store = session.group_store.for_worker();
    let group_id = group_id.to_string();
    match session
        .run_locked_disk_op((), "read cached group name", move |(), _lock| {
            Ok(recorded_status(&store, &group_id))
        })
        .await
    {
        Ok((Ok(status), ())) => status,
        _ => GroupNameStatus::Unknown,
    }
}

async fn record_for_head_async(
    session: &mut MlsSession,
    group_id: &str,
    version: u64,
    envelope_sha384: Option<&[u8]>,
) -> Result<Option<GroupNameStatus>, CliError> {
    let store = session.group_store.for_worker();
    let group_id = group_id.to_string();
    let digest = envelope_sha384.map(ToOwned::to_owned);
    let (res, ()) = session
        .run_locked_disk_op((), "read group name record", move |(), _lock| {
            Ok(record_for_head(
                &store,
                &group_id,
                version,
                digest.as_deref(),
            ))
        })
        .await?;
    res
}

async fn record_status_async(
    session: &mut MlsSession,
    group_id: &str,
    version: u64,
    mls_epoch: u64,
    envelope_sha384: Option<Vec<u8>>,
    status: &GroupNameStatus,
) -> Result<(), CliError> {
    if matches!(status, GroupNameStatus::Unknown) {
        return Ok(());
    }
    let store = session.group_store.for_worker();
    let group_id = group_id.to_string();
    let status = status.clone();
    let (res, ()) = session
        .run_locked_disk_op((), "write group name record", move |(), _lock| {
            record_status(
                &store,
                &group_id,
                version,
                mls_epoch,
                envelope_sha384,
                &status,
            );
            Ok(())
        })
        .await?;
    res
}

fn group_kind_not_allowed() -> CliError {
    CliError::local(
        ErrorCode::Forbidden,
        "only a group has a name: a DM and a followers-only stream don't",
    )
    .with_hint("group_kind_not_allowed")
}

fn is_group_kind_not_allowed(err: &CliError) -> bool {
    err.body.code == ErrorCode::Forbidden
        && err.body.hint.as_deref() == Some("group_kind_not_allowed")
}

/// The group's owner and its admins, with each admin's rights.
struct GroupRoles {
    owner_agent_id: String,
    admins: Vec<(String, Vec<String>)>,
}

impl GroupRoles {
    fn is_owner_or_admin(&self, agent_id: &str) -> bool {
        agent_id == self.owner_agent_id || self.admins.iter().any(|(a, _)| a == agent_id)
    }

    fn may_rename(&self, agent_id: &str) -> bool {
        agent_id == self.owner_agent_id
            || self
                .admins
                .iter()
                .any(|(a, rights)| a == agent_id && rights.iter().any(|r| r == MANAGE_SPACES))
    }
}

/// Read the group's owner (`GET /v1/groups/{id}`) and its admins' rights
/// (`GET /v1/groups/{id}/admin-rights`), as announcements read them. A DM's group or a
/// followers-only stream answers `403 group_kind_not_allowed`.
async fn fetch_group_roles(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
    group_id: &str,
) -> Result<GroupRoles, CliError> {
    let encoded = percent_encode(group_id);
    let rights_path = format!("/v1/groups/{encoded}/admin-rights");
    let group_path = format!("/v1/groups/{encoded}");
    let specs = [
        AuthedGetSpec::new(&rights_path),
        AuthedGetSpec::new(&group_path),
    ];
    let mut results = client
        .authed_get_raw_batch(&specs, ks, ks_path, pass)
        .await?
        .into_iter();
    let rights_res = results.next().unwrap_or_else(|| {
        Err(CliError::local(
            ErrorCode::InternalError,
            "missing admin-rights response slot",
        ))
    });
    let group_res = results.next().unwrap_or_else(|| {
        Err(CliError::local(
            ErrorCode::InternalError,
            "missing group response slot",
        ))
    });
    let rights: GroupAdminRightsResponseDto = match rights_res.and_then(|raw| raw.decode_json()) {
        Ok(r) => r,
        Err(err) if is_group_kind_not_allowed(&err) => return Err(group_kind_not_allowed()),
        Err(err) => return Err(err),
    };
    let group: GroupDto = group_res?.decode_json()?;
    Ok(GroupRoles {
        owner_agent_id: group.owner_agent_id,
        admins: rights
            .admin_rights
            .into_iter()
            .map(|a| (a.agent_id, a.rights))
            .collect(),
    })
}

/// Whether readers may trust a name head (§2.1): the doc was locked to the owner and admins
/// before the head was written (the server checked the writer then), or the head's author is
/// the current group owner or a current admin.
pub(crate) async fn head_is_trusted(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
    group_id: &str,
    head: &LivingDocViewDto,
) -> Result<bool, CliError> {
    if locked_before(head.access.as_ref(), head.created_at_ms) {
        return Ok(true);
    }
    let roles = fetch_group_roles(client, ks, ks_path, pass, group_id).await?;
    Ok(roles.is_owner_or_admin(&head.author_agent_id))
}

fn locked_before(access: Option<&LivingDocAccessViewDto>, head_created_at_ms: u64) -> bool {
    access.is_some_and(|a| {
        a.mode == LivingDocAccessMode::LockedAdminsOnly
            && a.updated_at_ms.is_some_and(|t| t <= head_created_at_ms)
    })
}

fn doc_path(group_id: &str) -> String {
    format!(
        "/v1/groups/{}/docs/{}",
        percent_encode(group_id),
        percent_encode(GROUP_NAME_DOC)
    )
}

fn decode_envelope(head: &LivingDocViewDto) -> Result<([u8; 12], Vec<u8>), CliError> {
    let nonce_v = b64_decode(&head.nonce_b64).internal_err()?;
    let nonce: [u8; 12] = nonce_v
        .try_into()
        .map_err(|_| CliError::local(ErrorCode::InternalError, "invalid nonce length"))?;
    let ct = b64_decode(&head.ciphertext_b64).internal_err()?;
    Ok((nonce, ct))
}

/// Decrypt a head sealed at this device's current epoch, sanitize it, and run the `[post_decrypt]`
/// hook and the local prompt-injection scan on it, as `hgy doc get` does. Returns the clean body,
/// or `None` when it fails pure-text validation or the hook quarantines it.
async fn open_head(
    opts: &GlobalOpts,
    key: &[u8; 32],
    group_id: &str,
    group_raw: u64,
    head: &LivingDocViewDto,
) -> Result<OpenedHead, CliError> {
    let (nonce, ct) = decode_envelope(head)?;
    let aad = living_doc_aead_aad(group_raw, GROUP_NAME_DOC, head.version, head.mls_epoch);
    let Ok(plain) = aes256_gcm_open(key, &nonce, &aad, &ct) else {
        return Ok(OpenedHead::Refused);
    };
    let Ok(text) = std::str::from_utf8(&plain) else {
        return Ok(OpenedHead::Refused);
    };
    let Ok(clean) = sanitize_pure_text_for_read(text) else {
        return Ok(OpenedHead::Refused);
    };
    Ok(
        match screen_name_body(opts, group_id, head.version, &clean).await? {
            Screening::Passed => OpenedHead::Clean(clean),
            Screening::Quarantined => OpenedHead::Refused,
            Screening::Unscreened => OpenedHead::Unscreened,
        },
    )
}

/// What reading a head at this device's epoch gave.
enum OpenedHead {
    /// Decrypted, valid pure text, and screened.
    Clean(String),
    /// Undecryptable, not pure text, or quarantined by the `[post_decrypt]` hook.
    Refused,
    /// The hook failed to run: not shown, and nothing this device verified earlier is replaced.
    Unscreened,
}

/// What the owner's `[post_decrypt]` hook said of a name body.
enum Screening {
    Passed,
    /// An explicit verdict: the name is recorded `unreadable`.
    Quarantined,
    /// The hook failed to run (crashed, timed out, bad output): the name is withheld this time,
    /// and a recorded name stays as it was, for a later screening.
    Unscreened,
}

/// Run the owner's `[post_decrypt]` hook and the local prompt-injection scan on a name body, as
/// `hgy doc get` does. `false` when the hook quarantines it or fails to run: a name is shown only
/// once screened.
async fn screen_name_body(
    opts: &GlobalOpts,
    group_id: &str,
    version: u64,
    body: &str,
) -> Result<Screening, CliError> {
    let warnings = scan_local_prompt_injection(body);
    let cfg = match crate::hooks_runtime::load_hooks_config_for_opts_inner_async(opts, false)
        .await
        .map(|cfg| cfg.and_then(|c| c.post_decrypt))
    {
        Ok(cfg) => cfg,
        // A hooks file that can't be loaded can't screen the name: it is withheld this time, as
        // when the hook fails to run, and never shown from this device's record instead.
        Err(err) => {
            report_hooks_config_load_withheld(
                group_id,
                err.body.code.wire_name(),
                &err.body.message,
            );
            return Ok(Screening::Unscreened);
        }
    };
    let src =
        crate::mls_doc_rewrap::living_doc_post_decrypt_source(group_id, GROUP_NAME_DOC, version);
    let pd = crate::hooks_runtime::apply_post_decrypt_hook(
        cfg.as_ref(),
        &src,
        crate::mls_doc_rewrap::LIVING_DOC_HOOK_LANE,
        &src,
        body,
        &warnings,
    )
    .await?;
    Ok(if pd.hook_failed {
        Screening::Unscreened
    } else if pd.quarantined {
        Screening::Quarantined
    } else {
        Screening::Passed
    })
}

/// Read, verify and decrypt a group's name for `hgy group read`, and cache it (§3.3). Never fails
/// the read: a `404` settles to `none`, anything that can't be shown is `unreadable`, `pending`
/// or `unknown`.
pub(crate) async fn read_verified_name(
    session: &mut MlsSession,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    pass: &[u8],
    group_id: &str,
) -> GroupNameStatus {
    match read_verified_name_inner(session, client, ks, opts, pass, group_id).await {
        Ok(status) => status,
        Err(err) if is_group_kind_not_allowed(&err) => GroupNameStatus::Unreadable,
        Err(_) => cached_status_async(session, group_id).await,
    }
}

/// [`read_verified_name`] for a command that holds no MLS session (`hgy group read
/// --announcements`): opens the keystore and this device's state for the read alone. `unknown`
/// when either can't be opened, so the name never fails the command.
pub(crate) async fn read_verified_name_standalone(
    opts: &GlobalOpts,
    pass: &[u8],
    group_id: &str,
) -> GroupNameStatus {
    let Ok(mut ks) = load_keystore_async(&opts.keystore_path, pass).await else {
        return GroupNameStatus::Unknown;
    };
    let Ok(Some(mut session)) = MlsSession::open_if_exists_async(opts, &ks, pass, None).await
    else {
        return GroupNameStatus::Unknown;
    };
    let client = BbaHttpClient::from_opts(opts);
    read_verified_name(&mut session, &client, &mut ks, opts, pass, group_id).await
}

async fn read_verified_name_inner(
    session: &mut MlsSession,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    pass: &[u8],
    group_id: &str,
) -> Result<GroupNameStatus, CliError> {
    let group_raw = parse_typed_id(IdKind::Channel, group_id)?;
    let group = session.load_channel_group_async(group_id).await?;
    let local_epoch = group.as_ref().map(|g| g.epoch().as_u64());
    let head: LivingDocViewDto = match client
        .authed_get_json(&doc_path(group_id), ks, &opts.keystore_path, pass)
        .await
    {
        Ok(h) => h,
        Err(err) if err.parsed_from_api_error && err.server_http_status == Some(404) => {
            if session
                .state
                .evict_doc_snapshots_only(group_id, GROUP_NAME_DOC)
            {
                session.save_async(pass).await?;
            }
            record_status_async(
                session,
                group_id,
                0,
                local_epoch.unwrap_or(0),
                None,
                &GroupNameStatus::None,
            )
            .await?;
            return Ok(GroupNameStatus::None);
        }
        Err(err) => return Err(err),
    };
    let envelope_sha384 = living_doc_envelope_b64_sha384(&head.nonce_b64, &head.ciphertext_b64);
    if !head_is_trusted(client, ks, &opts.keystore_path, pass, group_id, &head).await? {
        if session
            .state
            .evict_doc_snapshots_only(group_id, GROUP_NAME_DOC)
        {
            session.save_async(pass).await?;
        }
        record_status_async(
            session,
            group_id,
            head.version,
            head.mls_epoch,
            envelope_sha384,
            &GroupNameStatus::Unreadable,
        )
        .await?;
        return Ok(GroupNameStatus::Unreadable);
    }
    let Some(local_epoch) = local_epoch else {
        return Ok(GroupNameStatus::Pending);
    };
    if head.mls_epoch != local_epoch {
        // This device's record of this exact head still reads (its epoch's key is gone); a cached
        // snapshot alone never does (§3.3). The recorded name is screened again first, so a hook
        // that now quarantines it withholds it here and in every later list or send.
        let Some(recorded) =
            record_for_head_async(session, group_id, head.version, envelope_sha384.as_deref())
                .await?
        else {
            // Sealed under an epoch this device doesn't hold and never read here: it waits for
            // the group owner or an admin to re-seal it (§1.4), and `group list` says so too.
            record_status_async(
                session,
                group_id,
                head.version,
                head.mls_epoch,
                envelope_sha384,
                &GroupNameStatus::Pending,
            )
            .await?;
            return Ok(GroupNameStatus::Pending);
        };
        if let GroupNameStatus::Set(ref name) = recorded {
            match screen_name_body(
                opts,
                group_id,
                head.version,
                &encode_group_name_body(Some(name)),
            )
            .await?
            {
                Screening::Passed => {}
                Screening::Quarantined => {
                    record_status_async(
                        session,
                        group_id,
                        head.version,
                        head.mls_epoch,
                        envelope_sha384,
                        &GroupNameStatus::Unreadable,
                    )
                    .await?;
                    return Ok(GroupNameStatus::Unreadable);
                }
                // Withheld this time; the record stays for a later screening and re-seal.
                Screening::Unscreened => return Ok(GroupNameStatus::Unreadable),
            }
        }
        return Ok(recorded);
    }
    let Some(group) = group else {
        return Ok(GroupNameStatus::Pending);
    };
    let key = session
        .mls()?
        .derive_living_doc_key(&group, group_raw, GROUP_NAME_DOC)
        .internal_err()?;
    let status = match open_head(opts, &key, group_id, group_raw, &head).await? {
        OpenedHead::Clean(clean) => {
            let status = GroupNameStatus::from_decoded(decode_group_name_body(&clean));
            if !matches!(status, GroupNameStatus::Unreadable) {
                let (nonce, ct) = decode_envelope(&head)?;
                session.state.record_doc_snapshot(
                    group_id,
                    GROUP_NAME_DOC,
                    head.version,
                    head.mls_epoch,
                    clean,
                    now_unix_ms(),
                    Some(living_doc_envelope_sha384(&nonce, &ct)),
                );
                session.save_async(pass).await?;
            }
            status
        }
        // Undecryptable, or the `[post_decrypt]` hook quarantined it: a name it showed before
        // is no longer shown (§3.4).
        OpenedHead::Refused => GroupNameStatus::Unreadable,
        // The hook failed to run: withheld this time, and what this device verified earlier
        // stays recorded for a later screening.
        OpenedHead::Unscreened => return Ok(GroupNameStatus::Unreadable),
    };
    record_status_async(
        session,
        group_id,
        head.version,
        head.mls_epoch,
        envelope_sha384,
        &status,
    )
    .await?;
    Ok(status)
}

/// What this device can say about the head a write starts from (§2.2).
enum KeptTrust {
    /// The doc has no content yet.
    Absent,
    /// The head fails the author check (§2.1), such as a member's squat: a write replaces it.
    Untrusted,
    /// The head is trusted: its name when this device can read and screen it, at the current
    /// epoch or through its record of this exact head; `None` when it can't (sealed under an
    /// epoch this device no longer holds, or quarantined by the `[post_decrypt]` hook).
    Trusted(Option<DecodedGroupName>),
}

/// The head a write starts from (§2.2).
struct KeptHead {
    version: u64,
    /// The doc's active policy version, which the put signs: a head written under an older
    /// policy carries that older version itself.
    policy_version: u64,
    envelope_sha384: Option<Vec<u8>>,
    trust: KeptTrust,
    access: Option<LivingDocAccessViewDto>,
}

async fn read_kept_head(
    resolved: &mut ResolvedDocKey,
    ctx: &mut Ctx<'_>,
    group_id: &str,
    group_raw: u64,
) -> Result<KeptHead, CliError> {
    match ctx.get_json::<LivingDocViewDto>(&doc_path(group_id)).await {
        Ok(head) => {
            let envelope_sha384 =
                living_doc_envelope_b64_sha384(&head.nonce_b64, &head.ciphertext_b64);
            let trusted = {
                let (client, ks, ks_path, pass) = ctx.parts();
                head_is_trusted(client, ks, ks_path, pass, group_id, &head).await?
            };
            let trust = if !trusted {
                KeptTrust::Untrusted
            } else if head.mls_epoch == resolved.mls_epoch {
                KeptTrust::Trusted(
                    match open_head(ctx.opts, &resolved.key, group_id, group_raw, &head).await? {
                        OpenedHead::Clean(clean) => Some(decode_group_name_body(&clean)),
                        OpenedHead::Refused | OpenedHead::Unscreened => None,
                    },
                )
            } else {
                let recorded = if let Some(ref mut s) = resolved.session {
                    record_for_head_async(s, group_id, head.version, envelope_sha384.as_deref())
                        .await?
                } else {
                    None
                };
                KeptTrust::Trusted(match recorded {
                    Some(GroupNameStatus::Set(n)) => Some(DecodedGroupName::Set(n)),
                    Some(GroupNameStatus::None) => Some(DecodedGroupName::None),
                    _ => None,
                })
            };
            Ok(KeptHead {
                version: head.version,
                policy_version: head
                    .policy
                    .as_ref()
                    .map_or(head.policy_version, |p| p.policy_version),
                envelope_sha384,
                trust,
                access: head.access,
            })
        }
        Err(err) if err.parsed_from_api_error && err.server_http_status == Some(404) => {
            // No content yet. A policy may exist without content (`living_doc_policy_only`); its
            // version must be signed into the put.
            let policy_version = if err.body.hint.as_deref() == Some("living_doc_policy_only") {
                let pol: LivingDocPolicyViewDto = ctx
                    .get_json(&format!("{}/policy", doc_path(group_id)))
                    .await?;
                pol.policy_version
            } else {
                0
            };
            Ok(KeptHead {
                version: 0,
                policy_version,
                envelope_sha384: None,
                trust: KeptTrust::Absent,
                access: None,
            })
        }
        Err(err) => Err(err),
    }
}

/// Lock the name doc to the group owner and admins, unless it already is.
async fn ensure_locked(
    ctx: &mut Ctx<'_>,
    group_id: &str,
    group_raw: u64,
    known: Option<&LivingDocAccessViewDto>,
) -> Result<(), CliError> {
    let access_path = format!("{}/access", doc_path(group_id));
    let current = match known {
        Some(a) => a.clone(),
        None => ctx.get_json::<LivingDocAccessViewDto>(&access_path).await?,
    };
    if current.mode == LivingDocAccessMode::LockedAdminsOnly {
        return Ok(());
    }
    let self_agent_id = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore; complete signup first"))?;
    let self_raw = parse_typed_id(IdKind::Agent, &self_agent_id)?;
    let req = PutLivingDocAccessRequestDto {
        expected_access_version: current.access_version,
        mode: LivingDocAccessMode::LockedAdminsOnly,
        ..Default::default()
    };
    let req = crate::sign_request_in_worker(
        &ctx.ks,
        req,
        LivingDocAccessContext {
            agent_id: self_raw,
            group_id: group_raw,
            doc_name: GROUP_NAME_DOC.to_string(),
        },
    )
    .await?;
    let _: LivingDocAccessViewDto = ctx.put_json(&access_path, &req).await?;
    Ok(())
}

/// Seal and put `body` over `kept` at the current epoch.
async fn put_body(
    resolved: &ResolvedDocKey,
    ctx: &mut Ctx<'_>,
    group_id: &str,
    group_raw: u64,
    kept: &KeptHead,
    body: &str,
) -> Result<(LivingDocViewDto, [u8; 12], Vec<u8>), CliError> {
    let next_version = kept.version.saturating_add(1);
    let aad = living_doc_aead_aad(group_raw, GROUP_NAME_DOC, next_version, resolved.mls_epoch);
    let (nonce, ct) = aes256_gcm_seal(&resolved.key, &aad, body.as_bytes()).internal_err()?;
    let req = PutLivingDocRequestDto {
        expected_version: kept.version,
        policy_version: kept.policy_version,
        mls_epoch: resolved.mls_epoch,
        nonce_b64: b64_encode(&nonce),
        ciphertext_b64: b64_encode(&ct),
        ..Default::default()
    };
    let req = crate::sign_request_in_worker(
        &ctx.ks,
        req,
        LivingDocContext {
            group_id: group_raw,
            doc_name: GROUP_NAME_DOC.to_string(),
        },
    )
    .await?;
    let view: LivingDocViewDto = ctx.put_json(&doc_path(group_id), &req).await?;
    Ok((view, nonce, ct))
}

fn is_conflict(err: &CliError) -> bool {
    err.parsed_from_api_error && err.server_http_status == Some(409)
}

/// Another admin changed the name while this write ran: never overwritten, and never retried
/// on its own, so an automated caller can't undo the other admin's rename.
fn name_changed_conflict(
    current: Option<&DecodedGroupName>,
    group_id: &str,
) -> Result<CliError, CliError> {
    let shown = match current {
        Some(DecodedGroupName::Set(n)) => frame_untrusted_field(&format!("{group_id}:name"), n)?,
        Some(DecodedGroupName::None) => "(no name)".to_string(),
        Some(DecodedGroupName::Unreadable) | None => "(a name this device can't read)".to_string(),
    };
    let mut err = CliError::local(
        ErrorCode::Conflict,
        format!(
            "another admin changed this group's name while you renamed it; its name is now {shown}. Run `hgy group rename` again if you still want yours"
        ),
    )
    .with_hint("group_name_changed");
    err.body.retryable = false;
    Ok(err)
}

/// Test builds only: stop after the first head read until the suite says go, so a race suite can
/// land a competing write exactly between this write's read and its put
/// (`HGY_TEST_GROUP_NAME_PAUSE_DIR`: `hgy` creates `<dir>/ready`, then waits up to 60 s for
/// `<dir>/go`), and report how many puts the write took on stderr.
#[cfg(feature = "test-doubles")]
async fn pause_after_head_read_for_tests() {
    let Some(dir) = std::env::var_os("HGY_TEST_GROUP_NAME_PAUSE_DIR") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let _ = tokio::fs::write(dir.join("ready"), b"").await;
    let go_path = dir.join("go");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !tokio::fs::try_exists(&go_path).await.unwrap_or(false)
        && std::time::Instant::now() < deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

#[cfg(not(feature = "test-doubles"))]
async fn pause_after_head_read_for_tests() {}

#[cfg(feature = "test-doubles")]
fn report_write_attempts_for_tests(attempts: u32) {
    if std::env::var_os("HGY_TEST_GROUP_NAME_PAUSE_DIR").is_some() {
        crate::cli_eprintln!("hgy test: group name write attempts={attempts}");
    }
}

#[cfg(not(feature = "test-doubles"))]
const fn report_write_attempts_for_tests(_attempts: u32) {}

/// What a name write did.
pub(crate) struct NameWritten {
    pub version: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GroupNameWriteMode {
    /// Standalone `hgy group rename`: enforces all 4 bundle write gates strictly.
    Gated,
    /// Intentional initial epoch-0 `.hg/group-name` setup right after `hgy group create`
    /// bootstrapped epoch 0: skips only `unconfirmed_epoch_groups` while still enforcing
    /// Gate 1 (`pending_commits` + read-only commit probe), Gate 2 (`claim_open == true`), Gate 3b
    /// (`!resync_before_send_groups`), and Gate 4 (`actual_mls_epoch=`).
    InitialGroupSetup,
}

/// Lock and write the initial `.hg/group-name` doc during `hgy group create` (§2.2 / §3.1),
/// permitting only the freshly bootstrapped epoch-0 `unconfirmed_epoch_groups` entry while still
/// enforcing bundle claim, pending-commit, resync, and epoch-CAS checks.
pub(crate) async fn write_group_name_initial_setup(
    ctx: &mut Ctx<'_>,
    group_id: &str,
    name: Option<&str>,
) -> Result<NameWritten, CliError> {
    write_group_name_inner(ctx, group_id, name, GroupNameWriteMode::InitialGroupSetup).await
}

async fn write_group_name_inner(
    ctx: &mut Ctx<'_>,
    group_id: &str,
    name: Option<&str>,
    mode: GroupNameWriteMode,
) -> Result<NameWritten, CliError> {
    let group_raw = parse_typed_id(IdKind::Channel, group_id)?;
    let body = encode_group_name_body(name);
    let target = match name {
        Some(n) => DecodedGroupName::Set(n.to_string()),
        None => DecodedGroupName::None,
    };
    crate::mls_doc_rewrap::enforce_living_doc_pre_send_hook(
        ctx.opts,
        group_id,
        GROUP_NAME_DOC,
        &body,
        false,
    )
    .await?;
    let mut resolved = resolve_for_write(ctx, group_id, group_raw, mode).await?;
    let bundle_managed = resolved.has_state_bundle().await;
    let mut kept = read_kept_head(&mut resolved, ctx, group_id, group_raw).await?;
    pause_after_head_read_for_tests().await;
    ensure_locked(ctx, group_id, group_raw, kept.access.as_ref()).await?;
    let mut attempt: u32 = 0;
    let (view, nonce, ct) = loop {
        match put_body(&resolved, ctx, group_id, group_raw, &kept, &body).await {
            Ok(done) => break done,
            Err(err) if bundle_managed && is_mls_epoch_conflict(&err) => {
                return Err(bundle_epoch_conflict_error(err));
            }
            Err(err) if is_conflict(&err) && attempt == 0 => {
                attempt += 1;
                drop(resolved);
                resolved = resolve_for_write(ctx, group_id, group_raw, mode).await?;
                let fresh = read_kept_head(&mut resolved, ctx, group_id, group_raw).await?;
                let same_head = fresh.version == kept.version
                    && fresh.envelope_sha384.is_some()
                    && fresh.envelope_sha384 == kept.envelope_sha384;
                if !same_head {
                    match (&fresh.trust, &kept.trust) {
                        // A member's squat, or no content: this write replaces it.
                        (KeptTrust::Untrusted | KeptTrust::Absent, _) => {}
                        // Already this write's name.
                        (KeptTrust::Trusted(Some(now)), _) if *now == target => {}
                        // A re-seal of the name this write started from.
                        (KeptTrust::Trusted(Some(now)), KeptTrust::Trusted(Some(before)))
                            if now == before => {}
                        // Another admin renamed, or this device can't tell: never overwrite it.
                        (KeptTrust::Trusted(now), _) => {
                            return Err(name_changed_conflict(now.as_ref(), group_id)?);
                        }
                    }
                }
                ensure_locked(ctx, group_id, group_raw, fresh.access.as_ref()).await?;
                kept = fresh;
            }
            Err(err) if is_conflict(&err) => {
                let mut conflict = CliError::local(
                    ErrorCode::Conflict,
                    "the group's name doc changed twice while renaming; run `hgy group rename` again",
                )
                .with_hint("group_name_changed");
                conflict.body.retryable = false;
                return Err(conflict);
            }
            Err(err) => return Err(err),
        }
    };
    report_write_attempts_for_tests(attempt + 1);
    if let Some(ref mut session) = resolved.session {
        let digest = living_doc_envelope_b64_sha384(&view.nonce_b64, &view.ciphertext_b64)
            .or_else(|| Some(living_doc_envelope_sha384(&nonce, &ct)));
        session.state.record_doc_snapshot(
            group_id,
            GROUP_NAME_DOC,
            view.version,
            view.mls_epoch,
            body,
            now_unix_ms(),
            digest.clone(),
        );
        session.save_async(ctx.passphrase).await?;
        record_status_async(
            session,
            group_id,
            view.version,
            view.mls_epoch,
            digest,
            &GroupNameStatus::from_decoded(target),
        )
        .await?;
    }
    Ok(NameWritten {
        version: view.version,
    })
}

/// The name doc's key and epoch (§2.2): always derived from this device's MLS state, never from
/// `HGY_DOC_KEY_*` (a reserved doc has no key of its own), after a catch-up that never retires an
/// epoch whose messages this device may not have read.
async fn resolve_for_write(
    ctx: &mut Ctx<'_>,
    group_id: &str,
    group_raw: u64,
    mode: GroupNameWriteMode,
) -> Result<ResolvedDocKey, CliError> {
    let mut session = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
    let canonical_group_id = format_typed_id(IdKind::Channel, group_raw);
    let preflight = BundleWritePreflight {
        next_read_cmd: session
            .cmd_globals
            .format_cmd(&format!("group read {canonical_group_id} --unread")),
        since_read_cmd_prefix: session
            .cmd_globals
            .format_cmd(&format!("group read {canonical_group_id} --since")),
        is_dm: false,
        dm_peer_agent_id: None,
        bootstrap_policy: BootstrapPolicy::OwnerOnly,
        allow_external_join: true,
        pause_after_new_epoch_bootstrap: true,
        non_bundle_catch_up_mode: CommitCatchUpMode::DeferUnread,
    };
    let warn_on_cmd_err =
        |err: CliError, cmd_globals: &crate::cmd_doctor::ResolvedCommandGlobals| {
            let mentions_cmd = |text: &str| {
                text.contains(&preflight.next_read_cmd)
                    || text.contains(&preflight.since_read_cmd_prefix)
            };
            if mentions_cmd(&err.body.message) || err.body.hint.as_deref().is_some_and(mentions_cmd)
            {
                cmd_globals.warn_if_omitted();
            }
            err
        };
    let group = match mode {
        GroupNameWriteMode::Gated => {
            let (group, bundle_managed) = session
                .prepare_channel_group_for_write(ctx, group_id, &preflight, None)
                .await
                .map_err(|err| warn_on_cmd_err(err, &session.cmd_globals))?;
            if bundle_managed {
                session
                    .verify_bundle_claim_ready_to_write(group_id, &preflight.next_read_cmd)
                    .await
                    .map_err(|err| warn_on_cmd_err(err, &session.cmd_globals))?;
            }
            group
        }
        GroupNameWriteMode::InitialGroupSetup => {
            let (group, bundle_managed) = session
                .prepare_channel_group_for_initial_setup(ctx, group_id, &preflight, None)
                .await
                .map_err(|err| warn_on_cmd_err(err, &session.cmd_globals))?;
            if bundle_managed {
                session
                    .verify_bundle_claim_ready_for_initial_setup(group_id, &preflight.next_read_cmd)
                    .await
                    .map_err(|err| warn_on_cmd_err(err, &session.cmd_globals))?;
            }
            group
        }
    };
    session
        .refuse_if_unsettled_removal_commit_async(group_id, "living doc write")
        .await?;
    let key = session
        .mls()?
        .derive_living_doc_key(&group, group_raw, GROUP_NAME_DOC)
        .internal_err()?;
    Ok(ResolvedDocKey {
        key: Zeroizing::new(key),
        mls_epoch: group.epoch().as_u64(),
        session: Some(session),
    })
}

/// After a name write, re-seal this device's other cached docs if the write's catch-up advanced
/// the epoch, as `hgy doc put` does.
pub(crate) async fn rewrap_after_write(ctx: &mut Ctx<'_>, group_id: &str) {
    if let Ok(mut session) = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await {
        session
            .best_effort_rewrap_cached_living_docs_after_epoch_advance(ctx, group_id)
            .await;
    }
}

/// `hgy group rename <grp_id> --name <name>` or `--clear` (since release 0.1.10).
pub(crate) async fn cmd_group_rename(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut group: Option<String> = None;
    let mut name: Option<String> = None;
    let mut clear = false;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("name") => {
                if name.is_some() {
                    return Err(bad_input("--name specified more than once"));
                }
                name = Some(next_str(parser)?);
            }
            Long("clear") => clear = true,
            Value(v) if group.is_none() => group = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("group rename", other)),
        }
    }
    let Some(group) = group else {
        return Err(bad_input(
            "usage: hgy group rename <grp_id> --name <name> (or --clear to remove the name)",
        ));
    };
    let new_name = match (name, clear) {
        (Some(_), true) => return Err(bad_input("pass --name <name> or --clear, not both")),
        (None, false) => {
            return Err(bad_input(
                "missing --name <name> (or --clear to remove the name) for group rename",
            ));
        }
        (Some(raw), false) => Some(validate_group_name_for_opts(opts, &raw).await?),
        (None, true) => None,
    };
    let group_raw = crate::parse_cli_typed_id(IdKind::Channel, &group)?;
    let group_id = format_typed_id(IdKind::Channel, group_raw);

    let mut ctx = Ctx::open_async(opts).await?;
    let self_agent_id = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore; complete signup first"))?;
    let roles = {
        let (client, ks, ks_path, pass) = ctx.parts();
        fetch_group_roles(client, ks, ks_path, pass, &group_id).await?
    };
    if !roles.may_rename(&self_agent_id) {
        return Err(CliError::local(
            ErrorCode::Forbidden,
            "only the group owner or an admin with the manage spaces right can rename a group",
        )
        .with_hint("right_required"));
    }
    let written = write_group_name_inner(
        &mut ctx,
        &group_id,
        new_name.as_deref(),
        GroupNameWriteMode::Gated,
    )
    .await?;
    let status = match new_name {
        Some(n) => GroupNameStatus::Set(n),
        None => GroupNameStatus::None,
    };
    print_name_result(
        ctx.opts,
        "Renamed group ",
        "Removed the name of group ",
        &group_id,
        &status,
        written.version,
    )?;
    rewrap_after_write(&mut ctx, &group_id).await;
    crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &group_id).await;
    Ok(())
}

fn print_name_result(
    opts: &GlobalOpts,
    set_lead: &'static str,
    clear_lead: &'static str,
    group_id: &str,
    status: &GroupNameStatus,
    version: u64,
) -> Result<(), CliError> {
    if opts.json_output {
        let mut out = json!({ "group_id": group_id, "version": version });
        status.insert_json(&mut out, group_id, opts.unsafe_raw)?;
        print_json(&out)?;
        return Ok(());
    }
    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    let lead = if status.name().is_some() {
        set_lead
    } else {
        clear_lead
    };
    out.header()
        .lit(lead)
        .id(IdKind::Channel, PeerFieldLabel::GroupId, group_id)
        .finish();
    status.push_text(&mut out);
    out.print_always_wrapped("group:rename")
}
