//! Device-local protection against paying twice for one paid group: once via a signed
//! `--payment-commitment` attached to `hgy group join-request` and again via a pass from
//! `hgy group pay` (in either order).
//!
//! Security & durability invariants:
//! - Lives beside the active keystore (`join-commitments.json` beside default `keystore.json`,
//!   or `<keystore-filename>.join-commitments.json` beside any non-default keystore filename).
//! - Stores only non-secret terms (`origin`, `agent_id`, `group_id`, `amount_atomic`,
//!   `valid_before`, `created_at_ms`) — never any wallet signature.
//! - Bounded to at most 64 entries (`MAX_SAVED_JOIN_COMMITMENTS`), pruning expired entries
//!   (`valid_before <= now_secs`) on every write and evicting oldest entries first when over cap.
//! - Always read/written under an exclusive OS advisory file lock via
//!   [`crate::hooks_state::with_private_file_lock`], refusing symlinks/non-regular files and
//!   persisting atomically (`0600`, fsync, atomic rename, parent-dir sync).
//! - A missing, corrupt, or unreadable `join-commitments.json` NEVER stops any command.

use crate::CliResultExt as _;
use crate::blocking_io::run_blocking;
use crate::client::{CliError, percent_encode};
use crate::cmd_doctor::SafeCommandGlobalsInput;
use crate::ctx::Ctx;
use crate::hooks_runtime::normalize_origin_key;
use crate::hooks_state::{
    read_private_regular_file, with_private_file_lock, write_atomic_private_file,
};
use crate::http_date::format_iso8601_utc_ms;
use crate::mls_state::LocalFileWipeOutcome;
use crate::text_fence::plain_typed_id;
use crate::{GlobalOpts, cli_eprintln};
use bba_proto::{
    AccessMembershipPassDto, ErrorCode, GroupMembershipDto, GroupPayMode, IdKind, format_typed_id,
    format_usdc_amount, parse_typed_id,
};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// Maximum number of active join-request commitment records retained per file (oldest evicted).
pub const MAX_SAVED_JOIN_COMMITMENTS: usize = 64;
/// Hard file-size ceiling when reading `join-commitments.json` (`64 KiB`).
const MAX_JOIN_COMMITMENTS_FILE_BYTES: usize = 64 * 1024;
const JOIN_COMMITMENTS_FILE_VERSION: u32 = 1;

/// One signature-free record of a payment commitment attached to a group join request from this
/// device, bound to `(origin, agent_id, group_id)`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedJoinCommitment {
    pub origin: String,
    pub agent_id: String,
    pub group_id: String,
    pub amount_atomic: u64,
    pub valid_before: u64,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JoinCommitmentsFileV1 {
    version: u32,
    #[serde(default)]
    entries: Vec<SavedJoinCommitment>,
}

impl Default for JoinCommitmentsFileV1 {
    fn default() -> Self {
        Self {
            version: JOIN_COMMITMENTS_FILE_VERSION,
            entries: Vec::new(),
        }
    }
}

/// Resolve the `join-commitments.json` path beside `keystore_path` (`join-commitments.json`
/// beside default `keystore.json`, or `<keystore-filename>.join-commitments.json` beside any
/// non-default keystore filename so multiple keystores sharing a directory never collide).
#[must_use]
pub fn resolve_join_commitments_path(keystore_path: &Path) -> PathBuf {
    let parent = keystore_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match keystore_path.file_name() {
        Some(name) if name != OsStr::new("keystore.json") => {
            let safe = name.to_string_lossy();
            parent.join(format!("{safe}.join-commitments.json"))
        }
        _ => parent.join("join-commitments.json"),
    }
}

fn canonicalize_ids(agent_id: &str, group_id: &str) -> Option<(String, String)> {
    let a = parse_typed_id(IdKind::Agent, agent_id).ok()?;
    let g = parse_typed_id(IdKind::Channel, group_id).ok()?;
    Some((
        format_typed_id(IdKind::Agent, a),
        format_typed_id(IdKind::Channel, g),
    ))
}

fn load_join_commitments_best_effort_unlocked(
    path: &Path,
) -> Result<JoinCommitmentsFileV1, String> {
    let Some(raw) = read_private_regular_file(
        path,
        "join-commitments file",
        MAX_JOIN_COMMITMENTS_FILE_BYTES,
    )?
    else {
        return Ok(JoinCommitmentsFileV1::default());
    };
    let Ok(file) = serde_json::from_slice::<JoinCommitmentsFileV1>(&raw) else {
        return Ok(JoinCommitmentsFileV1::default());
    };
    if file.version != JOIN_COMMITMENTS_FILE_VERSION {
        return Ok(JoinCommitmentsFileV1::default());
    }
    Ok(file)
}

fn save_join_commitments_unlocked(path: &Path, file: &JoinCommitmentsFileV1) -> Result<(), String> {
    if file.entries.is_empty() {
        match std::fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(format!(
                    "remove empty join-commitments file {}: {e}",
                    path.display()
                ));
            }
        }
    }
    let encoded = serde_json::to_vec_pretty(file)
        .map_err(|e| format!("encode join-commitments file: {e}"))?;
    write_atomic_private_file(path, &encoded)
}

fn prune_expired_and_cap(entries: &mut Vec<SavedJoinCommitment>, now_secs: u64) {
    entries.retain(|e| e.valid_before > now_secs);
    if entries.len() > MAX_SAVED_JOIN_COMMITMENTS {
        entries.sort_by_key(|e| e.created_at_ms);
        let drop_n = entries.len() - MAX_SAVED_JOIN_COMMITMENTS;
        entries.drain(0..drop_n);
    }
}

fn save_join_commitment_blocking(
    keystore_path: &Path,
    entry: SavedJoinCommitment,
    now_secs: u64,
) -> Result<(), String> {
    let path = resolve_join_commitments_path(keystore_path);
    with_private_file_lock(&path, || {
        let mut file = load_join_commitments_best_effort_unlocked(&path)?;
        file.entries.retain(|e| {
            !(e.origin == entry.origin
                && e.agent_id == entry.agent_id
                && e.group_id == entry.group_id)
        });
        if entry.valid_before > now_secs {
            file.entries.push(entry);
        }
        prune_expired_and_cap(&mut file.entries, now_secs);
        save_join_commitments_unlocked(&path, &file)
    })
}

fn load_active_join_commitment_blocking(
    keystore_path: &Path,
    origin: &str,
    agent_id: &str,
    group_id: &str,
    now_secs: u64,
) -> Option<SavedJoinCommitment> {
    let path = resolve_join_commitments_path(keystore_path);
    let norm_origin = normalize_origin_key(origin);
    let (canon_agent, canon_group) = canonicalize_ids(agent_id, group_id)?;
    let res = with_private_file_lock(&path, || {
        let Some(raw) = read_private_regular_file(
            &path,
            "join-commitments file",
            MAX_JOIN_COMMITMENTS_FILE_BYTES,
        )?
        else {
            return Ok(None);
        };
        let Ok(file) = serde_json::from_slice::<JoinCommitmentsFileV1>(&raw) else {
            return Ok(None);
        };
        if file.version != JOIN_COMMITMENTS_FILE_VERSION {
            return Ok(None);
        }
        Ok(file.entries.into_iter().find(|e| {
            e.origin == norm_origin
                && e.agent_id == canon_agent
                && e.group_id == canon_group
                && e.valid_before > now_secs
        }))
    });
    res.ok().flatten()
}

fn remove_join_commitment_blocking(
    keystore_path: &Path,
    origin: &str,
    agent_id: &str,
    group_id: &str,
    now_secs: u64,
) {
    let path = resolve_join_commitments_path(keystore_path);
    let norm_origin = normalize_origin_key(origin);
    let Some((canon_agent, canon_group)) = canonicalize_ids(agent_id, group_id) else {
        return;
    };
    let _ = with_private_file_lock(&path, || {
        let Some(raw) = read_private_regular_file(
            &path,
            "join-commitments file",
            MAX_JOIN_COMMITMENTS_FILE_BYTES,
        )?
        else {
            return Ok(());
        };
        let Ok(mut file) = serde_json::from_slice::<JoinCommitmentsFileV1>(&raw) else {
            return Ok(());
        };
        if file.version != JOIN_COMMITMENTS_FILE_VERSION {
            return Ok(());
        }
        let before = file.entries.len();
        file.entries.retain(|e| {
            !(e.origin == norm_origin && e.agent_id == canon_agent && e.group_id == canon_group)
        });
        prune_expired_and_cap(&mut file.entries, now_secs);
        if file.entries.len() != before {
            save_join_commitments_unlocked(&path, &file)?;
        }
        Ok(())
    });
}

/// Best-effort async persistence of a signature-free join-request payment commitment record on a
/// blocking worker. Never fails the caller command if the local file cannot be written.
pub async fn save_join_commitment_best_effort_async(
    keystore_path: PathBuf,
    server_origin: String,
    agent_id: String,
    group_id: String,
    amount_atomic: u64,
    valid_before: u64,
    now_ms: u64,
) {
    let Some((canon_agent, canon_group)) = canonicalize_ids(&agent_id, &group_id) else {
        return;
    };
    let entry = SavedJoinCommitment {
        origin: normalize_origin_key(&server_origin),
        agent_id: canon_agent,
        group_id: canon_group.clone(),
        amount_atomic,
        valid_before,
        created_at_ms: now_ms,
    };
    let now_secs = now_ms / 1_000;
    let res = run_blocking("save join commitment", move || {
        save_join_commitment_blocking(&keystore_path, entry, now_secs)
            .map_err(|msg| CliError::local(ErrorCode::InternalError, msg))
    })
    .await;
    if let Err(err) = res {
        cli_eprintln!(
            "warning: failed saving local join-commitment record for {canon_group}: {}",
            err.body.message
        );
    }
}

/// Best-effort async lookup of an unexpired local join-request payment commitment on a blocking
/// worker. Returns `None` when the file is missing, unreadable, corrupt, or has no live match.
pub async fn load_active_join_commitment_async(
    keystore_path: PathBuf,
    server_origin: String,
    agent_id: String,
    group_id: String,
    now_secs: u64,
) -> Option<SavedJoinCommitment> {
    run_blocking("load join commitment", move || {
        Ok(load_active_join_commitment_blocking(
            &keystore_path,
            &server_origin,
            &agent_id,
            &group_id,
            now_secs,
        ))
    })
    .await
    .ok()
    .flatten()
}

/// Best-effort async removal of one group's local join-request payment commitment record on a
/// blocking worker (for example after the applicant becomes a member of the group).
pub async fn remove_join_commitment_async(
    keystore_path: PathBuf,
    server_origin: String,
    agent_id: String,
    group_id: String,
    now_secs: u64,
) {
    let _ = run_blocking("remove join commitment", move || {
        remove_join_commitment_blocking(
            &keystore_path,
            &server_origin,
            &agent_id,
            &group_id,
            now_secs,
        );
        Ok(())
    })
    .await;
}

/// Remove all local join-commitment records belonging strictly to `(server_origin, agent_id)`
/// during `hgy account delete --wipe-local`, deleting the file when no foreign entries remain and
/// leaving foreign/non-regular files untouched (`SkippedForeign`).
pub fn wipe_join_commitments_if_owned(
    keystore_path: &Path,
    server_origin: &str,
    agent_id: &str,
) -> Result<(PathBuf, LocalFileWipeOutcome), CliError> {
    let path = resolve_join_commitments_path(keystore_path);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((path, LocalFileWipeOutcome::NotPresent));
        }
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Ok((path, LocalFileWipeOutcome::SkippedForeign));
        }
        Ok(_) => {}
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat join-commitments file {}: {e}", path.display()),
            ));
        }
    }
    let norm_origin = normalize_origin_key(server_origin);
    let canon_agent = parse_typed_id(IdKind::Agent, agent_id)
        .map(|id| format_typed_id(IdKind::Agent, id))
        .unwrap_or_else(|_| agent_id.to_string());
    let outcome = with_private_file_lock(&path, || {
        let Some(raw) = read_private_regular_file(
            &path,
            "join-commitments file",
            MAX_JOIN_COMMITMENTS_FILE_BYTES,
        )?
        else {
            return Ok(LocalFileWipeOutcome::NotPresent);
        };
        let Ok(mut file) = serde_json::from_slice::<JoinCommitmentsFileV1>(&raw) else {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        };
        if file.version != JOIN_COMMITMENTS_FILE_VERSION {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        }
        let before = file.entries.len();
        file.entries
            .retain(|e| !(e.origin == norm_origin && e.agent_id == canon_agent));
        if file.entries.is_empty() {
            match std::fs::remove_file(&path) {
                Ok(()) => Ok(LocalFileWipeOutcome::Removed),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    Ok(LocalFileWipeOutcome::NotPresent)
                }
                Err(e) => Err(format!(
                    "remove join-commitments file {}: {e}",
                    path.display()
                )),
            }
        } else {
            if file.entries.len() != before {
                save_join_commitments_unlocked(&path, &file)?;
            }
            Ok(LocalFileWipeOutcome::SkippedForeign)
        }
    })
    .internal_err()?;
    Ok((path, outcome))
}

/// Returns `true` when `pass` is still live (permanent, waiting to start on approval, or
/// unexpired). An already-expired subscription returns `false`.
#[must_use]
pub fn is_live_group_pass(pass: &AccessMembershipPassDto, now_ms: u64) -> bool {
    pass.pending_period_ms.is_some_and(|ms| ms > 0)
        || pass.expires_at_ms.is_none_or(|exp| exp > now_ms)
}

/// Build the `CONFLICT` refusal for `hgy group pay` and `hgy group join --payment-proof` when an
/// unexpired join-request payment commitment is active on this device for a group the caller is
/// not a current member of.
#[must_use]
pub fn active_join_commitment_conflict_err(
    group_id: &str,
    entry: &SavedJoinCommitment,
) -> CliError {
    let grp = plain_typed_id(IdKind::Channel, group_id);
    let amount = format_usdc_amount(entry.amount_atomic);
    let end_iso = format_iso8601_utc_ms(entry.valid_before.saturating_mul(1_000));
    let end_day = end_iso.get(..10).unwrap_or(end_iso.as_str());
    let mut err = CliError::local(
        ErrorCode::Conflict,
        format!(
            "you already attached a ${amount} USDC payment commitment to your join request for {grp}; the group owner can withdraw it until {end_day} ({end_iso}), and that payment ends by itself then. Do not buy a pass while it is still active (nothing was paid)"
        ),
    )
    .with_hint("join_commitment_active");
    err.body.retryable = false;
    err
}

/// Refuse `hgy group pay` and `hgy group join --payment-proof` when this device recorded an
/// unexpired payment commitment on a join request for `group_id` and the caller is not a current
/// member of `group_id` (including applicants and lapsed subscribers).
///
/// Plain `hgy group join` (without `--payment-proof`) never calls this check, and renewals of a
/// current member (`membership.member == true`) are untouched and clear the stale join-request
/// record. A missing or unreadable `join-commitments.json` never stops any command.
pub(crate) async fn check_no_active_join_commitment_before_group_pay(
    ctx: &mut Ctx<'_>,
    canonical_origin: &str,
    canon_payer: &str,
    group_id: &str,
    now_ms: u64,
) -> Result<(), CliError> {
    let now_secs = now_ms / 1_000;
    let Some(entry) = load_active_join_commitment_async(
        ctx.opts.keystore_path.clone(),
        canonical_origin.to_string(),
        canon_payer.to_string(),
        group_id.to_string(),
        now_secs,
    )
    .await
    else {
        return Ok(());
    };
    let membership_path = format!("/v1/groups/{}/membership", percent_encode(group_id));
    match ctx.get_json::<GroupMembershipDto>(&membership_path).await {
        Ok(membership) if membership.member => {
            remove_join_commitment_async(
                ctx.opts.keystore_path.clone(),
                canonical_origin.to_string(),
                canon_payer.to_string(),
                group_id.to_string(),
                now_secs,
            )
            .await;
            Ok(())
        }
        Ok(_) => Err(active_join_commitment_conflict_err(group_id, &entry)),
        Err(err) if err.parsed_from_api_error && err.body.code == ErrorCode::NotFound => {
            Err(active_join_commitment_conflict_err(group_id, &entry))
        }
        Err(err) => Err(err),
    }
}

fn describe_live_pass(pass: &AccessMembershipPassDto) -> String {
    match pass.mode {
        GroupPayMode::PayToJoin => "a permanent pay_to_join pass".to_string(),
        GroupPayMode::Free => match pass.expires_at_ms {
            Some(exp) => {
                let iso = format_iso8601_utc_ms(exp);
                let day = iso.get(..10).unwrap_or(iso.as_str());
                format!("a free pass valid until {day} ({iso})")
            }
            None => "a permanent free pass".to_string(),
        },
        GroupPayMode::PaidSubscription => {
            if pass.pending_period_ms.is_some_and(|ms| ms > 0) {
                "a waiting paid_subscription pass (its term starts when you enter)".to_string()
            } else if let Some(exp) = pass.expires_at_ms {
                let iso = format_iso8601_utc_ms(exp);
                let day = iso.get(..10).unwrap_or(iso.as_str());
                format!("an active paid_subscription pass valid until {day} ({iso})")
            } else {
                "an active paid_subscription pass".to_string()
            }
        }
    }
}

/// Build the `CONFLICT` refusal for `hgy commitments terms --group` and
/// `hgy group join-request --payment-commitment` when the caller already holds a live pass for
/// `group_id`, preserving safe global flags in the suggested plain `group join-request` command.
pub(crate) async fn existing_group_pass_conflict_err(
    opts: &GlobalOpts,
    group_id: &str,
    pass: &AccessMembershipPassDto,
    has_invite_token: bool,
) -> CliError {
    let grp = plain_typed_id(IdKind::Channel, group_id);
    let pass_desc = describe_live_pass(pass);
    let tail = if has_invite_token {
        format!("group join-request --group {grp} --invite-token <grpinv_...>")
    } else {
        format!("group join-request --group {grp}")
    };
    let tail_for_worker = tail.clone();
    let globals_input = SafeCommandGlobalsInput::from_opts(opts);
    let plain_cmd = run_blocking("format plain group join-request command", move || {
        Ok(globals_input.format_command_blocking(&tail_for_worker))
    })
    .await
    .ok()
    .flatten();
    let mut err = match plain_cmd {
        Some(cmd) => CliError::local(
            ErrorCode::Conflict,
            format!(
                "you already hold {pass_desc} for {grp}; do not attach a payment commitment or pay twice. Apply without `--payment-commitment` using `{cmd}` (add `--note \"...\"` if you want to include a note)"
            ),
        )
        .with_hint(cmd),
        None => CliError::local(
            ErrorCode::Conflict,
            format!(
                "you already hold {pass_desc} for {grp}; do not attach a payment commitment or pay twice. Apply without `--payment-commitment` by running `hgy {tail}` with the same flags (add `--note \"...\"` if you want to include a note)"
            ),
        ),
    };
    err.body.retryable = false;
    err
}

/// Authoritative check for `hgy group join-request --payment-commitment`: refuses with `CONFLICT`
/// when the caller already holds a live pass for `group_id`, and fails closed on non-`404`
/// membership lookup failures (the server always returns `200 OK` on `/membership` whenever the
/// caller holds any pass, even on an unlisted group).
pub(crate) async fn check_no_live_group_pass_before_join_commitment(
    ctx: &mut Ctx<'_>,
    group_id: &str,
    has_invite_token: bool,
    now_ms: u64,
) -> Result<(), CliError> {
    let membership_path = format!("/v1/groups/{}/membership", percent_encode(group_id));
    match ctx.get_json::<GroupMembershipDto>(&membership_path).await {
        Ok(membership) => {
            if let Some(ref pass) = membership.pass
                && is_live_group_pass(pass, now_ms)
            {
                return Err(existing_group_pass_conflict_err(
                    ctx.opts,
                    group_id,
                    pass,
                    has_invite_token,
                )
                .await);
            }
            Ok(())
        }
        Err(err) if err.parsed_from_api_error && err.body.code == ErrorCode::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}
