//! The sealed copy a `hgy watch` dead-letter row keeps of a decrypted MLS message.
//!
//! When a callback fails for a group or DM message `hgy` had already decrypted, the message's
//! ratchet may be gone (the groups worker's read consumed it) and its cached or kept copy may
//! leave this device at any time. So the row keeps its own copy: the exact callback payload live
//! watch sent, with the sender and the screened text parts that mutes are matched against,
//! sealed locally (Argon2id + AES-256-GCM, domain `bba-watch-dlq-mls-v1`, its own salt and a
//! fresh nonce per blob). The copy names the row it belongs to (origin, agent, device, event,
//! route, lane); a replay refuses a copy whose names don't match its row, so an edited route or
//! lane never sends a message to another callback. It also holds the row's retention deadlines:
//! a row whose plain deadline was removed or moved later is refused, and every replay check uses
//! the earlier of the row's and the sealed deadline.

use crate::client::CliError;
use crate::hooks_state::{
    WatchDlqEntry, is_expired_dlq_entry_at_server_time, is_withheld_dlq_entry_for_clock_step,
    normalize_origin_key,
};
use bba_crypto::{
    InboxRecoveryKeyCache, SealedKeystore, open_watch_dlq_copy_cached, seal_watch_dlq_copy_cached,
    sha384,
};
use bba_proto::{ErrorCode, b64_decode, b64_encode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

/// What a dead-letter row's sealed copy holds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DlqMlsCopy {
    /// The normalized origin key of the server the message came from.
    pub origin: String,
    pub agent_id: String,
    pub device_id: String,
    pub event_id: String,
    pub route: String,
    pub lane: String,
    /// The group, and the group message, for a group message.
    pub group_id: Option<String>,
    pub msg_id: Option<String>,
    /// The MLS-verified sender, which account mutes are matched against.
    pub sender_agent_id: Option<String>,
    /// The screened text parts (body, reply excerpt, quote) keyword and tag mutes are matched
    /// against; never sent.
    pub text_parts: Vec<String>,
    /// The callback payload exactly as live watch sent it.
    pub payload: Value,
    /// The row's retention deadlines when the copy was sealed. Required: a copy without them
    /// doesn't open, so its row is kept and never sent.
    pub deadlines: DlqCopyDeadlines,
    /// Live `[post_decrypt]` failed to run (timed out, crashed): `payload` holds the text as it
    /// would be sent, unscreened, and replay runs the hook on `text_parts` before sending it.
    #[serde(default)]
    pub screening_pending: bool,
}

/// The retention deadlines a dead-letter row had when its copy was sealed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlqCopyDeadlines {
    pub retain_until_ms: Option<u64>,
    pub server_retain_until_ms: Option<u64>,
}

/// What a replay may do with a sealed-copy row, judged against its sealed deadlines.
#[derive(Debug)]
pub enum DlqCopyDeadlineVerdict {
    /// Live: the row with the earlier of its plain and its sealed deadlines, for every later check.
    Live(Box<WatchDlqEntry>),
    /// Past its deadline: the row is dropped.
    Expired,
    /// The row's plain deadline was removed or moved past the sealed one: kept, nothing sent.
    Refused,
    /// Its deadline can't be checked against the server's clock now: kept, nothing sent.
    Withheld,
}

impl DlqCopyDeadlines {
    /// The deadlines `entry` carries now.
    #[must_use]
    pub const fn of(entry: &WatchDlqEntry) -> Self {
        Self {
            retain_until_ms: entry.retain_until_ms,
            server_retain_until_ms: entry.server_retain_until_ms,
        }
    }

    /// Judge `entry` by these sealed deadlines. The earlier of each plain and sealed deadline
    /// counts, so a row a person tightened is honored; a plain deadline missing or later than the
    /// sealed one is refused, unless the sealed deadline already passed (then the row is dropped).
    #[must_use]
    pub fn judge(
        self,
        entry: &WatchDlqEntry,
        now_ms: u64,
        server_now_ms: Option<u64>,
    ) -> DlqCopyDeadlineVerdict {
        const fn earlier(plain: Option<u64>, sealed: Option<u64>) -> Option<u64> {
            match (plain, sealed) {
                (Some(p), Some(s)) => Some(if p < s { p } else { s }),
                (Some(p), None) => Some(p),
                (None, s) => s,
            }
        }
        const fn within(plain: Option<u64>, sealed: Option<u64>) -> bool {
            match (plain, sealed) {
                (_, None) => true,
                (None, Some(_)) => false,
                (Some(p), Some(s)) => p <= s,
            }
        }
        let mut checked = entry.clone();
        checked.retain_until_ms = earlier(entry.retain_until_ms, self.retain_until_ms);
        checked.server_retain_until_ms =
            earlier(entry.server_retain_until_ms, self.server_retain_until_ms);
        if is_expired_dlq_entry_at_server_time(&checked, now_ms, server_now_ms) {
            return DlqCopyDeadlineVerdict::Expired;
        }
        if !(within(entry.retain_until_ms, self.retain_until_ms)
            && within(entry.server_retain_until_ms, self.server_retain_until_ms))
        {
            return DlqCopyDeadlineVerdict::Refused;
        }
        if is_withheld_dlq_entry_for_clock_step(&checked, now_ms, server_now_ms) {
            return DlqCopyDeadlineVerdict::Withheld;
        }
        DlqCopyDeadlineVerdict::Live(Box::new(checked))
    }
}

impl DlqMlsCopy {
    /// Whether the message is no post of its stream's agent
    /// ([`crate::stream_places::is_no_post`]). Its callback said so.
    pub(crate) fn is_no_post(&self) -> bool {
        self.payload["from_followed_agent"] == false
    }

    /// Seal the copy for a row's `fenced_body`: base64 of the sealed blob's JSON.
    ///
    /// # Errors
    /// Sealing failed (an empty passphrase, or no randomness).
    pub fn seal(
        &self,
        passphrase: &[u8],
        cache: Option<&mut InboxRecoveryKeyCache>,
    ) -> Result<String, CliError> {
        let plain = Zeroizing::new(serde_json::to_vec(self).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("encode dead-letter copy: {e}"),
            )
        })?);
        let sealed = seal_watch_dlq_copy_cached(passphrase, &plain, cache).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("seal dead-letter copy: {e}"),
            )
        })?;
        let blob = serde_json::to_vec(&sealed).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("encode sealed dead-letter copy: {e}"),
            )
        })?;
        Ok(b64_encode(&blob))
    }

    /// Open the copy in `entry.fenced_body` and check it names `entry`: the same origin, agent,
    /// device, event, route and lane.
    ///
    /// # Errors
    /// The blob doesn't open with this passphrase, or the copy names another row.
    pub fn open_for(
        entry: &WatchDlqEntry,
        passphrase: &[u8],
        cache: Option<&mut InboxRecoveryKeyCache>,
    ) -> Result<Self, String> {
        let blob = b64_decode(entry.fenced_body.trim())
            .map_err(|_| "the row's sealed copy is not base64".to_string())?;
        let sealed: SealedKeystore = serde_json::from_slice(&blob)
            .map_err(|_| "the row's sealed copy is malformed".to_string())?;
        let plain = Zeroizing::new(
            open_watch_dlq_copy_cached(passphrase, &sealed, cache).map_err(|_| {
                "the row's sealed copy does not open with this keystore".to_string()
            })?,
        );
        let copy: Self = serde_json::from_slice(&plain)
            .map_err(|_| "the row's sealed copy is malformed".to_string())?;
        let names_row = copy.origin == normalize_origin_key(&entry.server_url)
            && copy.agent_id == entry.agent_id
            && copy.device_id == entry.device_id
            && copy.event_id == entry.event_id
            && copy.route == entry.route
            && copy.lane == entry.lane;
        if !names_row {
            return Err("the row's sealed copy belongs to another row".to_string());
        }
        Ok(copy)
    }
}

/// Authenticated row identity, envelope digest, and retention deadlines sealed alongside a
/// `DlqMlsReplay::SealedItem` dead-letter row so stripping or moving the row's plain
/// `retain_until_ms` / `server_retain_until_ms` (or swapping its route, lane, or ciphertext)
/// can never un-expire or redirect a sealed envelope on replay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DlqSealedItemAuth {
    /// The normalized origin key of the server the message came from.
    pub origin: String,
    pub agent_id: String,
    pub device_id: String,
    pub event_id: String,
    pub route: String,
    pub lane: String,
    /// Base64 SHA-384 of `entry.fenced_body`, binding the deadlines to this exact sealed envelope.
    pub fenced_body_sha384_b64: String,
    /// The row's retention deadlines when the envelope was written.
    pub deadlines: DlqCopyDeadlines,
}

impl DlqSealedItemAuth {
    /// Seal the authenticated identity, envelope digest, and retention deadlines for `entry`.
    ///
    /// # Errors
    /// Sealing failed (an empty passphrase, or no randomness).
    pub fn seal_for(
        entry: &WatchDlqEntry,
        passphrase: &[u8],
        cache: Option<&mut InboxRecoveryKeyCache>,
    ) -> Result<String, CliError> {
        let auth = Self {
            origin: normalize_origin_key(&entry.server_url),
            agent_id: entry.agent_id.clone(),
            device_id: entry.device_id.clone(),
            event_id: entry.event_id.clone(),
            route: entry.route.clone(),
            lane: entry.lane.clone(),
            fenced_body_sha384_b64: b64_encode(&sha384(entry.fenced_body.as_bytes())),
            deadlines: DlqCopyDeadlines::of(entry),
        };
        let plain = Zeroizing::new(serde_json::to_vec(&auth).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("encode dead-letter sealed deadlines: {e}"),
            )
        })?);
        let sealed = seal_watch_dlq_copy_cached(passphrase, &plain, cache).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("seal dead-letter deadlines: {e}"),
            )
        })?;
        let blob = serde_json::to_vec(&sealed).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("encode sealed dead-letter deadlines: {e}"),
            )
        })?;
        Ok(b64_encode(&blob))
    }

    /// Open `blob_b64` and verify it binds `entry` (same origin, agent, device, event, route,
    /// lane, and `fenced_body` SHA-384).
    ///
    /// # Errors
    /// The blob doesn't open with this passphrase, is malformed, or belongs to another row/body.
    pub fn open_for(
        entry: &WatchDlqEntry,
        blob_b64: &str,
        passphrase: &[u8],
        cache: Option<&mut InboxRecoveryKeyCache>,
    ) -> Result<Self, String> {
        let blob = b64_decode(blob_b64.trim())
            .map_err(|_| "the row's sealed deadlines are not base64".to_string())?;
        let sealed: SealedKeystore = serde_json::from_slice(&blob)
            .map_err(|_| "the row's sealed deadlines are malformed".to_string())?;
        let plain = Zeroizing::new(
            open_watch_dlq_copy_cached(passphrase, &sealed, cache).map_err(|_| {
                "the row's sealed deadlines do not open with this keystore".to_string()
            })?,
        );
        let auth: Self = serde_json::from_slice(&plain)
            .map_err(|_| "the row's sealed deadlines are malformed".to_string())?;
        let expected_hash = b64_encode(&sha384(entry.fenced_body.as_bytes()));
        let names_row = auth.origin == normalize_origin_key(&entry.server_url)
            && auth.agent_id == entry.agent_id
            && auth.device_id == entry.device_id
            && auth.event_id == entry.event_id
            && auth.route == entry.route
            && auth.lane == entry.lane
            && auth.fenced_body_sha384_b64 == expected_hash;
        if !names_row {
            return Err("the row's sealed deadlines belong to another row".to_string());
        }
        Ok(auth)
    }
}

/// Authenticated per-`(origin, agent_id, device_id)` watermark persisted beside `watch-dlq.jsonl`
/// once legacy `v0.1.9` unsealed `{"kind":"sealed_item"}` rows have been upgraded (or once this
/// device writes its first `0.1.10+` sealed `SealedItem` row). Once present, any `SealedItem` row
/// missing `deadlines_seal` is rejected fail-closed so stripping `deadlines_seal` from new rows
/// can never bypass deadline authentication.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DlqSealedAuthMarker {
    pub origin: String,
    pub agent_id: String,
    pub device_id: String,
    pub sealed_since_ms: u64,
}

impl DlqSealedAuthMarker {
    /// Seal a migration/enforcement marker for `(server_url, agent_id, device_id)`.
    ///
    /// # Errors
    /// Sealing failed (an empty passphrase, or no randomness).
    pub fn seal_for(
        server_url: &str,
        agent_id: &str,
        device_id: &str,
        sealed_since_ms: u64,
        passphrase: &[u8],
        cache: Option<&mut InboxRecoveryKeyCache>,
    ) -> Result<String, CliError> {
        let marker = Self {
            origin: normalize_origin_key(server_url),
            agent_id: agent_id.to_string(),
            device_id: device_id.to_string(),
            sealed_since_ms,
        };
        let plain = Zeroizing::new(serde_json::to_vec(&marker).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("encode dead-letter seal marker: {e}"),
            )
        })?);
        let sealed = seal_watch_dlq_copy_cached(passphrase, &plain, cache).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("seal dead-letter marker: {e}"),
            )
        })?;
        let blob = serde_json::to_vec(&sealed).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("encode sealed dead-letter marker: {e}"),
            )
        })?;
        Ok(b64_encode(&blob))
    }

    /// Open `blob_b64` and verify it binds `(server_url, agent_id, device_id)`.
    ///
    /// # Errors
    /// The blob doesn't open with this passphrase, is malformed, or belongs to another identity.
    pub fn open_for(
        server_url: &str,
        agent_id: &str,
        device_id: &str,
        blob_b64: &str,
        passphrase: &[u8],
        cache: Option<&mut InboxRecoveryKeyCache>,
    ) -> Result<Self, String> {
        let blob = b64_decode(blob_b64.trim())
            .map_err(|_| "the DLQ seal marker is not base64".to_string())?;
        let sealed: SealedKeystore = serde_json::from_slice(&blob)
            .map_err(|_| "the DLQ seal marker is malformed".to_string())?;
        let plain = Zeroizing::new(
            open_watch_dlq_copy_cached(passphrase, &sealed, cache)
                .map_err(|_| "the DLQ seal marker does not open with this keystore".to_string())?,
        );
        let marker: Self = serde_json::from_slice(&plain)
            .map_err(|_| "the DLQ seal marker is malformed".to_string())?;
        let matches_identity = marker.origin == normalize_origin_key(server_url)
            && marker.agent_id == agent_id
            && marker.device_id == device_id;
        if !matches_identity {
            return Err("the DLQ seal marker belongs to another identity".to_string());
        }
        Ok(marker)
    }
}

/// The text inside one fenced field of a group read's JSON (`body`, an excerpt, a quote), without
/// the fence's own lines.
#[must_use]
pub fn unfenced_text(fenced: &str) -> String {
    let mut lines: Vec<&str> = fenced.lines().collect();
    if lines
        .first()
        .is_some_and(|l| l.trim_start().starts_with("<bba-untrusted-data"))
    {
        lines.remove(0);
    }
    if lines
        .last()
        .is_some_and(|l| l.trim_start().starts_with("</bba-untrusted-data"))
    {
        lines.pop();
    }
    lines.join("\n")
}
