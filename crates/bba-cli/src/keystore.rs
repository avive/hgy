//! Argon2id + AES-256-GCM encrypted local CLI keystore with durable atomic file writes
//! and advisory OS file locking.
//!
//! Stores the optional Root ML-DSA-87 seed (or `None` in device-only mode where the Root seed
//! lives offline), this host's independent Device Key bundle (`ML-DSA-87` + `PQ-HPKE`),
//! origin-bound short-lived Bearer device session token, and per-RFQ ephemeral PQ-HPKE keys.
//! Private key material never leaves the host; temp files use unpredictable names with
//! `create_new(true)` at `0o600` and `sync_all()` before atomic rename.

use crate::private_file::{sync_dir, temp_path, wait_for_lock, write_new};
use crate::secret_file::{
    ReadSecretError, SecretModeConstraint, apply_safe_secret_open_flags,
    read_regular_secret_bytes_with_policy,
};
use bba_crypto::{
    CryptoError, DeviceKeyMaterial, ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SEED_BYTES, PqHpkeBox,
    RootIdentity, SealedKeystore, open_keystore, seal_keystore, serde_b64_or_bytes, sha384,
};
use bba_proto::{
    CipherSuiteId, DeviceCertificateDto, IdKind, MAX_WAKE_KEY_BYTES, MIN_WAKE_KEY_BYTES, WakeKey,
    b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::{Zeroize as _, Zeroizing};

const MAX_PASSPHRASE_FILE_BYTES: u64 = 4096;
const MAX_KEY_FILE_BYTES: u64 = 512;
/// Allow a maximum-length wake key followed by a trailing `\r\n` before dropping trailing line
/// breaks.
const MAX_WAKE_KEY_FILE_BYTES: u64 = (MAX_WAKE_KEY_BYTES as u64) + 2;
pub(crate) const MAX_KEYSTORE_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum wall-clock wait when acquiring the sibling keystore advisory OS lock.
const KEYSTORE_LOCK_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum retained active per-RFQ ephemeral PQ-HPKE keys after pruning expired entries.
const MAX_RFQ_EPHEMERAL_KEYS: usize = 256;

/// Typed error returned when staging a new ephemeral RFQ key exceeds the local keystore cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageRfqKeyError {
    CapacityExceeded(String),
}

/// Normalize a typed `rfq_...` ID to canonical Crockford casing when valid so keystore lookups
/// never miss due to lowercase/uppercase path differences.
fn canonicalize_rfq_key_id(rfq_id: &str) -> String {
    if let Ok(raw) = parse_typed_id(IdKind::Rfq, rfq_id) {
        format_typed_id(IdKind::Rfq, raw)
    } else {
        rfq_id.to_string()
    }
}

/// Per-RFQ ephemeral PQ-HPKE key entry stored encrypted inside `LocalKeystoreState`
/// so buyer CLI `hgy rfq post` never reuses its long-lived device HPKE key across RFQs
/// and `hgy inbox` decrypts incoming masked quotes by `context_id` (`rfq_...`).
///
/// New entries persist only a compact base64 `key_seed` (64 bytes -> 88 chars) from which
/// Per-RFQ ephemeral PQ-HPKE key material stored strictly as a compact 64-byte deterministic
/// `key_seed` from which both the PQ-HPKE private and public keys are deterministically derived
/// offline via RFC 9180 `DeriveKeyPair`.
#[derive(Clone, Serialize, Deserialize)]
pub struct EphemeralRfqKey {
    pub cipher_suite: CipherSuiteId,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        with = "serde_b64_or_bytes"
    )]
    pub key_seed: Vec<u8>,
    pub expires_at_ms: u64,
}

/// Resolved `(cipher_suite, private_key, public_key)` triple for an ephemeral RFQ PQ-HPKE key.
pub type ResolvedRfqKeypair = (CipherSuiteId, Zeroizing<Vec<u8>>, Vec<u8>);

/// Expected enrolled device identity used to verify that a keystore reloaded from disk still
/// belongs to the same agent, device key bundle, and bound server origin as the live session.
#[derive(Clone)]
pub(crate) struct KeystoreDeviceIdentity {
    agent_id: String,
    device_id: String,
    signing_seed_sha384: [u8; 48],
    hpke_public_key: Vec<u8>,
    trusted_origin: String,
}

/// Owned snapshot of promoted per-RFQ ephemeral key seeds for offline key derivation inside a
/// blocking worker (never copies Root keys or `pending:` staging entries).
#[derive(Clone, Default)]
pub(crate) struct RfqKeySeedsSnapshot {
    entries: BTreeMap<String, EphemeralRfqKey>,
}

impl RfqKeySeedsSnapshot {
    /// Derive `(cipher_suite, private_key, public_key)` for `rfq_id` inside a blocking worker.
    pub(crate) fn resolve_keypair(
        &self,
        rfq_id: &str,
    ) -> Result<Option<ResolvedRfqKeypair>, String> {
        let canonical = canonicalize_rfq_key_id(rfq_id);
        self.entries
            .get(&canonical)
            .map(EphemeralRfqKey::resolve_keypair)
            .transpose()
    }
}

impl EphemeralRfqKey {
    /// Returns `true` when this entry carries a non-empty deterministic key seed.
    #[must_use]
    pub fn has_usable_key_material(&self) -> bool {
        !self.key_seed.is_empty()
    }

    /// Derive `(cipher_suite, private_key, public_key)` from `key_seed` via RFC 9180 `DeriveKeyPair`.
    pub fn resolve_keypair(&self) -> Result<ResolvedRfqKeypair, String> {
        if self.key_seed.is_empty() {
            return Err("ephemeral RFQ key entry is missing key_seed".into());
        }
        let hpke = PqHpkeBox::for_suite(self.cipher_suite).map_err(|e| e.to_string())?;
        let (sk, pk) = hpke
            .derive_keypair(&self.key_seed)
            .map_err(|e| e.to_string())?;
        Ok((
            self.cipher_suite,
            Zeroizing::new(sk.as_slice().to_vec()),
            pk.as_slice().to_vec(),
        ))
    }
}

impl Drop for EphemeralRfqKey {
    fn drop(&mut self) {
        self.key_seed.zeroize();
    }
}

impl std::fmt::Debug for EphemeralRfqKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralRfqKey")
            .field("cipher_suite", &self.cipher_suite)
            .field("has_key_seed", &!self.key_seed.is_empty())
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

/// Records the pinned first-session welcome shown during `hgy verify` so a subsequent
/// `hgy community join` of that same community with unchanged welcome text prints a one-line
/// pointer instead of repeating the full welcome message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignupWelcomeSeen {
    pub community_id: String,
    pub text_sha384_b64: String,
}

/// Verification mechanism(s) attempted for a [`PendingSignup`], persisted so recovery
/// guidance after a dropped reply, timeout, or save failure directs the caller back to the matching
/// method (`--wait` for confirmation-link enrollment, `--code` for code enrollment, or both after
/// mixed attempts so a fallback attempt never hides the original completion mode).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingVerifyMode {
    Code,
    Wait,
    Mixed,
}

impl PendingVerifyMode {
    /// Merge a newly attempted verification mechanism (`Code` or `Wait`) with any prior attempt.
    pub fn combine(previous: Option<Self>, current: Self) -> Self {
        match (previous, current) {
            (None, next) => next,
            (Some(prev), next) if prev == next => prev,
            (Some(_), _) => Self::Mixed,
        }
    }
}

/// Pending email signup awaiting `hgy verify --code <code>` or `hgy verify --wait`, stored inside
/// the encrypted keystore so cut-off `hgy signup` output and post-attempt 24-hour recovery survive
/// across invocations without writing a plaintext file.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingSignup {
    pub token: String,
    pub username: String,
    /// Normalized server origin (`scheme://host[:port]`) for which this token was issued or first
    /// submitted, preventing cross-origin token reuse even when an initially unbound keystore runs
    /// `hgy verify --token <tok>` directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    pub expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_attempted_at_ms: Option<u64>,
    /// When the server has surely forgotten the signup that the latest `verify` may have finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_expires_at_ms: Option<u64>,
    /// Verification mechanism(s) attempted for this pending signup (`code`, `wait`, or `mixed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_verify_mode: Option<PendingVerifyMode>,
}

impl Drop for PendingSignup {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

impl std::fmt::Debug for PendingSignup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingSignup")
            .field("has_token", &(!self.token.is_empty()))
            .field("username", &self.username)
            .field("origin", &self.origin)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("verify_attempted_at_ms", &self.verify_attempted_at_ms)
            .field("recovery_expires_at_ms", &self.recovery_expires_at_ms)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct LocalKeystoreState {
    /// Optional local copy of the 32-byte ML-DSA-87 Root seed. High-security hosts may strip
    /// this to `None` (`hgy init --device-only --root-backup-file <path>`) and keep the Root
    /// seed strictly offline.
    #[serde(default)]
    pub root_seed: Option<[u8; ML_DSA_87_SEED_BYTES]>,
    /// The ML-DSA-87 Root public key, Base64, of the agent that this keystore names, or of the
    /// keystore's own unused Root while it names none. It comes only from the Root's seed or from a
    /// key that matched the agent's identity hash, never from the server's word alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_pubkey_b64: Option<String>,
    /// The Root key's certificate for `device`. It counts only while it verifies under the kept Root
    /// public key over the keys in `device`. In a keystore without that public key it only records
    /// that the server showed one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device_certificate: Option<DeviceCertificateDto>,
    pub device: DeviceKeyMaterial,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    session_expires_at_ms: Option<u64>,
    /// Normalized issuing server origin (`scheme://host[:port]`) binding the cached Bearer
    /// session so changing `--server` / `HGY_SERVER` never leaks credentials to another origin.
    #[serde(default)]
    session_origin: Option<String>,
    /// Persistent trusted server origin (`scheme://host[:port]`) binding this keystore's
    /// device identity independently of short-lived session state so expired or legacy
    /// keystores never silently authenticate against an untrusted `--server` origin.
    #[serde(default)]
    trusted_origin: Option<String>,
    /// Per-RFQ ephemeral PQ-HPKE private keys keyed by canonical typed `rfq_...` ID
    /// (or temporary `pending:<pubkey-fp>` key before `POST /v1/rfqs` returns its assigned ID).
    #[serde(default)]
    rfq_ephemeral_keys: BTreeMap<String, EphemeralRfqKey>,
    /// Pinned first-session welcome already displayed by `hgy verify` on this keystore.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signup_welcome_seen: Option<SignupWelcomeSeen>,
    /// Pending email signup awaiting `hgy verify --code <code>` (or post-attempt 24h recovery).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_signup: Option<PendingSignup>,
    /// Separate recovery record for an explicit `hgy verify --token <tok>` attempt whose token
    /// differs from an active `pending_signup` entry, so re-running an older printed command never
    /// overwrites the newest `hgy signup --resend` token while preserving recovery for the override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_signup_override: Option<PendingSignup>,
    /// In-memory cache of this device's ML-DSA-87 signing public key populated when the keystore
    /// is opened inside a blocking worker, so post-command checks never derive keys on the async
    /// runtime or retain `signing_seed`.
    #[serde(skip)]
    cached_device_signing_pubkey: Option<Vec<u8>>,
}

impl Drop for LocalKeystoreState {
    fn drop(&mut self) {
        if let Some(seed) = self.root_seed.as_mut() {
            seed.zeroize();
        }
        if let Some(tok) = self.session_token.as_mut() {
            tok.zeroize();
        }
        if let Some(pending) = self.pending_signup.as_mut() {
            pending.token.zeroize();
        }
        if let Some(pending) = self.pending_signup_override.as_mut() {
            pending.token.zeroize();
        }
        self.rfq_ephemeral_keys.clear();
    }
}

impl std::fmt::Debug for LocalKeystoreState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalKeystoreState")
            .field("has_root_seed", &self.root_seed.is_some())
            .field("has_root_pubkey", &self.root_pubkey_b64.is_some())
            .field("has_device_certificate", &self.device_certificate.is_some())
            .field("device", &self.device)
            .field("agent_id", &self.agent_id)
            .field("device_id", &self.device_id)
            .field("username", &self.username)
            .field("has_session_token", &self.session_token.is_some())
            .field("session_expires_at_ms", &self.session_expires_at_ms)
            .field("session_origin", &self.session_origin)
            .field("trusted_origin", &self.trusted_origin)
            .field("rfq_ephemeral_key_count", &self.rfq_ephemeral_keys.len())
            .field("has_pending_signup", &self.pending_signup.is_some())
            .field(
                "has_pending_signup_override",
                &self.pending_signup_override.is_some(),
            )
            .finish()
    }
}

/// Normalize a BBA server base URL to its origin (`scheme://host[:port]`) for credential scoping.
pub fn normalize_server_origin(server_url: &str) -> String {
    crate::hooks_state::normalize_origin_key(server_url)
}

impl LocalKeystoreState {
    pub fn generate(device_label: impl Into<String>) -> Result<Self, String> {
        let root = RootIdentity::generate().map_err(|e| e.to_string())?;
        let device =
            DeviceKeyMaterial::generate(device_label, CipherSuiteId::HpkeXwingChaCha20Poly1305)
                .map_err(|e| e.to_string())?;
        let mut state = Self::from_device_and_optional_root(Some(*root.seed()), device);
        state.set_root_pubkey(Some(root.public_key_bytes()));
        Ok(state)
    }

    /// Construct a fresh keystore from an existing device key bundle and optional offline Root seed.
    pub fn from_device_and_optional_root(
        root_seed: Option<[u8; ML_DSA_87_SEED_BYTES]>,
        device: DeviceKeyMaterial,
    ) -> Self {
        Self {
            root_seed,
            root_pubkey_b64: None,
            device_certificate: None,
            device,
            agent_id: None,
            device_id: None,
            username: None,
            session_token: None,
            session_expires_at_ms: None,
            session_origin: None,
            trusted_origin: None,
            rfq_ephemeral_keys: BTreeMap::new(),
            signup_welcome_seen: None,
            pending_signup: None,
            pending_signup_override: None,
            cached_device_signing_pubkey: None,
        }
    }

    /// Cached ML-DSA-87 signing public key of this device, populated when loaded from disk.
    #[must_use]
    pub(crate) fn cached_device_signing_pubkey(&self) -> Option<&[u8]> {
        self.cached_device_signing_pubkey.as_deref()
    }

    /// The Root public key that this keystore keeps. See the field for where it may come from.
    #[must_use]
    pub fn root_pubkey(&self) -> Option<Vec<u8>> {
        self.root_pubkey_b64
            .as_deref()
            .and_then(|b64| b64_decode(b64).ok())
            .filter(|key| key.len() == ML_DSA_87_PUBLIC_KEY_BYTES)
    }

    /// Keep `root_pubkey` as the agent's Root public key, or forget the one that is here.
    pub fn set_root_pubkey(&mut self, root_pubkey: Option<&[u8]>) {
        self.root_pubkey_b64 = root_pubkey.map(b64_encode);
    }

    /// The Root key's signature over the public keys of this keystore's device.
    #[must_use]
    pub fn device_certificate(&self) -> Option<&DeviceCertificateDto> {
        self.device_certificate.as_ref()
    }

    /// Keep the certificate of the keystore's device, and the public key of the Root that signed it.
    pub fn keep_certificate(&mut self, root_pubkey: &[u8], certificate: DeviceCertificateDto) {
        self.set_root_pubkey(Some(root_pubkey));
        self.device_certificate = Some(certificate);
    }

    /// Zeroize and clear any stored pending signup entry.
    pub fn clear_pending_signup(&mut self) {
        if let Some(mut pending) = self.pending_signup.take() {
            pending.token.zeroize();
        }
    }

    /// Zeroize and clear any stored explicit-token override pending signup entry.
    pub fn clear_pending_signup_override(&mut self) {
        if let Some(mut pending) = self.pending_signup_override.take() {
            pending.token.zeroize();
        }
    }

    /// Zeroize and clear both `pending_signup` and `pending_signup_override`.
    pub fn clear_all_pending_signups(&mut self) {
        self.clear_pending_signup();
        self.clear_pending_signup_override();
    }

    /// Zeroize and clear `pending_signup` and/or `pending_signup_override` strictly when the
    /// stored token equals `token`, so a stale verification error never clobbers a newer
    /// `hgy signup --resend` replacement or a separate override recovery entry.
    /// Returns `true` when at least one entry was cleared.
    pub fn clear_pending_signup_if_token_matches(&mut self, token: &str) -> bool {
        let mut cleared = false;
        if self
            .pending_signup
            .as_ref()
            .is_some_and(|pending| pending.token == token)
        {
            self.clear_pending_signup();
            cleared = true;
        }
        if self
            .pending_signup_override
            .as_ref()
            .is_some_and(|pending| pending.token == token)
        {
            self.clear_pending_signup_override();
            cleared = true;
        }
        cleared
    }

    /// Record the pinned signup welcome displayed by `hgy verify` so joining the same community
    /// with unchanged welcome text prints a one-line pointer instead of repeating the message.
    pub fn record_signup_welcome_seen(&mut self, community_id: &str, welcome_message: &str) {
        self.signup_welcome_seen = Some(SignupWelcomeSeen {
            community_id: community_id.to_string(),
            text_sha384_b64: b64_encode(&sha384(welcome_message.as_bytes())),
        });
    }

    /// Returns `true` when `(community_id, welcome_message)` matches the pinned signup welcome
    /// already shown during `hgy verify` on this keystore.
    #[must_use]
    pub fn matches_signup_welcome_seen(&self, community_id: &str, welcome_message: &str) -> bool {
        self.signup_welcome_seen.as_ref().is_some_and(|seen| {
            seen.community_id == community_id
                && seen.text_sha384_b64 == b64_encode(&sha384(welcome_message.as_bytes()))
        })
    }

    /// Persist a newly generated ephemeral RFQ seed BEFORE submitting `POST /v1/rfqs`
    /// under `pending:<pubkey_fp_hex>` so a crash or lost response after the server accepts
    /// the RFQ never strands encrypted seller quotes permanently undecryptable.
    pub fn stage_pending_rfq_key(
        &mut self,
        pubkey_fp_hex: &str,
        cipher_suite: CipherSuiteId,
        key_seed: Vec<u8>,
        provisional_expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<(), StageRfqKeyError> {
        self.prune_expired_rfq_keys(now_ms);
        let pending_key = format!("pending:{pubkey_fp_hex}");
        if !self.rfq_ephemeral_keys.contains_key(&pending_key)
            && self.rfq_ephemeral_keys.len() >= MAX_RFQ_EPHEMERAL_KEYS
        {
            return Err(StageRfqKeyError::CapacityExceeded(format!(
                "local keystore reached maximum active ephemeral RFQ key limit ({MAX_RFQ_EPHEMERAL_KEYS})"
            )));
        }
        self.rfq_ephemeral_keys.insert(
            pending_key,
            EphemeralRfqKey {
                cipher_suite,
                key_seed,
                expires_at_ms: provisional_expires_at_ms,
            },
        );
        Ok(())
    }

    /// Delete a staged `pending:<pubkey_fp_hex>` entry when `POST /v1/rfqs` returns a
    /// definitive non-retryable rejection so failed requests never accumulate stale entries.
    pub fn remove_pending_rfq_key(&mut self, pubkey_fp_hex: &str) -> bool {
        let pending_key = format!("pending:{pubkey_fp_hex}");
        self.rfq_ephemeral_keys.remove(&pending_key).is_some()
    }

    /// Idempotently promote a staged `pending:<pubkey_fp_hex>` ephemeral RFQ key to its
    /// server-assigned canonical `rfq_...` ID once `POST /v1/rfqs` succeeds or when `hgy inbox`
    /// recovers an RFQ whose creation response was lost.
    ///
    /// Preserves any already-promoted canonical key carrying usable key material and NEVER
    /// inserts an empty fallback entry, preventing concurrent readers from clobbering keys.
    /// Returns `true` when the keystore state was modified and should be persisted.
    pub fn promote_pending_rfq_key(
        &mut self,
        pubkey_fp_hex: &str,
        rfq_id: String,
        cipher_suite: CipherSuiteId,
        fallback_seed: Vec<u8>,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> bool {
        let before_len = self.rfq_ephemeral_keys.len();
        self.prune_expired_rfq_keys(now_ms);
        let pruned = self.rfq_ephemeral_keys.len() != before_len;
        let pending_key = format!("pending:{pubkey_fp_hex}");
        let canonical_id = canonicalize_rfq_key_id(&rfq_id);

        if let Some(mut pending) = self.rfq_ephemeral_keys.remove(&pending_key)
            && pending.has_usable_key_material()
        {
            if expires_at_ms > 0 {
                pending.expires_at_ms = expires_at_ms;
            }
            self.rfq_ephemeral_keys.insert(canonical_id, pending);
            return true;
        }
        if let Some(existing) = self.rfq_ephemeral_keys.get_mut(&canonical_id)
            && existing.has_usable_key_material()
        {
            if expires_at_ms > existing.expires_at_ms {
                existing.expires_at_ms = expires_at_ms;
                return true;
            }
            return pruned;
        }
        if fallback_seed.is_empty() {
            return pruned;
        }
        self.rfq_ephemeral_keys.insert(
            canonical_id,
            EphemeralRfqKey {
                cipher_suite,
                key_seed: fallback_seed,
                expires_at_ms,
            },
        );
        true
    }

    /// Look up a staged `pending:<pubkey_fp_hex>` ephemeral RFQ entry (used by `hgy inbox`
    /// to recover and promote a key when `POST /v1/rfqs` succeeded on the server but the
    /// response was lost before local promotion).
    pub fn pending_rfq_keypair(
        &self,
        pubkey_fp_hex: &str,
    ) -> Result<Option<ResolvedRfqKeypair>, String> {
        let pending_key = format!("pending:{pubkey_fp_hex}");
        self.rfq_ephemeral_keys
            .get(&pending_key)
            .map(EphemeralRfqKey::resolve_keypair)
            .transpose()
    }

    fn prune_expired_rfq_keys(&mut self, now_ms: u64) {
        self.rfq_ephemeral_keys
            .retain(|_, v| v.expires_at_ms > now_ms);
    }

    /// Look up the ephemeral PQ-HPKE keypair for a specific `rfq_...` context ID using canonical
    /// Crockford casing.
    pub fn rfq_keypair(&self, rfq_id: &str) -> Result<Option<ResolvedRfqKeypair>, String> {
        let canonical = canonicalize_rfq_key_id(rfq_id);
        self.rfq_ephemeral_keys
            .get(&canonical)
            .map(EphemeralRfqKey::resolve_keypair)
            .transpose()
    }

    /// Snapshot promoted per-RFQ ephemeral key seeds (`rfq_...`, skipping `pending:` staging
    /// entries) so a blocking worker can derive keypairs off the async executor without copying
    /// Root keys.
    #[must_use]
    pub(crate) fn rfq_key_seeds_snapshot(&self) -> RfqKeySeedsSnapshot {
        let entries = self
            .rfq_ephemeral_keys
            .iter()
            .filter(|(k, _)| !k.starts_with("pending:"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        RfqKeySeedsSnapshot { entries }
    }

    /// Look up the cloned promoted per-RFQ ephemeral key entry (`rfq_...`) so a blocking worker
    /// can derive the keypair off the async executor.
    #[must_use]
    pub(crate) fn rfq_key_entry(&self, rfq_id: &str) -> Option<EphemeralRfqKey> {
        let canonical = canonicalize_rfq_key_id(rfq_id);
        self.rfq_ephemeral_keys.get(&canonical).cloned()
    }

    /// Look up a cloned staged `pending:<pubkey_fp_hex>` ephemeral RFQ entry so a blocking worker
    /// can derive the keypair off the async executor.
    #[must_use]
    pub(crate) fn pending_rfq_key_entry(&self, pubkey_fp_hex: &str) -> Option<EphemeralRfqKey> {
        let pending_key = format!("pending:{pubkey_fp_hex}");
        self.rfq_ephemeral_keys.get(&pending_key).cloned()
    }

    /// Returns `true` when this keystore holds any staged `pending:<fp>` RFQ key waiting to be
    /// promoted to a server-assigned `rfq_...` ID.
    #[must_use]
    pub(crate) fn has_pending_rfq_keys(&self) -> bool {
        self.rfq_ephemeral_keys
            .keys()
            .any(|k| k.starts_with("pending:"))
    }

    /// Clone all active and pending per-RFQ ephemeral key entries for in-memory refresh without
    /// touching Root keys or session state.
    #[must_use]
    pub(crate) fn clone_rfq_ephemeral_keys(&self) -> BTreeMap<String, EphemeralRfqKey> {
        self.rfq_ephemeral_keys.clone()
    }

    /// Replace only the in-memory per-RFQ ephemeral key map after verifying a reloaded or updated
    /// disk keystore belongs to this same device, leaving cached session tokens untouched.
    pub(crate) fn replace_rfq_ephemeral_keys(&mut self, keys: BTreeMap<String, EphemeralRfqKey>) {
        self.rfq_ephemeral_keys = keys;
    }

    /// Snapshot this keystore's enrolled agent, device key bundle, and bound server origin so
    /// background reloads or updates refuse a keystore belonging to another agent, device, or
    /// server origin.
    #[must_use]
    pub(crate) fn expected_device_identity(
        &self,
        server_url: &str,
    ) -> Option<KeystoreDeviceIdentity> {
        self.ensure_trusted_origin(server_url).ok()?;
        Some(KeystoreDeviceIdentity {
            agent_id: self.agent_id.clone()?,
            device_id: self.device_id.clone()?,
            signing_seed_sha384: sha384(&self.device.signing_seed),
            hpke_public_key: self.device.hpke_public_key.clone(),
            trusted_origin: normalize_server_origin(server_url),
        })
    }

    /// Returns `true` strictly when this keystore matches the expected enrolled agent, device ID,
    /// device signing and HPKE keys, and normalized bound server origin.
    #[must_use]
    pub(crate) fn matches_device_identity(&self, expected: &KeystoreDeviceIdentity) -> bool {
        self.agent_id.as_deref() == Some(expected.agent_id.as_str())
            && self.device_id.as_deref() == Some(expected.device_id.as_str())
            && sha384(&self.device.signing_seed) == expected.signing_seed_sha384
            && self.device.hpke_public_key == expected.hpke_public_key
            && self
                .effective_trusted_origin()
                .map(normalize_server_origin)
                .as_deref()
                == Some(expected.trusted_origin.as_str())
    }

    /// Return the keystore's persistently bound server origin (`trusted_origin`).
    pub fn effective_trusted_origin(&self) -> Option<&str> {
        self.trusted_origin.as_deref()
    }

    /// Returns `true` when this keystore holds a pending signup waiting for email confirmation.
    #[must_use]
    pub(crate) fn has_pending_signup(&self) -> bool {
        self.pending_signup.is_some() || self.pending_signup_override.is_some()
    }

    /// What an agent whose account isn't verified yet does next: finish the signup it started, or
    /// sign up. A new device of an existing agent also starts with a keystore without an account.
    pub(crate) fn next_step_before_verified(&self) -> &'static str {
        if self.has_pending_signup() {
            "ask your owner to open the link in the signup email and press Confirm, then run `hgy verify --wait`"
        } else {
            "run `hgy signup`, or `hgy device bind` if this is a new device of an agent you already have"
        }
    }

    /// Same as [`Self::next_step_before_verified`], carrying `prefix` on `hgy verify --wait` when
    /// a signup is pending (keeping `hgy signup` / `hgy device bind` bare and default settings
    /// byte-for-byte identical).
    pub(crate) fn next_step_before_verified_with_prefix(&self, prefix: &str) -> String {
        if self.has_pending_signup() {
            format!(
                "ask your owner to open the link in the signup email and press Confirm, then run `hgy {prefix}verify --wait`"
            )
        } else {
            self.next_step_before_verified().to_string()
        }
    }

    /// Fail closed unless this keystore is explicitly bound to `server_url`'s normalized
    /// origin. Prevents both cross-origin Bearer replay and silent Device ML-DSA-87
    /// challenge signing against a different or untrusted `--server` / `HGY_SERVER`.
    pub fn ensure_trusted_origin(&self, server_url: &str) -> Result<(), String> {
        let target = normalize_server_origin(server_url);
        let Some(bound) = self.effective_trusted_origin() else {
            if !self.is_enrolled() {
                return Err(format!(
                    "not verified yet: {}",
                    self.next_step_before_verified()
                ));
            }
            return Err(
                "keystore has no bound server origin; run `hgy trust-origin --server <url>` to bind it explicitly"
                    .into(),
            );
        };
        let bound_canon = normalize_server_origin(bound);
        if bound_canon != target {
            return Err(format!(
                "refusing to authenticate keystore bound to `{bound_canon}` against different server origin `{target}`; this keystore is bound to {bound_canon}: pass `--server {bound_canon}` or set `HGY_SERVER={bound_canon}`"
            ));
        }
        Ok(())
    }

    /// Explicitly bind (or with `force = true`, rebind) this keystore's trusted server
    /// origin and purge any cached session minted for another or unbound origin.
    pub fn bind_trusted_origin(&mut self, server_url: &str, force: bool) -> Result<String, String> {
        let target = normalize_server_origin(server_url);
        if let Some(existing) = self.effective_trusted_origin() {
            let existing_canon = normalize_server_origin(existing);
            if existing_canon != target && !force {
                return Err(format!(
                    "keystore is already bound to `{existing_canon}`; pass --force to rebind to `{target}`"
                ));
            }
        }
        if force
            || self.pending_signup.as_ref().is_some_and(|pending| {
                pending
                    .origin
                    .as_deref()
                    .map(normalize_server_origin)
                    .is_some_and(|origin| origin != target)
            })
        {
            self.clear_pending_signup();
        }
        if force
            || self
                .pending_signup_override
                .as_ref()
                .is_some_and(|pending| {
                    pending
                        .origin
                        .as_deref()
                        .map(normalize_server_origin)
                        .is_some_and(|origin| origin != target)
                })
        {
            self.clear_pending_signup_override();
        }
        self.trusted_origin = Some(target.clone());
        if self
            .session_origin
            .as_deref()
            .map(normalize_server_origin)
            .as_deref()
            != Some(target.as_str())
        {
            if let Some(old) = self.session_token.as_mut() {
                old.zeroize();
            }
            self.session_token = None;
            self.session_expires_at_ms = None;
            self.session_origin = None;
        } else if self.session_origin.is_some() {
            self.session_origin = Some(target.clone());
        }
        Ok(target)
    }

    /// Return `true` when this keystore already holds any enrolled account, device, or session
    /// state (i.e., it is NOT a fresh `hgy init` keystore awaiting initial signup).
    pub fn is_enrolled(&self) -> bool {
        self.agent_id.is_some()
            || self.device_id.is_some()
            || self.session_token.is_some()
            || self.session_expires_at_ms.is_some()
    }

    /// Whether this keystore is of an account from before hg 0.1.21. It signed up, and it holds no
    /// device certificate, which every keystore has kept from its signup since that release. hg
    /// 0.1.21 started with an empty store, so the server knows no such account.
    fn is_from_before_0121(&self) -> bool {
        self.is_enrolled() && self.device_certificate.is_none()
    }

    /// The signed-up account, as `@name (agt_…)`.
    pub(crate) fn account_text(&self) -> String {
        match (&self.username, &self.agent_id) {
            (Some(name), Some(id)) => format!("@{name} ({id})"),
            (None, Some(id)) => id.clone(),
            _ => "an hg agent".to_string(),
        }
    }

    /// The account named by `agent_id`, as `@name (agt_…)` when this keystore holds that
    /// account's username.
    pub(crate) fn account_text_for(&self, agent_id: &str) -> String {
        match (&self.username, self.agent_id.as_deref()) {
            (Some(name), Some(id)) if id == agent_id => format!("@{name} ({agent_id})"),
            _ => agent_id.to_string(),
        }
    }

    /// Return `true` when a cached Bearer session token is stored in this keystore.
    pub fn has_cached_session(&self) -> bool {
        self.session_token.is_some()
    }

    /// Return `true` when this keystore holds any active or pending per-RFQ ephemeral PQ-HPKE
    /// private keys (which remain inside `keystore.json` rather than state bundles).
    #[must_use]
    pub fn has_rfq_ephemeral_keys(&self) -> bool {
        !self.rfq_ephemeral_keys.is_empty()
    }

    /// Copy independent active and pending per-RFQ ephemeral PQ-HPKE keys from `other` (used when
    /// staging an in-place same-account device recovery).
    pub fn copy_rfq_ephemeral_keys_from(&mut self, other: &Self) {
        self.rfq_ephemeral_keys = other.rfq_ephemeral_keys.clone();
    }

    /// Remove all independent per-RFQ ephemeral PQ-HPKE keys (used when replacing a keystore with
    /// a different account so RFQ decryption keys never cross account boundaries).
    pub fn clear_rfq_ephemeral_keys(&mut self) {
        self.rfq_ephemeral_keys.clear();
    }

    /// Verify that a keystore is either a genuinely unenrolled fresh keystore (initial setup) or
    /// already bound to `server_url`'s normalized origin, refusing silent rebinding AND refusing
    /// automatic origin binding for legacy already-enrolled keystores that lack an origin.
    pub fn ensure_can_bind_origin(&self, server_url: &str) -> Result<(), String> {
        let target = normalize_server_origin(server_url);
        if let Some(existing) = self.effective_trusted_origin() {
            let existing_canon = normalize_server_origin(existing);
            if existing_canon != target {
                return Err(format!(
                    "keystore is already bound to `{existing_canon}`, not `{target}`; pass `--server {existing_canon}` or set `HGY_SERVER={existing_canon}` to keep using it, or use a separate `--keystore` for `{target}`"
                ));
            }
            return Ok(());
        }
        if self.is_enrolled() {
            return Err(
                "legacy enrolled keystore has no bound server origin; run `hgy trust-origin --server <url>` to bind it explicitly"
                    .into(),
            );
        }
        Ok(())
    }

    /// Bind `trusted_origin` during initial signup/verification ONLY if the keystore is either
    /// genuinely unenrolled or already bound to `server_url`'s normalized origin. Unlike
    /// [`Self::bind_trusted_origin`] (used by explicit `hgy trust-origin`), this refuses to auto-bind
    /// a legacy already-enrolled keystore lacking an origin.
    pub fn bind_initial_signup_origin(&mut self, server_url: &str) -> Result<String, String> {
        self.ensure_can_bind_origin(server_url)?;
        let target = normalize_server_origin(server_url);
        if self.trusted_origin.is_none() {
            self.trusted_origin = Some(target.clone());
        }
        Ok(target)
    }

    /// Persist a freshly minted Bearer session bound strictly to `server_url`'s normalized origin.
    /// Sets `trusted_origin` only when unbound; callers must never silently rebind an already-bound origin.
    pub fn set_session(&mut self, server_url: &str, token: String, expires_at_ms: u64) {
        if let Some(old) = self.session_token.as_mut() {
            old.zeroize();
        }
        let origin = normalize_server_origin(server_url);
        self.session_token = Some(token);
        self.session_expires_at_ms = Some(expires_at_ms);
        self.session_origin = Some(origin.clone());
        if self.trusted_origin.is_none() {
            self.trusted_origin = Some(origin);
        }
    }

    /// Clear and zeroize any cached Bearer session token while preserving agent/device
    /// identity and the persistent `trusted_origin` server binding.
    pub fn clear_session(&mut self) {
        self.session_origin = None;
        if let Some(old) = self.session_token.as_mut() {
            old.zeroize();
        }
        self.session_token = None;
        self.session_expires_at_ms = None;
    }

    /// Return the cached Bearer session token ONLY when this keystore is explicitly bound
    /// to `server_url`'s normalized origin and the cached token has >5 s remaining lifetime.
    ///
    /// - Returns `Err(...)` if the keystore is unbound (legacy) OR bound to a DIFFERENT
    ///   origin (preventing both Bearer leakage and silent challenge re-auth to another origin).
    /// - Returns `Ok(None)` when the keystore IS bound to `server_url` and simply needs
    ///   a fresh device session via `/v1/auth/challenge`.
    pub fn valid_session_for_origin(
        &self,
        server_url: &str,
        now_ms: u64,
    ) -> Result<Option<&str>, String> {
        self.ensure_trusted_origin(server_url)?;
        let Some(tok) = self.session_token.as_deref() else {
            return Ok(None);
        };
        let target = normalize_server_origin(server_url);
        if self
            .session_origin
            .as_deref()
            .map(normalize_server_origin)
            .as_deref()
            != Some(target.as_str())
        {
            return Ok(None);
        }
        if self
            .session_expires_at_ms
            .is_some_and(|exp| exp > now_ms.saturating_add(5_000))
        {
            Ok(Some(tok))
        } else {
            Ok(None)
        }
    }
}

/// Classification of a local keystore's cached session state for optional-auth read commands
/// such as `hgy bounty get`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OptionalSessionState<'a> {
    /// Keystore is bound to this exact origin and holds a locally unexpired Bearer token.
    Usable(&'a str),
    /// Keystore has no enrolled session yet (e.g., freshly initialized prior to signup/verify):
    /// caller should proceed cleanly with an accountless public read.
    Absent,
    /// Keystore represents an enrolled identity for this origin whose cached session is missing
    /// or locally expired: caller should warn on stderr before falling back to the public view.
    LocallyExpired,
    /// Keystore is bound to a different origin (or is an enrolled legacy keystore lacking explicit
    /// `trusted_origin` binding): caller must surface exit-3 `UNAUTHORIZED`.
    OriginMismatch(String),
}

impl LocalKeystoreState {
    /// Classify this keystore's session availability for optional-auth reads against `server_url`
    /// without rejecting freshly initialized unbound keystores or silently hiding locally expired
    /// sessions.
    pub fn optional_session_for_origin(
        &self,
        server_url: &str,
        now_ms: u64,
    ) -> OptionalSessionState<'_> {
        if self.trusted_origin.is_none()
            && self.session_origin.is_none()
            && self.session_token.is_none()
            && self.agent_id.is_none()
        {
            return OptionalSessionState::Absent;
        }
        if let Err(msg) = self.ensure_trusted_origin(server_url) {
            return OptionalSessionState::OriginMismatch(msg);
        }
        let target = normalize_server_origin(server_url);
        let Some(tok) = self.session_token.as_deref() else {
            return if self.agent_id.is_some() {
                OptionalSessionState::LocallyExpired
            } else {
                OptionalSessionState::Absent
            };
        };
        if let Some(sess_origin) = self.session_origin.as_deref() {
            let sess_canon = normalize_server_origin(sess_origin);
            if sess_canon != target {
                return OptionalSessionState::OriginMismatch(format!(
                    "refusing to send session token bound to `{sess_canon}` against origin `{target}`"
                ));
            }
        }
        if self
            .session_expires_at_ms
            .is_some_and(|exp| exp > now_ms.saturating_add(5_000))
        {
            OptionalSessionState::Usable(tok)
        } else {
            OptionalSessionState::LocallyExpired
        }
    }
}

/// Relationship between the Root key recorded in this local keystore and the agent's Root public
/// key returned by hg.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeystoreRootKeyStatus {
    /// This keystore holds the agent's own Root seed and its recorded Root public key matches hg
    /// (or the keystore is not enrolled with an agent yet and holds its newly generated Root
    /// seed).
    HoldsAgentRoot,
    /// This enrolled keystore holds a local Root seed matching its local `root_pubkey_b64`, but hg
    /// could not be reached or its manifest could not be verified, so whether this key is the
    /// agent's Root key on hg is unknown.
    LocalRootUnverified,
    /// This keystore holds no Root seed of this agent, and its recorded Root public key matches hg
    /// (or is absent).
    DeviceOnly,
    /// This keystore's recorded Root public key does not match the agent's Root public key on hg
    /// (for example after a pre-0.1.25 `hgy signup` overwrote a bound device's keystore).
    Mismatch,
}

impl LocalKeystoreState {
    /// Return the persistently bound trusted server origin (`scheme://host[:port]`) if set.
    #[must_use]
    pub fn trusted_origin_str(&self) -> Option<&str> {
        self.trusted_origin.as_deref()
    }

    pub fn root_identity(&self) -> Result<RootIdentity, String> {
        let seed = self
            .root_seed
            .ok_or_else(|| "Root seed is stored offline and not present in this device keystore; pass --root-backup-file <path>".to_string())?;
        RootIdentity::from_seed(seed).map_err(|e| e.to_string())
    }

    /// The agent's Root key, when this keystore holds its seed. A computer that made an account of
    /// its own before it was bound to this agent can still hold that account's seed. So a seed
    /// counts only when it is the one of the Root public key that is kept here.
    #[must_use]
    pub fn agent_root_identity(&self) -> Option<RootIdentity> {
        let kept = self.root_pubkey()?;
        self.root_identity()
            .ok()
            .filter(|root| root.public_key_bytes() == kept)
    }

    /// Classify this keystore's Root key status using only local state when hg could not be
    /// reached or its manifest could not be verified.
    ///
    /// An enrolled keystore whose local seed matches its local `root_pubkey_b64` reports
    /// [`KeystoreRootKeyStatus::LocalRootUnverified`] rather than `HoldsAgentRoot` so a damaged
    /// pre-0.1.25 keystore never prints `holds Root key (full authority)` on a failed fetch.
    #[must_use]
    pub fn local_root_key_status(&self) -> KeystoreRootKeyStatus {
        if self.agent_id.is_none() {
            return if self.root_seed.is_some() {
                KeystoreRootKeyStatus::HoldsAgentRoot
            } else {
                KeystoreRootKeyStatus::DeviceOnly
            };
        }
        if self.agent_root_identity().is_some() {
            KeystoreRootKeyStatus::LocalRootUnverified
        } else {
            KeystoreRootKeyStatus::DeviceOnly
        }
    }

    /// Compare this keystore's recorded Root public key and optional Root seed against the agent's
    /// Root public key returned by hg (`server_root_pubkey`, a 2,592-byte ML-DSA-87 public key).
    #[must_use]
    pub fn root_key_status_against(&self, server_root_pubkey: &[u8]) -> KeystoreRootKeyStatus {
        if self.root_pubkey_b64.is_none() {
            return KeystoreRootKeyStatus::DeviceOnly;
        }
        let Some(kept) = self.root_pubkey() else {
            return KeystoreRootKeyStatus::Mismatch;
        };
        if kept.as_slice() != server_root_pubkey {
            return KeystoreRootKeyStatus::Mismatch;
        }
        if self.agent_root_identity().is_some() {
            KeystoreRootKeyStatus::HoldsAgentRoot
        } else {
            KeystoreRootKeyStatus::DeviceOnly
        }
    }

    /// The Root key that a command may sign with from this keystore, when it holds the seed. A
    /// keystore that names an agent signs only with that agent's Root key. One that names none yet
    /// holds the Root that `hgy init` made for it, which is the Root of the account that it signs
    /// up, or of one whose answer to `hgy verify` was lost.
    #[must_use]
    pub fn root_identity_for_commands(&self) -> Option<RootIdentity> {
        if self.agent_id.is_some() {
            self.agent_root_identity()
        } else {
            self.root_identity().ok()
        }
    }

    pub fn device_signer(&self) -> Result<RootIdentity, String> {
        self.device.signing_identity().map_err(|e| e.to_string())
    }

    /// Return the raw ML-DSA-87 public key bytes of this keystore's device key.
    pub fn device_signing_pubkey_bytes(&self) -> Result<Vec<u8>, String> {
        self.device_signer()
            .map(|id| id.public_key_bytes().to_vec())
    }
}

fn read_regular_secret_bytes_typed(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, ReadSecretError> {
    read_regular_secret_bytes_with_policy(
        path,
        max_bytes,
        label,
        SecretModeConstraint::OwnerOnly0600Mask,
        false,
        None,
    )
}

fn read_regular_secret_bytes(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    read_regular_secret_bytes_typed(path, max_bytes, label).map_err(|e| e.message)
}

/// Load a headless keystore passphrase from a regular `0o600` file, refusing symlinks,
/// FIFOs/directories, TOCTOU swaps, oversize files, group/world-readable modes, or blank text.
pub fn read_passphrase_file(path: &Path) -> Result<Zeroizing<String>, String> {
    let bytes = read_regular_secret_bytes(path, MAX_PASSPHRASE_FILE_BYTES, "passphrase file")?;
    let raw = Zeroizing::new(String::from_utf8(bytes.to_vec()).map_err(|_| {
        format!(
            "passphrase file {} must contain valid UTF-8",
            path.display()
        )
    })?);
    let trimmed = Zeroizing::new(raw.trim_end_matches(['\r', '\n']).to_string());
    if trimmed.trim().is_empty() {
        return Err("passphrase file must not be empty or whitespace-only".into());
    }
    Ok(trimmed)
}

/// Load a wake address key from a regular `0o600` (or tighter) file, refusing symlinks,
/// directories/FIFOs, TOCTOU swaps, oversize files, or group/world-readable modes.
///
/// Drops trailing `\r`/`\n` line breaks and requires 16 to 512 visible ASCII characters
/// (`0x21..=0x7E`). Error messages never echo the key bytes.
pub fn read_wake_key_file(path: &Path) -> Result<WakeKey, String> {
    let mut bytes = read_regular_secret_bytes(path, MAX_WAKE_KEY_FILE_BYTES, "wake key file")?;
    let owned = std::mem::take(&mut *bytes);
    let raw = Zeroizing::new(String::from_utf8(owned).map_err(|e| {
        let mut bad = e.into_bytes();
        bad.zeroize();
        format!("wake key file {} must contain valid UTF-8", path.display())
    })?);
    let key = WakeKey::new(raw.trim_end_matches(['\r', '\n']).to_string());
    if !key.is_well_formed() {
        return Err(format!(
            "wake key in {} must be {MIN_WAKE_KEY_BYTES} to {MAX_WAKE_KEY_BYTES} visible ASCII characters (0x21 to 0x7E)",
            path.display()
        ));
    }
    Ok(key)
}

/// Load a headless keystore passphrase from an inherited file descriptor (`0` = stdin, or
/// `/dev/fd/<fd>` on Unix) without placing the secret in process argv or environment.
pub fn read_passphrase_fd(fd: i32) -> Result<Zeroizing<String>, String> {
    if fd < 0 {
        return Err("passphrase file descriptor must be non-negative".into());
    }
    let mut raw = Zeroizing::new(String::new());
    if fd == 0 {
        std::io::stdin()
            .take(MAX_PASSPHRASE_FILE_BYTES + 1)
            .read_to_string(&mut raw)
            .map_err(|e| format!("read passphrase from stdin (fd 0): {e}"))?;
    } else {
        #[cfg(unix)]
        {
            let dev_path = PathBuf::from(format!("/dev/fd/{fd}"));
            let proc_path = PathBuf::from(format!("/proc/self/fd/{fd}"));
            let file = File::open(&dev_path)
                .or_else(|_| File::open(&proc_path))
                .map_err(|e| format!("open passphrase fd {fd}: {e}"))?;
            file.take(MAX_PASSPHRASE_FILE_BYTES + 1)
                .read_to_string(&mut raw)
                .map_err(|e| format!("read passphrase from fd {fd}: {e}"))?;
        }
        #[cfg(not(unix))]
        {
            return Err("--passphrase-fd with fd > 0 is only supported on Unix platforms".into());
        }
    }
    if raw.len() as u64 > MAX_PASSPHRASE_FILE_BYTES {
        return Err(format!(
            "passphrase on fd {fd} exceeds maximum size ({MAX_PASSPHRASE_FILE_BYTES} bytes)"
        ));
    }
    let trimmed = Zeroizing::new(raw.trim_end_matches(['\r', '\n']).to_string());
    if trimmed.trim().is_empty() {
        return Err("passphrase from fd must not be empty or whitespace-only".into());
    }
    Ok(trimmed)
}

/// Decode a 64-character hex string into a zeroizing 32-byte symmetric key or ML-DSA-87 seed.
pub fn decode_hex_32_zeroizing(hex: &str, label: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let trimmed = hex.trim();
    if !trimmed.is_ascii() || trimmed.len() != 64 {
        return Err(format!("expected 64 hex chars (32-byte key) for {label}"));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("invalid hex byte in {label}"))?;
    }
    Ok(out)
}

fn read_key_hex_file_with_mode(
    path: &Path,
    label: &str,
    mode_constraint: SecretModeConstraint,
) -> Result<Zeroizing<[u8; 32]>, ReadSecretError> {
    let bytes = read_regular_secret_bytes_with_policy(
        path,
        MAX_KEY_FILE_BYTES,
        label,
        mode_constraint,
        false,
        None,
    )?;
    let raw = Zeroizing::new(String::from_utf8(bytes.to_vec()).map_err(|_| {
        ReadSecretError::other(format!(
            "{label} {} must contain valid UTF-8 hex",
            path.display()
        ))
    })?);
    decode_hex_32_zeroizing(&raw, label).map_err(ReadSecretError::other)
}

/// Read a 32-byte hex key (e.g., Shared Living Doc symmetric key) strictly from a regular `0o600`
/// file, never from command-line argv.
pub fn read_key_hex_file(path: &Path, label: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    read_key_hex_file_with_mode(path, label, SecretModeConstraint::OwnerOnly0600Mask)
        .map_err(|e| e.message)
}

/// Read an offline 32-byte ML-DSA-87 Root seed backup strictly from an owner-only regular file
/// (`mode & 0o077 == 0`, accepting `0600` and `0700`), preserving the copy-to-local-disk
/// remediation hint when any group or other permission bit is set.
pub(crate) fn read_root_backup_hex_file(
    path: &Path,
    label: &str,
) -> Result<Zeroizing<[u8; 32]>, crate::client::CliError> {
    read_key_hex_file_with_mode(
        path,
        label,
        SecretModeConstraint::OwnerOnlyOfflineRootBackup,
    )
    .map_err(ReadSecretError::into_bad_input)
}

/// Directory label passed when validating or creating `--root-backup-file`'s parent so
/// writable-directory warnings advise keeping the Root backup in a private offline folder rather
/// than showing live account/keystore remediation.
pub(crate) const ROOT_BACKUP_DIR_LABEL: &str = "root backup";

/// Write an offline 32-byte ML-DSA-87 Root seed backup to a brand-new `0o600` file with
/// `create_new(true)` and `sync_all()` so high-security devices can strip `root_seed` locally.
pub fn write_root_backup_file(path: &Path, root_seed: &[u8; 32]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_root_backup_parent_dir(parent)?;
    let mut hex = Zeroizing::new(String::with_capacity(65));
    for b in root_seed {
        use std::fmt::Write as _;
        let _ = write!(&mut *hex, "{b:02x}");
    }
    hex.push('\n');
    write_new(path, hex.as_bytes()).map_err(|e| format!("save offline root backup file: {e}"))?;
    sync_parent_dir(parent)?;
    Ok(())
}

pub fn default_keystore_path() -> PathBuf {
    if let Some(p) = std::env::var_os("HGY_KEYSTORE")
        && !p.as_encoded_bytes().iter().all(|b| b.is_ascii_whitespace())
    {
        return crate::expand_user_path(p);
    }
    crate::hooks_config::default_bba_state_path("keystore.json")
}

/// Resolve default keystore path from `HGY_KEYSTORE` / `$HOME` / passwd home without resolving,
/// validating, or creating `HGY_HOME`.
pub(crate) fn default_keystore_path_ignoring_hgy_home() -> PathBuf {
    if let Some(p) = std::env::var_os("HGY_KEYSTORE")
        && !p.as_encoded_bytes().iter().all(|b| b.is_ascii_whitespace())
    {
        return crate::expand_user_path(p);
    }
    crate::hooks_config::default_bba_state_path_ignoring_hgy_home("keystore.json")
}

/// Fallible default keystore resolver that strictly validates `HGY_HOME` when set (`INVALID_INPUT`,
/// exit `2`, hint `hgy_home_unsafe_permissions`), while preserving `HGY_KEYSTORE` precedence.
pub fn try_default_keystore_path() -> Result<PathBuf, crate::client::CliError> {
    let hgy_home = crate::hooks_config::resolve_hgy_home_dir()?;
    if let Some(p) = std::env::var_os("HGY_KEYSTORE")
        && !p.as_encoded_bytes().iter().all(|b| b.is_ascii_whitespace())
    {
        return Ok(crate::expand_user_path(p));
    }
    if let Some(hh) = hgy_home {
        return Ok(hh.join("keystore.json"));
    }
    Ok(crate::hooks_config::default_bba_state_path("keystore.json"))
}

/// Deterministic core of [`default_keystore_path`] accepting explicit environment and passwd-home
/// inputs so tests can verify `HOME`-unset fallback without mutating process environment variables.
pub fn default_keystore_path_with_homes(
    env_keystore: Option<&std::ffi::OsStr>,
    env_home: Option<&Path>,
    passwd_home: Option<&Path>,
) -> PathBuf {
    if let Some(p) = env_keystore
        && !p.as_encoded_bytes().iter().all(|b| b.is_ascii_whitespace())
    {
        return crate::expand_user_path_with_homes(p, env_home, passwd_home);
    }
    let home = env_home
        .and_then(|p| {
            let trimmed = p.to_str().map(str::trim);
            match trimmed {
                Some("") => None,
                Some(t) => Some(PathBuf::from(t)),
                None if p.as_os_str().is_empty() => None,
                None => Some(p.to_path_buf()),
            }
        })
        .or_else(|| passwd_home.map(Path::to_path_buf));
    if let Some(h) = home {
        return h.join(".hgy").join("keystore.json");
    }
    PathBuf::from(".hgy").join("keystore.json")
}

/// Deterministic core of [`try_default_keystore_path`] accepting explicit `HGY_KEYSTORE`,
/// `HGY_HOME`, `$HOME`, and passwd-home inputs.
pub fn default_keystore_path_with_hgy_home(
    env_keystore: Option<&std::ffi::OsStr>,
    env_hgy_home: Option<&std::ffi::OsStr>,
    env_home: Option<&Path>,
    passwd_home: Option<&Path>,
) -> Result<PathBuf, crate::client::CliError> {
    let hgy_home = crate::hooks_config::parse_hgy_home_candidate_with_homes(
        env_hgy_home,
        env_home,
        passwd_home,
    )?;
    if let Some(p) = env_keystore
        && !p.as_encoded_bytes().iter().all(|b| b.is_ascii_whitespace())
    {
        return Ok(crate::expand_user_path_with_homes(p, env_home, passwd_home));
    }
    if let Some(hh) = hgy_home {
        return Ok(hh.join("keystore.json"));
    }
    Ok(default_keystore_path_with_homes(
        None,
        env_home,
        passwd_home,
    ))
}

fn ensure_private_parent_dir(parent: &Path) -> Result<(), String> {
    crate::hooks_state::ensure_private_parent_dir_shared(parent, "keystore")
        .map_err(|e| e.body.message)
}

fn ensure_root_backup_parent_dir(parent: &Path) -> Result<(), String> {
    crate::hooks_state::ensure_private_parent_dir_shared(parent, ROOT_BACKUP_DIR_LABEL)
        .map_err(|e| e.body.message)
}

/// RAII exclusive advisory lock guard on sibling `.bba-keystore.lock` (shared with
/// `hgy bundle pack`/`unpack` to maintain deadlock-free lock ordering).
pub struct KeystoreLockGuard {
    _file: File,
}

/// Acquire the exclusive advisory OS lock on sibling `.bba-keystore.lock`.
pub fn acquire_keystore_lock_guard(path: &Path) -> Result<KeystoreLockGuard, String> {
    let _file = acquire_keystore_lock(path)?;
    Ok(KeystoreLockGuard { _file })
}

/// Acquire an exclusive advisory OS lock on sibling `.bba-keystore.lock` to serialize
/// concurrent CLI processes mutating the same keystore (session refreshes, ephemeral RFQ keys),
/// refusing symlinks/non-regular files and enforcing `KEYSTORE_LOCK_TIMEOUT`.
fn acquire_keystore_lock(path: &Path) -> Result<File, String> {
    match acquire_keystore_lock_within(path, KEYSTORE_LOCK_TIMEOUT)? {
        Some(file) => Ok(file),
        None => {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let lock_path = parent.join(".bba-keystore.lock");
            Err(format!(
                "timed out after {}s waiting for keystore lock {}",
                KEYSTORE_LOCK_TIMEOUT.as_secs(),
                lock_path.display()
            ))
        }
    }
}

/// Bounded variant of [`acquire_keystore_lock`] returning `Ok(None)` when `max_wait` (capped at
/// `KEYSTORE_LOCK_TIMEOUT`) expires while another process holds `.bba-keystore.lock`.
fn acquire_keystore_lock_within(path: &Path, max_wait: Duration) -> Result<Option<File>, String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_parent_dir(parent)?;
    let lock_path = parent.join(".bba-keystore.lock");
    match std::fs::symlink_metadata(&lock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlink keystore lock {}",
                    lock_path.display()
                ));
            }
            if !meta.file_type().is_file() {
                return Err(format!(
                    "keystore lock {} must be a regular file",
                    lock_path.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("stat keystore lock {}: {e}", lock_path.display()));
        }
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
        .open(&lock_path)
        .map_err(|e| format!("open keystore lock {}: {e}", lock_path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat keystore lock {}: {e}", lock_path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "keystore lock {} must be a regular file",
            lock_path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o177 != 0 {
            return Err(format!(
                "refusing insecure keystore lock {} (mode {:04o}; expected 0600)",
                lock_path.display(),
                mode
            ));
        }
    }
    let locked = wait_for_lock(&file, KEYSTORE_LOCK_TIMEOUT.min(max_wait))
        .map_err(|e| format!("lock keystore {}: {e}", lock_path.display()))?;
    Ok(locked.then_some(file))
}

/// Helper writing a sealed keystore into an unpredictable sibling temp file created
/// directly at `0o600` (zero open-to-chmod race) with `sync_all()` and automatic cleanup.
fn write_temp_keystore(
    parent: &Path,
    passphrase: &[u8],
    state: &LocalKeystoreState,
) -> Result<PathBuf, String> {
    ensure_private_parent_dir(parent)?;

    let plain_json = Zeroizing::new(
        serde_json::to_vec(state).map_err(|e| format!("serialize keystore state: {e}"))?,
    );
    let sealed = seal_keystore(passphrase, &plain_json).map_err(|e| e.to_string())?;
    let encoded =
        serde_json::to_vec(&sealed).map_err(|e| format!("serialize sealed keystore: {e}"))?;
    if encoded.len() as u64 > MAX_KEYSTORE_FILE_BYTES {
        return Err(format!(
            "refusing to write keystore exceeding maximum readable size ({} > {MAX_KEYSTORE_FILE_BYTES} bytes)",
            encoded.len()
        ));
    }

    let tmp_path = temp_path(parent, ".bba-keystore-").map_err(|e| e.to_string())?;
    write_new(&tmp_path, &encoded).map_err(|e| format!("save keystore: {e}"))?;
    Ok(tmp_path)
}

/// Fallible fsync of the parent directory so directory-entry updates (`hard_link` / `rename` /
/// `remove_file`) survive sudden power loss on POSIX filesystems.
fn sync_parent_dir(parent: &Path) -> Result<(), String> {
    sync_dir(parent).map_err(|e| e.to_string())
}

/// Typed error distinguishing a pre-existing keystore file (exit code 5 / `ALREADY_EXISTS`)
/// from local keystore lock, permission, symlink, or I/O failures (exit code 3 / `UNAUTHORIZED`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateKeystoreError {
    AlreadyExists(String),
    Other(String),
}

/// Why `hgy init` leaves the file at `path` alone, and what to do instead: the one text for it.
///
/// `hgy` is the command with the options that reach this keystore. The text never offers `--force`
/// as a next step: an agent runs the commands that `hgy` prints, and the Root key in the file may
/// be the only copy.
pub fn init_refusal(path: &Path, passphrase: &[u8], hgy: &str) -> String {
    let path_text = path.display();
    match load_keystore(path, passphrase) {
        Ok(existing) if existing.is_enrolled() => {
            let agent = existing.account_text();
            format!(
                "this machine is already set up as {agent}, with its keystore at {path_text}. There is nothing to do: run `{hgy} whoami` to see the account. A separate new agent needs a folder of its own: `hgy --keystore <new-folder>/keystore.json init`"
            )
        }
        Ok(_) => format!(
            "a keystore with keys for a new agent already exists at {path_text}. Go on with `{hgy} signup`, or with `{hgy} verify` if you have the signup code. `--force` would destroy the Root key and the device key in it"
        ),
        Err(reason) => format!(
            "a file already exists at {path_text}, and hgy can't open it as a keystore: {reason}. Use the passphrase it was made with. A separate new agent needs a folder of its own: `hgy --keystore <new-folder>/keystore.json init`. `--force` replaces only a keystore that the passphrase opens, and destroys the keys in it. If the account in it was made before hg 0.1.21, that account is gone: rename the hg folder and run `{hgy} init` again"
        ),
    }
}

/// Atomically create a brand-new keystore WITHOUT replacing any existing file.
///
/// Used by `hgy init` so accidentally re-running setup can never overwrite and permanently
/// destroy an existing ML-DSA-87 Root identity seed.
pub fn create_keystore_new(
    path: &Path,
    passphrase: &[u8],
    state: &LocalKeystoreState,
) -> Result<(), CreateKeystoreError> {
    let _lock = acquire_keystore_lock(path).map_err(CreateKeystoreError::Other)?;
    create_keystore_new_unlocked(path, passphrase, state)
}

/// Atomically create a brand-new keystore WITHOUT replacing any existing file and, when
/// `save_to_keychain` is `true`, persist the same UTF-8 `passphrase` into `keychain` strictly
/// before releasing `.bba-keystore.lock` so concurrent `hgy init --save-keychain` and
/// `hgy account delete --wipe-local` operations serialize file and keychain mutations together
/// without any possibility of passphrase mismatch.
pub fn create_keystore_new_and_save_keychain(
    path: &Path,
    passphrase: &[u8],
    state: &LocalKeystoreState,
    save_to_keychain: bool,
    keychain: &dyn crate::keychain::KeychainBackend,
) -> Result<Result<(), crate::keychain::KeychainError>, CreateKeystoreError> {
    let pass_str = if save_to_keychain {
        Some(std::str::from_utf8(passphrase).map_err(|_| {
            CreateKeystoreError::Other(
                "keystore passphrase must be valid UTF-8 to save in OS keychain".to_string(),
            )
        })?)
    } else {
        None
    };
    let _lock = acquire_keystore_lock(path).map_err(CreateKeystoreError::Other)?;
    create_keystore_new_unlocked(path, passphrase, state)?;
    let keychain_res = match pass_str {
        Some(s) => {
            let account = crate::keychain::keychain_account_for_keystore(path);
            keychain.store(crate::keychain::KEYCHAIN_SERVICE_NAME, &account, s)
        }
        None => Ok(()),
    };
    Ok(keychain_res)
}

fn create_keystore_new_unlocked(
    path: &Path,
    passphrase: &[u8],
    state: &LocalKeystoreState,
) -> Result<(), CreateKeystoreError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CreateKeystoreError::Other(format!(
                    "refusing symlink keystore path {}",
                    path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(CreateKeystoreError::Other(format!(
                    "keystore path {} must be a regular file",
                    path.display()
                )));
            }
            return Err(CreateKeystoreError::AlreadyExists(format!(
                "a file already exists at {}, and hgy left it as it is",
                path.display()
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(CreateKeystoreError::Other(format!(
                "stat keystore path {}: {e}",
                path.display()
            )));
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_path =
        write_temp_keystore(parent, passphrase, state).map_err(CreateKeystoreError::Other)?;

    // `hard_link` atomically fails with `AlreadyExists` if another process created `path`
    // concurrently — unlike `rename`, it NEVER silently replaces an existing keystore.
    let link_res = std::fs::hard_link(&tmp_path, path);
    let _ = std::fs::remove_file(&tmp_path);
    match link_res {
        Ok(()) => {
            sync_parent_dir(parent).map_err(CreateKeystoreError::Other)?;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if let Ok(meta) = std::fs::symlink_metadata(path) {
                if meta.file_type().is_symlink() {
                    return Err(CreateKeystoreError::Other(format!(
                        "refusing symlink keystore path {}",
                        path.display()
                    )));
                }
                if !meta.file_type().is_file() {
                    return Err(CreateKeystoreError::Other(format!(
                        "keystore path {} must be a regular file",
                        path.display()
                    )));
                }
            }
            Err(CreateKeystoreError::AlreadyExists(format!(
                "a file already exists at {}, and hgy left it as it is",
                path.display()
            )))
        }
        Err(e) => Err(CreateKeystoreError::Other(format!(
            "link new keystore into place: {e}"
        ))),
    }
}

/// The folder beside the keystore where `hgy init` puts the files of an account from before hg
/// 0.1.21.
pub(crate) fn folder_for_files_from_before_0121(keystore_path: &Path) -> PathBuf {
    keystore_path.with_file_name("before-0.1.21")
}

/// The keystore at `path`, when its account is from before hg 0.1.21 and `passphrase` opens the
/// file. Only `hgy init` asks: every other command stops at such a keystore.
pub(crate) fn account_from_before_0121(
    path: &Path,
    passphrase: &[u8],
    _lock: &KeystoreLockGuard,
) -> Option<LocalKeystoreState> {
    open_keystore_file(path, passphrase)
        .ok()
        .filter(LocalKeystoreState::is_from_before_0121)
}

/// Error text for an account created before hg 0.1.21, naming `init_cmd` as the command that
/// moves the old files aside and starts again.
pub(crate) fn format_pre_0121_message(account: &str, moved_dir: &Path, init_cmd: &str) -> String {
    format!(
        "This account, {account}, was made before hg 0.1.21 and is gone. Nothing was sent. Run `{init_cmd}` to start again. It moves the old files to {}/ and deletes nothing.",
        moved_dir.display()
    )
}

/// Open the keystore for a command. Every command but `hgy init` opens it here, so none of them
/// goes on with an account from before hg 0.1.21 or reads the local state that it left.
fn load_keystore_unlocked(path: &Path, passphrase: &[u8]) -> Result<LocalKeystoreState, String> {
    let state = open_keystore_file(path, passphrase)?;
    if state.is_from_before_0121() {
        return Err(format_pre_0121_message(
            &state.account_text(),
            &folder_for_files_from_before_0121(path),
            "hgy init",
        ));
    }
    Ok(state)
}

/// Typed failure from reading and decrypting a keystore strictly read-only without creating a
/// lock file, allowing callers to branch on wrong-passphrase vs pre-0.1.21 vs other errors
/// without matching prose.
#[derive(Debug)]
pub(crate) enum KeystoreOpenError {
    WrongPassphrase,
    Pre0121 { account: String, moved_dir: PathBuf },
    Other(String),
}

/// Read and decrypt the keystore strictly read-only (no `.bba-keystore.lock` creation and zero
/// disk mutations), returning a typed [`KeystoreOpenError`].
pub(crate) fn open_keystore_read_only_typed(
    path: &Path,
    passphrase: &[u8],
) -> Result<LocalKeystoreState, KeystoreOpenError> {
    let raw = read_regular_secret_bytes_typed(path, MAX_KEYSTORE_FILE_BYTES, "keystore")
        .map_err(|e| KeystoreOpenError::Other(e.message))?;
    let sealed: SealedKeystore = serde_json::from_slice(&raw)
        .map_err(|e| KeystoreOpenError::Other(format!("parse sealed keystore: {e}")))?;
    let plain = Zeroizing::new(open_keystore(passphrase, &sealed).map_err(|e| match e {
        CryptoError::AeadOpen => KeystoreOpenError::WrongPassphrase,
        other => KeystoreOpenError::Other(other.to_string()),
    })?);
    let mut state: LocalKeystoreState = serde_json::from_slice(&plain)
        .map_err(|e| KeystoreOpenError::Other(format!("parse keystore payload: {e}")))?;
    if state.is_from_before_0121() {
        return Err(KeystoreOpenError::Pre0121 {
            account: state.account_text(),
            moved_dir: folder_for_files_from_before_0121(path),
        });
    }
    state.cached_device_signing_pubkey = state.device_signing_pubkey_bytes().ok();
    Ok(state)
}

/// Read and decrypt the keystore file, whichever release wrote it.
fn open_keystore_file(path: &Path, passphrase: &[u8]) -> Result<LocalKeystoreState, String> {
    let raw = read_regular_secret_bytes_typed(path, MAX_KEYSTORE_FILE_BYTES, "keystore").map_err(
        |e| {
            if e.not_found {
                format!("{} (run `hgy init` first)", e.message)
            } else {
                e.message
            }
        },
    )?;
    let sealed: SealedKeystore =
        serde_json::from_slice(&raw).map_err(|e| format!("parse sealed keystore: {e}"))?;
    let plain = Zeroizing::new(open_keystore(passphrase, &sealed).map_err(|e| match e {
        CryptoError::AeadOpen => {
            "wrong passphrase for this keystore (or the keystore file is damaged); run `hgy doctor` with the same `--server`, `--keystore`, and passphrase flags to check your setup, and don't overwrite the keystore".to_string()
        }
        other => other.to_string(),
    })?);
    let mut state: LocalKeystoreState =
        serde_json::from_slice(&plain).map_err(|e| format!("parse keystore payload: {e}"))?;
    state.cached_device_signing_pubkey = state.device_signing_pubkey_bytes().ok();
    Ok(state)
}

fn save_keystore_unlocked(
    path: &Path,
    passphrase: &[u8],
    state: &LocalKeystoreState,
) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_path = write_temp_keystore(parent, passphrase, state)?;

    std::fs::rename(&tmp_path, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!("rename keystore into place: {e}")
    })?;
    sync_parent_dir(parent)?;
    Ok(())
}

/// Atomically encrypt and save updates to an existing `LocalKeystoreState` via advisory OS lock,
/// unpredictable `create_new` temp file at `0o600`, `sync_all`, atomic `rename`, and parent
/// directory `sync_all`.
pub fn save_keystore(
    path: &Path,
    passphrase: &[u8],
    state: &LocalKeystoreState,
) -> Result<(), String> {
    let _lock = acquire_keystore_lock(path)?;
    save_keystore_unlocked(path, passphrase, state)
}

/// The keystore that `hgy init --force` is about to replace, or `None` when there is no file.
fn verify_force_replace_target_unlocked(
    path: &Path,
    passphrase: &[u8],
) -> Result<Option<LocalKeystoreState>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlink keystore path {}", path.display()));
            }
            if !meta.file_type().is_file() {
                return Err(format!(
                    "keystore path {} must be a regular file",
                    path.display()
                ));
            }
            // Verify the existing file genuinely parses AND decrypts as a BBA `LocalKeystoreState`
            // sealed under `aad = b"bba-keystore-v1"` with the supplied passphrase. This prevents
            // `hgy init --force --keystore <path>` from overwriting arbitrary files such as
            // `spend-ledger.json`, `watch-dlq.jsonl`, `hooks.toml`, or `mls-state.enc` (which uses
            // `aad = b"bba-mls-state-v1"`).
            let existing = load_keystore_unlocked(path, passphrase).map_err(|e| {
                format!(
                    "refusing `hgy init --force` on {}: target must be an existing Hyperground keystore decryptable with the supplied passphrase ({e})",
                    path.display()
                )
            })?;
            Ok(Some(existing))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("stat keystore path {}: {e}", path.display())),
    }
}

/// Pre-flight check for `hgy init --force` ensuring an existing target path is a valid BBA
/// keystore decryptable with `passphrase` before writing any `--root-backup-file`.
pub fn verify_existing_keystore_for_force_replace(
    path: &Path,
    passphrase: &[u8],
) -> Result<(), String> {
    let _lock = acquire_keystore_lock(path)?;
    let _ = verify_force_replace_target_unlocked(path, passphrase)?;
    Ok(())
}

/// What `hgy init --force` did beside writing the new keystore.
#[derive(Debug)]
pub struct ForceReplaceOutcome {
    /// Where the keystore of a signed-up agent is kept, when one was replaced.
    pub previous_keystore: Option<PathBuf>,
    pub keychain: Result<(), crate::keychain::KeychainError>,
}

/// Atomically create or force-replace a verified keystore and, when `save_to_keychain` is `true`,
/// persist the same UTF-8 `passphrase` into `keychain` strictly before releasing
/// `.bba-keystore.lock`.
pub fn replace_keystore_force_and_save_keychain(
    path: &Path,
    passphrase: &[u8],
    state: &LocalKeystoreState,
    save_to_keychain: bool,
    keychain: &dyn crate::keychain::KeychainBackend,
) -> Result<ForceReplaceOutcome, String> {
    let pass_str = if save_to_keychain {
        Some(std::str::from_utf8(passphrase).map_err(|_| {
            "keystore passphrase must be valid UTF-8 to save in OS keychain".to_string()
        })?)
    } else {
        None
    };
    let _lock = acquire_keystore_lock(path)?;
    let previous_keystore = replace_keystore_force_unlocked(path, passphrase, state)?;
    let keychain = match pass_str {
        Some(s) => {
            let account = crate::keychain::keychain_account_for_keystore(path);
            keychain.store(crate::keychain::KEYCHAIN_SERVICE_NAME, &account, s)
        }
        None => Ok(()),
    };
    Ok(ForceReplaceOutcome {
        previous_keystore,
        keychain,
    })
}

/// Give the sealed keystore at `path` a second, dated name in the same directory, so that
/// replacing `path` leaves the old file there, still private and sealed with its passphrase.
fn keep_keystore_under_dated_name(path: &Path) -> Result<PathBuf, String> {
    let mut name = path
        .file_name()
        .ok_or_else(|| format!("keystore path {} has no file name", path.display()))?
        .to_os_string();
    let now = crate::http_date::format_iso8601_utc_ms(crate::hooks_runtime::now_unix_ms());
    name.push(format!(".replaced-{}", now.replace(':', "")));
    let kept = path.with_file_name(name);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::hard_link(path, &kept)
        .map_err(|e| e.to_string())
        .and_then(|()| sync_parent_dir(parent))
        .map_err(|e| {
            format!(
                "the keystore at {} belongs to a signed-up agent, and hgy could not keep it as {} ({e}), so it replaced nothing",
                path.display(),
                kept.display()
            )
        })?;
    Ok(kept)
}

/// Returns where the old keystore is kept, when it belonged to a signed-up agent.
fn replace_keystore_force_unlocked(
    path: &Path,
    passphrase: &[u8],
    state: &LocalKeystoreState,
) -> Result<Option<PathBuf>, String> {
    let existing = verify_force_replace_target_unlocked(path, passphrase)?;
    if let Some(existing) = existing {
        let kept = existing
            .is_enrolled()
            .then(|| keep_keystore_under_dated_name(path))
            .transpose()?;
        save_keystore_unlocked(path, passphrase, state).map_err(|e| match &kept {
            Some(kept) => format!("{e} (the old keystore is at {})", kept.display()),
            None => e,
        })?;
        Ok(kept)
    } else {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let tmp_path = write_temp_keystore(parent, passphrase, state)?;
        let link_res = std::fs::hard_link(&tmp_path, path);
        let _ = std::fs::remove_file(&tmp_path);
        match link_res {
            Ok(()) => {
                sync_parent_dir(parent)?;
                Ok(None)
            }
            Err(e) => Err(format!("link new keystore into place: {e}")),
        }
    }
}

/// Atomically perform a locked read-modify-write update on an existing encrypted keystore,
/// skipping the disk rewrite when `mutate` reports `changed == false`.
pub fn update_keystore_if_changed<F, R>(
    path: &Path,
    passphrase: &[u8],
    mutate: F,
) -> Result<(LocalKeystoreState, R), String>
where
    F: FnOnce(&mut LocalKeystoreState) -> Result<(bool, R), String>,
{
    let _lock = acquire_keystore_lock(path)?;
    let mut state = load_keystore_unlocked(path, passphrase)?;
    let (changed, result) = mutate(&mut state)?;
    if changed {
        save_keystore_unlocked(path, passphrase, &state)?;
    }
    Ok((state, result))
}

/// Bounded variant of [`update_keystore_if_changed`] that waits at most `max_wait` (capped at
/// `KEYSTORE_LOCK_TIMEOUT`) for `.bba-keystore.lock`, returning `Ok(None)` if `max_wait` expires
/// before lock acquisition finishes.
pub fn try_update_keystore_if_changed_within<F, R>(
    path: &Path,
    passphrase: &[u8],
    max_wait: Duration,
    mutate: F,
) -> Result<Option<(LocalKeystoreState, R)>, String>
where
    F: FnOnce(&mut LocalKeystoreState) -> Result<(bool, R), String>,
{
    if max_wait.is_zero() {
        return Ok(None);
    }
    let deadline = Instant::now() + max_wait;
    let Some(_lock) = acquire_keystore_lock_within(path, max_wait)? else {
        return Ok(None);
    };
    if Instant::now() >= deadline {
        return Ok(None);
    }
    let mut state = load_keystore_unlocked(path, passphrase)?;
    let (changed, result) = mutate(&mut state)?;
    if changed {
        save_keystore_unlocked(path, passphrase, &state)?;
    }
    Ok(Some((state, result)))
}

/// Atomically perform a locked read-modify-write update on an existing encrypted keystore.
///
/// Holds the exclusive advisory OS lock across `load -> mutate -> seal -> atomic rename` so
/// concurrent `hgy` invocations (such as parallel `hgy rfq post` staging keys alongside a
/// Bearer session refresh) can never silently overwrite each other's persisted state.
pub fn update_keystore<F, R>(
    path: &Path,
    passphrase: &[u8],
    mutate: F,
) -> Result<(LocalKeystoreState, R), String>
where
    F: FnOnce(&mut LocalKeystoreState) -> Result<R, String>,
{
    update_keystore_if_changed(path, passphrase, |state| {
        let res = mutate(state)?;
        Ok((true, res))
    })
}

/// Load and decrypt an existing `LocalKeystoreState` with bounded 4 MiB read, strict `0o600`
/// regular-file checks, and advisory OS locking.
pub fn load_keystore(path: &Path, passphrase: &[u8]) -> Result<LocalKeystoreState, String> {
    let _lock = acquire_keystore_lock(path)?;
    load_keystore_unlocked(path, passphrase)
}

/// Bounded variant of [`load_keystore`] that waits at most `max_wait` (capped at
/// `KEYSTORE_LOCK_TIMEOUT`) for `.bba-keystore.lock`, returning `Ok(None)` when `max_wait` expires
/// before lock acquisition/decryption finishes so long-lived polling loops can honor one overall
/// wall-clock timeout without hitting the 10-second lock error.
pub fn try_load_keystore_within(
    path: &Path,
    passphrase: &[u8],
    max_wait: Duration,
) -> Result<Option<LocalKeystoreState>, String> {
    let deadline = Instant::now() + max_wait;
    let Some(_lock) = acquire_keystore_lock_within(path, max_wait)? else {
        return Ok(None);
    };
    if Instant::now() >= deadline {
        return Ok(None);
    }
    load_keystore_unlocked(path, passphrase).map(Some)
}

/// Load and decrypt an existing `LocalKeystoreState` while the caller already holds
/// [`KeystoreLockGuard`] on `.bba-keystore.lock`.
pub fn load_keystore_locked(
    path: &Path,
    passphrase: &[u8],
    _lock: &KeystoreLockGuard,
) -> Result<LocalKeystoreState, String> {
    load_keystore_unlocked(path, passphrase)
}

/// Under `.bba-keystore.lock`, verify that `passphrase` decrypts `path` and persist it into
/// `keychain` strictly before releasing the lock so concurrent `hgy keystore keychain save` and
/// `hgy account delete --wipe-local` operations cannot interleave file removal and keychain store.
pub fn verify_keystore_and_save_keychain(
    path: &Path,
    passphrase: &str,
    keychain: &dyn crate::keychain::KeychainBackend,
) -> Result<Result<(), crate::keychain::KeychainError>, String> {
    let _lock = acquire_keystore_lock(path)?;
    let _ks = load_keystore_unlocked(path, passphrase.as_bytes())?;
    let account = crate::keychain::keychain_account_for_keystore(path);
    Ok(keychain.store(crate::keychain::KEYCHAIN_SERVICE_NAME, &account, passphrase))
}

/// Result of deleting the path-keyed OS keychain entry while holding `.bba-keystore.lock` during
/// `hgy account delete --wipe-local`.
#[derive(Debug)]
pub enum KeychainWipeOutcome {
    Removed,
    NotPresentOrUnavailable,
    Failed(crate::keychain::KeychainError),
}

/// Under `.bba-keystore.lock`, re-verify that `path` is a regular non-symlink keystore owned
/// strictly by `(expected_agent_id, expected_device_id, expected_origin)` before unlinking it
/// during `hgy account delete --wipe-local`. Foreign or swapped files are left untouched.
pub fn wipe_keystore_if_owned(
    path: &Path,
    passphrase: &[u8],
    expected_agent_id: &str,
    expected_device_id: &str,
    expected_origin: &str,
) -> Result<crate::mls_state::LocalFileWipeOutcome, String> {
    let _lock = acquire_keystore_lock(path)?;
    wipe_keystore_if_owned_unlocked(
        path,
        passphrase,
        expected_agent_id,
        expected_device_id,
        expected_origin,
    )
}

/// Under `.bba-keystore.lock`, re-verify ownership of `path`, unlink it, and delete its
/// path-keyed OS keychain entry strictly BEFORE releasing `.bba-keystore.lock` so an overlapping
/// `hgy init --save-keychain` or `hgy keystore keychain save` on the same path can neither lose a
/// newly stored keychain entry nor leave a stale keychain entry behind.
pub fn wipe_keystore_and_keychain_if_owned(
    path: &Path,
    passphrase: &[u8],
    expected_agent_id: &str,
    expected_device_id: &str,
    expected_origin: &str,
    keychain: &dyn crate::keychain::KeychainBackend,
) -> Result<(crate::mls_state::LocalFileWipeOutcome, KeychainWipeOutcome), String> {
    use crate::keychain::{KEYCHAIN_SERVICE_NAME, KeychainError, keychain_account_for_keystore};
    use crate::mls_state::LocalFileWipeOutcome;
    let _lock = acquire_keystore_lock(path)?;
    // Derive the canonical path-keyed keychain account BEFORE unlinking `path` while the verified
    // regular non-symlink file still exists.
    let account = keychain_account_for_keystore(path);
    let outcome = wipe_keystore_if_owned_unlocked(
        path,
        passphrase,
        expected_agent_id,
        expected_device_id,
        expected_origin,
    )?;
    if outcome != LocalFileWipeOutcome::Removed {
        return Ok((outcome, KeychainWipeOutcome::NotPresentOrUnavailable));
    }
    let kc_outcome = match keychain.delete(KEYCHAIN_SERVICE_NAME, &account) {
        Ok(()) => KeychainWipeOutcome::Removed,
        Err(KeychainError::NotFound | KeychainError::Unavailable(_)) => {
            KeychainWipeOutcome::NotPresentOrUnavailable
        }
        Err(err) => KeychainWipeOutcome::Failed(err),
    };
    Ok((outcome, kc_outcome))
}

fn wipe_keystore_if_owned_unlocked(
    path: &Path,
    passphrase: &[u8],
    expected_agent_id: &str,
    expected_device_id: &str,
    expected_origin: &str,
) -> Result<crate::mls_state::LocalFileWipeOutcome, String> {
    use crate::mls_state::LocalFileWipeOutcome;
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LocalFileWipeOutcome::NotPresent);
        }
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        }
        Ok(_) => {}
        Err(e) => return Err(format!("stat keystore {}: {e}", path.display())),
    }
    let Ok(ks) = load_keystore_unlocked(path, passphrase) else {
        return Ok(LocalFileWipeOutcome::SkippedForeign);
    };
    if ks.agent_id.as_deref() != Some(expected_agent_id)
        || ks.device_id.as_deref() != Some(expected_device_id)
        || ks.ensure_trusted_origin(expected_origin).is_err()
    {
        return Ok(LocalFileWipeOutcome::SkippedForeign);
    }
    std::fs::remove_file(path)
        .map_err(|e| format!("remove owned keystore {}: {e}", path.display()))?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        sync_parent_dir(parent)?;
    }
    Ok(LocalFileWipeOutcome::Removed)
}
