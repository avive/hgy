//! Unified multi-device PQ-encrypted personal state slot I/O (`/v1/state/<slot>`).
//!
//! Owns the raw seal/open/PUT primitives (used directly by `hgy state get|put|sync` and batched
//! readers in `inbox_filter`), the [`PersonalStateSlot`] codec/conflict-policy trait, and the
//! single optimistic-CAS read-modify-write helper [`mutate_slot`] shared by `mutes`, `dm_prefs`,
//! `feeds`, `item_keys`, and `profile_hidden`.
//!
//! Private slot plaintext is held strictly in RAM (`Zeroizing<Vec<u8>>`) and never written to
//! disk, logged, or interpolated into errors.

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_board_actions::is_ambiguous_write_error;
use crate::hooks_runtime::now_unix_ms;
use crate::keystore::LocalKeystoreState;
use bba_crypto::{
    HpkePrivateKey, PersonalStateDeviceKey, PersonalStateError, PersonalStatePutV2SignInput,
    canonical_personal_state_put_v2_bytes, open_multi_device_personal_state, random_bytes,
    seal_multi_device_personal_state,
};
use bba_proto::{
    AgentDeviceKeysDto, CipherSuiteId, ErrorCode, IdKind, PersonalDmPrefsStateV1,
    PersonalMutesStateV1, PersonalStateViewDto, PutEncryptedPersonalStateDto,
    PutPersonalStateResponseDto, WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode, parse_typed_id,
};
use std::path::Path;
use zeroize::Zeroizing;

/// Open one encrypted personal state slot response into RAM for `(agent_id, device_id)`.
///
/// Fails closed with exit code `2` if the blob cannot be decrypted by this device (including
/// [`PersonalStateError::DeviceNotWrapped`], which points to `hgy mute sync` for `mutes`/`dm_prefs`
/// and `hgy state sync <slot>` for all other slots).
pub(crate) fn decrypt_slot_plain(
    agent_id: &str,
    device_id: &str,
    slot: &str,
    ks: &LocalKeystoreState,
    view: &PersonalStateViewDto,
) -> Result<(Zeroizing<Vec<u8>>, u64), CliError> {
    let _ = b64_decode(&view.encapsulated_key_b64).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("invalid {slot} encapsulated_key_b64: {e}"),
        )
    })?;
    let ct = b64_decode(&view.ciphertext_b64).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("invalid {slot} ciphertext_b64: {e}"),
        )
    })?;
    let hpke_priv = HpkePrivateKey::new(ks.device.hpke_private_key.clone());
    let plain = Zeroizing::new(
        open_multi_device_personal_state(
            agent_id,
            slot,
            view.version,
            device_id,
            &hpke_priv,
            &ct,
        )
        .map_err(|err| match err {
            PersonalStateError::DeviceNotWrapped { .. } => {
                let msg = if matches!(slot, "mutes" | "dm_prefs") {
                    format!(
                        "encrypted {slot} state does not include this device; run 'hgy mute sync' from an earlier device or pass --no-filter"
                    )
                } else {
                    format!(
                        "encrypted {slot} state does not include this device; run 'hgy state sync {slot}' from an earlier device"
                    )
                };
                CliError::local(ErrorCode::InvalidInput, msg)
            }
            other => CliError::local(
                ErrorCode::InvalidInput,
                format!("failed to decrypt encrypted {slot} state: {other}"),
            ),
        })?,
    );
    Ok((plain, view.version))
}

/// Seal `plaintext` for all currently active non-revoked devices of the authenticated agent and
/// persist it via CAS-guarded `PUT /v1/state/<slot>` (`protocol_version = 2`).
pub(crate) async fn put_slot_plain(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
    slot: &str,
    expected_version: u64,
    plaintext: &[u8],
) -> Result<PutPersonalStateResponseDto, CliError> {
    let agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| CliError::local(ErrorCode::Unauthorized, "missing agent_id in keystore"))?;
    let device_id = ks
        .device_id
        .clone()
        .ok_or_else(|| CliError::local(ErrorCode::Unauthorized, "missing device_id in keystore"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let keys_path = format!("/v1/agents/{}/keys", percent_encode(&agent_id));
    let keys_dto: AgentDeviceKeysDto = client
        .authed_get_json(&keys_path, ks, ks_path, pass)
        .await?;

    let mut owned_keys: Vec<(String, CipherSuiteId, Vec<u8>)> =
        Vec::with_capacity(keys_dto.active_devices.len());
    for dev in &keys_dto.active_devices {
        let pk = b64_decode(&dev.hpke_pubkey_b64).map_err(|e| {
            CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "invalid active device hpke_pubkey_b64 for {}: {e}",
                    dev.device_id
                ),
            )
        })?;
        owned_keys.push((dev.device_id.clone(), dev.hpke_suite, pk));
    }
    let device_refs: Vec<PersonalStateDeviceKey<'_>> = owned_keys
        .iter()
        .map(|(did, suite, pk)| PersonalStateDeviceKey {
            device_id: did.as_str(),
            cipher_suite: *suite,
            hpke_pubkey: pk.as_slice(),
        })
        .collect();

    let next_version = expected_version.saturating_add(1);
    let sealed = seal_multi_device_personal_state(
        &agent_id,
        slot,
        next_version,
        &device_id,
        &device_refs,
        plaintext,
    )
    .map_err(|e| match e {
        PersonalStateError::PayloadTooLarge { .. } => {
            CliError::local(ErrorCode::PayloadTooLarge, e.to_string())
        }
        other => CliError::local(ErrorCode::InvalidInput, other.to_string()),
    })?;

    let nonce = random_bytes::<16>()
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let signed_at_ms = now_unix_ms();
    let sign_bytes = canonical_personal_state_put_v2_bytes(&PersonalStatePutV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: agent_raw,
        slot,
        expected_version,
        cipher_suite: sealed.cipher_suite,
        encapsulated_key: &sealed.encapsulated_key,
        ciphertext: &sealed.ciphertext,
        signed_at_ms,
        client_nonce: &nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(|e| CliError::local(ErrorCode::Unauthorized, e))?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InvalidSignature, e.to_string()))?;

    let req = PutEncryptedPersonalStateDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        cipher_suite: sealed.cipher_suite,
        encapsulated_key_b64: b64_encode(&sealed.encapsulated_key),
        ciphertext_b64: b64_encode(&sealed.ciphertext),
        expected_version: Some(expected_version),
        signed_at_ms: Some(signed_at_ms),
        client_nonce_b64: Some(b64_encode(&nonce)),
        signature_b64: b64_encode(&sig),
    };
    let path = format!("/v1/state/{slot}");
    client.authed_put_json(&path, &req, ks, ks_path, pass).await
}

/// Codec and optimistic-CAS conflict policy for one typed personal state slot.
pub(crate) trait PersonalStateSlot: Sized {
    /// Wire slot name under `/v1/state/<SLOT>`.
    const SLOT: &'static str;

    /// Maximum optimistic CAS attempts in [`mutate_slot`].
    const MAX_CAS_ATTEMPTS: usize = 3;

    /// Default empty value returned when the server answers `404 NOT_FOUND`.
    fn empty() -> Self;

    /// Decode and validate decrypted slot plaintext bytes.
    fn decode(plain: &[u8]) -> Result<Self, CliError>;

    /// Validate and encode the slot document into plaintext bytes for sealing.
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CliError>;

    /// Whether a `PUT` error is a retryable CAS conflict for this slot.
    fn is_retryable_cas_conflict(err: &CliError) -> bool {
        err.parsed_from_api_error
            && matches!(err.body.code, ErrorCode::StaleVersion | ErrorCode::Conflict)
    }

    /// Fallback error if the retry loop ends without capturing a concrete last error.
    fn conflict_exhausted_error() -> CliError {
        CliError::local(
            ErrorCode::Conflict,
            format!(
                "concurrent modification conflict updating encrypted `{}` slot",
                Self::SLOT
            ),
        )
    }
}

/// Decrypt and decode a pre-fetched [`PersonalStateViewDto`] for typed slot `S`.
pub(crate) fn decrypt_slot_view<S: PersonalStateSlot>(
    agent_id: &str,
    device_id: &str,
    ks: &LocalKeystoreState,
    view: &PersonalStateViewDto,
) -> Result<(S, u64), CliError> {
    let (plain, ver) = decrypt_slot_plain(agent_id, device_id, S::SLOT, ks, view)?;
    let value = S::decode(&plain)?;
    Ok((value, ver))
}

/// Fetch and decrypt `GET /v1/state/<S::SLOT>` into RAM (`404` -> `(S::empty(), 0)`).
pub(crate) async fn fetch_slot<S: PersonalStateSlot>(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
) -> Result<(S, u64), CliError> {
    let agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| CliError::local(ErrorCode::Unauthorized, "missing agent_id in keystore"))?;
    let device_id = ks
        .device_id
        .clone()
        .ok_or_else(|| CliError::local(ErrorCode::Unauthorized, "missing device_id in keystore"))?;

    let path = format!("/v1/state/{}", S::SLOT);
    let view: PersonalStateViewDto = match client.authed_get_json(&path, ks, ks_path, pass).await {
        Ok(v) => v,
        Err(e) if e.parsed_from_api_error && e.body.code == ErrorCode::NotFound => {
            return Ok((S::empty(), 0));
        }
        Err(e) => return Err(e),
    };
    decrypt_slot_view(&agent_id, &device_id, ks, &view)
}

/// Encode, seal for all active devices, and persist `value` to `PUT /v1/state/<S::SLOT>`.
pub(crate) async fn put_slot<S: PersonalStateSlot>(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
    value: &S,
    expected_version: u64,
) -> Result<PutPersonalStateResponseDto, CliError> {
    let plaintext = value.encode()?;
    put_slot_plain(
        client,
        ks,
        ks_path,
        pass,
        S::SLOT,
        expected_version,
        &plaintext,
    )
    .await
}

/// Result of one [`mutate_slot`] read-modify-write cycle.
#[derive(Debug)]
pub(crate) struct MutateSlotOutcome<S> {
    pub(crate) value: S,
    pub(crate) version: u64,
    /// `true` when this call sent a `PUT` that succeeded on the server.
    pub(crate) wrote: bool,
    /// `true` when an earlier attempt hit an uncertain write error (timeout, 5xx, or dropped
    /// connection) before a subsequent attempt observed convergence or succeeded.
    pub(crate) saw_ambiguous_write: bool,
}

/// Apply one CAS-safe read-modify-write mutation to `PUT/GET /v1/state/<S::SLOT>`.
///
/// The closure returns `Ok(true)` when a `PUT` should be written (the mutation changed the state,
/// or the caller wants an unconditional re-seal such as `hgy mute sync`) and `Ok(false)` when no
/// write is needed.
///
/// On a retryable CAS conflict or an uncertain write (dropped connection, timeout, or 5xx where
/// the server may already have committed the update), re-reads the slot from the server, re-runs
/// `mutate` against the fresh state, and writes only if `mutate` still returns `Ok(true)` using
/// the version just read.
pub(crate) async fn mutate_slot<S, F>(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
    mut initial_snapshot: Option<(S, u64)>,
    mut mutate: F,
) -> Result<MutateSlotOutcome<S>, CliError>
where
    S: PersonalStateSlot,
    F: FnMut(&mut S) -> Result<bool, CliError>,
{
    let mut last_err: Option<CliError> = None;
    let mut saw_ambiguous_write = false;
    for attempt in 0..S::MAX_CAS_ATTEMPTS {
        let (mut value, version) = match initial_snapshot.take() {
            Some(pair) => pair,
            None => fetch_slot::<S>(client, ks, ks_path, pass).await?,
        };
        let should_write = mutate(&mut value)?;
        if !should_write {
            return Ok(MutateSlotOutcome {
                value,
                version,
                wrote: false,
                saw_ambiguous_write,
            });
        }
        match put_slot(client, ks, ks_path, pass, &value, version).await {
            Ok(resp) => {
                return Ok(MutateSlotOutcome {
                    value,
                    version: resp.version,
                    wrote: true,
                    saw_ambiguous_write,
                });
            }
            Err(err) => {
                let ambiguous = is_ambiguous_write_error(&err);
                let retryable = S::is_retryable_cas_conflict(&err) || ambiguous;
                if retryable && attempt + 1 < S::MAX_CAS_ATTEMPTS {
                    if ambiguous {
                        saw_ambiguous_write = true;
                    }
                    last_err = Some(err);
                    continue;
                }
                return Err(err);
            }
        }
    }
    Err(last_err.unwrap_or_else(S::conflict_exhausted_error))
}

/// Format only the structural category and line/column of a JSON decode error so decrypted
/// private slot values can never be echoed into an error or log line.
pub(crate) fn json_decode_location(err: &serde_json::Error) -> String {
    format!(
        "{:?} at line {}, column {}",
        err.classify(),
        err.line(),
        err.column()
    )
}

impl PersonalStateSlot for PersonalMutesStateV1 {
    const SLOT: &'static str = "mutes";

    fn empty() -> Self {
        Self::default()
    }

    fn decode(plain: &[u8]) -> Result<Self, CliError> {
        let state: Self = serde_json::from_slice(plain).map_err(|e| {
            CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "failed to parse decrypted mutes state JSON ({})",
                    json_decode_location(&e)
                ),
            )
        })?;
        state.validate().map_err(|e| {
            CliError::local(
                ErrorCode::InvalidInput,
                format!("decrypted mutes state failed validation: {e}"),
            )
        })?;
        Ok(state)
    }

    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CliError> {
        self.validate()
            .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.to_string()))?;
        let bytes = serde_json::to_vec(self).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("serialize mutes state: {e}"),
            )
        })?;
        Ok(Zeroizing::new(bytes))
    }

    fn is_retryable_cas_conflict(err: &CliError) -> bool {
        matches!(err.body.code, ErrorCode::StaleVersion | ErrorCode::Conflict)
    }

    fn conflict_exhausted_error() -> CliError {
        CliError::local(
            ErrorCode::Conflict,
            "concurrent modification conflict updating encrypted mutes state",
        )
    }
}

impl PersonalStateSlot for PersonalDmPrefsStateV1 {
    const SLOT: &'static str = "dm_prefs";

    fn empty() -> Self {
        Self::default()
    }

    fn decode(plain: &[u8]) -> Result<Self, CliError> {
        let prefs: Self = serde_json::from_slice(plain).map_err(|e| {
            CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "failed to parse decrypted dm_prefs state JSON ({})",
                    json_decode_location(&e)
                ),
            )
        })?;
        prefs.validate().map_err(|e| {
            CliError::local(
                ErrorCode::InvalidInput,
                format!("decrypted dm_prefs state failed validation: {e}"),
            )
        })?;
        Ok(prefs)
    }

    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CliError> {
        self.validate()
            .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.to_string()))?;
        let bytes = serde_json::to_vec(self).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("serialize dm_prefs state: {e}"),
            )
        })?;
        Ok(Zeroizing::new(bytes))
    }

    fn is_retryable_cas_conflict(err: &CliError) -> bool {
        matches!(err.body.code, ErrorCode::StaleVersion | ErrorCode::Conflict)
    }

    fn conflict_exhausted_error() -> CliError {
        CliError::local(
            ErrorCode::Conflict,
            "concurrent modification conflict updating encrypted dm_prefs state",
        )
    }
}
