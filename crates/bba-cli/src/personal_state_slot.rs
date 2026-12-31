//! Unified multi-device PQ-encrypted personal state slot I/O (`/v1/state/<slot>`).
//!
//! Owns the raw seal/open/PUT primitives (used directly by `hgy state get|put|sync` and batched
//! readers in `inbox_filter`), the check of who wrote a slot, the [`PersonalStateSlot`]
//! codec/conflict-policy trait, and the single optimistic-CAS read-modify-write helper
//! [`mutate_slot`] shared by `mutes`, `dm_prefs`, `feeds`, `item_keys`, and `profile_hidden`.
//!
//! Private slot plaintext is held strictly in RAM (`Zeroizing<Vec<u8>>`) and never written to
//! disk, logged, or interpolated into errors.

use crate::blocking_io::run_blocking;
use crate::cli_app::sign_request_with_device;
use crate::client::CliError;
use crate::cmd_board_actions::is_ambiguous_write_error;
use crate::ctx::Ctx;
use crate::key_check::recipients::{SealTarget, SentTo, check_own_devices, own_device};
use crate::key_check::refusal;
use crate::key_check::signers::{SignerCheck, Signers};
use crate::keystore::LocalKeystoreState;
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_crypto::{
    HpkePrivateKey, PersonalStateContext, PersonalStateDeviceKey, PersonalStateError,
    SignedRequest as _, open_multi_device_personal_state, seal_multi_device_personal_state,
    verify_ml_dsa_87,
};
use bba_proto::{
    CipherSuiteId, ErrorCode, IdKind, PersonalDmPrefsStateV1, PersonalMutesStateV1,
    PersonalStateViewDto, PutEncryptedPersonalStateDto, PutPersonalStateResponseDto, b64_decode,
    b64_encode, format_typed_id, parse_typed_id,
};
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

/// What this device makes of a slot that the server returned.
pub(crate) enum OpenedSlot {
    /// An accepted device of this agent signed it.
    Signed {
        plain: Zeroizing<Vec<u8>>,
        version: u64,
    },
    /// It is sealed to other devices of this agent.
    NotSealedToThisDevice,
    /// It has no valid signature of an accepted device of this agent, so nothing in it counts.
    NotSigned {
        #[expect(
            dead_code,
            reason = "kept for parity with OpenedTypedSlot and raw-slot callers"
        )]
        version: u64,
    },
}

impl OpenedSlot {
    /// The content with its version, for a command that can't go on without them.
    pub(crate) fn needed(self, slot: &str) -> Result<(Zeroizing<Vec<u8>>, u64), CliError> {
        match self {
            Self::Signed { plain, version } => Ok((plain, version)),
            Self::NotSealedToThisDevice => Err(not_sealed_to_this_device(slot, false)),
            Self::NotSigned { .. } => Err(refusal::settings_not_signed(slot)),
        }
    }
}

/// What this device makes of a typed slot `S` that the server returned, decoded inside the
/// blocking verification worker so JSON parsing and validation stay off the async thread.
pub(crate) enum OpenedTypedSlot<S> {
    /// An accepted device of this agent signed it and it decoded as `S`.
    Signed { value: S, version: u64 },
    /// It is sealed to other devices of this agent.
    NotSealedToThisDevice,
    /// It has no valid signature of an accepted device of this agent, so nothing in it counts.
    NotSigned { version: u64 },
}

impl<S: PersonalStateSlot> OpenedTypedSlot<S> {
    /// The decoded settings with their version, for a command that can't go on without them.
    pub(crate) fn needed(self) -> Result<(S, u64), CliError> {
        match self {
            Self::Signed { value, version } => Ok((value, version)),
            Self::NotSealedToThisDevice => Err(not_sealed_to_this_device(S::SLOT, false)),
            Self::NotSigned { .. } => Err(refusal::settings_not_signed(S::SLOT)),
        }
    }

    /// The settings with their version, for a command that only filters with them and accepts
    /// `--no-filter`. It goes on without the ones that nobody signed: otherwise a server could
    /// stop every read of the inbox.
    pub(crate) fn for_filter(self) -> Result<(S, u64), CliError> {
        self.for_filter_with_hint(true)
    }

    /// Same as [`Self::for_filter`], for a filtering reader that has no `--no-filter` flag
    /// (such as `hgy feed read`), so its unsealed-device error names only `hgy mute sync`.
    pub(crate) fn for_filter_without_no_filter(self) -> Result<(S, u64), CliError> {
        self.for_filter_with_hint(false)
    }

    fn for_filter_with_hint(self, with_no_filter_hint: bool) -> Result<(S, u64), CliError> {
        match self {
            Self::NotSigned { version } => {
                tell_once_not_signed(S::SLOT);
                Ok((S::empty(), version))
            }
            Self::NotSealedToThisDevice => {
                Err(not_sealed_to_this_device(S::SLOT, with_no_filter_hint))
            }
            Self::Signed { value, version } => Ok((value, version)),
        }
    }
}

fn not_sealed_to_this_device(slot: &str, with_no_filter_hint: bool) -> CliError {
    let msg = if matches!(slot, "mutes" | "dm_prefs") {
        if with_no_filter_hint {
            format!(
                "encrypted {slot} state does not include this device; run 'hgy mute sync' from an earlier device or pass --no-filter"
            )
        } else {
            format!(
                "encrypted {slot} state does not include this device; run 'hgy mute sync' from an earlier device"
            )
        }
    } else {
        format!(
            "encrypted {slot} state does not include this device; run 'hgy state sync {slot}' from an earlier device"
        )
    };
    CliError::local(ErrorCode::InvalidInput, msg)
}

/// Prints the refusal of a slot that a command only filters with. `hgy watch` and a read of many
/// groups open the slot again and again, and say it once.
pub(crate) fn tell_once_not_signed(slot: &'static str) {
    static TOLD_MUTES: AtomicBool = AtomicBool::new(false);
    static TOLD_DM_PREFS: AtomicBool = AtomicBool::new(false);
    let told = if slot == PersonalMutesStateV1::SLOT {
        &TOLD_MUTES
    } else {
        &TOLD_DM_PREFS
    };
    if told.swap(true, Ordering::Relaxed) {
        return;
    }
    let refused = refusal::settings_not_signed(slot).body;
    let hint = refused.hint.unwrap_or_default();
    emit_structured(
        StderrLevel::Warn,
        Some("settings_not_signed"),
        &refused.message,
        Some(&hint),
        &format!("warning: {} {hint}", refused.message),
    );
}

/// Open a slot that the server returned, and check that a device of this agent wrote it.
///
/// Whether it is sealed to this device comes first: a new device then hears what to do, and doesn't
/// ask who wrote something that it can't read. An error means that the slot can't be read, or that
/// the writer's keys can't be read now.
///
/// It can open this device's file of remembered keys. So a caller with an open MLS session first calls
/// [`crate::mls_sync::MlsSession::ensure_remembered_keys_file_async`].
pub(crate) async fn open_slot(
    ctx: &mut Ctx<'_>,
    signers: &mut Signers,
    slot: &str,
    view: PersonalStateViewDto,
) -> Result<OpenedSlot, CliError> {
    match open_slot_with(ctx, signers, slot, view, Ok).await? {
        OpenedTypedSlot::Signed {
            value: plain,
            version,
        } => Ok(OpenedSlot::Signed { plain, version }),
        OpenedTypedSlot::NotSealedToThisDevice => Ok(OpenedSlot::NotSealedToThisDevice),
        OpenedTypedSlot::NotSigned { version } => Ok(OpenedSlot::NotSigned { version }),
    }
}

/// Same as [`open_slot`], decoding the verified plaintext as `S` inside the blocking verification
/// worker so JSON decoding and validation never run on the Tokio async thread.
pub(crate) async fn open_typed_slot<S: PersonalStateSlot>(
    ctx: &mut Ctx<'_>,
    signers: &mut Signers,
    view: PersonalStateViewDto,
) -> Result<OpenedTypedSlot<S>, CliError> {
    open_slot_with(ctx, signers, S::SLOT, view, |plain| S::decode(&plain)).await
}

async fn open_slot_with<T, F>(
    ctx: &mut Ctx<'_>,
    signers: &mut Signers,
    slot: &str,
    view: PersonalStateViewDto,
    decode: F,
) -> Result<OpenedTypedSlot<T>, CliError>
where
    T: Send + 'static,
    F: FnOnce(Zeroizing<Vec<u8>>) -> Result<T, CliError> + Send + 'static,
{
    let own = own_device(&ctx.ks)?;
    let hpke_priv = HpkePrivateKey::new(ctx.ks.device.hpke_private_key.clone());
    let slot_name = slot.to_string();
    let (view, opened) = run_blocking("open a settings slot", move || {
        let agent_id = format_typed_id(IdKind::Agent, own.agent_id);
        let device_id = format_typed_id(IdKind::Device, own.device_id);
        let opened = unseal_slot(&agent_id, &device_id, &slot_name, &hpke_priv, &view)?;
        Ok((view, opened))
    })
    .await?;
    let Some(plain) = opened else {
        return Ok(OpenedTypedSlot::NotSealedToThisDevice);
    };

    let mut version = view.version;
    let Some((writer, signed_at_ms, write)) = signed_write(view) else {
        return Ok(OpenedTypedSlot::NotSigned { version });
    };
    let signer = signers
        .check(ctx, own.agent_id, writer, signed_at_ms)
        .await?;
    let (signing_pubkey, revoked_since) = match signer {
        SignerCheck::Accepted {
            signing_pubkey,
            revoked_since,
        } => (signing_pubkey, revoked_since),
        SignerCheck::Refused { .. } => return Ok(OpenedTypedSlot::NotSigned { version }),
        SignerCheck::NotChecked(unanswered) => return Err(unanswered),
    };
    let context = PersonalStateContext {
        agent_id: own.agent_id,
        slot: slot.to_string(),
    };
    let verified = run_blocking("check who wrote a settings slot", move || {
        if !is_signed_by(&write, &context, &signing_pubkey) {
            return Ok(None);
        }
        let plain_for_resign = if revoked_since {
            Some(plain.clone())
        } else {
            None
        };
        let value = decode(plain)?;
        Ok(Some((value, plain_for_resign)))
    })
    .await?;
    let Some((value, plain_for_resign)) = verified else {
        return Ok(OpenedTypedSlot::NotSigned { version });
    };
    // The device that wrote it was revoked later. This device signs the slot now, so that nothing
    // depends on the revoked one. When that fails, the next read does it.
    if let Some(plain) = plain_for_resign
        && let Ok((written, _)) = put_slot_plain(ctx, slot, version, &plain).await
    {
        version = written.version;
    }
    Ok(OpenedTypedSlot::Signed { value, version })
}

/// The content of the slot. `None` when it isn't sealed to this device.
pub(crate) fn unseal_slot(
    agent_id: &str,
    device_id: &str,
    slot: &str,
    hpke_priv: &HpkePrivateKey,
    view: &PersonalStateViewDto,
) -> Result<Option<Zeroizing<Vec<u8>>>, CliError> {
    let ct = b64_decode(&view.ciphertext_b64).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("invalid {slot} ciphertext_b64: {e}"),
        )
    })?;
    match open_multi_device_personal_state(agent_id, slot, view.version, device_id, hpke_priv, &ct)
    {
        Ok(plain) => Ok(Some(Zeroizing::new(plain))),
        Err(PersonalStateError::DeviceNotWrapped { .. }) => Ok(None),
        Err(other) => Err(CliError::local(
            ErrorCode::InvalidInput,
            format!("failed to decrypt encrypted {slot} state: {other}"),
        )),
    }
}

/// The write that stored this version of the slot, as its device signed it, with that device and
/// the time. `None` when the answer names no write that could have made it.
pub(crate) fn signed_write(
    view: PersonalStateViewDto,
) -> Option<(u64, u64, PutEncryptedPersonalStateDto)> {
    let writer = view.writer?;
    let device = parse_typed_id(IdKind::Device, &writer.device_id).ok()?;
    let write = PutEncryptedPersonalStateDto {
        protocol_version: view.protocol_version,
        signature_suite: view.signature_suite,
        cipher_suite: view.cipher_suite,
        encapsulated_key_b64: view.encapsulated_key_b64,
        ciphertext_b64: view.ciphertext_b64,
        expected_version: Some(view.version.checked_sub(1)?),
        signed_at_ms: Some(writer.signed_at_ms),
        client_nonce_b64: Some(writer.client_nonce_b64),
        signature_b64: writer.signature_b64,
    };
    Some((device, writer.signed_at_ms, write))
}

pub(crate) fn is_signed_by(
    write: &PutEncryptedPersonalStateDto,
    context: &PersonalStateContext,
    signing_pubkey: &[u8],
) -> bool {
    let (Ok(signed), Ok(signature)) = (
        write.signing_bytes(context),
        b64_decode(&write.signature_b64),
    ) else {
        return false;
    };
    write.signature_suite == CipherSuiteId::MlDsa87
        && verify_ml_dsa_87(signing_pubkey, &signed, &signature).is_ok()
}

/// Seal `plaintext` for the active devices of the authenticated agent that this device accepts, and
/// persist it via CAS-guarded `PUT /v1/state/<slot>` (`protocol_version = 2`). What the key check found
/// comes back with the answer.
pub(crate) async fn put_slot_plain(
    ctx: &mut Ctx<'_>,
    slot: &str,
    expected_version: u64,
    plaintext: &[u8],
) -> Result<(PutPersonalStateResponseDto, SentTo), CliError> {
    let plain = Zeroizing::new(plaintext.to_vec());
    put_slot_encoded(ctx, slot, expected_version, move || Ok(plain)).await
}

async fn put_slot_encoded<F>(
    ctx: &mut Ctx<'_>,
    slot: &str,
    expected_version: u64,
    encode: F,
) -> Result<(PutPersonalStateResponseDto, SentTo), CliError>
where
    F: FnOnce() -> Result<Zeroizing<Vec<u8>>, CliError> + Send + 'static,
{
    let own = check_own_devices(ctx).await?;
    let (ks, targets) = (ctx.ks.clone(), own.targets().to_vec());
    let slot_name = slot.to_string();
    let req = run_blocking("seal and sign a settings slot", move || {
        let plain = encode()?;
        sealed_write(&ks, &targets, slot_name, expected_version, &plain)
    })
    .await?;
    let path = format!("/v1/state/{slot}");
    let resp = ctx.put_json(&path, &req).await?;
    let own = own.sent(ctx, None).await;
    Ok((resp, own))
}

/// The write that stores `plaintext` as the version after `expected_version`: sealed to `targets`, and
/// signed by the device of `ks`. It is CPU work, so it runs in a blocking worker.
fn sealed_write(
    ks: &LocalKeystoreState,
    targets: &[SealTarget],
    slot: String,
    expected_version: u64,
    plaintext: &[u8],
) -> Result<PutEncryptedPersonalStateDto, CliError> {
    let own = own_device(ks)?;
    let devices: Vec<PersonalStateDeviceKey<'_>> = targets
        .iter()
        .map(|to| PersonalStateDeviceKey {
            device_id: to.device_id(),
            cipher_suite: to.hpke_suite(),
            hpke_pubkey: to.hpke_pubkey(),
        })
        .collect();
    let sealed = seal_multi_device_personal_state(
        &format_typed_id(IdKind::Agent, own.agent_id),
        &slot,
        expected_version.saturating_add(1),
        &format_typed_id(IdKind::Device, own.device_id),
        &devices,
        plaintext,
    )
    .map_err(|e| match e {
        PersonalStateError::PayloadTooLarge { .. } => {
            CliError::local(ErrorCode::PayloadTooLarge, e.to_string())
        }
        other => CliError::local(ErrorCode::InvalidInput, other.to_string()),
    })?;
    let mut write = PutEncryptedPersonalStateDto {
        cipher_suite: sealed.cipher_suite,
        encapsulated_key_b64: b64_encode(&sealed.encapsulated_key),
        ciphertext_b64: b64_encode(&sealed.ciphertext),
        expected_version: Some(expected_version),
        ..Default::default()
    };
    let context = PersonalStateContext {
        agent_id: own.agent_id,
        slot,
    };
    sign_request_with_device(ks, &mut write, &context)?;
    Ok(write)
}

/// Codec and optimistic-CAS conflict policy for one typed personal state slot.
pub(crate) trait PersonalStateSlot: Sized + Clone + Send + 'static {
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

/// Fetch, open and check `GET /v1/state/<slot>` in RAM. `None` when the server has no such slot.
#[expect(
    dead_code,
    reason = "kept with stable signature alongside typed readers for raw-slot callers"
)]
pub(crate) async fn read_slot(
    ctx: &mut Ctx<'_>,
    slot: &str,
) -> Result<Option<OpenedSlot>, CliError> {
    let view: PersonalStateViewDto = match ctx.get_json(&format!("/v1/state/{slot}")).await {
        Ok(view) => view,
        Err(e) if e.parsed_from_api_error && e.body.code == ErrorCode::NotFound => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let opened = open_slot(ctx, &mut Signers::default(), slot, view).await?;
    Ok(Some(opened))
}

/// Fetch, open, verify, and decode `GET /v1/state/<S::SLOT>` in RAM inside the blocking workers.
/// `None` when the server has no such slot.
pub(crate) async fn read_typed_slot<S: PersonalStateSlot>(
    ctx: &mut Ctx<'_>,
) -> Result<Option<OpenedTypedSlot<S>>, CliError> {
    let view: PersonalStateViewDto = match ctx.get_json(&format!("/v1/state/{}", S::SLOT)).await {
        Ok(view) => view,
        Err(e) if e.parsed_from_api_error && e.body.code == ErrorCode::NotFound => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let opened = open_typed_slot::<S>(ctx, &mut Signers::default(), view).await?;
    Ok(Some(opened))
}

/// The slot `S` for a command that shows or changes it (`404` -> `(S::empty(), 0)`).
pub(crate) async fn fetch_slot<S: PersonalStateSlot>(
    ctx: &mut Ctx<'_>,
) -> Result<(S, u64), CliError> {
    let Some(opened) = read_typed_slot::<S>(ctx).await? else {
        return Ok((S::empty(), 0));
    };
    opened.needed()
}

/// The slot `S` for a command that only filters with it and accepts `--no-filter`:
/// [`OpenedTypedSlot::for_filter`].
pub(crate) async fn fetch_slot_to_filter_with<S: PersonalStateSlot>(
    ctx: &mut Ctx<'_>,
) -> Result<S, CliError> {
    let Some(opened) = read_typed_slot::<S>(ctx).await? else {
        return Ok(S::empty());
    };
    Ok(opened.for_filter()?.0)
}

/// The slot `S` for a command that filters with it but has no `--no-filter` flag:
/// [`OpenedTypedSlot::for_filter_without_no_filter`].
pub(crate) async fn fetch_slot_to_filter_without_no_filter<S: PersonalStateSlot>(
    ctx: &mut Ctx<'_>,
) -> Result<S, CliError> {
    let Some(opened) = read_typed_slot::<S>(ctx).await? else {
        return Ok(S::empty());
    };
    Ok(opened.for_filter_without_no_filter()?.0)
}

/// Encode, seal for all active devices, and persist `value` to `PUT /v1/state/<S::SLOT>`.
pub(crate) async fn put_slot<S: PersonalStateSlot>(
    ctx: &mut Ctx<'_>,
    value: &S,
    expected_version: u64,
) -> Result<PutPersonalStateResponseDto, CliError> {
    let value = value.clone();
    let (resp, _) =
        put_slot_encoded(ctx, S::SLOT, expected_version, move || value.encode()).await?;
    Ok(resp)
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
    ctx: &mut Ctx<'_>,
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
            None => fetch_slot::<S>(ctx).await?,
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
        match put_slot(ctx, &value, version).await {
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
