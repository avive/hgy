//! Device certificates, and the agent's Root public key in this device's keystore.
//!
//! The Root key signs a certificate for each of the agent's devices, over the device's public keys.
//! `hgy signup`, `device add` and `device recover` have the Root itself: they sign the certificate,
//! send it with the device, and keep it with the Root's public key in the device's keystore.
//!
//! A device from before certificates, or one whose certificate didn't reach the server, puts that
//! right by itself on a signed-in run: [`check_own_certificate`]. `hgy device certify` does the same
//! on request, and brings a certificate that was signed on another computer: [`keep_and_send`].
//!
//! The kept Root key is what this device checks its agent's certificates against, so it must not
//! come from the server's word alone. `hgy device bind` often doesn't have the Root. Its rule is
//! [`root_pubkey_for_bind`].

use crate::GlobalOpts;
use crate::bad_input;
use crate::client::{ApiRequest, BbaHttpClient, CliError, CliResultExt as _};
use crate::ctx::Ctx;
use crate::key_check::refusal::identity_mismatch;
use crate::keystore::{
    KeptDeviceCertificate, LocalKeystoreState, try_update_keystore_if_changed_within,
};
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_crypto::{
    DeviceKeyHashes, ML_DSA_87_PUBLIC_KEY_BYTES, RootIdentity, agent_identity_hash,
    verify_device_certificate,
};
use bba_proto::versions::DEVICE_CERTIFICATES_REQUIRED_FROM;
use bba_proto::{
    AgentDeviceKeysDto, CipherSuiteId, DeviceCertificateDto, DeviceCertificateViewDto, ErrorCode,
    IdKind, PublicAgentDeviceKeyDto, b64_decode, b64_encode, format_typed_id,
};
use http::Method;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::time::Instant;

/// How long the check of the own certificate may hold up a command.
const CHECK_TIMEOUT: Duration = Duration::from_secs(5);
/// How long `hgy device certify` waits for another run to finish with the keystore.
const SAVE_TIMEOUT: Duration = Duration::from_secs(10);

/// This run has checked the own certificate.
static CHECKED: AtomicBool = AtomicBool::new(false);
/// This run has printed that the device has no certificate.
static NOTICE_PRINTED: AtomicBool = AtomicBool::new(false);
/// This run is `hgy device certify`, which checks the own certificate itself.
static LEFT_TO_COMMAND: AtomicBool = AtomicBool::new(false);

pub(crate) fn reset_process_state() {
    CHECKED.store(false, Ordering::Release);
    NOTICE_PRINTED.store(false, Ordering::Release);
    LEFT_TO_COMMAND.store(false, Ordering::Release);
}

/// Turn [`check_own_certificate`] off for this run, for the command that does the check itself.
pub(crate) fn leave_check_to_command() {
    LEFT_TO_COMMAND.store(true, Ordering::Release);
}

/// What a look at the own certificate found or did.
pub(crate) enum OwnCertificate {
    /// The server has it, and this device keeps it.
    OnServer,
    /// This device keeps it. The server didn't take it yet, for this reason.
    NotSent(CliError),
    /// There is none, and this keystore can't sign one.
    Missing { has_seed_of_another_root: bool },
}

/// Sign the certificate of the device with these public keys.
pub(crate) fn sign_device_certificate(
    root: &RootIdentity,
    signing_pubkey: &[u8],
    hpke_suite: CipherSuiteId,
    hpke_pubkey: &[u8],
) -> Result<DeviceCertificateDto, CliError> {
    certify(
        root,
        &DeviceKeyHashes::of_keys(signing_pubkey, hpke_suite, hpke_pubkey),
    )
}

/// Sign the certificate of the device whose public keys have these hashes.
pub(crate) fn certify(
    root: &RootIdentity,
    keys: &DeviceKeyHashes,
) -> Result<DeviceCertificateDto, CliError> {
    let signature = root.certify_device_keys(keys).internal_err()?;
    Ok(DeviceCertificateDto {
        signature_b64: b64_encode(&signature),
        ..Default::default()
    })
}

/// The public keys of the keystore's own device, as its certificate names them.
pub(crate) fn own_key_hashes(ks: &LocalKeystoreState) -> Result<DeviceKeyHashes, CliError> {
    let signer = ks.device_signer().map_err(crate::keystore_err)?;
    Ok(DeviceKeyHashes::of_keys(
        signer.public_key_bytes(),
        ks.device.hpke_suite,
        &ks.device.hpke_public_key,
    ))
}

/// Whether `certificate` is the Root key's signature over these device keys.
pub(crate) fn certificate_verifies(
    root_pubkey: &[u8],
    keys: &DeviceKeyHashes,
    certificate: &DeviceCertificateDto,
) -> bool {
    b64_decode(&certificate.signature_b64).is_ok_and(|signature| {
        verify_device_certificate(
            root_pubkey,
            keys,
            certificate.protocol_version,
            certificate.signature_suite,
            &signature,
        )
        .is_ok()
    })
}

/// The part of the server's answer that a keystore keeps.
fn as_kept(shown: DeviceCertificateViewDto) -> DeviceCertificateDto {
    DeviceCertificateDto {
        protocol_version: shown.protocol_version,
        signature_suite: shown.signature_suite,
        signature_b64: shown.signature_b64,
    }
}

/// The certificate that this keystore keeps, if it counts.
pub(crate) fn kept_certificate<'a>(
    ks: &'a LocalKeystoreState,
    keys: &DeviceKeyHashes,
) -> Option<&'a KeptDeviceCertificate> {
    ks.device_certificate()
        .filter(|kept| match ks.root_pubkey() {
            Some(root) => certificate_verifies(&root, keys, &kept.certificate),
            None => kept.on_server,
        })
}

/// The certificate to keep before `hgy device bind` drops the Root seed of a keystore. `None` when
/// the keystore has one, or when its seed isn't that of the agent's Root key `root_pubkey`.
pub(crate) fn sign_before_seed_is_dropped(
    ks: &LocalKeystoreState,
    root_pubkey: Option<&[u8]>,
) -> Result<Option<DeviceCertificateDto>, CliError> {
    if ks.root_seed.is_none() {
        return Ok(None);
    }
    let root = ks.root_identity().map_err(crate::keystore_err)?;
    let keys = own_key_hashes(ks)?;
    if root_pubkey != Some(root.public_key_bytes()) || kept_certificate(ks, &keys).is_some() {
        return Ok(None);
    }
    certify(&root, &keys).map(Some)
}

/// See that this device has a certificate and that the server has it, on a signed-in run. A device
/// whose keystore holds the agent's Root seed signs its own. One that can't prints what to do.
///
/// It runs once per run and after each new sign-in, only against a server that is new enough to
/// know certificates, and for at most [`CHECK_TIMEOUT`]. No failure in it reaches the command: the
/// next run tries again.
pub(crate) async fn check_own_certificate(
    client: &BbaHttpClient,
    session_token: &str,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    passphrase: &[u8],
    signed_in_now: bool,
) {
    if LEFT_TO_COMMAND.load(Ordering::Acquire)
        || (CHECKED.load(Ordering::Acquire) && !signed_in_now)
    {
        return;
    }
    let Ok(origin) = client.validate_transport_policy() else {
        return;
    };
    if !crate::version_skew::server_is_at_least_as_new(&origin) {
        return;
    }
    CHECKED.store(true, Ordering::Release);
    let deadline = Instant::now() + CHECK_TIMEOUT;
    let check = OwnCertificateCheck {
        client,
        session_token,
        ks_path,
        passphrase,
        deadline: Some(deadline),
    };
    let found = tokio::time::timeout_at(deadline, check.run(ks, signed_in_now)).await;
    if let Ok(Ok(OwnCertificate::Missing {
        has_seed_of_another_root,
    })) = found
    {
        print_no_certificate_notice(has_seed_of_another_root);
    }
}

/// [`check_own_certificate`] on request: whatever the server's version, and with its result. It
/// signs in anew, so that a session which the server no longer knows doesn't stop it.
pub(crate) async fn check_and_send(ctx: &mut Ctx<'_>) -> Result<OwnCertificate, CliError> {
    let (client, ks, ks_path, passphrase) = ctx.parts();
    let session_token = client
        .authenticate_device_session(ks, ks_path, passphrase)
        .await?;
    let check = OwnCertificateCheck {
        client,
        session_token: &session_token,
        ks_path,
        passphrase,
        deadline: None,
    };
    check.run(ks, true).await
}

/// Keep `certificate`, which verifies under the agent's Root key `root_pubkey` over this device's
/// keys, and that key with it. Then send it.
pub(crate) async fn keep_and_send(
    ctx: &mut Ctx<'_>,
    root_pubkey: &[u8],
    certificate: DeviceCertificateDto,
) -> Result<OwnCertificate, CliError> {
    let (_, ks, ks_path, passphrase) = ctx.parts();
    let kept = KeptDeviceCertificate {
        certificate,
        on_server: false,
    };
    save_certificate(
        ks,
        ks_path,
        passphrase,
        SAVE_TIMEOUT,
        Some(root_pubkey),
        kept,
    )
    .await?;
    check_and_send(ctx)
        .await
        .or_else(|err| Ok(OwnCertificate::NotSent(err)))
}

struct OwnCertificateCheck<'a> {
    client: &'a BbaHttpClient,
    session_token: &'a str,
    ks_path: &'a Path,
    passphrase: &'a [u8],
    /// When the caller stops waiting, if it does.
    deadline: Option<Instant>,
}

impl OwnCertificateCheck<'_> {
    async fn run(
        &self,
        ks: &mut LocalKeystoreState,
        signed_in_now: bool,
    ) -> Result<OwnCertificate, CliError> {
        let keys = own_key_hashes(ks)?;
        if let Some(kept) = kept_certificate(ks, &keys) {
            if kept.on_server {
                // The server can lose it, for example in a restore from a backup.
                if !signed_in_now || self.shown_by_server(ks).await?.certificate.is_some() {
                    return Ok(OwnCertificate::OnServer);
                }
            }
            let certificate = kept.certificate.clone();
            return self.send_and_keep(ks, None, &keys, certificate).await;
        }

        let shown = self.shown_by_server(ks).await?;
        let shown_root = shown
            .root_pubkey_b64
            .and_then(|key| b64_decode(&key).ok())
            .ok_or_else(|| {
                CliError::local(
                    ErrorCode::InternalError,
                    "the server showed no Root key for this device",
                )
            })?;
        let seed_root = match ks.root_seed {
            Some(_) => Some(ks.root_identity().map_err(crate::keystore_err)?),
            None => None,
        };
        // The server's word is enough only for a key whose seed this keystore holds.
        let agent_root = ks.root_pubkey().unwrap_or_else(|| shown_root.clone());
        let own_root = seed_root
            .as_ref()
            .filter(|root| root.public_key_bytes() == agent_root);
        let certificate = shown.certificate.map(as_kept);
        if let Some(certificate) =
            certificate.filter(|c| certificate_verifies(&agent_root, &keys, c))
        {
            let kept = KeptDeviceCertificate {
                certificate,
                on_server: true,
            };
            self.keep(ks, own_root, kept).await?;
            return Ok(OwnCertificate::OnServer);
        }
        if let Some(root) = own_root {
            let certificate = certify(root, &keys)?;
            return self.send_and_keep(ks, Some(root), &keys, certificate).await;
        }
        Ok(OwnCertificate::Missing {
            has_seed_of_another_root: seed_root.is_some(),
        })
    }

    /// This device as the server shows it to other agents.
    async fn shown_by_server(
        &self,
        ks: &LocalKeystoreState,
    ) -> Result<PublicAgentDeviceKeyDto, CliError> {
        let (agent, device) = own_ids(ks)?;
        let path = format!("/v1/agents/{agent}/devices/{device}");
        self.client
            .send(&ApiRequest::get(&path), Some(self.session_token))
            .await?
            .decode_json()
    }

    /// Send `certificate` to the server, and keep what the server then has. When it didn't arrive,
    /// keep the one that waits.
    async fn send_and_keep(
        &self,
        ks: &mut LocalKeystoreState,
        root: Option<&RootIdentity>,
        keys: &DeviceKeyHashes,
        certificate: DeviceCertificateDto,
    ) -> Result<OwnCertificate, CliError> {
        let (kept, outcome) = match self.send(ks, &certificate).await {
            Ok(shown) => (
                KeptDeviceCertificate {
                    certificate: shown,
                    on_server: true,
                },
                OwnCertificate::OnServer,
            ),
            Err(err) => (
                KeptDeviceCertificate {
                    certificate,
                    on_server: false,
                },
                OwnCertificate::NotSent(err),
            ),
        };
        let agent_root = root.map(|root| root.public_key_bytes().to_vec());
        let agent_root = agent_root.or_else(|| ks.root_pubkey());
        if agent_root.is_some_and(|root| !certificate_verifies(&root, keys, &kept.certificate)) {
            return Err(CliError::local(
                ErrorCode::InternalError,
                "the server answered with a certificate that isn't this device's",
            ));
        }
        if ks.device_certificate() != Some(&kept) {
            self.keep(ks, root, kept).await?;
        }
        Ok(outcome)
    }

    /// Put this device's certificate on the server. The answer is the one that the server keeps:
    /// the first valid one, which can be another signature over the same keys.
    async fn send(
        &self,
        ks: &LocalKeystoreState,
        certificate: &DeviceCertificateDto,
    ) -> Result<DeviceCertificateDto, CliError> {
        let (_, device) = own_ids(ks)?;
        let path = format!("/v1/devices/{device}/certificate");
        let shown: DeviceCertificateViewDto = self
            .client
            .send(
                &ApiRequest::json(Method::PUT, &path, certificate)?,
                Some(self.session_token),
            )
            .await?
            .decode_json()?;
        Ok(as_kept(shown))
    }

    async fn keep(
        &self,
        ks: &mut LocalKeystoreState,
        root: Option<&RootIdentity>,
        kept: KeptDeviceCertificate,
    ) -> Result<(), CliError> {
        let wait = self.deadline.map_or(SAVE_TIMEOUT, |deadline| {
            deadline.saturating_duration_since(Instant::now())
        });
        let root_pubkey = root.map(RootIdentity::public_key_bytes);
        save_certificate(ks, self.ks_path, self.passphrase, wait, root_pubkey, kept).await
    }
}

/// Save `kept`, and the Root public key with it. An error when the keystore stayed busy for `wait`,
/// or holds another device by now.
async fn save_certificate(
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    passphrase: &[u8],
    wait: Duration,
    root_pubkey: Option<&[u8]>,
    kept: KeptDeviceCertificate,
) -> Result<(), CliError> {
    let path = ks_path.to_path_buf();
    let passphrase = zeroize::Zeroizing::new(passphrase.to_vec());
    let root_pubkey = root_pubkey.map(<[u8]>::to_vec);
    let device_id = ks.device_id.clone();
    let hpke_public_key = ks.device.hpke_public_key.clone();
    let saved = crate::blocking_io::run_blocking("keystore certificate save", move || {
        try_update_keystore_if_changed_within(&path, &passphrase, wait, move |latest| {
            let same_device =
                latest.device_id == device_id && latest.device.hpke_public_key == hpke_public_key;
            if same_device {
                if root_pubkey.is_some() {
                    latest.set_root_pubkey(root_pubkey.as_deref());
                }
                latest.set_device_certificate(kept);
            }
            Ok((same_device, same_device))
        })
        .map_err(crate::keystore_err)
    })
    .await?;
    match saved {
        Some((state, true)) => {
            *ks = state;
            Ok(())
        }
        Some((_, false)) => Err(crate::keystore_err(
            "the keystore holds another device now, so the certificate was not kept",
        )),
        None => Err(crate::keystore_err(
            "another hgy run is using the keystore, so the certificate was not kept",
        )),
    }
}

pub(crate) fn own_ids(ks: &LocalKeystoreState) -> Result<(&str, &str), CliError> {
    ks.agent_id
        .as_deref()
        .zip(ks.device_id.as_deref())
        .ok_or_else(|| crate::keystore_err("keystore is not enrolled"))
}

/// Tell the agent once per run that its device has no certificate, and what its owner can do.
fn print_no_certificate_notice(has_seed_of_another_root: bool) {
    if NOTICE_PRINTED.swap(true, Ordering::AcqRel) {
        return;
    }
    let what = if has_seed_of_another_root {
        "this device has no certificate yet, and the Root key in its keystore isn't your agent's."
    } else {
        "this device has no certificate yet."
    };
    let message = format!(
        "{what} Run `hgy device certify` and give your owner the values it prints. From {DEVICE_CERTIFICATES_REQUIRED_FROM}, agents that don't know you yet refuse this device. If the Root backup is lost, this device keeps working with agents that know it: plan a new agent for new contacts."
    );
    let plain = format!("warning: {message}");
    emit_structured(
        StderrLevel::Warn,
        Some("device_not_certified"),
        &message,
        None,
        &plain,
    );
}

/// Parse the value of `--identity`: an agent's identity hash as 96 hex characters.
pub(crate) fn parse_identity_hash(raw: &str) -> Result<[u8; 48], CliError> {
    let hex = raw.trim();
    let invalid = || {
        bad_input(
            "--identity must be the 96 hex characters that `hgy device add` printed for the agent",
        )
    };
    if !hex.is_ascii() || hex.len() != 96 {
        return Err(invalid());
    }
    let mut out = [0u8; 48];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| invalid())?;
    }
    Ok(out)
}

/// The `hgy device bind` command for the computer that made a new device's keys. `--identity` lets
/// that computer check the Root key that the server shows it.
pub(crate) fn bind_command_for_new_device(
    opts: &GlobalOpts,
    agent_id: u64,
    device_id: &str,
    root_pubkey: &[u8],
) -> String {
    let server = crate::cli_app::server_flag_if_needed(opts)
        .map(|flag| format!("{flag} "))
        .unwrap_or_default();
    let agent = format_typed_id(IdKind::Agent, agent_id);
    let device = crate::text_fence::plain_typed_id(IdKind::Device, device_id);
    let identity =
        crate::cmd_item::staging::hex_encode_lower(&agent_identity_hash(agent_id, root_pubkey));
    format!("hgy {server}device bind --agent {agent} --device {device} --identity {identity}")
}

/// The Root public key that a keystore may keep once `hgy device bind` has tied it to `agent_id`.
///
/// - A keystore that already names the agent keeps its key.
/// - Otherwise the key that the server shows counts only when it matches `identity`, or when the
///   keystore holds the seed of exactly that key.
/// - Else there is none. The key of a keystore that names no agent belongs to its own unused Root.
pub(crate) async fn root_pubkey_for_bind(
    client: &BbaHttpClient,
    session_token: &str,
    ks: &LocalKeystoreState,
    agent_id: u64,
    identity: Option<&[u8; 48]>,
) -> Result<Option<Vec<u8>>, CliError> {
    let agent = format_typed_id(IdKind::Agent, agent_id);
    let names_agent = ks.agent_id.as_deref() == Some(agent.as_str());
    let matches_identity = |key: &[u8]| {
        identity.is_none_or(|expected| agent_identity_hash(agent_id, key) == *expected)
    };

    if names_agent && let Some(kept) = ks.root_pubkey() {
        return if matches_identity(&kept) {
            Ok(Some(kept))
        } else {
            Err(identity_mismatch(
                &agent,
                &format!("The Root key of `{agent}` in this keystore doesn't match `--identity`."),
            ))
        };
    }
    let own_seed_key = if names_agent && ks.root_seed.is_some() {
        Some(
            ks.root_identity()
                .map_err(crate::keystore_err)?
                .public_key_bytes()
                .to_vec(),
        )
    } else {
        None
    };
    if identity.is_none() && own_seed_key.is_none() {
        return Ok(None);
    }
    let shown = root_pubkey_shown_by_server(client, session_token, &agent).await?;
    if !matches_identity(&shown) {
        return Err(identity_mismatch(
            &agent,
            &format!("The Root key that hg shows for `{agent}` doesn't match `--identity`."),
        ));
    }
    let trusted = identity.is_some() || own_seed_key.as_deref() == Some(shown.as_slice());
    Ok(trusted.then_some(shown))
}

/// The Root public key that the server shows for `agent`. It is the server's word until something
/// that didn't come from the server confirms it.
async fn root_pubkey_shown_by_server(
    client: &BbaHttpClient,
    session_token: &str,
    agent: &str,
) -> Result<Vec<u8>, CliError> {
    let path = format!("/v1/agents/{agent}/keys");
    let keys: AgentDeviceKeysDto = client
        .send(&ApiRequest::get(&path), Some(session_token))
        .await?
        .decode_json()?;
    shown_root_pubkey(&keys)
}

fn shown_root_pubkey(keys: &AgentDeviceKeysDto) -> Result<Vec<u8>, CliError> {
    b64_decode(&keys.root_pubkey_b64)
        .ok()
        .filter(|key| key.len() == ML_DSA_87_PUBLIC_KEY_BYTES)
        .ok_or_else(|| {
            CliError::local(
                ErrorCode::InternalError,
                "the server returned an invalid Root key for the agent",
            )
        })
}

/// The Root key to check a certificate against that the agent's owner signed: the kept one, else
/// the one that the server shows. The server's word is enough here: the owner's signature verifies
/// only under the owner's Root key.
pub(crate) async fn root_pubkey_to_check_with(ctx: &mut Ctx<'_>) -> Result<Vec<u8>, CliError> {
    if let Some(kept) = ctx.ks.root_pubkey() {
        return Ok(kept);
    }
    let path = format!("/v1/agents/{}/keys", own_ids(&ctx.ks)?.0);
    shown_root_pubkey(&ctx.get_json(&path).await?)
}
