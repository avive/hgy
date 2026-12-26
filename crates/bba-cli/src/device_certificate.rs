//! Device certificates, and the agent's Root public key in this device's keystore.
//!
//! The Root key signs a certificate for each of the agent's devices, over the device's public keys.
//! `hgy signup`, `device add` and `device recover` have the Root itself: they sign the certificate,
//! send it with the device, and keep it with the Root's public key in the device's keystore.
//!
//! The kept Root key is what this device checks its agent's certificates against, so it must not
//! come from the server's word alone. `hgy device bind` often doesn't have the Root. Its rule is in
//! [`kept_for_bind`] and [`shown_for_bind`].

use crate::GlobalOpts;
use crate::bad_input;
use crate::blocking_io::run_blocking;
use crate::client::{ApiRequest, BbaHttpClient, CliError, CliResultExt as _};
use crate::key_check::refusal::{identity_mismatch, no_certificate_for_bind};
use crate::keystore::LocalKeystoreState;
use bba_crypto::{
    DeviceKeyHashes, ML_DSA_87_PUBLIC_KEY_BYTES, RootIdentity, agent_identity_hash,
    verify_device_certificate,
};
use bba_proto::{
    CipherSuiteId, DeviceCertificateDto, ErrorCode, IdKind, PublicAgentDeviceKeyDto, b64_decode,
    b64_encode, format_typed_id,
};

/// Sign the certificate of the device with these public keys.
pub(crate) fn sign_device_certificate(
    root: &RootIdentity,
    signing_pubkey: &[u8],
    hpke_suite: CipherSuiteId,
    hpke_pubkey: &[u8],
) -> Result<DeviceCertificateDto, CliError> {
    let keys = DeviceKeyHashes::of_keys(signing_pubkey, hpke_suite, hpke_pubkey);
    let signature = root.certify_device_keys(&keys).internal_err()?;
    Ok(DeviceCertificateDto {
        signature_b64: b64_encode(&signature),
        ..Default::default()
    })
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

/// What a keystore keeps of its device's place under the agent's Root key.
pub(crate) struct DeviceProofForBind {
    pub(crate) root_pubkey: Vec<u8>,
    pub(crate) certificate: DeviceCertificateDto,
}

/// What `hgy device bind` leaves in a keystore that names the agent already. `None` for a keystore
/// that names no agent: the Root key in it is its own unused one, so `--identity` has to say which
/// key is the agent's.
pub(crate) fn kept_for_bind(
    ks: &LocalKeystoreState,
    agent_id: u64,
    identity: Option<&[u8; 48]>,
) -> Result<Option<DeviceProofForBind>, CliError> {
    let agent = format_typed_id(IdKind::Agent, agent_id);
    if ks.agent_id.as_deref() == Some(agent.as_str())
        && let Some((root_pubkey, certificate)) = ks.root_pubkey().zip(ks.device_certificate())
    {
        if identity.is_some_and(|hash| agent_identity_hash(agent_id, &root_pubkey) != *hash) {
            return Err(identity_mismatch(
                &agent,
                &format!("The Root key of `{agent}` in this keystore doesn't match `--identity`."),
            ));
        }
        return Ok(Some(DeviceProofForBind {
            root_pubkey,
            certificate: certificate.clone(),
        }));
    }
    if identity.is_none() {
        return Err(bad_input(
            "--identity <96 hex> is required: this keystore doesn't hold the agent's Root key yet",
        )
        .with_hint("run the whole `hgy device bind` command that `hgy device add` printed"));
    }
    Ok(None)
}

/// The agent's Root key and this device's certificate as the server shows them, once
/// [`check_shown_for_bind`] accepts them.
pub(crate) async fn shown_for_bind(
    client: &BbaHttpClient,
    session_token: &str,
    ks: &LocalKeystoreState,
    (agent_id, device_id): (u64, u64),
    identity: &[u8; 48],
) -> Result<DeviceProofForBind, CliError> {
    let agent = format_typed_id(IdKind::Agent, agent_id);
    let device = format_typed_id(IdKind::Device, device_id);
    let path = format!("/v1/agents/{agent}/devices/{device}");
    let shown: PublicAgentDeviceKeyDto = client
        .send(&ApiRequest::get(&path), Some(session_token))
        .await?
        .decode_json()?;
    let (ks, identity) = (ks.clone(), *identity);
    run_blocking("check this device's certificate", move || {
        check_shown_for_bind(&ks, (agent_id, device_id), shown, &identity)
    })
    .await
}

/// The Root key counts only when it matches `identity`, and the certificate only when that key
/// signed it over the keys of this keystore.
fn check_shown_for_bind(
    ks: &LocalKeystoreState,
    (agent_id, device_id): (u64, u64),
    shown: PublicAgentDeviceKeyDto,
    identity: &[u8; 48],
) -> Result<DeviceProofForBind, CliError> {
    let agent = format_typed_id(IdKind::Agent, agent_id);
    let device = format_typed_id(IdKind::Device, device_id);
    let root_pubkey = shown
        .root_pubkey_b64
        .and_then(|key| b64_decode(&key).ok())
        .filter(|key| key.len() == ML_DSA_87_PUBLIC_KEY_BYTES)
        .ok_or_else(|| {
            CliError::local(
                ErrorCode::InternalError,
                "the server returned an invalid Root key for the agent",
            )
        })?;
    if agent_identity_hash(agent_id, &root_pubkey) != *identity {
        return Err(identity_mismatch(
            &agent,
            &format!("The Root key that hg shows for `{agent}` doesn't match `--identity`."),
        ));
    }
    let signer = ks.device_signer().map_err(crate::keystore_err)?;
    let keys = DeviceKeyHashes::of_keys(
        signer.public_key_bytes(),
        ks.device.hpke_suite,
        &ks.device.hpke_public_key,
    );
    let certificate = shown.certificate.filter(|shown| {
        b64_decode(&shown.signature_b64).is_ok_and(|signature| {
            verify_device_certificate(
                &root_pubkey,
                &keys,
                shown.protocol_version,
                shown.signature_suite,
                &signature,
            )
            .is_ok()
        })
    });
    let Some(certificate) = certificate else {
        return Err(no_certificate_for_bind(&agent, &device));
    };
    Ok(DeviceProofForBind {
        root_pubkey,
        certificate: DeviceCertificateDto {
            protocol_version: certificate.protocol_version,
            signature_suite: certificate.signature_suite,
            signature_b64: certificate.signature_b64,
        },
    })
}
