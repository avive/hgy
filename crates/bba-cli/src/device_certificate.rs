//! Device certificates, and the agent's Root public key in this device's keystore.
//!
//! The Root key signs a certificate for each of the agent's devices, over the device's public keys.
//! `hgy signup`, `device add` and `device recover` have the Root itself: they sign the certificate,
//! send it with the device, and keep it with the Root's public key in the device's keystore.
//!
//! The kept Root key is what this device checks its agent's certificates against, so it must not
//! come from the server's word alone. `hgy device bind` often doesn't have the Root. Its rule is
//! [`root_pubkey_for_bind`].

use crate::GlobalOpts;
use crate::bad_input;
use crate::client::{ApiRequest, BbaHttpClient, CliError, CliResultExt as _};
use crate::keystore::LocalKeystoreState;
use bba_crypto::{DeviceKeyHashes, ML_DSA_87_PUBLIC_KEY_BYTES, RootIdentity, agent_identity_hash};
use bba_proto::{
    AgentDeviceKeysDto, CipherSuiteId, DeviceCertificateDto, ErrorCode, ErrorDetailsDto, IdKind,
    b64_decode, b64_encode, format_typed_id,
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
                format!("The Root key of `{agent}` in this keystore doesn't match `--identity`."),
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
            format!("The Root key that hg shows for `{agent}` doesn't match `--identity`."),
        ));
    }
    let trusted = identity.is_some() || own_seed_key.as_deref() == Some(shown.as_slice());
    Ok(trusted.then_some(shown))
}

fn identity_mismatch(agent: &str, what: String) -> CliError {
    let mut err = CliError::local(
        ErrorCode::KeyCheckFailed,
        format!("{what} Nothing was saved."),
    )
    .with_hint(
        "compare the value with the one that `hgy device add` printed; if they are the same, tell your owner",
    );
    err.body.details = Some(Box::new(ErrorDetailsDto {
        reason: Some("identity_mismatch".to_string()),
        object: Some(agent.to_string()),
        ..Default::default()
    }));
    err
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
