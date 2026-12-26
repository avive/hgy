//! A keystore whose device has its certificate, as each signed-up one has.

#![allow(clippy::expect_used, reason = "test fixture setup")]

use super::shown_keys::certificate_by;
use bba_cli::keystore::{LocalKeystoreState, load_keystore, save_keystore};
use bba_crypto::{DeviceKeyHashes, RootIdentity};
use bba_proto::{DeviceCertificateDto, DeviceCertificateViewDto, b64_encode};
use std::path::Path;

/// Give a keystore that holds its agent's Root seed the certificate of its own device.
pub fn certify_own_device(ks: &mut LocalKeystoreState) -> Result<(), Box<dyn std::error::Error>> {
    let root = ks.root_identity()?;
    certify_device_with_root(ks, &root)
}

/// The keystore of an agent's only device, with its certificate.
pub fn certified_keystore(
    agent_id: &str,
    device_id: &str,
) -> Result<LocalKeystoreState, Box<dyn std::error::Error>> {
    let mut ks = LocalKeystoreState::generate("certified")?;
    ks.agent_id = Some(agent_id.to_string());
    ks.device_id = Some(device_id.to_string());
    certify_own_device(&mut ks)?;
    Ok(ks)
}

/// Give a keystore file that holds its agent's Root seed the certificate of its own device.
pub fn certify_saved_keystore(
    path: &Path,
    passphrase: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut ks = load_keystore(path, passphrase.as_bytes())?;
    certify_own_device(&mut ks)?;
    save_keystore(path, passphrase.as_bytes(), &ks)?;
    Ok(())
}

/// Give a keystore that holds no Root seed the certificate that its agent's Root signed for its
/// device, as `hgy device add --out-keystore` and `hgy device recover` leave it.
pub fn certify_device_with_root(
    ks: &mut LocalKeystoreState,
    root: &RootIdentity,
) -> Result<(), Box<dyn std::error::Error>> {
    let keys = DeviceKeyHashes::of_keys(
        ks.device_signer()?.public_key_bytes(),
        ks.device.hpke_suite,
        &ks.device.hpke_public_key,
    );
    let signature = root.certify_device_keys(&keys)?;
    ks.keep_certificate(
        root.public_key_bytes(),
        DeviceCertificateDto {
            signature_b64: b64_encode(&signature),
            ..Default::default()
        },
    );
    Ok(())
}

/// The certificate of the device of `ks` by the Root key in it, as the server hands it out.
pub fn certificate_of(ks: &LocalKeystoreState) -> DeviceCertificateViewDto {
    let root = ks.root_identity().expect("Root key");
    let device = ks.device_signer().expect("device key");
    certificate_by(
        &root,
        device.public_key_bytes(),
        (ks.device.hpke_suite, &ks.device.hpke_public_key),
    )
}

/// Give a new keystore what `hgy device add --out-keystore` gives one: its agent, the server and the
/// certificate of its device. So `hgy device bind` needs no `--identity`.
pub fn stage_for_bind(
    keystore: &Path,
    passphrase_file: &Path,
    agent_id: &str,
    server_url: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    stage(keystore, passphrase_file, agent_id, server_url, None)
}

/// As [`stage_for_bind`], for a device that doesn't hold its agent's Root seed: `root` certifies it.
pub fn stage_for_bind_by(
    root: &RootIdentity,
    keystore: &Path,
    passphrase_file: &Path,
    agent_id: &str,
    server_url: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    stage(keystore, passphrase_file, agent_id, server_url, Some(root))
}

fn stage(
    keystore: &Path,
    passphrase_file: &Path,
    agent_id: &str,
    server_url: &str,
    root: Option<&RootIdentity>,
) -> Result<(), Box<dyn std::error::Error>> {
    let passphrase = std::fs::read_to_string(passphrase_file)?;
    let passphrase = passphrase.trim_end_matches(['\r', '\n']).as_bytes();
    let mut ks = load_keystore(keystore, passphrase)?;
    ks.agent_id = Some(agent_id.to_string());
    ks.bind_trusted_origin(server_url, true)?;
    match root {
        Some(root) => {
            ks.root_seed = None;
            certify_device_with_root(&mut ks, root)?;
        }
        None => certify_own_device(&mut ks)?,
    }
    save_keystore(keystore, passphrase, &ks)?;
    Ok(())
}
