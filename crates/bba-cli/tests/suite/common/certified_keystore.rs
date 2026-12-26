//! A keystore whose device has its certificate, as each one has after its first signed-in run.

use bba_cli::keystore::{KeptDeviceCertificate, LocalKeystoreState};
use bba_crypto::{DeviceKeyHashes, RootIdentity};
use bba_proto::{DeviceCertificateDto, b64_encode};

/// Give a keystore that holds its agent's Root seed the certificate of its own device. Without it,
/// `hgy` asks the server about the certificate, which a test that counts requests would see.
pub fn certify_own_device(ks: &mut LocalKeystoreState) -> Result<(), Box<dyn std::error::Error>> {
    let keys = DeviceKeyHashes::of_keys(
        ks.device_signer()?.public_key_bytes(),
        ks.device.hpke_suite,
        &ks.device.hpke_public_key,
    );
    let signature = ks.root_identity()?.certify_device_keys(&keys)?;
    ks.set_device_certificate(KeptDeviceCertificate {
        certificate: DeviceCertificateDto {
            signature_b64: b64_encode(&signature),
            ..Default::default()
        },
        on_server: true,
    });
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
    ks.keep_new_certificate(
        root.public_key_bytes(),
        DeviceCertificateDto {
            signature_b64: b64_encode(&signature),
            ..Default::default()
        },
    );
    Ok(())
}
