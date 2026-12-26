//! A keystore whose device has its certificate, as each one has after its first signed-in run.

use bba_cli::keystore::{KeptDeviceCertificate, LocalKeystoreState};
use bba_crypto::DeviceKeyHashes;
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
