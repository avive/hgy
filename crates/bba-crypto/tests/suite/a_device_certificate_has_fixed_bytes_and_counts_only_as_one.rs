//! A device certificate signs fixed bytes, and a signature made for anything else isn't one.
//!
//! The certificate is also signed by `openssl` on a computer without `hgy`, and it is kept for
//! good, so a changed byte would make every certificate that exists invalid.
//!
//! `STATEMENT_HEX` and the signature were made outside this crate: the public keys and the
//! signature with OpenSSL 4.1.1 from the seeds below (`openssl pkeyutl -sign -rawin`, the
//! deterministic form), and the statement with a script that follows the layout in
//! `docs/crypto-and-auth-spec.md` §3.1. One field stands on each line: the label and a zero byte,
//! the version and the signature suite, the hash of the signing key, the HPKE suite, the hash of
//! the HPKE key.

use bba_crypto::{
    CryptoError, DeviceAuthRequest, DeviceKeyHashes, ML_DSA_87_SIGNATURE_BYTES, PROTOCOL_VERSION,
    RootIdentity, canonical_device_public_cert_v1_bytes, sha384, verify_device_auth_cert,
    verify_device_certificate,
};
use bba_proto::{CipherSuiteId, b64_decode};

const STATEMENT_HEX: &str = "\
    6262612d6465766963652d7075626c69632d636572742d763100\
    00010101\
    48603ca46f3074bfb1d6d891a32e6453a11fa584c2f0029f3e8d52ccc32470c0fb2658eea7a18b39b7a7dd09eb8cddfc\
    0301\
    2edabd89d0cdc586d01ab6be1e3d46547a2a6e834514e038f88e25df8ae4d9bb916ada43450da250a4d28d4ce112d37f\
";

const SIGNED_BY_OPENSSL_B64: &str =
    include_str!("../fixtures/device_certificate_signed_by_openssl.b64");

const SUITE: CipherSuiteId = CipherSuiteId::MlDsa87;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// One agent's Root key and the public keys of one of its devices.
struct Fixture {
    root: RootIdentity,
    other_root: RootIdentity,
    signing_pubkey: Vec<u8>,
    /// 1,216 bytes, the length of an X-Wing public key.
    hpke_pubkey: Vec<u8>,
    keys: DeviceKeyHashes,
}

impl Fixture {
    fn new() -> Result<Self, CryptoError> {
        let signing_pubkey = identity(32)?.public_key_bytes().to_vec();
        let hpke_pubkey: Vec<u8> = (0..1216).map(|i| (i % 251) as u8).collect();
        let keys = DeviceKeyHashes::of_keys(
            &signing_pubkey,
            CipherSuiteId::HpkeXwingChaCha20Poly1305,
            &hpke_pubkey,
        );
        Ok(Self {
            root: identity(0)?,
            other_root: identity(64)?,
            signing_pubkey,
            hpke_pubkey,
            keys,
        })
    }
}

/// The identity whose seed is 32 bytes that count up from `first`.
fn identity(first: u8) -> Result<RootIdentity, CryptoError> {
    RootIdentity::from_seed(std::array::from_fn(|i| first + i as u8))
}

fn verify(root: &RootIdentity, keys: &DeviceKeyHashes, sig: &[u8]) -> Result<(), CryptoError> {
    verify_device_certificate(root.public_key_bytes(), keys, PROTOCOL_VERSION, SUITE, sig)
}

#[test]
fn the_signed_bytes_are_the_documented_128() -> TestResult {
    let bytes =
        canonical_device_public_cert_v1_bytes(PROTOCOL_VERSION, SUITE, &Fixture::new()?.keys);
    assert_eq!(bytes.len(), 128);
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, STATEMENT_HEX);
    Ok(())
}

#[test]
fn a_signature_that_openssl_made_from_the_same_seed_verifies() -> TestResult {
    let f = Fixture::new()?;
    let signature = b64_decode(SIGNED_BY_OPENSSL_B64.trim())?;
    assert_eq!(signature.len(), ML_DSA_87_SIGNATURE_BYTES);
    verify(&f.root, &f.keys, &signature)?;
    Ok(())
}

#[test]
fn a_certificate_verifies_only_for_its_own_keys_and_its_own_root() -> TestResult {
    let f = Fixture::new()?;
    let signature = f.root.certify_device_keys(&f.keys)?;
    verify(&f.root, &f.keys, &signature)?;

    let other_signing_key = DeviceKeyHashes {
        signing_pubkey_sha384: sha384(f.other_root.public_key_bytes()),
        ..f.keys
    };
    let other_hpke_key = DeviceKeyHashes {
        hpke_pubkey_sha384: sha384(b"another HPKE key"),
        ..f.keys
    };
    let other_hpke_suite = DeviceKeyHashes {
        hpke_suite: CipherSuiteId::HpkeMlKem1024P384Aes256Gcm,
        ..f.keys
    };
    for changed in [other_signing_key, other_hpke_key, other_hpke_suite] {
        assert!(matches!(
            verify(&f.root, &changed, &signature),
            Err(CryptoError::MlDsaVerify)
        ));
    }
    assert!(matches!(
        verify(&f.other_root, &f.keys, &signature),
        Err(CryptoError::MlDsaVerify)
    ));
    Ok(())
}

#[test]
fn a_version_or_a_suite_that_is_not_known_is_refused() -> TestResult {
    let f = Fixture::new()?;
    let signature = f.root.certify_device_keys(&f.keys)?;
    let root_pubkey = f.root.public_key_bytes();
    assert!(matches!(
        verify_device_certificate(root_pubkey, &f.keys, 2, SUITE, &signature),
        Err(CryptoError::UnsupportedProtocolVersion(2))
    ));
    let reserved = CipherSuiteId::SlhDsaReserved;
    assert!(matches!(
        verify_device_certificate(root_pubkey, &f.keys, PROTOCOL_VERSION, reserved, &signature),
        Err(CryptoError::UnsupportedSuite(suite)) if suite == reserved
    ));
    Ok(())
}

#[test]
fn an_enrollment_signature_and_a_certificate_never_count_as_each_other() -> TestResult {
    let f = Fixture::new()?;
    let certificate = f.root.certify_device_keys(&f.keys)?;
    let mut enrollment = f.root.authorize_device(DeviceAuthRequest {
        agent_id: 42,
        device_id: 0,
        label: "laptop".into(),
        device_signing_pubkey: f.signing_pubkey.clone(),
        device_hpke_suite: f.keys.hpke_suite,
        device_hpke_pubkey: f.hpke_pubkey.clone(),
        issued_at_ms: 1_798_000_000_000,
    })?;
    verify_device_auth_cert(f.root.public_key_bytes(), &enrollment)?;
    assert!(verify(&f.root, &f.keys, &enrollment.root_signature).is_err());

    enrollment.root_signature = certificate;
    assert!(verify_device_auth_cert(f.root.public_key_bytes(), &enrollment).is_err());
    Ok(())
}
