//! Doc 17 §5.1 test 24: `build_cli_pq_tls_client_config` skips one unaddable certificate with a
//! warning naming its 1-based position and refuses a bundle with zero addable certificates, while
//! server `build_pq_tls_client_config` still fails closed on the first unaddable certificate.

use bba_crypto::{PqTlsProfile, build_cli_pq_tls_client_config, build_pq_tls_client_config};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

fn valid_ca_pem() -> Result<String, Box<dyn std::error::Error>> {
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = params.self_signed(&key)?;
    Ok(cert.pem())
}

/// Well-formed PEM block whose DER body is not a valid X.509 certificate, so `pem_slice_iter`
/// yields a `CertificateDer` that `RootCertStore::add` rejects.
const UNADDABLE_CERT_PEM: &str =
    "-----BEGIN CERTIFICATE-----\nAAECAwQFBgc=\n-----END CERTIFICATE-----\n";

#[test]
fn tls_ca_file_unaddable_certificate_skipped_with_warning_for_cli_but_refused_for_server() {
    let good = valid_ca_pem().unwrap();

    // 1. Mixed bundle: cert #1 valid, cert #2 unaddable -> CLI succeeds with 1 warning naming #2.
    let mixed = format!("{good}{UNADDABLE_CERT_PEM}");
    let cli_built =
        build_cli_pq_tls_client_config(PqTlsProfile::StrictHybridPq, Some(mixed.as_bytes()))
            .expect("CLI must skip one unaddable cert when another cert succeeds");
    assert_eq!(
        cli_built.skipped_cert_warnings.len(),
        1,
        "expected exactly 1 skipped-cert warning: {:?}",
        cli_built.skipped_cert_warnings
    );
    assert!(
        cli_built.skipped_cert_warnings[0].contains("#2"),
        "warning must name 1-based position #2: {}",
        cli_built.skipped_cert_warnings[0]
    );

    // 2. Same mixed bundle MUST still fail closed on server `build_pq_tls_client_config`.
    assert!(
        build_pq_tls_client_config(PqTlsProfile::StrictHybridPq, Some(mixed.as_bytes())).is_err(),
        "server build_pq_tls_client_config must fail closed on first unaddable certificate"
    );

    // 3. Bundle with ZERO addable certificates MUST fail closed on CLI too.
    let zero_addable_err = build_cli_pq_tls_client_config(
        PqTlsProfile::StrictHybridPq,
        Some(UNADDABLE_CERT_PEM.as_bytes()),
    )
    .err()
    .expect("zero addable certs must be refused")
    .to_string();
    assert!(
        zero_addable_err.contains("zero usable X.509 certificates"),
        "unexpected error for zero addable certs: {zero_addable_err}"
    );
}
