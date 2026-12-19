//! Doc 17 §5.1 test 22: `build_cli_pq_tls_client_config` loads 1,000 certificates and refuses
//! 1,001 naming the cap.

use bba_crypto::{MAX_CLI_TLS_CA_CERTS, PqTlsProfile, build_cli_pq_tls_client_config};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

fn small_ca_pem() -> Result<String, Box<dyn std::error::Error>> {
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = params.self_signed(&key)?;
    Ok(cert.pem())
}

#[test]
fn tls_ca_file_certificate_count_cap_allows_1000_and_refuses_1001() {
    let single_pem = small_ca_pem().unwrap();
    // Keep total bundle size under 1 MiB even with 1,001 copies (~600 bytes each -> ~600 KB).
    let bundle_1000 = single_pem.repeat(MAX_CLI_TLS_CA_CERTS);
    let bundle_1001 = single_pem.repeat(MAX_CLI_TLS_CA_CERTS + 1);

    let built =
        build_cli_pq_tls_client_config(PqTlsProfile::StrictHybridPq, Some(bundle_1000.as_bytes()))
            .expect("1,000 certificates under 1 MiB must load cleanly");
    assert!(built.skipped_cert_warnings.is_empty());

    let err =
        build_cli_pq_tls_client_config(PqTlsProfile::StrictHybridPq, Some(bundle_1001.as_bytes()))
            .err()
            .expect("1,001 certificates must be refused")
            .to_string();
    assert!(
        err.contains(&MAX_CLI_TLS_CA_CERTS.to_string()),
        "certificate count error must name cap ({MAX_CLI_TLS_CA_CERTS}): {err}"
    );
}
