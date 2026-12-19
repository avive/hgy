//! Doc 17 §5.1 test 23: a committed copy of Debian's real `ca-certificates.crt` loads whole via
//! `read_cli_tls_ca_pem_file` and `build_cli_pq_tls_client_config`, while `read_tls_ca_pem_file`
//! still refuses it under the server's 64 KiB cap.

use bba_crypto::{
    MAX_TLS_CA_PEM_BYTES, PqTlsProfile, build_cli_pq_tls_client_config, read_cli_tls_ca_pem_file,
    read_tls_ca_pem_file,
};
use std::path::PathBuf;

#[test]
fn tls_ca_file_real_debian_system_bundle_loads_whole() {
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/debian-ca-certificates.crt");
    assert!(
        fixture.is_file(),
        "missing Debian CA fixture at {}",
        fixture.display()
    );

    let bytes = read_cli_tls_ca_pem_file(&fixture).expect("CLI reader must accept Debian bundle");
    assert!(
        bytes.len() as u64 > MAX_TLS_CA_PEM_BYTES,
        "fixture must exceed 64 KiB server cap (got {} bytes)",
        bytes.len()
    );

    // Server reader still rejects it under 64 KiB.
    assert!(
        read_tls_ca_pem_file(&fixture).is_err(),
        "server reader must continue rejecting >64 KiB bundles"
    );

    let built = build_cli_pq_tls_client_config(PqTlsProfile::StrictHybridPq, Some(&bytes))
        .expect("CLI TLS config must load real Debian ca-certificates.crt whole");
    assert!(
        built.issuer_slot.verified_issuer().is_none(),
        "fresh client has not completed a handshake yet"
    );
}
