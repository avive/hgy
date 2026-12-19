//! Doc 17 §5.1 test 25: the CLI `ServerCertVerifier` wrapper returns the sanitized, length-capped
//! unverified leaf issuer on `UnknownIssuer` (escaping ANSI/control/CR/LF/bidi characters and
//! capping each field at 128 ASCII-safe bytes), and records the verified leaf issuer on success.

use bba_crypto::{
    MAX_TLS_ISSUER_FIELD_BYTES, PqTlsProfile, build_cli_pq_tls_client_config,
    build_pq_tls_server_config, find_tls_unknown_issuer_error, sanitize_tls_issuer_field,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::{ClientConnection, ServerConnection};
use rustls_pki_types::ServerName;
use std::sync::Arc;

fn make_ca_and_leaf(
    ca_cn: &str,
    ca_org: &str,
) -> Result<(String, String, String), Box<dyn std::error::Error>> {
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, ca_cn);
    ca_dn.push(DnType::OrganizationName, ca_org);
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key)?;

    let mut leaf_params = CertificateParams::new(vec!["hg.test".to_string()])?;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, "hg.test");
    leaf_params.distinguished_name = leaf_dn;
    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
    let leaf = leaf_params.signed_by(&leaf_key, &ca)?;

    Ok((ca.pem(), leaf.pem(), leaf_key.serialize_pem()))
}

fn drive_handshake(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut c_to_s = Vec::new();
    let mut s_to_c = Vec::new();
    for _ in 0..32 {
        while client.wants_write() {
            client.write_tls(&mut c_to_s)?;
        }
        if !c_to_s.is_empty() {
            let mut slice = c_to_s.as_slice();
            server.read_tls(&mut slice)?;
            c_to_s.clear();
            server.process_new_packets()?;
        }
        while server.wants_write() {
            server.write_tls(&mut s_to_c)?;
        }
        if !s_to_c.is_empty() {
            let mut slice = s_to_c.as_slice();
            client.read_tls(&mut slice)?;
            s_to_c.clear();
            client.process_new_packets()?;
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    Err("TLS handshake did not converge".into())
}

#[test]
fn tls_issuer_recording_verifier_reports_sanitized_unverified_and_verified_issuers() {
    // 1. Direct sanitizer unit checks: ANSI escapes, CR/LF, bidi controls, and >128-byte cap.
    let hostile = format!("\x1b[31mEvil\r\nCA\u{202e}spoof{}", "X".repeat(200));
    let sanitized = sanitize_tls_issuer_field(&hostile).expect("non-empty sanitized field");
    assert!(sanitized.is_ascii(), "sanitized issuer must be pure ASCII");
    assert!(
        sanitized.len() <= MAX_TLS_ISSUER_FIELD_BYTES,
        "sanitized issuer must fit in 128 bytes (got {})",
        sanitized.len()
    );
    assert!(
        !sanitized.contains('\x1b')
            && !sanitized.contains('\r')
            && !sanitized.contains('\n')
            && !sanitized.contains('\u{202e}'),
        "control and bidi characters must be escaped: {sanitized}"
    );
    assert!(sanitized.ends_with("..."));

    // 2. UnknownIssuer failure returns `TlsUnknownIssuerError` carrying sanitized issuer and
    //    never writes to the verified `issuer_slot`.
    let (ca_pem, leaf_pem, leaf_key_pem) = make_ca_and_leaf(
        "Hatch\x1b[31m\r\nSandbox Egress CA",
        &format!("EgressOrg-{}", "Z".repeat(160)),
    )
    .unwrap();
    let server_cfg = Arc::new(
        build_pq_tls_server_config(
            PqTlsProfile::StrictHybridPq,
            leaf_pem.as_bytes(),
            leaf_key_pem.as_bytes(),
        )
        .unwrap(),
    );

    let untrusted_build =
        build_cli_pq_tls_client_config(PqTlsProfile::StrictHybridPq, None).unwrap();
    let mut client_fail = ClientConnection::new(
        Arc::new(untrusted_build.config),
        ServerName::try_from("hg.test").unwrap(),
    )
    .unwrap();
    let mut server_fail = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();

    let err = drive_handshake(&mut client_fail, &mut server_fail)
        .expect_err("untrusted CA must fail handshake");
    let unknown = find_tls_unknown_issuer_error(err.as_ref())
        .expect("error chain must carry TlsUnknownIssuerError");
    let cn = unknown.issuer.common_name.as_deref().unwrap_or("");
    let org = unknown.issuer.organization.as_deref().unwrap_or("");
    assert!(
        cn.contains("Hatch") && cn.contains("\\x1b") && cn.contains("\\r\\n"),
        "unverified CN must escape control sequences: {cn}"
    );
    assert!(
        org.len() <= MAX_TLS_ISSUER_FIELD_BYTES && org.ends_with("..."),
        "unverified O must be capped at 128 bytes: {org}"
    );
    assert!(
        untrusted_build.issuer_slot.verified_issuer().is_none(),
        "failed handshake must not populate verified issuer slot"
    );

    // 3. Trusted CA succeeds and populates `issuer_slot.verified_issuer()`.
    let (good_ca_pem, good_leaf_pem, good_leaf_key_pem) =
        make_ca_and_leaf("hg test egress CA", "Hyperground Egress").unwrap();
    let good_server_cfg = Arc::new(
        build_pq_tls_server_config(
            PqTlsProfile::StrictHybridPq,
            good_leaf_pem.as_bytes(),
            good_leaf_key_pem.as_bytes(),
        )
        .unwrap(),
    );
    let trusted_build =
        build_cli_pq_tls_client_config(PqTlsProfile::StrictHybridPq, Some(good_ca_pem.as_bytes()))
            .unwrap();
    let mut client_ok = ClientConnection::new(
        Arc::new(trusted_build.config),
        ServerName::try_from("hg.test").unwrap(),
    )
    .unwrap();
    let mut server_ok = ServerConnection::new(good_server_cfg).unwrap();
    drive_handshake(&mut client_ok, &mut server_ok).expect("trusted CA must pass PQ TLS 1.3");
    let verified = trusted_build
        .issuer_slot
        .verified_issuer()
        .expect("verified issuer slot must be populated on success");
    assert_eq!(verified.common_name.as_deref(), Some("hg test egress CA"));
    assert_eq!(verified.organization.as_deref(), Some("Hyperground Egress"));
    // Keep unused `ca_pem` cleanly consumed.
    assert!(!ca_pem.is_empty());
}
