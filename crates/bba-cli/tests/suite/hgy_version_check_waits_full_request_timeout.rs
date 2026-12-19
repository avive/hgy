//! Verifies `hgy version --check` uses one overall 15-second request deadline across response
//! headers and body reads: a server answering after 5 seconds succeeds with `status: "current"`,
//! while a server that sends headers after 4 seconds and then stalls the body aborts at the single
//! 15-second overall deadline rather than waiting two separate timeouts.

use crate::common::https_test_server::{proxy_temp_dir, run_hgy_clean, write_private_file};
use bba_crypto::{PqTlsProfile, build_pq_tls_server_config};
use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use serde_json::Value;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

type TestResult = Result<(), Box<dyn std::error::Error>>;

enum SlowProbeMode {
    /// Wait `delay` before sending a valid `200 OK` `/v1` JSON response.
    DelayedSuccess(Duration),
    /// Wait `header_delay`, send `200 OK` headers advertising a 4 KiB body, and stall forever.
    HeadersThenStallBody(Duration),
}

struct SlowTlsServer {
    addr: SocketAddr,
    ca_path: PathBuf,
    tasks: JoinSet<()>,
}

impl SlowTlsServer {
    async fn start(
        dir: &std::path::Path,
        mode: SlowProbeMode,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "hg slow probe CA");
        ca_dn.push(DnType::OrganizationName, "Hyperground Test");
        ca_params.distinguished_name = ca_dn;
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
        let ca = CertifiedIssuer::self_signed(ca_params, ca_key)?;

        let mut leaf_params = CertificateParams::new(vec!["127.0.0.1".to_string()])?;
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let mut leaf_dn = DistinguishedName::new();
        leaf_dn.push(DnType::CommonName, "127.0.0.1");
        leaf_params.distinguished_name = leaf_dn;
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
        let leaf = leaf_params.signed_by(&leaf_key, &ca)?;

        let ca_path = dir.join("slow-ca.pem");
        write_private_file(&ca_path, ca.pem().as_bytes())?;

        let mut tls_cfg = build_pq_tls_server_config(
            PqTlsProfile::StrictHybridPq,
            leaf.pem().as_bytes(),
            leaf_key.serialize_pem().as_bytes(),
        )?;
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let mode = Arc::new(mode);

        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut conns = JoinSet::new();
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let mode = Arc::clone(&mode);
                conns.spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut req_buf = vec![0u8; 4096];
                    let _ = tls.read(&mut req_buf).await;
                    match *mode {
                        SlowProbeMode::DelayedSuccess(delay) => {
                            tokio::time::sleep(delay).await;
                            let body = br#"{"service":"hyperground","api_version":"v1"}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\n\
                                 Content-Type: application/json\r\n\
                                 Hg-Server-Version: {HGY_LATEST}\r\n\
                                 Hgy-Latest-Version: {HGY_LATEST}\r\n\
                                 Hgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\n\
                                 Content-Length: {}\r\n\
                                 Connection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = tls.write_all(resp.as_bytes()).await;
                            let _ = tls.write_all(body).await;
                            let _ = tls.flush().await;
                        }
                        SlowProbeMode::HeadersThenStallBody(header_delay) => {
                            tokio::time::sleep(header_delay).await;
                            let head = format!(
                                "HTTP/1.1 200 OK\r\n\
                                 Content-Type: application/json\r\n\
                                 Hg-Server-Version: {HGY_LATEST}\r\n\
                                 Hgy-Latest-Version: {HGY_LATEST}\r\n\
                                 Hgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\n\
                                 Content-Length: 4096\r\n\
                                 Connection: close\r\n\r\n\
                                 {{\"partial\":true"
                            );
                            let _ = tls.write_all(head.as_bytes()).await;
                            let _ = tls.flush().await;
                            tokio::time::sleep(Duration::from_secs(60)).await;
                        }
                    }
                });
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        Ok(Self {
            addr,
            ca_path,
            tasks,
        })
    }

    async fn shutdown(mut self) {
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
    }
}

#[tokio::test]
async fn hgy_version_check_waits_full_request_timeout_and_shares_single_deadline() -> TestResult {
    let dir = proxy_temp_dir("h3-single-deadline")?;

    // 1. Server answering after 5 seconds succeeds cleanly with `status: "current"`.
    let slow_ok = SlowTlsServer::start(
        &dir.join("ok"),
        SlowProbeMode::DelayedSuccess(Duration::from_secs(5)),
    )
    .await?;
    let ok_url = format!("https://{}", slow_ok.addr);
    let ok_ca = slow_ok.ca_path.to_string_lossy().into_owned();

    let t0 = Instant::now();
    let out_ok = run_hgy_clean(
        &dir,
        &["--json", "--server", &ok_url, "version", "--check"],
        &[("HGY_TLS_CA_FILE", &ok_ca)],
    )
    .await?;
    let ok_elapsed = t0.elapsed();
    assert!(
        out_ok.status.success(),
        "5s delayed version --check must succeed (took {ok_elapsed:?}); stderr={}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    assert!(
        ok_elapsed >= Duration::from_secs(4),
        "expected >=4s wait for delayed server, got {ok_elapsed:?}"
    );
    let ok_json: Value = serde_json::from_slice(&out_ok.stdout)?;
    assert_eq!(ok_json["server"]["status"].as_str(), Some("current"));
    assert!(
        ok_json["network"]["issuer"]
            .as_str()
            .is_some_and(|i| i.contains("hg slow probe CA")),
        "expected verified issuer: {ok_json}"
    );
    slow_ok.shutdown().await;

    // 2. Server sending headers after 4 seconds and then stalling the body forever must abort at
    //    the single 15-second overall deadline (~15s total, strictly below 4s + 15s = 19s and
    //    nowhere near 2 * 15s = 30s).
    let stall_srv = SlowTlsServer::start(
        &dir.join("stall"),
        SlowProbeMode::HeadersThenStallBody(Duration::from_secs(4)),
    )
    .await?;
    let stall_url = format!("https://{}", stall_srv.addr);
    let stall_ca = stall_srv.ca_path.to_string_lossy().into_owned();

    let t1 = Instant::now();
    let out_stall = run_hgy_clean(
        &dir,
        &["--json", "--server", &stall_url, "version", "--check"],
        &[("HGY_TLS_CA_FILE", &stall_ca), ("HGY_CONNECT_RETRIES", "0")],
    )
    .await?;
    let stall_elapsed = t1.elapsed();
    assert!(
        !out_stall.status.success(),
        "stalled body must fail at overall deadline"
    );
    assert!(
        stall_elapsed >= Duration::from_secs(14) && stall_elapsed < Duration::from_secs(19),
        "expected single 15s overall deadline across 4s headers + body stall (not 4s+15s=19s or 2x=30s), got {stall_elapsed:?}"
    );
    let err_json: Value = serde_json::from_slice(&out_stall.stderr)?;
    assert_eq!(err_json["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
    assert!(
        err_json["details"]["network"]["issuer"]
            .as_str()
            .is_some_and(|i| i.contains("hg slow probe CA")),
        "TLS completed before body stall so details.network.issuer should carry verified issuer: {err_json}"
    );

    stall_srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
