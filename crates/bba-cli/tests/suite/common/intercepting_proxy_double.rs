//! TLS-intercepting HTTP `CONNECT` proxy test double (`docs/design/17-agent-computers.md` §5.1).
//!
//! Accepts `CONNECT <host>:<port> HTTP/1.1`, terminates TLS downstream using an ephemeral test
//! egress CA (issuing a leaf certificate for `hg.test` with configurable issuer `CN`/`O` —
//! including hostile control characters or long fields — and either strict PQ TLS 1.3 or
//! classical-only TLS 1.3 key exchange), and opens a strict PQ TLS 1.3 connection onward to
//! [`super::https_test_server::HttpsTestServer`].

#![allow(
    dead_code,
    reason = "shared TLS-intercepting proxy double used across H5, H3, and H10 test suites"
)]

use super::https_test_server::write_private_file;
use bba_crypto::{PqTlsProfile, build_pq_tls_client_config, build_pq_tls_server_config};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_rustls::rustls::pki_types::pem::PemObject as _;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio_rustls::rustls::{ServerConfig, crypto::aws_lc_rs, version};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Configuration for [`InterceptingProxyDouble::start`].
#[derive(Debug, Clone)]
pub struct InterceptingProxyConfig {
    /// Local upstream [`super::https_test_server::HttpsTestServer`] address to forward into.
    pub forward_to: SocketAddr,
    /// Upstream server CA PEM bytes so the proxy opens a verified PQ TLS 1.3 leg to origin.
    pub upstream_ca_pem: Vec<u8>,
    /// Upstream SNI hostname (defaults to `"hg.test"`).
    pub upstream_sni: String,
    /// Downstream interception CA issuer Common Name (`CN`).
    pub issuer_common_name: String,
    /// Optional downstream interception CA issuer Organization (`O`).
    pub issuer_organization: Option<String>,
    /// When `true`, offer only classical TLS 1.3 key exchange (`X25519` / `SECP256R1`) on the
    /// client-facing leg so tests prove `hgy` still refuses classical-only intercepting gateways.
    pub classical_only_downstream: bool,
    /// Optional artificial delay before completing the proxied TLS leg (simulates slow
    /// cloud/vendor TLS-intercepting proxies that take several seconds to answer).
    pub connect_delay: Option<Duration>,
}

impl InterceptingProxyConfig {
    pub fn for_origin(forward_to: SocketAddr, upstream_ca_pem: Vec<u8>) -> Self {
        Self {
            forward_to,
            upstream_ca_pem,
            upstream_sni: "hg.test".to_string(),
            issuer_common_name: "hg test egress CA".to_string(),
            issuer_organization: Some("Hyperground Test Egress".to_string()),
            classical_only_downstream: false,
            connect_delay: None,
        }
    }
}

/// Running TLS-intercepting HTTP `CONNECT` proxy double bound to `127.0.0.1:0`.
pub struct InterceptingProxyDouble {
    addr: SocketAddr,
    ca_pem: String,
    ca_pem_path: PathBuf,
    connect_count: Arc<AtomicUsize>,
    downstream_tls_failures: Arc<AtomicUsize>,
    tasks: JoinSet<()>,
}

impl InterceptingProxyDouble {
    pub async fn start(
        ca_dir: &Path,
        config: InterceptingProxyConfig,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let (ca_pem, leaf_pem, leaf_key_pem) = generate_egress_ca_and_leaf(
            &config.issuer_common_name,
            config.issuer_organization.as_deref(),
        )?;
        let ca_pem_path = ca_dir.join("egress-ca.pem");
        write_private_file(&ca_pem_path, ca_pem.as_bytes())?;

        let mut downstream_cfg = if config.classical_only_downstream {
            build_classical_only_server_config(leaf_pem.as_bytes(), leaf_key_pem.as_bytes())?
        } else {
            build_pq_tls_server_config(
                PqTlsProfile::StrictHybridPq,
                leaf_pem.as_bytes(),
                leaf_key_pem.as_bytes(),
            )?
        };
        // Serve HTTP/1.1 inside the intercepted TLS tunnel so bytes stream transparently to the
        // HTTP/1.1 upstream test server.
        downstream_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let downstream_acceptor = TlsAcceptor::from(Arc::new(downstream_cfg));

        let mut upstream_cfg = build_pq_tls_client_config(
            PqTlsProfile::StrictHybridPq,
            Some(&config.upstream_ca_pem),
        )?;
        upstream_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let upstream_connector = TlsConnector::from(Arc::new(upstream_cfg));
        let upstream_sni = ServerName::try_from(config.upstream_sni.clone())?;
        let forward_to = config.forward_to;
        let connect_delay = config.connect_delay;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let connect_count = Arc::new(AtomicUsize::new(0));
        let downstream_tls_failures = Arc::new(AtomicUsize::new(0));
        let count_for_task = Arc::clone(&connect_count);
        let failures_for_task = Arc::clone(&downstream_tls_failures);

        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            while let Ok((client, _)) = listener.accept().await {
                let count = Arc::clone(&count_for_task);
                let failures = Arc::clone(&failures_for_task);
                let acceptor = downstream_acceptor.clone();
                let connector = upstream_connector.clone();
                let sni = upstream_sni.clone();
                conn_tasks.spawn(async move {
                    handle_intercepting_client(
                        client,
                        forward_to,
                        sni,
                        acceptor,
                        connector,
                        connect_delay,
                        &count,
                        &failures,
                    )
                    .await;
                });
            }
            conn_tasks.abort_all();
            while conn_tasks.join_next().await.is_some() {}
        });

        Ok(Self {
            addr,
            ca_pem,
            ca_pem_path,
            connect_count,
            downstream_tls_failures,
            tasks,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn http_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    pub fn ca_pem_path(&self) -> &Path {
        &self.ca_pem_path
    }

    pub fn connect_count(&self) -> usize {
        self.connect_count.load(Ordering::SeqCst)
    }

    pub fn downstream_tls_failures(&self) -> usize {
        self.downstream_tls_failures.load(Ordering::SeqCst)
    }

    pub async fn shutdown(mut self) {
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "test double connection handler passing upstream target, TLS endpoints, optional delay, and counters"
)]
async fn handle_intercepting_client(
    mut client: TcpStream,
    forward_to: SocketAddr,
    upstream_sni: ServerName<'static>,
    downstream_acceptor: TlsAcceptor,
    upstream_connector: TlsConnector,
    connect_delay: Option<Duration>,
    connect_count: &AtomicUsize,
    downstream_tls_failures: &AtomicUsize,
) {
    let mut head = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    let ok_head = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if head.len() >= 16_384 {
                return false;
            }
            match client.read(&mut byte).await {
                Ok(0) | Err(_) => return false,
                Ok(_) => {
                    head.push(byte[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        return true;
                    }
                }
            }
        }
    })
    .await
    .unwrap_or(false);
    if !ok_head {
        return;
    }

    let head_str = String::from_utf8_lossy(&head);
    let first_line = head_str.lines().next().unwrap_or_default();
    let method = first_line.split_whitespace().next().unwrap_or_default();
    connect_count.fetch_add(1, Ordering::SeqCst);
    if method != "CONNECT" {
        let _ = client
            .write_all(
                b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        let _ = client.shutdown().await;
        return;
    }

    if let Some(delay) = connect_delay {
        tokio::time::sleep(delay).await;
    }

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
        || client.flush().await.is_err()
    {
        return;
    }

    let Ok(mut downstream_tls) = downstream_acceptor.accept(client).await else {
        downstream_tls_failures.fetch_add(1, Ordering::SeqCst);
        return;
    };

    let Ok(upstream_tcp) = TcpStream::connect(forward_to).await else {
        return;
    };
    let Ok(mut upstream_tls) = upstream_connector.connect(upstream_sni, upstream_tcp).await else {
        return;
    };

    let _ = tokio::io::copy_bidirectional(&mut downstream_tls, &mut upstream_tls).await;
}

fn generate_egress_ca_and_leaf(
    issuer_cn: &str,
    issuer_org: Option<&str>,
) -> Result<(String, String, String), Box<dyn std::error::Error>> {
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, issuer_cn);
    if let Some(org) = issuer_org {
        dn.push(DnType::OrganizationName, org);
    }
    ca_params.distinguished_name = dn;
    let ca_key = KeyPair::generate()?;
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key)?;
    let ca_pem = issuer.pem();

    let mut leaf_params = CertificateParams::new(vec![
        "hg.test".to_string(),
        "localhost".to_string(),
        "127.0.0.1".to_string(),
    ])?;
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate()?;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer)?;
    Ok((ca_pem, leaf_cert.pem(), leaf_key.serialize_pem()))
}

fn build_classical_only_server_config(
    cert_chain_pem: &[u8],
    private_key_pem: &[u8],
) -> Result<ServerConfig, Box<dyn std::error::Error>> {
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert_chain_pem).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(private_key_pem)?;
    let mut provider = aws_lc_rs::default_provider();
    provider.cipher_suites = vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1];
    let cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(cfg)
}
