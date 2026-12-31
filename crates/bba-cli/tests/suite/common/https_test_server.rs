//! Shared PQ TLS 1.3 HTTPS test server double for `hgy` proxy and `X-Request-Id` suites
//! (`docs/design/17-agent-computers.md` §5.1).
//!
//! Uses `rcgen` to mint an ephemeral test CA (`hg test root CA`) and a leaf certificate covering
//! `hg.test`, `localhost`, `127.0.0.1`, `0.0.0.0`, and `::1`, then serves HTTP/1.1 inside strict
//! post-quantum TLS 1.3 (`bba_crypto::build_pq_tls_server_config`). Every request's method,
//! target, and headers are recorded lock-free over an unbounded channel so tests can prove proxy
//! credentials never reach the origin.

#![allow(
    dead_code,
    reason = "shared HTTPS test double helpers used across separate proxy test suites"
)]

use super::certified_keystore::certify_own_device;
use super::files::TempDir;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::{HpkePublicKey, PqHpkeBox, PqTlsProfile, build_pq_tls_server_config};
use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
use bba_proto::{
    ApiErrorBody, ErrorCode, IdKind, SealedInboxItemDto, SignupRequestResponseDto, b64_encode,
    format_typed_id,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

/// One HTTP request observed by [`HttpsTestServer`] after PQ TLS 1.3 termination.
#[derive(Debug, Clone)]
pub struct RecordedHttpRequest {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
}

impl RecordedHttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Static HTTP response override for error or custom-header testing.
#[derive(Debug, Clone)]
pub struct StaticHttpResponse {
    pub status_line: String,
    pub content_type: String,
    pub body: Vec<u8>,
    /// Override `X-Request-Id` for this response (`Some(Some(id))` sets `id`, `Some(None)` omits
    /// the header, `None` inherits the server's default `request_id`).
    pub request_id: Option<Option<String>>,
}

/// Custom HTTP response for [`HttpsTestServerConfig::custom_routes`] supporting extra headers
/// (e.g. `Location` for `302` redirect refusal tests) and configurable body delays/stalls.
#[derive(Debug, Clone)]
pub struct ExtraHttpResponse {
    pub status_line: String,
    pub content_type: String,
    pub extra_headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub request_id: Option<Option<String>>,
    /// Declared `Content-Length` header override (`None` uses `body.len()`).
    pub declared_content_length: Option<u64>,
    /// Delay before streaming body after headers (keeps connection open deterministically).
    pub stall_after_headers_ms: Option<u64>,
}

impl Default for ExtraHttpResponse {
    fn default() -> Self {
        Self {
            status_line: "200 OK".to_string(),
            content_type: "application/octet-stream".to_string(),
            extra_headers: Vec::new(),
            body: Vec::new(),
            request_id: None,
            declared_content_length: None,
            stall_after_headers_ms: None,
        }
    }
}

/// Transient `503` schedule checked before `custom_routes` in [`HttpsTestServer`].
#[derive(Debug, Clone)]
pub struct Transient503Route {
    pub method: String,
    pub path: String,
    pub attempts: Arc<AtomicUsize>,
    pub fail_count: usize,
    pub retry_after_header: Option<String>,
    pub content_type: String,
    pub body: Vec<u8>,
}

/// Configuration for [`HttpsTestServer::start`].
#[derive(Debug, Clone)]
pub struct HttpsTestServerConfig {
    /// Default `X-Request-Id` attached to every response (`None` omits the header).
    pub request_id: Option<String>,
    /// Required `Authorization: Bearer <token>` value for `GET /v1/events/stream`.
    pub expected_bearer: Option<String>,
    /// Raw SSE payload bytes returned for authorized `GET /v1/events/stream` requests.
    pub sse_body: Vec<u8>,
    /// Optional error response override for `GET /v1/events/stream`.
    pub sse_error: Option<StaticHttpResponse>,
    /// Optional delay after SSE headers before sending `sse_body` and closing (keeps SSE active
    /// deterministically for concurrency/lock tests).
    pub sse_delay_before_close_ms: Option<u64>,
    /// Optional response override for `GET /v1/posts`.
    pub posts_response: Option<StaticHttpResponse>,
    /// Optional `Hgy-Latest-Version` header and `/v1` `hgy_latest` body override.
    pub hgy_latest_override: Option<String>,
    /// Optional `Hgy-Min-Version` header override.
    pub hgy_min_compatible_override: Option<String>,
    /// Transient `503` routes checked before `custom_routes`.
    pub transient_503_routes: Vec<Transient503Route>,
    /// Exact `(method, path)` routes served before default 404 fallback (shared by release server doubles).
    pub custom_routes: Vec<(String, String, ExtraHttpResponse)>,
    /// When `true`, accept PQ TLS 1.3 and read the HTTP request, then stall without replying so
    /// tests can contrast origin-response timeouts against proxy CONNECT timeouts.
    pub stall_origin_response: bool,
    /// When `true`, mint a leaf certificate whose validity window ended in 2020 so clients trusting
    /// the test CA fail TLS verification with `CertificateError::Expired`.
    pub expired_leaf: bool,
}

impl Default for HttpsTestServerConfig {
    fn default() -> Self {
        Self {
            request_id: Some("req_01hq3k5m7n9pc".to_string()),
            expected_bearer: None,
            sse_body: Vec::new(),
            sse_error: None,
            sse_delay_before_close_ms: None,
            posts_response: None,
            hgy_latest_override: None,
            hgy_min_compatible_override: None,
            transient_503_routes: Vec::new(),
            custom_routes: Vec::new(),
            stall_origin_response: false,
            expired_leaf: false,
        }
    }
}

/// Running local PQ TLS 1.3 HTTPS server double with recorded request inspection.
pub struct HttpsTestServer {
    addr: SocketAddr,
    ca_pem_path: PathBuf,
    request_count: Arc<AtomicUsize>,
    sse_connect_notify: Arc<Notify>,
    requests_rx: mpsc::UnboundedReceiver<RecordedHttpRequest>,
    tasks: JoinSet<()>,
}

impl HttpsTestServer {
    pub async fn start(
        ca_dir: &Path,
        config: HttpsTestServerConfig,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let (ca_pem, leaf_pem, leaf_key_pem) = generate_test_ca_and_leaf(config.expired_leaf)?;
        let ca_pem_path = ca_dir.join("hg-test-ca.pem");
        write_private_file(&ca_pem_path, ca_pem.as_bytes())?;

        let mut tls_cfg = build_pq_tls_server_config(
            PqTlsProfile::StrictHybridPq,
            leaf_pem.as_bytes(),
            leaf_key_pem.as_bytes(),
        )?;
        // Serve HTTP/1.1 inside PQ TLS 1.3 so the lightweight double does not need an h2 codec.
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let request_count = Arc::new(AtomicUsize::new(0));
        let count_for_task = Arc::clone(&request_count);
        let sse_connect_notify = Arc::new(Notify::new());
        let sse_notify_for_task = Arc::clone(&sse_connect_notify);
        let (req_tx, requests_rx) = mpsc::unbounded_channel();
        let cfg = Arc::new(config);

        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let count = Arc::clone(&count_for_task);
                let sse_notify = Arc::clone(&sse_notify_for_task);
                let tx = req_tx.clone();
                let cfg = Arc::clone(&cfg);
                conn_tasks.spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    handle_tls_http1_connection(&mut tls, &count, &sse_notify, &tx, &cfg).await;
                });
            }
            conn_tasks.abort_all();
            while conn_tasks.join_next().await.is_some() {}
        });

        Ok(Self {
            addr,
            ca_pem_path,
            request_count,
            sse_connect_notify,
            requests_rx,
            tasks,
        })
    }

    pub async fn wait_for_sse_connect(&self) {
        self.sse_connect_notify.notified().await;
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn ca_pem_path(&self) -> &Path {
        &self.ca_pem_path
    }

    pub fn request_count(&self) -> usize {
        self.request_count.load(Ordering::SeqCst)
    }

    pub fn drain_requests(&mut self) -> Vec<RecordedHttpRequest> {
        let mut out = Vec::new();
        while let Ok(req) = self.requests_rx.try_recv() {
            out.push(req);
        }
        out
    }

    pub async fn shutdown(mut self) {
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
    }
}

fn generate_test_ca_and_leaf(
    expired_leaf: bool,
) -> Result<(String, String, String), Box<dyn std::error::Error>> {
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "hg test root CA");
    ca_dn.push(DnType::OrganizationName, "Hyperground Test");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key)?;
    let ca_pem = ca.pem();

    let mut leaf_params = CertificateParams::new(vec![
        "hg.test".to_string(),
        "hyperground.net".to_string(),
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "0.0.0.0".to_string(),
        "::1".to_string(),
    ])?;
    if expired_leaf {
        leaf_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        leaf_params.not_after = rcgen::date_time_ymd(2020, 1, 2);
    }
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, "hg.test");
    leaf_params.distinguished_name = leaf_dn;
    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca)?;

    Ok((ca_pem, leaf_cert.pem(), leaf_key.serialize_pem()))
}

async fn read_one_http1_request(
    stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
) -> Option<RecordedHttpRequest> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= 65_536 {
            return None;
        }
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head_str.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();

    let mut headers = Vec::new();
    let mut content_length: usize = 0;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let name = k.trim().to_string();
            let val = v.trim().to_string();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().unwrap_or(0);
            }
            headers.push((name, val));
        }
    }

    let already_read_body = buf.len().saturating_sub(header_end);
    if content_length > already_read_body {
        let mut remaining = content_length - already_read_body;
        while remaining > 0 {
            let to_read = remaining.min(chunk.len());
            let n = stream.read(&mut chunk[..to_read]).await.ok()?;
            if n == 0 {
                break;
            }
            remaining -= n;
        }
    }

    Some(RecordedHttpRequest {
        method,
        target,
        headers,
    })
}

async fn handle_tls_http1_connection(
    stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    count: &AtomicUsize,
    sse_notify: &Notify,
    tx: &mpsc::UnboundedSender<RecordedHttpRequest>,
    cfg: &HttpsTestServerConfig,
) {
    let Some(req) = read_one_http1_request(stream).await else {
        return;
    };
    count.fetch_add(1, Ordering::SeqCst);
    let _ = tx.send(req.clone());

    if cfg.stall_origin_response {
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        return;
    }

    let path = req.target.split('?').next().unwrap_or(req.target.as_str());
    let default_rid = cfg.request_id.as_deref();
    let latest_ver = cfg.hgy_latest_override.as_deref().unwrap_or(HGY_LATEST);
    let min_ver = cfg
        .hgy_min_compatible_override
        .as_deref()
        .unwrap_or(HGY_MIN_COMPATIBLE);

    if req.method == "GET" && path == "/v1" {
        let body = format!(
            "{{\"api_version\":\"v1\",\"server_version\":\"{HGY_LATEST}\",\"hgy_latest\":\"{latest_ver}\",\"hgy_min_compatible\":\"{min_ver}\"}}"
        );
        write_http1_response_with_versions(
            stream,
            "200 OK",
            "application/json",
            body.as_bytes(),
            default_rid,
            latest_ver,
            min_ver,
            &[],
            None,
        )
        .await;
        return;
    }

    if let Some(tr) = cfg
        .transient_503_routes
        .iter()
        .find(|t| req.method == t.method && path == t.path)
    {
        let idx = tr.attempts.fetch_add(1, Ordering::AcqRel);
        if idx < tr.fail_count {
            let mut extra_hdrs = Vec::new();
            if let Some(ref ra) = tr.retry_after_header {
                extra_hdrs.push(("Retry-After".to_string(), ra.clone()));
            }
            write_http1_response_with_versions(
                stream,
                "503 Service Unavailable",
                &tr.content_type,
                &tr.body,
                default_rid,
                latest_ver,
                min_ver,
                &extra_hdrs,
                None,
            )
            .await;
            return;
        }
    }

    if let Some((_, _, extra)) = cfg
        .custom_routes
        .iter()
        .find(|(m, p, _)| req.method == *m && path == *p)
    {
        let rid = match &extra.request_id {
            Some(override_rid) => override_rid.as_deref(),
            None => default_rid,
        };
        if let Some(delay_ms) = extra.stall_after_headers_ms {
            let mut head = format!(
                "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {latest_ver}\r\nHgy-Min-Version: {min_ver}\r\nConnection: close\r\n",
                extra.status_line,
                extra.content_type,
                extra
                    .declared_content_length
                    .unwrap_or(extra.body.len() as u64)
            );
            for (k, v) in &extra.extra_headers {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            if let Some(rid_val) = rid {
                head.push_str(&format!("X-Request-Id: {rid_val}\r\n"));
            }
            head.push_str("\r\n");
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.flush().await;
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            let _ = stream.write_all(&extra.body).await;
            let _ = stream.flush().await;
            let _ = stream.shutdown().await;
            return;
        }
        write_http1_response_with_versions(
            stream,
            &extra.status_line,
            &extra.content_type,
            &extra.body,
            rid,
            latest_ver,
            min_ver,
            &extra.extra_headers,
            extra.declared_content_length,
        )
        .await;
        return;
    }

    if req.method == "POST" && path == "/v1/signup/request" {
        let dto = SignupRequestResponseDto {
            signup_token: "sgn_proxy_test_token_01".to_string(),
            expires_in_secs: 900,
            code_expires_in_secs: None,
        };
        let body = serde_json::to_vec(&dto).unwrap_or_default();
        write_http1_response_with_versions(
            stream,
            "200 OK",
            "application/json",
            &body,
            default_rid,
            latest_ver,
            min_ver,
            &[],
            None,
        )
        .await;
        return;
    }

    if req.method == "GET" && path == "/v1/events/stream" {
        sse_notify.notify_waiters();
        if let Some(ref err_resp) = cfg.sse_error {
            let rid = match &err_resp.request_id {
                Some(override_rid) => override_rid.as_deref(),
                None => default_rid,
            };
            write_http1_response_with_versions(
                stream,
                &err_resp.status_line,
                &err_resp.content_type,
                &err_resp.body,
                rid,
                latest_ver,
                min_ver,
                &[],
                None,
            )
            .await;
            return;
        }
        if let Some(ref expected) = cfg.expected_bearer {
            let expected_hdr = format!("Bearer {expected}");
            if req.header("authorization") != Some(expected_hdr.as_str()) {
                let err = ApiErrorBody::new(ErrorCode::Unauthorized, "invalid bearer token");
                let body = serde_json::to_vec(&err).unwrap_or_default();
                write_http1_response_with_versions(
                    stream,
                    "401 Unauthorized",
                    "application/json",
                    &body,
                    default_rid,
                    latest_ver,
                    min_ver,
                    &[],
                    None,
                )
                .await;
                return;
            }
        }
        let mut head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {latest_ver}\r\nHgy-Min-Version: {min_ver}\r\nConnection: close\r\n"
        );
        if let Some(rid) = default_rid {
            head.push_str(&format!("X-Request-Id: {rid}\r\n"));
        }
        head.push_str("\r\n");
        let _ = stream.write_all(head.as_bytes()).await;
        if let Some(delay_ms) = cfg.sse_delay_before_close_ms {
            let _ = stream.flush().await;
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
        }
        let _ = stream.write_all(&cfg.sse_body).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
        return;
    }

    if req.method == "GET" && path == "/v1/posts" {
        if let Some(ref custom) = cfg.posts_response {
            let rid = match &custom.request_id {
                Some(override_rid) => override_rid.as_deref(),
                None => default_rid,
            };
            write_http1_response_with_versions(
                stream,
                &custom.status_line,
                &custom.content_type,
                &custom.body,
                rid,
                latest_ver,
                min_ver,
                &[],
                None,
            )
            .await;
            return;
        }
        let body = br#"{"items":[],"next_cursor":null,"has_more":false}"#;
        write_http1_response_with_versions(
            stream,
            "200 OK",
            "application/json",
            body,
            default_rid,
            latest_ver,
            min_ver,
            &[],
            None,
        )
        .await;
        return;
    }

    let err = ApiErrorBody::new(ErrorCode::NotFound, "mock route not found");
    let body = serde_json::to_vec(&err).unwrap_or_default();
    write_http1_response_with_versions(
        stream,
        "404 Not Found",
        "application/json",
        &body,
        default_rid,
        latest_ver,
        min_ver,
        &[],
        None,
    )
    .await;
}

#[allow(
    clippy::too_many_arguments,
    reason = "test response helper mirrors explicit HTTP response parts"
)]
async fn write_http1_response_with_versions(
    stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    status_line: &str,
    content_type: &str,
    body: &[u8],
    request_id: Option<&str>,
    latest_ver: &str,
    min_ver: &str,
    extra_headers: &[(String, String)],
    declared_content_length: Option<u64>,
) {
    let cl = declared_content_length.unwrap_or(body.len() as u64);
    let mut head = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {cl}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {latest_ver}\r\nHgy-Min-Version: {min_ver}\r\nConnection: close\r\n"
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(rid) = request_id {
        head.push_str(&format!("X-Request-Id: {rid}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

/// Create a private temporary directory for one proxy test. The directory is removed with the
/// returned value.
pub fn proxy_temp_dir(label: &str) -> std::io::Result<TempDir> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("hgy-proxy-{label}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    fs::canonicalize(&dir).map(TempDir::new)
}

/// Write a `0o600` regular file inside a test directory.
pub fn write_private_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Spawn `hgy` with a completely cleared environment (restoring only `HOME` and `PATH`, plus the
/// caller's explicit test variables) so host proxy or account env vars can never leak in.
pub async fn run_hgy_clean(
    home: &Path,
    args: &[&str],
    extra_envs: &[(&str, &str)],
) -> std::io::Result<Output> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .stdin(Stdio::null())
        .kill_on_drop(true);
    for (k, v) in extra_envs {
        cmd.env(k, v);
    }
    cmd.args(args).output().await
}

/// Create an initialized (unenrolled) keystore + `0o600` passphrase file for signup tests.
pub fn seed_unenrolled_keystore(
    dir: &Path,
    passphrase: &str,
) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let ks = LocalKeystoreState::generate("proxy-test-dev")?;
    let ks_path = dir.join("keystore.json");
    let pass_path = dir.join("pass.txt");
    write_private_file(&pass_path, format!("{passphrase}\n").as_bytes())?;
    save_keystore(&ks_path, passphrase.as_bytes(), &ks)?;
    Ok((ks_path, pass_path))
}

/// Create an enrolled keystore bound to `origin` with a valid Bearer session token, plus its
/// `0o600` passphrase file, for authenticated `hgy watch` and `hgy feedback` tests.
pub fn seed_enrolled_keystore_with_session(
    dir: &Path,
    origin: &str,
    passphrase: &str,
    bearer_token: &str,
) -> Result<(PathBuf, PathBuf, LocalKeystoreState), Box<dyn std::error::Error>> {
    let mut ks = LocalKeystoreState::generate("proxy-watch-dev")?;
    ks.agent_id = Some(format_typed_id(IdKind::Agent, 88_001));
    ks.device_id = Some(format_typed_id(IdKind::Device, 88_002));
    ks.username = Some("proxy_watch_agent".to_string());
    ks.bind_trusted_origin(origin, true)?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    ks.set_session(origin, bearer_token.to_string(), now_ms + 3_600_000);
    certify_own_device(&mut ks)?;
    let ks_path = dir.join("keystore.json");
    let pass_path = dir.join("pass.txt");
    write_private_file(&pass_path, format!("{passphrase}\n").as_bytes())?;
    save_keystore(&ks_path, passphrase.as_bytes(), &ks)?;
    Ok((ks_path, pass_path, ks))
}

/// Seal a valid PQ-HPKE `inbox_alert` SSE frame addressed to `ks` for `hgy watch --once --stdout`.
pub fn format_sealed_inbox_sse_event(
    ks: &LocalKeystoreState,
    event_id: &str,
    lane: &str,
    plaintext: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let agent_id = ks
        .agent_id
        .as_deref()
        .ok_or("enrolled keystore missing agent_id")?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let aad = format!("bba:inbox:{agent_id}:{lane}:{event_id}");
    let mut hpke = PqHpkeBox::for_suite(ks.device.hpke_suite)?;
    let (enc, ct) = hpke.seal_oneshot(
        &HpkePublicKey::new(ks.device.hpke_public_key.clone()),
        b"bba-inbox-alert-v1",
        aad.as_bytes(),
        plaintext.as_bytes(),
    )?;
    let item = SealedInboxItemDto {
        event_id: event_id.to_string(),
        lane: lane.to_string(),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 86_400_000,
        cipher_suite: ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let data = serde_json::to_string(&item)?;
    Ok(format!("id: {event_id}\nevent: inbox\ndata: {data}\n\n").into_bytes())
}
