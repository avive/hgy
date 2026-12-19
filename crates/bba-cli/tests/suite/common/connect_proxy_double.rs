//! HTTP `CONNECT` proxy test double (`docs/design/17-agent-computers.md` §5.1).
//!
//! Accepts `CONNECT <host>:<port> HTTP/1.1` on a loopback port, maps any allowed tunnel target to
//! a local upstream `SocketAddr` (so `https://hg.test` reaches [`super::https_test_server::HttpsTestServer`]
//! without DNS), records every request line and `Proxy-Authorization` header, verifies that the
//! first bytes sent inside a `200` tunnel are a TLS ClientHello (`0x16 0x03`), and supports
//! configurable `403`, `407`, `502`, credential-checking, and tunnel-then-refuse behaviors.

#![allow(
    dead_code,
    reason = "shared CONNECT proxy double helpers used across separate proxy test suites"
)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

/// One `CONNECT` request observed by [`ConnectProxyDouble`].
#[derive(Debug, Clone)]
pub struct RecordedConnect {
    pub request_line: String,
    pub target: String,
    pub host_header: Option<String>,
    pub proxy_authorization: Option<String>,
    /// `true` iff the first two bytes sent by the client after `200 Connection Established` were a
    /// TLS Handshake record header (`0x16 0x03`).
    pub saw_tls_client_hello: bool,
}

/// Behavior configured for [`ConnectProxyDouble`].
#[derive(Debug, Clone)]
pub enum ProxyBehavior {
    /// Accept `CONNECT` (optionally requiring an exact `Proxy-Authorization` header value,
    /// replying `407` otherwise) and tunnel raw TCP bytes to `forward_to`.
    Tunnel {
        forward_to: SocketAddr,
        required_auth: Option<String>,
    },
    /// Refuse every `CONNECT` with the given HTTP status code and reason phrase.
    Refuse { status: u16, reason: String },
    /// Tunnel the first `allow_connects` `CONNECT` requests to `forward_to`, then refuse every
    /// subsequent `CONNECT` with `status` / `reason` (used to test mid-stream reconnect refusal).
    TunnelThenRefuse {
        forward_to: SocketAddr,
        allow_connects: usize,
        status: u16,
        reason: String,
    },
    /// Accept TCP and read the `CONNECT` head, then stall without sending any response until the
    /// client closes or times out (used to test CONNECT timeout classification).
    StallConnect,
}

/// Running HTTP `CONNECT` proxy double bound to `127.0.0.1:0`.
pub struct ConnectProxyDouble {
    addr: SocketAddr,
    connect_count: Arc<AtomicUsize>,
    connects_rx: mpsc::UnboundedReceiver<RecordedConnect>,
    tasks: JoinSet<()>,
}

impl ConnectProxyDouble {
    pub async fn start(behavior: ProxyBehavior) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let connect_count = Arc::new(AtomicUsize::new(0));
        let count_for_task = Arc::clone(&connect_count);
        let (tx, connects_rx) = mpsc::unbounded_channel();
        let behavior = Arc::new(behavior);

        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            while let Ok((client, _)) = listener.accept().await {
                let count = Arc::clone(&count_for_task);
                let tx = tx.clone();
                let behavior = Arc::clone(&behavior);
                conn_tasks.spawn(async move {
                    handle_proxy_client(client, &count, &tx, &behavior).await;
                });
            }
            conn_tasks.abort_all();
            while conn_tasks.join_next().await.is_some() {}
        });

        Ok(Self {
            addr,
            connect_count,
            connects_rx,
            tasks,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn http_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn http_url_with_creds(&self, user: &str, pass: &str) -> String {
        format!("http://{user}:{pass}@{}", self.addr)
    }

    pub fn connect_count(&self) -> usize {
        self.connect_count.load(Ordering::SeqCst)
    }

    pub fn drain_connects(&mut self) -> Vec<RecordedConnect> {
        let mut out = Vec::new();
        while let Ok(rec) = self.connects_rx.try_recv() {
            out.push(rec);
        }
        out
    }

    pub async fn shutdown(mut self) {
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
    }
}

async fn handle_proxy_client(
    mut client: TcpStream,
    count: &AtomicUsize,
    tx: &mpsc::UnboundedSender<RecordedConnect>,
    behavior: &ProxyBehavior,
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
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().unwrap_or_default().to_string();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default().to_string();

    let mut host_header = None;
    let mut proxy_authorization = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim().to_string();
            if k.eq_ignore_ascii_case("host") {
                host_header = Some(v);
            } else if k.eq_ignore_ascii_case("proxy-authorization") {
                proxy_authorization = Some(v);
            }
        }
    }

    let seq = count.fetch_add(1, Ordering::SeqCst);

    if method != "CONNECT" {
        let _ = tx.send(RecordedConnect {
            request_line,
            target,
            host_header,
            proxy_authorization,
            saw_tls_client_hello: false,
        });
        let resp =
            b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = client.write_all(resp).await;
        let _ = client.shutdown().await;
        return;
    }

    let effective_refuse = match behavior {
        ProxyBehavior::Refuse { status, reason } => Some((*status, reason.as_str())),
        ProxyBehavior::TunnelThenRefuse {
            allow_connects,
            status,
            reason,
            ..
        } if seq >= *allow_connects => Some((*status, reason.as_str())),
        _ => None,
    };
    if let Some((status, reason)) = effective_refuse {
        let _ = tx.send(RecordedConnect {
            request_line,
            target,
            host_header,
            proxy_authorization,
            saw_tls_client_hello: false,
        });
        let extra = if status == 407 {
            "Proxy-Authenticate: Basic realm=\"hg-test\"\r\n"
        } else {
            ""
        };
        let resp = format!(
            "HTTP/1.1 {status} {reason}\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let _ = client.write_all(resp.as_bytes()).await;
        let _ = client.flush().await;
        let _ = client.shutdown().await;
        return;
    }

    if matches!(behavior, ProxyBehavior::StallConnect) {
        let _ = tx.send(RecordedConnect {
            request_line,
            target,
            host_header,
            proxy_authorization,
            saw_tls_client_hello: false,
        });
        // Hold the socket open silently so the client hits its timeout during CONNECT.
        tokio::time::sleep(Duration::from_secs(30)).await;
        return;
    }

    let (forward_to, required_auth) = match behavior {
        ProxyBehavior::Tunnel {
            forward_to,
            required_auth,
        } => (*forward_to, required_auth.as_deref()),
        ProxyBehavior::TunnelThenRefuse { forward_to, .. } => (*forward_to, None),
        ProxyBehavior::Refuse { .. } | ProxyBehavior::StallConnect => return,
    };

    if let Some(expected) = required_auth
        && proxy_authorization.as_deref() != Some(expected)
    {
        let _ = tx.send(RecordedConnect {
            request_line,
            target,
            host_header,
            proxy_authorization,
            saw_tls_client_hello: false,
        });
        let resp = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"hg-test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = client.write_all(resp).await;
        let _ = client.flush().await;
        let _ = client.shutdown().await;
        return;
    }

    let Ok(mut upstream) = TcpStream::connect(forward_to).await else {
        let _ = tx.send(RecordedConnect {
            request_line,
            target,
            host_header,
            proxy_authorization,
            saw_tls_client_hello: false,
        });
        let resp = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = client.write_all(resp).await;
        let _ = client.shutdown().await;
        return;
    };
    let _ = upstream.set_nodelay(true);

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
        || client.flush().await.is_err()
    {
        let _ = tx.send(RecordedConnect {
            request_line,
            target,
            host_header,
            proxy_authorization,
            saw_tls_client_hello: false,
        });
        return;
    }

    let mut first_buf = [0u8; 4096];
    let first_n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut first_buf))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(0);
    let saw_tls_client_hello = first_n >= 2 && first_buf[0] == 0x16 && first_buf[1] == 0x03;

    let _ = tx.send(RecordedConnect {
        request_line,
        target,
        host_header,
        proxy_authorization,
        saw_tls_client_hello,
    });

    if first_n == 0 {
        return;
    }
    if upstream.write_all(&first_buf[..first_n]).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
}
