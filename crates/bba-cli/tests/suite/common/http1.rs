//! HTTP/1.1 request reader, IMF-fixdate formatter, and CLI error-body parsers for `hgy` suites.

use bba_proto::ApiErrorBody;
use serde_json::Value;
use std::process::Output;
use tokio::io::AsyncReadExt as _;
use tokio::net::TcpStream;

const MAX_HEADER_BYTES: usize = 256 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Request target sent by `hgy`'s post-command waiting-inbox hint probe.
pub const INBOX_HINT_WHATS_NEW_TARGET: &str =
    "/v1/whats-new?include_following=false&continue_past_long_dms=true";

/// Whether a mock HTTP request is `hgy`'s post-command waiting-inbox hint probe.
pub fn is_inbox_hint_probe(method: &str, target: &str) -> bool {
    method == "GET" && target == INBOX_HINT_WHATS_NEW_TARGET
}

/// Write a clean 404 JSON response for an unmocked waiting-inbox hint probe.
pub async fn write_inbox_hint_not_found(stream: &mut TcpStream) {
    use tokio::io::AsyncWriteExt as _;
    const BODY: &[u8] =
        br#"{"code":"NOT_FOUND","message":"unmocked inbox hint","retryable":false,"doc_url":""}"#;
    let resp = format!(
        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        BODY.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.write_all(BODY).await;
    let _ = stream.shutdown().await;
}

/// One HTTP/1.1 request parsed from a mock server connection.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    /// First header value matching `name` (ASCII case-insensitive), trimmed.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Whether the request carried an `Authorization: Bearer ...` header.
    pub fn has_bearer_auth(&self) -> bool {
        self.header("authorization")
            .is_some_and(|v| v.starts_with("Bearer "))
    }
}

/// Read one HTTP/1.1 request (headers up to `\r\n\r\n` plus `Content-Length` body bytes).
///
/// Returns `None` on EOF before headers complete, malformed request line, or header/body sizes
/// beyond the test harness bounds.
pub async fn read_http_request(stream: &mut TcpStream) -> Option<HttpRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return None;
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end - 4]).into_owned();
    let mut lines = head.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();

    let mut headers = Vec::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let name = k.trim().to_string();
            let val = v.trim().to_string();
            if name.eq_ignore_ascii_case("content-length") {
                content_len = val.parse().unwrap_or(0);
            }
            headers.push((name, val));
        }
    }
    if content_len > MAX_BODY_BYTES {
        return None;
    }

    while buf.len() < header_end.saturating_add(content_len) {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body_end = header_end.saturating_add(content_len).min(buf.len());
    let body = buf[header_end..body_end].to_vec();

    Some(HttpRequest {
        method,
        target,
        headers,
        body,
    })
}

/// Format a Unix millisecond timestamp as an RFC 9110 IMF-fixdate (`Date` header value).
pub fn format_imf_fixdate(unix_ms: u64) -> String {
    let total_secs = unix_ms / 1_000;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let days_since_epoch = i64::try_from(total_secs / 86_400).unwrap_or(0);
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    let dow_idx = usize::try_from((days_since_epoch + 4).rem_euclid(7)).unwrap_or(0);
    let month_idx = usize::try_from(month - 1).unwrap_or(0);
    const DOWS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DOWS[dow_idx], day, MONTHS[month_idx], year, hour, minute, second
    )
}

/// Parse the last JSON error object line from `hgy`'s stderr.
pub fn error_body(out: &Output) -> Result<Value, Box<dyn std::error::Error>> {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let line = stderr
        .lines()
        .rev()
        .find(|l| l.trim_start().starts_with('{'))
        .ok_or_else(|| format!("no JSON error on stderr: {stderr}"))?;
    Ok(serde_json::from_str(line)?)
}

/// Parse `hgy`'s entire stderr payload as a structured [`ApiErrorBody`].
pub fn parse_err_body(out: &Output) -> Result<ApiErrorBody, Box<dyn std::error::Error>> {
    serde_json::from_slice(&out.stderr).map_err(|e| {
        format!(
            "expected structured ApiErrorBody on stderr ({e}), got: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into()
    })
}

/// Bounded sequential HTTP/1.1 loopback test server handling one accepted connection at a time
/// under a per-connection deadline (`conn_timeout`), with graceful shutdown that surfaces any
/// worker error or panic to the calling test.
pub struct SerialHttp1Server {
    base_url: String,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    tasks: tokio::task::JoinSet<Result<(), String>>,
}

impl SerialHttp1Server {
    pub async fn spawn<F>(
        conn_timeout: std::time::Duration,
        mut handler: F,
    ) -> std::io::Result<Self>
    where
        F: FnMut(HttpRequest) -> (&'static str, String) + Send + 'static,
    {
        use tokio::io::AsyncWriteExt as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = &mut shutdown_rx => return Ok(()),
                    res = listener.accept() => res,
                };
                let (mut stream, _) =
                    accepted.map_err(|e| format!("mock http1 accept failed: {e}"))?;
                let io_res = tokio::time::timeout(conn_timeout, async {
                    let Some(req) = read_http_request(&mut stream).await else {
                        return Ok::<(), std::io::Error>(());
                    };
                    let (status, body) = handler(req);
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(resp.as_bytes()).await?;
                    let _ = stream.shutdown().await;
                    Ok(())
                })
                .await;
                match io_res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Err(format!("mock http1 connection I/O failed: {e}")),
                    Err(_) => return Err("mock http1 connection timed out".to_string()),
                }
            }
        });
        Ok(Self {
            base_url: format!("http://{addr}"),
            shutdown_tx: Some(shutdown_tx),
            tasks,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Stop the listener and surface any worker error or panic.
    pub async fn shutdown(mut self) -> Result<(), Box<dyn std::error::Error>> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(joined) = self.tasks.join_next().await {
            match joined {
                Ok(Ok(())) => {}
                Ok(Err(err)) => return Err(err.into()),
                Err(join_err) => {
                    return Err(format!("mock http1 worker failed: {join_err}").into());
                }
            }
        }
        Ok(())
    }
}
