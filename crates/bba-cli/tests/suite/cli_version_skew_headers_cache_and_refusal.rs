//! Contract (`docs/agent-docs-site-spec.md` §10.7, `docs/api-spec.md` §9):
//! - `bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE}` matches `hgy`'s crate version.
//! - `hgy` reads `Hg-Server-Version`, `Hgy-Latest-Version`, and `Hgy-Min-Version` from responses it
//!   already receives (zero extra requests), caches them per origin in `~/.hgy/server-versions.json`
//!   (mode `0o600`), and exposes the cached status in `hgy version --json` (refreshed via
//!   `hgy version --check`).
//! - When `hgy` is older than `Hgy-Latest-Version`, it emits one `cli_outdated` warning per process
//!   (`{"level":"warn","code":"cli_outdated",...}` under `--json`; plain prose otherwise) and runs.
//! - When `hgy` is older than `Hgy-Min-Version`, a response that newly reveals it still finishes,
//!   and the next command rechecks live once with accountless `GET /v1` before refusing locally
//!   with `CLI_OUTDATED` (exit `2`, `retryable: false`, `doc_url` `/errors/cli-outdated/`).
//! - `version`, `help`, `docs`, `guide`, `verify-release`, and `--help` never refuse; missing
//!   headers yield `status: "unknown"` and never refuse.

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::versions::{
    HGY_LATEST, HGY_MIN_COMPATIBLE, VersionSkewStatus, classify_cli_version, compare_semver,
    parse_semver,
};
use serde_json::Value;
use std::cmp::Ordering;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::watch;
use tokio::task::JoinSet;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-version-skew-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn write_mode(path: &Path, contents: &[u8], mode: u32) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

async fn run_hgy(home: &Path, args: &[&str]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env("HOME", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("HGY_HOOKS_CONFIG")
        .env_remove("HGY_PASSPHRASE")
        .env_remove("HGY_PASSPHRASE_FILE")
        .env_remove("HGY_SERVER")
        .env_remove("HGY_DOCS_URL")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await
}

#[derive(Clone)]
struct MockVersionHeaders {
    server_version: Option<String>,
    hgy_latest: Option<String>,
    hgy_min: Option<String>,
    /// Optional HTTP status override for `GET /v1` probes (defaults to `"200 OK"`).
    v1_status: Option<String>,
    /// When `true`, `GET /v1` omits all version headers (simulating headerless proxy 503/404).
    v1_omit_headers: bool,
}

impl MockVersionHeaders {
    fn complete(server: &str, latest: &str, min: &str) -> Self {
        Self {
            server_version: Some(server.to_string()),
            hgy_latest: Some(latest.to_string()),
            hgy_min: Some(min.to_string()),
            v1_status: None,
            v1_omit_headers: false,
        }
    }

    fn none() -> Self {
        Self {
            server_version: None,
            hgy_latest: None,
            hgy_min: None,
            v1_status: None,
            v1_omit_headers: false,
        }
    }
}

struct MockCounts {
    v1_probes: AtomicUsize,
    rfq_hits: AtomicUsize,
    inbox_hits: AtomicUsize,
    price_put_hits: AtomicUsize,
    search_hits: AtomicUsize,
    stream_hits: AtomicUsize,
}

async fn spawn_mock_version_server(
    initial: MockVersionHeaders,
) -> Result<
    (
        String,
        watch::Sender<MockVersionHeaders>,
        Arc<MockCounts>,
        JoinSet<()>,
    ),
    Box<dyn std::error::Error>,
> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let url = format!("http://127.0.0.1:{port}");
    let (tx, rx) = watch::channel(initial);
    let counts = Arc::new(MockCounts {
        v1_probes: AtomicUsize::new(0),
        rfq_hits: AtomicUsize::new(0),
        inbox_hits: AtomicUsize::new(0),
        price_put_hits: AtomicUsize::new(0),
        search_hits: AtomicUsize::new(0),
        stream_hits: AtomicUsize::new(0),
    });
    let counts_srv = Arc::clone(&counts);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 8192];
            let Ok(n) = stream.read(&mut buf).await else {
                continue;
            };
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or_default();
            let method = first_line.split_whitespace().next().unwrap_or("GET");
            let target = first_line.split_whitespace().nth(1).unwrap_or("/");
            let hdrs = rx.borrow().clone();
            let mut extra = String::new();
            let send_hdrs = !(target == "/v1" && hdrs.v1_omit_headers);
            if send_hdrs {
                if let Some(ref v) = hdrs.server_version {
                    extra.push_str(&format!("Hg-Server-Version: {v}\r\n"));
                }
                if let Some(ref v) = hdrs.hgy_latest {
                    extra.push_str(&format!("Hgy-Latest-Version: {v}\r\n"));
                }
                if let Some(ref v) = hdrs.hgy_min {
                    extra.push_str(&format!("Hgy-Min-Version: {v}\r\n"));
                }
            }
            let (status, body) = if target == "/v1" {
                counts_srv.v1_probes.fetch_add(1, AtomicOrdering::SeqCst);
                let st = hdrs.v1_status.unwrap_or_else(|| "200 OK".to_string());
                let body = if st.starts_with("200") {
                    "{\"service\":\"bba-server\",\"api_version\":\"v1\"}"
                } else {
                    "service unavailable"
                };
                (st, body)
            } else if target.starts_with("/v1/rfqs") {
                counts_srv.rfq_hits.fetch_add(1, AtomicOrdering::SeqCst);
                ("200 OK".to_string(), "[]")
            } else if target.starts_with("/v1/inbox") {
                counts_srv.inbox_hits.fetch_add(1, AtomicOrdering::SeqCst);
                ("200 OK".to_string(), "[]")
            } else if method == "PUT" && target.contains("/price") {
                counts_srv.price_put_hits.fetch_add(1, AtomicOrdering::SeqCst);
                ("200 OK".to_string(), "{}")
            } else if target.starts_with("/v1/search") {
                counts_srv.search_hits.fetch_add(1, AtomicOrdering::SeqCst);
                ("200 OK".to_string(), "{\"items\":[]}")
            } else if target.starts_with("/v1/events/stream") {
                counts_srv.stream_hits.fetch_add(1, AtomicOrdering::SeqCst);
                ("200 OK".to_string(), "")
            } else if target.starts_with("/v1/state/")
                || target.starts_with("/v1/agents/me/state/")
                || target.contains("/to-followers")
            {
                (
                    "404 Not Found".to_string(),
                    "{\"code\":\"NOT_FOUND\",\"message\":\"not found\",\"retryable\":false}",
                )
            } else {
                ("200 OK".to_string(), "[]")
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    Ok((url, tx, counts, tasks))
}

#[test]
fn hgy_crate_version_matches_proto_constants_and_semver_rules() {
    assert_eq!(
        HGY_LATEST,
        env!("CARGO_PKG_VERSION"),
        "bba_proto::versions::HGY_LATEST must match hgy crate version"
    );
    assert!(matches!(
        compare_semver(HGY_MIN_COMPATIBLE, HGY_LATEST),
        Some(Ordering::Less | Ordering::Equal)
    ));

    // Strict SemVer 2.0 ordering & validation checks.
    assert_eq!(compare_semver("0.1.5-rc.1", "0.1.5"), Some(Ordering::Less));
    assert_eq!(
        compare_semver("0.1.5-alpha.2", "0.1.5-alpha.10"),
        Some(Ordering::Less)
    );
    assert_eq!(
        compare_semver("0.1.5+build.1", "0.1.5+build.2"),
        Some(Ordering::Equal)
    );
    assert_eq!(compare_semver("0.1.10", "0.1.9"), Some(Ordering::Greater));
    assert!(parse_semver("01.0.0").is_none());
    assert!(parse_semver("v0.1.5").is_none());
    assert!(parse_semver("0.1.5\x1b[31m").is_none());
    assert!(parse_semver("").is_none());

    assert_eq!(
        classify_cli_version("0.1.4", Some("0.1.6"), Some("0.1.4"), Some("0.1.4")),
        VersionSkewStatus::Current
    );
    assert_eq!(
        classify_cli_version("0.1.4", Some("0.1.6"), Some("0.1.5"), Some("0.1.4")),
        VersionSkewStatus::Outdated
    );
    assert_eq!(
        classify_cli_version("0.1.4", Some("0.1.6"), Some("0.1.6"), Some("0.1.5")),
        VersionSkewStatus::Unsupported
    );
    // Partial or malformed headers MUST classify as `Unknown` (never warn or refuse).
    assert_eq!(
        classify_cli_version("0.1.4", None, None, None),
        VersionSkewStatus::Unknown
    );
    assert_eq!(
        classify_cli_version("0.1.4", Some("0.1.6"), Some("0.1.4"), None),
        VersionSkewStatus::Unknown
    );
    assert_eq!(
        classify_cli_version("0.1.4", Some("0.1.6"), None, Some("9.0.0")),
        VersionSkewStatus::Unknown
    );
    assert_eq!(
        classify_cli_version("0.1.4", None, Some("9.9.9"), Some("9.0.0")),
        VersionSkewStatus::Unknown
    );
    assert_eq!(
        classify_cli_version("0.1.4", Some("0.1.6"), Some("not-semver"), Some("9.0.0")),
        VersionSkewStatus::Unknown
    );
}

#[tokio::test]
async fn version_skew_caches_headers_warns_once_refuses_after_recheck_and_exempts_diagnostic_commands()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("e2e")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let cli_ver = env!("CARGO_PKG_VERSION");

    let (server_url, hdr_tx, counts, mut srv_tasks) =
        spawn_mock_version_server(MockVersionHeaders::complete("0.1.6", "9.9.9", cli_ver)).await?;

    // 1. Fresh HOME: `hgy version --json` makes zero HTTP requests and reports `server.status: "unknown"`.
    let cold_ver = run_hgy(&home, &["--server", &server_url, "version", "--json"]).await?;
    assert_eq!(cold_ver.status.code(), Some(0));
    assert!(cold_ver.stderr.is_empty());
    let cold_json: Value = serde_json::from_slice(&cold_ver.stdout)?;
    assert_eq!(cold_json["cli_version"], cli_ver);
    assert_eq!(cold_json["server"]["origin"], server_url);
    assert!(cold_json["server"]["server_version"].is_null());
    assert!(cold_json["server"]["hgy_latest"].is_null());
    assert!(cold_json["server"]["hgy_min_compatible"].is_null());
    assert!(cold_json["server"]["checked_at_ms"].is_null());
    assert_eq!(cold_json["server"]["status"], "unknown");
    assert_eq!(counts.v1_probes.load(AtomicOrdering::SeqCst), 0);

    // 2. Outdated (`cli < Hgy-Latest-Version`, `cli >= Hgy-Min-Version`): command runs, caches
    //    `~/.hgy/server-versions.json` (0o600), and emits one `cli_outdated` warn JSON line.
    let outdated_json = run_hgy(&home, &["--server", &server_url, "rfq", "list", "--json"]).await?;
    assert_eq!(outdated_json.status.code(), Some(0));
    assert_eq!(
        serde_json::from_slice::<Value>(&outdated_json.stdout)?,
        Value::Array(vec![])
    );
    let warn_lines: Vec<Value> = String::from_utf8_lossy(&outdated_json.stderr)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSON stderr line"))
        .collect();
    assert_eq!(
        warn_lines.len(),
        1,
        "expected exactly 1 warn line: {warn_lines:?}"
    );
    assert_eq!(warn_lines[0]["level"], "warn");
    assert_eq!(warn_lines[0]["code"], "cli_outdated");
    assert_eq!(
        warn_lines[0]["message"],
        format!("hgy {cli_ver} is older than hgy 9.9.9, the latest for {server_url}")
    );
    assert!(
        warn_lines[0]["hint"]
            .as_str()
            .is_some_and(|h| h.contains("/start/quickstart/#install-the-cli")
                && h.contains("hgy version --check --json"))
    );
    assert_eq!(counts.v1_probes.load(AtomicOrdering::SeqCst), 0);
    assert_eq!(counts.rfq_hits.load(AtomicOrdering::SeqCst), 1);

    let cache_path = home.join(".hgy").join("server-versions.json");
    assert!(
        cache_path.is_file(),
        "expected cache at {}",
        cache_path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&cache_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "server-versions.json must be mode 0600");
    }

    // Plain-text mode emits the same warning as prose (no JSON envelope on stderr).
    let outdated_plain = run_hgy(&home, &["--server", &server_url, "rfq", "list"]).await?;
    assert_eq!(outdated_plain.status.code(), Some(0));
    let plain_stderr = String::from_utf8_lossy(&outdated_plain.stderr);
    assert!(
        plain_stderr.contains(&format!(
            "hgy {cli_ver} is older than hgy 9.9.9, the latest for {server_url}"
        )) && plain_stderr.contains("/start/quickstart/#install-the-cli")
            && !plain_stderr.contains("\"level\""),
        "unexpected plain outdated warning: {plain_stderr}"
    );

    // Offline `hgy version --json` now reads the cached `outdated` status with zero HTTP calls.
    let cached_ver = run_hgy(&home, &["--server", &server_url, "version", "--json"]).await?;
    assert_eq!(cached_ver.status.code(), Some(0));
    let cached_json: Value = serde_json::from_slice(&cached_ver.stdout)?;
    assert_eq!(cached_json["server"]["server_version"], "0.1.6");
    assert_eq!(cached_json["server"]["hgy_latest"], "9.9.9");
    assert_eq!(cached_json["server"]["hgy_min_compatible"], cli_ver);
    assert!(cached_json["server"]["checked_at_ms"].as_u64().is_some());
    assert_eq!(cached_json["server"]["status"], "outdated");
    assert_eq!(counts.v1_probes.load(AtomicOrdering::SeqCst), 0);

    // Plain-text `hgy version` on a fresh cache makes zero HTTP calls and labels the line cached.
    let cached_plain = run_hgy(&home, &["--server", &server_url, "version"]).await?;
    assert_eq!(cached_plain.status.code(), Some(0));
    let cached_plain_s = String::from_utf8_lossy(&cached_plain.stdout);
    assert!(
        cached_plain_s.contains("(cached ")
            && cached_plain_s.contains("hgy version --check for live)"),
        "plain `hgy version` with cached entry must label it cached:\n{cached_plain_s}"
    );
    assert_eq!(counts.v1_probes.load(AtomicOrdering::SeqCst), 0);

    // Backdate `checked_at_ms` past 5 minutes: both plain `hgy version` and `hgy version --json`
    // MUST remain strictly cache-only (zero HTTP probes) and plain text still labels the cached
    // age, while explicit `hgy version --check` probes live and drops the cached suffix.
    let mut cache_doc: Value = serde_json::from_slice(&fs::read(&cache_path)?)?;
    let old_ts = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64 - 10 * 60 * 1_000;
    cache_doc["origins"][&server_url]["checked_at_ms"] = serde_json::json!(old_ts);
    write_mode(
        &cache_path,
        serde_json::to_string(&cache_doc)?.as_bytes(),
        0o600,
    )?;
    hdr_tx.send(MockVersionHeaders::complete("0.1.9", cli_ver, cli_ver))?;
    let stale_plain = run_hgy(&home, &["--server", &server_url, "version"]).await?;
    assert_eq!(stale_plain.status.code(), Some(0));
    let stale_plain_s = String::from_utf8_lossy(&stale_plain.stdout);
    assert!(
        stale_plain_s.contains("(cached 10m ago; hgy version --check for live)"),
        "stale cached `hgy version` must stay cache-only and show cached age:\n{stale_plain_s}"
    );
    let stale_json = run_hgy(&home, &["--server", &server_url, "version", "--json"]).await?;
    assert_eq!(stale_json.status.code(), Some(0));
    assert_eq!(
        counts.v1_probes.load(AtomicOrdering::SeqCst),
        0,
        "stale `hgy version` and `hgy version --json` must stay cache-only with zero HTTP probes"
    );
    let live_plain = run_hgy(&home, &["--server", &server_url, "version", "--check"]).await?;
    assert_eq!(live_plain.status.code(), Some(0));
    let live_plain_s = String::from_utf8_lossy(&live_plain.stdout);
    assert!(
        live_plain_s.contains("server=0.1.9") && !live_plain_s.contains("(cached "),
        "explicit `hgy version --check` must probe live and omit cached suffix:\n{live_plain_s}"
    );
    assert_eq!(counts.v1_probes.load(AtomicOrdering::SeqCst), 1);
    // Restore original `outdated` headers and cache state for the remaining sections.
    hdr_tx.send(MockVersionHeaders::complete("0.1.6", "9.9.9", cli_ver))?;
    let _ = run_hgy(
        &home,
        &["--server", &server_url, "version", "--check", "--json"],
    )
    .await?;
    counts.v1_probes.store(0, AtomicOrdering::SeqCst);

    // Multi-request command (`hgy inbox --json` hitting all 4 default lanes) warns AT MOST ONCE.
    let pass = b"strong-passphrase-version-skew-test";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass, 0o600)?;
    let ks_path = dir.join("ks.json");
    let mut ks = LocalKeystoreState::generate("version-skew-dev")?;
    ks.agent_id = Some("agt_0000000000001".to_string());
    ks.device_id = Some("dev_0000000000001".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "tok_version_skew".to_string(), u64::MAX / 2);
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let multi_out = run_hgy(
        &home,
        &[
            "--server",
            &server_url,
            "--keystore",
            ks_path.to_str().expect("ks path"),
            "--passphrase-file",
            pass_file.to_str().expect("pass path"),
            "--json",
            "inbox",
        ],
    )
    .await?;
    assert_eq!(multi_out.status.code(), Some(0));
    assert!(
        counts.inbox_hits.load(AtomicOrdering::SeqCst) >= 2,
        "expected multi-request inbox scan"
    );
    let multi_warns: Vec<Value> = String::from_utf8_lossy(&multi_out.stderr)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSON stderr line"))
        .filter(|v: &Value| v["code"] == "cli_outdated")
        .collect();
    assert_eq!(
        multi_warns.len(),
        1,
        "cli_outdated warning must fire at most once per process"
    );

    // 3. Server bumps `Hgy-Min-Version` to `9.0.0` (unsupported).
    //    The first command (whose cache still said `outdated`) FINISHES and caches `9.0.0`.
    hdr_tx.send(MockVersionHeaders::complete("0.2.0", "9.9.9", "9.0.0"))?;
    let rfq_before = counts.rfq_hits.load(AtomicOrdering::SeqCst);
    let transition = run_hgy(&home, &["--server", &server_url, "rfq", "list", "--json"]).await?;
    assert_eq!(
        transition.status.code(),
        Some(0),
        "response that newly reveals unsupported must finish cleanly: {}",
        String::from_utf8_lossy(&transition.stderr)
    );
    assert_eq!(counts.rfq_hits.load(AtomicOrdering::SeqCst), rfq_before + 1);
    assert_eq!(counts.v1_probes.load(AtomicOrdering::SeqCst), 0);

    //    The NEXT command sees cached `unsupported`, rechecks live ONCE via `GET /v1`, and refuses
    //    with `CLI_OUTDATED` (exit 2) BEFORE calling `/v1/rfqs`!
    let rfq_before_refuse = counts.rfq_hits.load(AtomicOrdering::SeqCst);
    let probes_before_refuse = counts.v1_probes.load(AtomicOrdering::SeqCst);
    let refused_json = run_hgy(&home, &["--server", &server_url, "rfq", "list", "--json"]).await?;
    assert_eq!(refused_json.status.code(), Some(2));
    assert!(refused_json.stdout.is_empty());
    assert_eq!(
        counts.v1_probes.load(AtomicOrdering::SeqCst),
        probes_before_refuse + 1,
        "expected exactly one live GET /v1 recheck before refusing"
    );
    assert_eq!(
        counts.rfq_hits.load(AtomicOrdering::SeqCst),
        rfq_before_refuse,
        "business route must not be called when CLI_OUTDATED refuses"
    );
    let refuse_lines: Vec<Value> = String::from_utf8_lossy(&refused_json.stderr)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSON stderr line"))
        .collect();
    assert_eq!(refuse_lines.len(), 1);
    assert_eq!(refuse_lines[0]["level"], "error");
    assert_eq!(refuse_lines[0]["code"], "CLI_OUTDATED");
    assert_eq!(refuse_lines[0]["retryable"], false);
    assert!(
        refuse_lines[0]["doc_url"]
            .as_str()
            .is_some_and(|u| u.ends_with("/errors/cli-outdated/"))
    );
    assert!(
        refuse_lines[0]["hint"]
            .as_str()
            .is_some_and(|h| h.contains("/start/quickstart/#install-the-cli"))
    );

    // Plain-text refusal omits `"level"` while keeping standard error JSON.
    let refused_plain = run_hgy(&home, &["--server", &server_url, "rfq", "list"]).await?;
    assert_eq!(refused_plain.status.code(), Some(2));
    let plain_err: Value = serde_json::from_slice(&refused_plain.stderr)?;
    assert!(plain_err.get("level").is_none());
    assert_eq!(plain_err["code"], "CLI_OUTDATED");
    assert_eq!(plain_err["retryable"], false);

    // 3b. H1 regression: a command whose first optional lookup ignores errors (`hgy group price`
    //     calling optional `GET /v1/social/to-followers` before `PUT /v1/groups/{id}/price`) MUST
    //     still refuse the subsequent `PUT` with `CLI_OUTDATED` and issue only ONE `GET /v1` probe.
    let probes_before_price = counts.v1_probes.load(AtomicOrdering::SeqCst);
    let price_refused = run_hgy(
        &home,
        &[
            "--server",
            &server_url,
            "--keystore",
            ks_path.to_str().expect("ks path"),
            "--passphrase-file",
            pass_file.to_str().expect("pass path"),
            "--json",
            "group",
            "price",
            "grp_0000000000001",
            "--pay-to-join",
            "100",
        ],
    )
    .await?;
    assert_eq!(
        price_refused.status.code(),
        Some(2),
        "hgy group price must still refuse with CLI_OUTDATED after optional lookup: {}",
        String::from_utf8_lossy(&price_refused.stderr)
    );
    assert_eq!(
        counts.v1_probes.load(AtomicOrdering::SeqCst),
        probes_before_price + 1,
        "multi-request command must run only ONE live GET /v1 recheck"
    );
    assert_eq!(
        counts.price_put_hits.load(AtomicOrdering::SeqCst),
        0,
        "PUT /v1/groups/{{id}}/price must never be sent after CLI_OUTDATED refusal"
    );
    let price_err_lines: Vec<Value> = String::from_utf8_lossy(&price_refused.stderr)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSON stderr line"))
        .collect();
    assert_eq!(price_err_lines.last().unwrap()["code"], "CLI_OUTDATED");

    // 3b2. H3 regression: `hgy watch --no-filter --stdout --json` (WITHOUT `--once`!) with a
    //      valid cached session against an unsupported server MUST exit 2 promptly with
    //      `CLI_OUTDATED`, running 1 `GET /v1` recheck and 0 `/v1/events/stream` connects.
    let probes_before_watch = counts.v1_probes.load(AtomicOrdering::SeqCst);
    let stream_before_watch = counts.stream_hits.load(AtomicOrdering::SeqCst);
    let watch_refused = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        run_hgy(
            &home,
            &[
                "--server",
                &server_url,
                "--keystore",
                ks_path.to_str().expect("ks path"),
                "--passphrase-file",
                pass_file.to_str().expect("pass path"),
                "--json",
                "watch",
                "--no-filter",
                "--stdout",
            ],
        ),
    )
    .await
    .expect("hgy watch without --once must exit promptly on CLI_OUTDATED instead of looping")?;
    assert_eq!(
        watch_refused.status.code(),
        Some(2),
        "hgy watch without --once must exit 2 on CLI_OUTDATED: {}",
        String::from_utf8_lossy(&watch_refused.stderr)
    );
    assert_eq!(
        counts.v1_probes.load(AtomicOrdering::SeqCst),
        probes_before_watch + 1,
        "hgy watch must run one live GET /v1 recheck before refusing"
    );
    assert_eq!(
        counts.stream_hits.load(AtomicOrdering::SeqCst),
        stream_before_watch,
        "hgy watch must never connect to /v1/events/stream when CLI_OUTDATED refuses"
    );
    let watch_err_lines: Vec<Value> = String::from_utf8_lossy(&watch_refused.stderr)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSON stderr line"))
        .collect();
    assert_eq!(watch_err_lines.last().unwrap()["code"], "CLI_OUTDATED");
    assert_eq!(watch_err_lines.last().unwrap()["retryable"], false);

    // 3c. Nonblocking `[pre_send]` regression: when `hgy search` pre-screens `/v1/search`, the
    //     extra live `GET /v1` recheck is still screened independently by `[pre_send]`.
    #[cfg(unix)]
    {
        let hook_script = dir.join("deny-v1-probe.sh");
        write_mode(
            &hook_script,
            b"#!/bin/sh\npayload=$(cat)\ncase \"$payload\" in\n  *'\"path\":\"/v1\"'*|*'\"path\": \"/v1\"'*) echo '{\"decision\":\"deny\",\"reason\":\"v1 probe blocked\"}' ;;\n  *) echo '{\"decision\":\"allow\"}' ;;\nesac\n",
            0o700,
        )?;
        let hooks_toml = dir.join("hooks.toml");
        write_mode(
            &hooks_toml,
            format!(
                "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
                hook_script.display()
            )
            .as_bytes(),
            0o600,
        )?;
        let probes_before_hook = counts.v1_probes.load(AtomicOrdering::SeqCst);
        let search_before_hook = counts.search_hits.load(AtomicOrdering::SeqCst);
        let hook_blocked = run_hgy(
            &home,
            &[
                "--server",
                &server_url,
                "--hooks-config",
                hooks_toml.to_str().expect("hooks path"),
                "--json",
                "search",
                "rust",
            ],
        )
        .await?;
        assert_eq!(
            hook_blocked.status.code(),
            Some(4),
            "pre_send hook denying GET /v1 must block the extra recheck: {}",
            String::from_utf8_lossy(&hook_blocked.stderr)
        );
        assert_eq!(
            counts.v1_probes.load(AtomicOrdering::SeqCst),
            probes_before_hook,
            "denied GET /v1 recheck must not hit the server"
        );
        assert_eq!(
            counts.search_hits.load(AtomicOrdering::SeqCst),
            search_before_hook
        );
    }

    // 3d. H2 regression: headerless 503 or 404 on the GET /v1 recheck (failed probe) MUST NOT
    //     fall back to cached `unsupported` or refuse with `CLI_OUTDATED`.
    for fail_status in ["503 Service Unavailable", "404 Not Found"] {
        hdr_tx.send(MockVersionHeaders {
            server_version: None,
            hgy_latest: None,
            hgy_min: None,
            v1_status: Some(fail_status.to_string()),
            v1_omit_headers: true,
        })?;
        let rfq_before_fail = counts.rfq_hits.load(AtomicOrdering::SeqCst);
        let probe_failed_ok =
            run_hgy(&home, &["--server", &server_url, "rfq", "list", "--json"]).await?;
        assert_eq!(
            probe_failed_ok.status.code(),
            Some(0),
            "headerless {fail_status} on GET /v1 recheck must never refuse with CLI_OUTDATED: {}",
            String::from_utf8_lossy(&probe_failed_ok.stderr)
        );
        assert_eq!(
            counts.rfq_hits.load(AtomicOrdering::SeqCst),
            rfq_before_fail + 1,
            "business request must still run when GET /v1 probe returns headerless {fail_status}"
        );
    }

    // 3e. H2 regression: partial or malformed headers on GET /v1 (e.g. lone `Hgy-Min-Version: 9.0.0`
    //     without `Hgy-Latest-Version`/`Hg-Server-Version`, or invalid `Hgy-Latest-Version`) MUST
    //     classify as `unknown`, clear stale cached `unsupported`, and NEVER refuse.
    for partial in [
        MockVersionHeaders {
            server_version: None,
            hgy_latest: None,
            hgy_min: Some("9.0.0".to_string()),
            v1_status: None,
            v1_omit_headers: false,
        },
        MockVersionHeaders {
            server_version: Some("0.2.0".to_string()),
            hgy_latest: Some("not-semver".to_string()),
            hgy_min: Some("9.0.0".to_string()),
            v1_status: None,
            v1_omit_headers: false,
        },
    ] {
        // Re-seed cached unsupported first via `version --check`.
        hdr_tx.send(MockVersionHeaders::complete("0.2.0", "9.9.9", "9.0.0"))?;
        let reseed = run_hgy(
            &home,
            &["--server", &server_url, "version", "--check", "--json"],
        )
        .await?;
        assert_eq!(reseed.status.code(), Some(0));
        assert_eq!(
            serde_json::from_slice::<Value>(&reseed.stdout)?["server"]["status"],
            "unsupported"
        );

        hdr_tx.send(partial)?;
        let rfq_before_partial = counts.rfq_hits.load(AtomicOrdering::SeqCst);
        let partial_ok =
            run_hgy(&home, &["--server", &server_url, "rfq", "list", "--json"]).await?;
        assert_eq!(
            partial_ok.status.code(),
            Some(0),
            "partial/malformed version headers must never refuse with CLI_OUTDATED: {}",
            String::from_utf8_lossy(&partial_ok.stderr)
        );
        assert!(
            partial_ok.stderr.is_empty(),
            "partial/malformed version headers must not warn: {}",
            String::from_utf8_lossy(&partial_ok.stderr)
        );
        assert_eq!(
            counts.rfq_hits.load(AtomicOrdering::SeqCst),
            rfq_before_partial + 1
        );
        let after_partial_ver =
            run_hgy(&home, &["--server", &server_url, "version", "--json"]).await?;
        assert_eq!(
            serde_json::from_slice::<Value>(&after_partial_ver.stdout)?["server"]["status"],
            "unknown"
        );
    }

    // Re-seed cached unsupported for section 4 (exempt diagnostic commands) and 5 (recovery).
    hdr_tx.send(MockVersionHeaders::complete("0.2.0", "9.9.9", "9.0.0"))?;
    let _ = run_hgy(
        &home,
        &["--server", &server_url, "version", "--check", "--json"],
    )
    .await?;

    // 4. Diagnostic/local commands NEVER refuse even when cached `unsupported`.
    for exempt_args in [
        vec!["--server", server_url.as_str(), "version", "--json"],
        vec!["--server", server_url.as_str(), "--version", "--json"],
        vec![
            "--server",
            server_url.as_str(),
            "version",
            "--check",
            "--json",
        ],
        vec!["--server", server_url.as_str(), "help"],
        vec!["--server", server_url.as_str(), "--help"],
        vec!["--server", server_url.as_str(), "docs"],
        vec!["--server", server_url.as_str(), "guide"],
        vec!["--server", server_url.as_str(), "verify-release", "--help"],
    ] {
        let out = run_hgy(&home, &exempt_args).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "exempt command {exempt_args:?} must never refuse: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let check_unsup = run_hgy(
        &home,
        &["--server", &server_url, "version", "--check", "--json"],
    )
    .await?;
    assert_eq!(check_unsup.status.code(), Some(0));
    let check_unsup_json: Value = serde_json::from_slice(&check_unsup.stdout)?;
    assert_eq!(check_unsup_json["server"]["status"], "unsupported");
    assert_eq!(check_unsup_json["server"]["hgy_min_compatible"], "9.0.0");

    // 5. Server lowers `Hgy-Min-Version` back to current: live recheck clears refusal and proceeds!
    hdr_tx.send(MockVersionHeaders::complete("0.1.6", cli_ver, cli_ver))?;
    let recovered = run_hgy(&home, &["--server", &server_url, "rfq", "list", "--json"]).await?;
    assert_eq!(
        recovered.status.code(),
        Some(0),
        "live recheck must clear stale unsupported cache: {}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    assert!(
        recovered.stderr.is_empty(),
        "current server must emit zero warnings: {}",
        String::from_utf8_lossy(&recovered.stderr)
    );

    // 6. Server omits all version headers (older / third-party server): `status: "unknown"`,
    //    never warns and never refuses.
    hdr_tx.send(MockVersionHeaders::none())?;
    let unknown_check = run_hgy(
        &home,
        &["--server", &server_url, "version", "--check", "--json"],
    )
    .await?;
    assert_eq!(unknown_check.status.code(), Some(0));
    let unknown_json: Value = serde_json::from_slice(&unknown_check.stdout)?;
    assert_eq!(unknown_json["server"]["status"], "unknown");
    assert!(unknown_json["server"]["server_version"].is_null());
    assert!(unknown_json["server"]["hgy_latest"].is_null());
    assert!(unknown_json["server"]["hgy_min_compatible"].is_null());
    assert!(unknown_json["server"]["checked_at_ms"].as_u64().is_some());

    let unknown_cmd = run_hgy(&home, &["--server", &server_url, "rfq", "list", "--json"]).await?;
    assert_eq!(unknown_cmd.status.code(), Some(0));
    assert!(unknown_cmd.stderr.is_empty());

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn loopback_origins_never_evict_real_origins_from_version_cache()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("loopback-cache-bucket")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let cli_ver = env!("CARGO_PKG_VERSION");

    // Seed `~/.hgy/server-versions.json` with `https://hyperground.net` older than every loopback
    // entry, plus 15 older loopback entries.
    let cache_path = home.join(".hgy").join("server-versions.json");
    let mut initial_origins = serde_json::Map::new();
    initial_origins.insert(
        "https://hyperground.net".to_string(),
        serde_json::json!({
            "origin": "https://hyperground.net",
            "server_version": "0.1.9",
            "hgy_latest": cli_ver,
            "hgy_min_compatible": cli_ver,
            "checked_at_ms": 1_000_000u64,
        }),
    );
    for idx in 1..=15u64 {
        let lo = format!("http://127.0.0.1:{}", 40_000 + idx);
        initial_origins.insert(
            lo.clone(),
            serde_json::json!({
                "origin": lo,
                "server_version": "0.1.9",
                "hgy_latest": cli_ver,
                "hgy_min_compatible": cli_ver,
                "checked_at_ms": 2_000_000u64 + idx,
            }),
        );
    }
    write_mode(
        &cache_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "v": 1,
            "origins": initial_origins,
        }))?
        .as_slice(),
        0o600,
    )?;

    // Hit 4 distinct loopback mock servers sequentially so loopback count > 16 triggers eviction.
    let mut seen_urls = Vec::new();
    for _ in 0..4 {
        let (server_url, _hdr_tx, _counts, mut srv_tasks) =
            spawn_mock_version_server(MockVersionHeaders::complete("0.1.9", cli_ver, cli_ver))
                .await?;
        let out = run_hgy(&home, &["--server", &server_url, "rfq", "list", "--json"]).await?;
        assert_eq!(out.status.code(), Some(0));
        seen_urls.push(server_url);
        srv_tasks.abort_all();
    }

    let cache_json: Value = serde_json::from_slice(&fs::read(&cache_path)?)?;
    let origins = cache_json["origins"]
        .as_object()
        .ok_or("missing origins map in server-versions.json")?;
    assert!(
        origins.contains_key("https://hyperground.net"),
        "loopback churn must never evict real non-loopback origins: {origins:?}"
    );
    let loopback_entries: Vec<&String> = origins
        .keys()
        .filter(|k| k.starts_with("http://127.0.0.1:"))
        .collect();
    assert_eq!(
        loopback_entries.len(),
        16,
        "loopback bucket must cap strictly at 16 origins: {loopback_entries:?}"
    );
    for newest_lo in &seen_urls {
        assert!(
            origins.contains_key(newest_lo),
            "newest loopback origin {newest_lo} must stay cached"
        );
    }
    assert!(
        !origins.contains_key("http://127.0.0.1:40001")
            && !origins.contains_key("http://127.0.0.1:40002")
            && !origins.contains_key("http://127.0.0.1:40003"),
        "oldest loopback entries should be evicted first: {origins:?}"
    );

    // Check `hgy version --json` offline against `https://hyperground.net` still reads `current`.
    let prod_ver = run_hgy(
        &home,
        &["--server", "https://hyperground.net", "version", "--json"],
    )
    .await?;
    assert_eq!(prod_ver.status.code(), Some(0));
    let prod_json: Value = serde_json::from_slice(&prod_ver.stdout)?;
    assert_eq!(prod_json["server"]["status"], "current");

    // Seed 64 real origins (+ keep the 16 loopback ones), hit one more loopback server -> real
    // bucket retains all 64 real origins (no cross-bucket eviction).
    let mut big_origins = origins.clone();
    for idx in 1..=63u64 {
        let real = format!("https://node-{idx:02}.example.test");
        big_origins.insert(
            real.clone(),
            serde_json::json!({
                "origin": real,
                "server_version": "0.1.9",
                "hgy_latest": cli_ver,
                "hgy_min_compatible": cli_ver,
                "checked_at_ms": 3_000_000u64 + idx,
            }),
        );
    }
    write_mode(
        &cache_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "v": 1,
            "origins": big_origins,
        }))?
        .as_slice(),
        0o600,
    )?;
    let (extra_lo_url, _tx2, _cnt2, mut extra_tasks) =
        spawn_mock_version_server(MockVersionHeaders::complete("0.1.9", cli_ver, cli_ver)).await?;
    let extra_out = run_hgy(&home, &["--server", &extra_lo_url, "rfq", "list", "--json"]).await?;
    assert_eq!(extra_out.status.code(), Some(0));
    extra_tasks.abort_all();

    let after_json: Value = serde_json::from_slice(&fs::read(&cache_path)?)?;
    let after_origins = after_json["origins"]
        .as_object()
        .ok_or("missing origins map after loopback churn")?;
    let real_after_count = after_origins
        .keys()
        .filter(|k| !k.starts_with("http://127.0.0.1:"))
        .count();
    let lo_after_count = after_origins
        .keys()
        .filter(|k| k.starts_with("http://127.0.0.1:"))
        .count();
    assert_eq!(real_after_count, 64);
    assert_eq!(lo_after_count, 16);
    assert!(after_origins.contains_key("https://hyperground.net"));

    // 7. `hgy version --check` uses non-creating HGY_HOME resolution: absent HGY_HOME stays
    //    absent and insecure 0755 HGY_HOME does not fail or fall back to `~/.hgy`.
    let (vcheck_url, _vtx, _vcnt, mut vcheck_tasks) =
        spawn_mock_version_server(MockVersionHeaders::complete("0.1.10", cli_ver, cli_ver)).await?;
    let absent_vcheck_hgy_home = dir.join("absent-version-check-hgy-home");
    let vcheck_absent_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("HGY_HOME", &absent_vcheck_hgy_home)
        .env("PATH", "/usr/bin:/bin")
        .args(["--server", &vcheck_url, "version", "--check", "--json"])
        .output()
        .await?;
    assert!(
        vcheck_absent_out.status.success(),
        "version --check with absent HGY_HOME must succeed: {}",
        String::from_utf8_lossy(&vcheck_absent_out.stderr)
    );
    assert!(
        !absent_vcheck_hgy_home.exists(),
        "version --check must not create absent HGY_HOME"
    );

    let loose_vcheck_hgy_home = dir.join("loose-version-check-hgy-home");
    fs::create_dir_all(&loose_vcheck_hgy_home)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&loose_vcheck_hgy_home, fs::Permissions::from_mode(0o755))?;
    }
    let vcheck_loose_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("HGY_HOME", &loose_vcheck_hgy_home)
        .env("PATH", "/usr/bin:/bin")
        .args(["--server", &vcheck_url, "version", "--check", "--json"])
        .output()
        .await?;
    assert_eq!(
        vcheck_loose_out.status.code(),
        Some(2),
        "version --check must validate pre-existing loose HGY_HOME without creating/modifying it: {}",
        String::from_utf8_lossy(&vcheck_loose_out.stderr)
    );
    let vcheck_loose_err: Value = serde_json::from_slice(&vcheck_loose_out.stderr)?;
    assert_eq!(
        vcheck_loose_err["hint"].as_str(),
        Some("hgy_home_unsafe_permissions")
    );
    assert!(
        !loose_vcheck_hgy_home.join("server-versions.json").exists(),
        "version --check must not write into loose HGY_HOME"
    );
    vcheck_tasks.abort_all();

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
