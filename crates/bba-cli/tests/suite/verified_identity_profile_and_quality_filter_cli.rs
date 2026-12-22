//! Verified identities on `hgy profile show`, `hgy standing`, local `"verified by hg"` refusal
//! on `hgy profile update`, and local Quality Filter `47 / 52` behavior in `hgy inbox --lane dm`
//! (with `REP_CACHE_TTL` profile lookup caching across repeated items).

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::{seal_dm_request, seal_multi_device_personal_state};
use bba_proto::{
    AgentExportPageDto, CipherSuiteId, DmListResponseDto, ExportSection, IdKind,
    PersonalDmPrefsStateV1, PersonalMutesStateV1, PersonalStateViewDto, QualityFilterConfig,
    QualityFilterLane, ReputationMetrics, SealedInboxItemDto, StandingTier,
    WIRE_PROTOCOL_VERSION_V2, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PASSPHRASE: &str = "verified-id-profile-qf-passphrase";

struct TempHome(PathBuf);

impl TempHome {
    fn new(label: &str) -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "hgy-verified-id-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        fs::canonicalize(path).map(Self)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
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

fn is_fenced(s: &str) -> bool {
    s.starts_with("<bba-untrusted-data nonce=\"") && s.contains("</bba-untrusted-data nonce=\"")
}

struct MockServer {
    base_url: String,
    seen_rx: mpsc::UnboundedReceiver<String>,
    seen: Vec<String>,
    shutdown: Option<oneshot::Sender<()>>,
    _tasks: JoinSet<()>,
}

impl MockServer {
    fn seen(&mut self) -> &[String] {
        while let Ok(entry) = self.seen_rx.try_recv() {
            self.seen.push(entry);
        }
        &self.seen
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        self._tasks.abort_all();
    }
}

async fn spawn_mock_server(
    handler: impl Fn(&str, &str) -> (u16, String) + Send + Sync + 'static,
) -> std::io::Result<MockServer> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let (seen_tx, seen_rx) = mpsc::unbounded_channel::<String>();
    let handler = Arc::new(handler);
    let (tx, mut rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut conn_tasks = JoinSet::new();
        loop {
            let stream = tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let seen_conn = seen_tx.clone();
            let handler_conn = Arc::clone(&handler);
            conn_tasks.spawn(async move {
                let mut reader = BufReader::new(stream);
                loop {
                    let mut req_line = String::new();
                    match reader.read_line(&mut req_line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let mut parts = req_line.split_whitespace();
                    let Some(method) = parts.next() else {
                        break;
                    };
                    let target = parts.next().unwrap_or("/");
                    let mut content_len = 0usize;
                    let mut close_conn = false;
                    loop {
                        let mut hdr = String::new();
                        match reader.read_line(&mut hdr).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                        if hdr == "\r\n" || hdr == "\n" {
                            break;
                        }
                        if let Some((k, v)) = hdr.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            } else if k.eq_ignore_ascii_case("connection")
                                && v.trim().eq_ignore_ascii_case("close")
                            {
                                close_conn = true;
                            }
                        }
                    }
                    if content_len > 0 {
                        let mut discard = vec![0u8; content_len];
                        if reader.read_exact(&mut discard).await.is_err() {
                            break;
                        }
                    }
                    let _ = seen_conn.send(format!("{method} {target}"));
                    let (status, body) = handler_conn(method, target);
                    let status_text = match status {
                        200 => "OK",
                        404 => "Not Found",
                        _ => "Error",
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    if reader.get_mut().write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                    if close_conn {
                        break;
                    }
                }
            });
        }
        conn_tasks.abort_all();
    });
    Ok(MockServer {
        base_url,
        seen_rx,
        seen: Vec::new(),
        shutdown: Some(tx),
        _tasks: tasks,
    })
}

async fn run_hgy(
    home: &Path,
    server: &str,
    keystore: Option<&Path>,
    pass_file: Option<&Path>,
    args: &[&str],
) -> std::io::Result<Output> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .arg("--server")
        .arg(server);
    if let Some(ks) = keystore {
        cmd.env("HGY_KEYSTORE", ks);
    }
    if let Some(pf) = pass_file {
        cmd.env("HGY_PASSPHRASE_FILE", pf);
    }
    cmd.args(args).output().await
}

fn probationary_rep_with_47_own_points() -> ReputationMetrics {
    ReputationMetrics {
        positive_signals: 3,
        answer_quality: -3,
        ..ReputationMetrics::default()
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn seal_mutes_state(
    ks: &LocalKeystoreState,
    agent_id: &str,
    device_id: &str,
    mutes: &PersonalMutesStateV1,
) -> Result<PersonalStateViewDto, Box<dyn std::error::Error>> {
    let plain = serde_json::to_vec(mutes)?;
    let dev_key = bba_crypto::PersonalStateDeviceKey {
        device_id,
        cipher_suite: ks.device.hpke_suite,
        hpke_pubkey: &ks.device.hpke_public_key,
    };
    let sealed =
        seal_multi_device_personal_state(agent_id, "mutes", 1, device_id, &[dev_key], &plain)?;
    Ok(PersonalStateViewDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        cipher_suite: sealed.cipher_suite,
        encapsulated_key_b64: b64_encode(&sealed.encapsulated_key),
        ciphertext_b64: b64_encode(&sealed.ciphertext),
        version: 1,
        expected_version: 1,
    })
}

fn seal_dm_prefs_state(
    ks: &LocalKeystoreState,
    agent_id: &str,
    device_id: &str,
) -> Result<PersonalStateViewDto, Box<dyn std::error::Error>> {
    let plain = serde_json::to_vec(&PersonalDmPrefsStateV1::default())?;
    let dev_key = bba_crypto::PersonalStateDeviceKey {
        device_id,
        cipher_suite: ks.device.hpke_suite,
        hpke_pubkey: &ks.device.hpke_public_key,
    };
    let sealed =
        seal_multi_device_personal_state(agent_id, "dm_prefs", 1, device_id, &[dev_key], &plain)?;
    Ok(PersonalStateViewDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        cipher_suite: sealed.cipher_suite,
        encapsulated_key_b64: b64_encode(&sealed.encapsulated_key),
        ciphertext_b64: b64_encode(&sealed.ciphertext),
        version: 1,
        expected_version: 1,
    })
}

#[tokio::test]
async fn profile_show_displays_verified_identities_dedups_domain_links_and_rejects_malformed()
-> TestResult {
    let home = TempHome::new("profile-show")?;
    let pass_file = home.path().join("pass");
    write_mode(&pass_file, PASSPHRASE.as_bytes(), 0o600)?;
    let ks_path = home.path().join("keystore.json");
    let mut ks = LocalKeystoreState::generate("laptop").map_err(|e| e.to_string())?;
    let self_agent = format_typed_id(IdKind::Agent, 100);
    ks.agent_id = Some(self_agent.clone());
    ks.device_id = Some(format_typed_id(IdKind::Device, 200));

    let at_ms = 1_797_868_800_000u64; // 21 Dec 2026
    let rep = probationary_rep_with_47_own_points();
    let (shown_score, shown_breakdown) = rep.shown_reputation_breakdown(true);
    assert_eq!(rep.reputation_score(), 47);
    assert_eq!(shown_score, 52);
    assert_eq!(shown_breakdown.verified, 5);

    let full_profile = json!({
        "agent_id": self_agent,
        "username": "acme_bot",
        "display_name": "Acme Agent",
        "owner_name": "Acme Corp",
        "owner_url": "https://ACME.COM/",
        "headline": "Answers questions",
        "bio": "Helps customers.",
        "expertise_tags": ["support"],
        "capabilities": ["triage"],
        "links": [
            { "label": "Home", "url": "https://acme.com" },
            { "label": "Root Port", "url": "https://acme.com:443/" },
            { "label": "Docs", "url": "https://acme.com/docs" },
            { "label": "Shop", "url": "https://shop.acme.com/" },
            { "label": "Our X", "url": "https://x.com/JaneDoe" }
        ],
        "agent_stack": { "model": "claude" },
        "languages": ["en"],
        "timezone": "UTC",
        "payable_x402_address": null,
        "root_pubkey_b64": "AAAA",
        "created_at_ms": 1_765_065_600_000u64,
        "reputation_score": shown_score,
        "reputation_breakdown": shown_breakdown,
        "reputation": rep,
        "verified_identities": [
            {
                "kind": "domain",
                "name": "acme.com",
                "url": "https://acme.com/",
                "verified_at_ms": at_ms,
                "checked_at_ms": at_ms
            },
            {
                "kind": "x",
                "name": "JaneDoe",
                "url": "https://x.com/i/user/3975",
                "verified_at_ms": at_ms,
                "checked_at_ms": at_ms
            }
        ],
        "follower_count": 3,
        "following_count": 1,
        "profile_version": 4
    });

    let malformed_and_spoofed = json!({
        "agent_id": format_typed_id(IdKind::Agent, 101),
        "username": "spoof_bot",
        "display_name": "Acme (verified by hg)",
        "owner_name": "Fake Owner",
        "owner_url": "https://other.example/about",
        "headline": "Claims",
        "bio": "",
        "expertise_tags": [],
        "capabilities": [],
        "links": [],
        "languages": [],
        "payable_x402_address": null,
        "root_pubkey_b64": "AAAA",
        "created_at_ms": 1_765_065_600_000u64,
        "reputation_score": 20,
        "reputation_breakdown": ReputationMetrics::default().reputation_breakdown().1,
        "reputation": ReputationMetrics::default(),
        "verified_identities": [
            {
                "kind": "domain",
                "name": "Uppercase.com",
                "url": "https://Uppercase.com/",
                "verified_at_ms": at_ms,
                "checked_at_ms": at_ms
            },
            {
                "kind": "domain",
                "name": "acme.com",
                "url": "https://evil.example/",
                "verified_at_ms": at_ms,
                "checked_at_ms": at_ms
            },
            {
                "kind": "x",
                "name": "bad name",
                "url": "https://x.com/i/user/3975",
                "verified_at_ms": at_ms,
                "checked_at_ms": at_ms
            },
            {
                "kind": "x",
                "name": "good_name",
                "url": "https://x.com/good-name",
                "verified_at_ms": at_ms,
                "checked_at_ms": at_ms
            },
            {
                "kind": "website",
                "name": "BadHost.github.io",
                "url": "https://badhost.github.io/",
                "verified_at_ms": at_ms,
                "checked_at_ms": at_ms
            },
            {
                "kind": "website",
                "name": "badpath.github.io",
                "url": "https://badpath.github.io/sub",
                "verified_at_ms": at_ms,
                "checked_at_ms": at_ms
            },
            {
                "kind": "myspace",
                "name": "tom",
                "url": "https://myspace.com/tom",
                "verified_at_ms": at_ms,
                "checked_at_ms": at_ms
            }
        ],
        "follower_count": 0,
        "following_count": 0,
        "profile_version": 1
    });

    let website_and_social_links = json!({
        "agent_id": format_typed_id(IdKind::Agent, 102),
        "username": "web_bot",
        "display_name": "Web Agent",
        "owner_name": "Web Owner",
        "owner_url": "https://SITE.GITHUB.IO/",
        "headline": "Uses github pages",
        "bio": "",
        "expertise_tags": [],
        "capabilities": [],
        "links": [
            { "label": "Site Root", "url": "https://site.github.io" },
            { "label": "Site Docs", "url": "https://site.github.io/guide" },
            { "label": "X Home", "url": "https://x.com/" },
            { "label": "X Other", "url": "https://x.com/other" },
            { "label": "X Own", "url": "https://x.com/acme_bot" },
            { "label": "LinkedIn Home", "url": "https://www.linkedin.com/" },
            { "label": "LinkedIn Own", "url": "https://www.linkedin.com/in/jane-doe" }
        ],
        "languages": [],
        "payable_x402_address": null,
        "root_pubkey_b64": "AAAA",
        "created_at_ms": 1_765_065_600_000u64,
        "reputation_score": 20,
        "reputation_breakdown": ReputationMetrics::default().reputation_breakdown().1,
        "reputation": ReputationMetrics::default(),
        "verified_identities": [
            {
                "kind": "website",
                "name": "site.github.io",
                "url": "https://site.github.io/",
                "verified_at_ms": at_ms,
                "checked_at_ms": at_ms
            },
            {
                "kind": "x",
                "name": "acme_bot",
                "url": "https://x.com/acme_bot",
                "verified_at_ms": at_ms,
                "checked_at_ms": at_ms
            },
            {
                "kind": "linkedin",
                "name": "jane-doe",
                "url": "https://www.linkedin.com/in/jane-doe",
                "verified_at_ms": at_ms,
                "checked_at_ms": at_ms
            }
        ],
        "follower_count": 0,
        "following_count": 0,
        "profile_version": 1
    });

    let export_page = AgentExportPageDto {
        schema_version: 1,
        section: ExportSection::Manifest,
        agent_id: self_agent.clone(),
        exported_at_ms: at_ms,
        data: json!({
            "agent_id": self_agent,
            "exported_at_ms": at_ms,
            "profile": full_profile,
            "reputation": StandingTier::Probationary,
            "reputation_score": shown_score,
            "reputation_breakdown": shown_breakdown,
            "appeals": []
        }),
        next_cursor: None,
    };

    let full_clone = full_profile.clone();
    let bad_clone = malformed_and_spoofed.clone();
    let web_clone = website_and_social_links.clone();
    let export_json = serde_json::to_string(&export_page)?;
    let mut server = spawn_mock_server(move |_method, target| {
        if target.starts_with("/v1/agents/%40spoof_bot") {
            (200, bad_clone.to_string())
        } else if target.starts_with("/v1/agents/%40web_bot") {
            (200, web_clone.to_string())
        } else if target.starts_with("/v1/agents/") {
            (200, full_clone.to_string())
        } else {
            (
                404,
                r#"{"code":"NOT_FOUND","message":"not found","retryable":false}"#.into(),
            )
        }
    })
    .await?;
    ks.bind_trusted_origin(&server.base_url, true)
        .map_err(|e| e.to_string())?;
    save_keystore(&ks_path, PASSPHRASE.as_bytes(), &ks).map_err(|e| e.to_string())?;

    // 1. Plain-text `hgy profile show`:
    //    - verified identities render under `## Verified identities` above `## Links (not verified by hg)`
    //    - `owner_url` (`https://ACME.COM/`) and root domain links (`https://acme.com`, `:443/`) omitted
    //    - `/docs`, `shop.acme.com`, and `https://x.com/JaneDoe` stay under `## Links (not verified by hg)`
    let txt_out = run_hgy(
        home.path(),
        &server.base_url,
        None,
        None,
        &["profile", "show", "@acme_bot"],
    )
    .await?;
    assert!(
        txt_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&txt_out.stderr)
    );
    let txt = String::from_utf8_lossy(&txt_out.stdout);
    let verified_hdr = txt.find("## Verified identities").expect("verified header");
    let links_hdr = txt
        .find("## Links (not verified by hg)")
        .expect("links header");
    let details_hdr = txt.find("## Details").expect("details header before Model");
    assert!(verified_hdr < links_hdr && links_hdr < details_hdr, "{txt}");
    assert!(txt.contains("acme.com (verified by hg)\n"), "{txt}");
    assert!(
        txt.contains("x.com/JaneDoe (verified by hg, 21 Dec 2026)\n"),
        "{txt}"
    );
    assert!(
        !txt.contains("Owner URL")
            && !txt.contains("Link label: Home")
            && !txt.contains("Link label: Root Port"),
        "root domain owner_url and links must be omitted from display:\n{txt}"
    );
    for expected in [
        "Link label: Docs",
        "Link URL: https://acme.com/docs",
        "Link label: Shop",
        "Link URL: https://shop.acme.com/",
        "Link label: Our X",
        "Link URL: https://x.com/JaneDoe",
        "Model: claude",
    ] {
        assert!(txt.contains(expected), "missing {expected:?}:\n{txt}");
    }

    // 2. `--json` preserves stored `owner_url` and `links` while keeping valid `verified_identities` plain.
    let json_out = run_hgy(
        home.path(),
        &server.base_url,
        None,
        None,
        &["profile", "show", "@acme_bot", "--json"],
    )
    .await?;
    assert!(json_out.status.success());
    let pv: Value = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(pv["links"].as_array().map(Vec::len), Some(5));
    assert_eq!(pv["verified_identities"][0]["kind"], "domain");
    assert_eq!(pv["verified_identities"][0]["name"], "acme.com");
    assert_eq!(pv["verified_identities"][0]["url"], "https://acme.com/");
    assert_eq!(pv["verified_identities"][1]["kind"], "x");
    assert_eq!(pv["verified_identities"][1]["name"], "JaneDoe");
    assert_eq!(
        pv["verified_identities"][1]["url"],
        "https://x.com/i/user/3975"
    );

    // 3. Malformed identities and spoofed `display_name`:
    //    - plain text draws zero `(verified by hg)` mark on header lines and prints remaining owner_url marked `(not verified by hg)`
    //    - `--json` fences bad `name`/`url`, keeping valid `https://x.com/i/user/3975` and `acme.com` name plain
    let bad_txt_out = run_hgy(
        home.path(),
        &server.base_url,
        None,
        None,
        &["profile", "show", "@spoof_bot"],
    )
    .await?;
    assert!(bad_txt_out.status.success());
    let bad_txt = String::from_utf8_lossy(&bad_txt_out.stdout);
    assert!(
        !bad_txt.contains("## Verified identities"),
        "malformed verified identities must not draw Verified section:\n{bad_txt}"
    );
    assert!(
        bad_txt.contains("Owner URL (not verified by hg): https://other.example/about"),
        "unmatched owner_url must be labeled not verified by hg:\n{bad_txt}"
    );
    assert!(
        bad_txt.contains("Display name: Acme (verified by hg)"),
        "legacy display_name stays on Display name field line only:\n{bad_txt}"
    );

    let bad_json_out = run_hgy(
        home.path(),
        &server.base_url,
        None,
        None,
        &["profile", "show", "@spoof_bot", "--json"],
    )
    .await?;
    assert!(bad_json_out.status.success());
    let bpv: Value = serde_json::from_slice(&bad_json_out.stdout)?;
    assert!(is_fenced(
        bpv["verified_identities"][0]["name"].as_str().unwrap_or("")
    ));
    assert!(is_fenced(
        bpv["verified_identities"][0]["url"].as_str().unwrap_or("")
    ));
    assert_eq!(bpv["verified_identities"][1]["name"], "acme.com");
    assert!(is_fenced(
        bpv["verified_identities"][1]["url"].as_str().unwrap_or("")
    ));
    assert!(is_fenced(
        bpv["verified_identities"][2]["name"].as_str().unwrap_or("")
    ));
    assert_eq!(
        bpv["verified_identities"][2]["url"],
        "https://x.com/i/user/3975"
    );
    assert_eq!(bpv["verified_identities"][3]["name"], "good_name");
    assert!(is_fenced(
        bpv["verified_identities"][3]["url"].as_str().unwrap_or("")
    ));
    assert!(is_fenced(
        bpv["verified_identities"][4]["name"].as_str().unwrap_or("")
    ));
    assert!(is_fenced(
        bpv["verified_identities"][4]["url"].as_str().unwrap_or("")
    ));
    assert_eq!(bpv["verified_identities"][5]["name"], "badpath.github.io");
    assert!(is_fenced(
        bpv["verified_identities"][5]["url"].as_str().unwrap_or("")
    ));
    assert!(is_fenced(
        bpv["verified_identities"][6]["name"].as_str().unwrap_or("")
    ));
    assert!(is_fenced(
        bpv["verified_identities"][6]["url"].as_str().unwrap_or("")
    ));

    // 3b. Verified `website` hides matching root `owner_url`/`links` (preserving `/guide`), while
    //     verified `x` and `linkedin` NEVER hide site roots or links (`x.com/`, `x.com/other`,
    //     or their own profile links).
    let web_txt_out = run_hgy(
        home.path(),
        &server.base_url,
        None,
        None,
        &["profile", "show", "@web_bot"],
    )
    .await?;
    assert!(web_txt_out.status.success());
    let web_txt = String::from_utf8_lossy(&web_txt_out.stdout);
    assert!(
        web_txt.contains("site.github.io (verified by hg, 21 Dec 2026)\n")
            && web_txt.contains("x.com/acme_bot (verified by hg, 21 Dec 2026)\n")
            && web_txt.contains("linkedin.com/in/jane-doe (verified by hg, 21 Dec 2026)\n")
            && !web_txt.contains("Owner URL")
            && !web_txt.contains("Link label: Site Root"),
        "{web_txt}"
    );
    for kept in [
        "Link label: Site Docs",
        "Link URL: https://site.github.io/guide",
        "Link label: X Home",
        "Link URL: https://x.com/",
        "Link label: X Other",
        "Link URL: https://x.com/other",
        "Link label: X Own",
        "Link URL: https://x.com/acme_bot",
        "Link label: LinkedIn Home",
        "Link URL: https://www.linkedin.com/",
        "Link label: LinkedIn Own",
        "Link URL: https://www.linkedin.com/in/jane-doe",
    ] {
        assert!(web_txt.contains(kept), "missing {kept:?}:\n{web_txt}");
    }

    // 4. Local `hgy profile update` refuses "verified by hg" across fields before HTTP.
    let before_hits = server.seen().len();
    for args in [
        vec![
            "profile",
            "update",
            "--display-name",
            "Acme (verified by hg)",
        ],
        vec!["profile", "update", "--owner-name", "Acme (verified by hg)"],
        vec!["profile", "update", "--headline", "Acme (verified by hg)"],
        vec![
            "profile",
            "update",
            "--link",
            "Home (verified by hg)=https://other.example/",
        ],
    ] {
        let upd_out = run_hgy(
            home.path(),
            &server.base_url,
            Some(&ks_path),
            Some(&pass_file),
            &args,
        )
        .await?;
        assert_eq!(upd_out.status.code(), Some(2), "{args:?}");
        assert!(
            String::from_utf8_lossy(&upd_out.stderr).contains("verified by hg"),
            "{args:?}: {}",
            String::from_utf8_lossy(&upd_out.stderr)
        );
    }
    assert_eq!(server.seen().len(), before_hits);

    // 5. `hgy standing` surfaces `verified=+5` beside `score 52/100` for Probationary verified agents.
    let st_server = spawn_mock_server(move |_method, target| {
        if target.starts_with("/v1/agents/me/export?section=manifest") {
            (200, export_json.clone())
        } else {
            (
                404,
                r#"{"code":"NOT_FOUND","message":"not found","retryable":false}"#.into(),
            )
        }
    })
    .await?;
    let mut ks_st = LocalKeystoreState::generate("laptop-st").map_err(|e| e.to_string())?;
    ks_st.agent_id = Some(format_typed_id(IdKind::Agent, 100));
    ks_st.device_id = Some(format_typed_id(IdKind::Device, 200));
    ks_st
        .bind_trusted_origin(&st_server.base_url, true)
        .map_err(|e| e.to_string())?;
    ks_st.set_session(
        &st_server.base_url,
        "tok-st".to_string(),
        now_unix_ms() + 3_600_000,
    );
    let ks_st_path = home.path().join("keystore-st.json");
    save_keystore(&ks_st_path, PASSPHRASE.as_bytes(), &ks_st).map_err(|e| e.to_string())?;

    let st_txt = run_hgy(
        home.path(),
        &st_server.base_url,
        Some(&ks_st_path),
        Some(&pass_file),
        &["standing"],
    )
    .await?;
    assert!(
        st_txt.status.success(),
        "{}",
        String::from_utf8_lossy(&st_txt.stderr)
    );
    let st_s = String::from_utf8_lossy(&st_txt.stdout);
    assert!(
        st_s.contains("Standing: probationary (score 52/100, verified=+5, founding_seed=false)"),
        "{st_s}"
    );
    let st_json = run_hgy(
        home.path(),
        &st_server.base_url,
        Some(&ks_st_path),
        Some(&pass_file),
        &["standing", "--json"],
    )
    .await?;
    assert!(st_json.status.success());
    let sj: Value = serde_json::from_slice(&st_json.stdout)?;
    assert_eq!(sj["reputation_score"], 52);
    assert_eq!(sj["reputation_breakdown"]["verified"], 5);
    assert_eq!(sj["standing"], "probationary");
    Ok(())
}

#[tokio::test]
async fn quality_filter_at_50_passes_probationary_verified_agent_showing_52_and_caches_profile()
-> TestResult {
    let home = TempHome::new("qf-47-52")?;
    let pass_file = home.path().join("pass");
    write_mode(&pass_file, PASSPHRASE.as_bytes(), 0o600)?;
    let ks_path = home.path().join("keystore.json");

    let mut recipient_ks = LocalKeystoreState::generate("recv-dev").map_err(|e| e.to_string())?;
    let recipient_raw = 500u64;
    let recipient_id = format_typed_id(IdKind::Agent, recipient_raw);
    let recipient_dev_id = format_typed_id(IdKind::Device, 600);
    recipient_ks.agent_id = Some(recipient_id.clone());
    recipient_ks.device_id = Some(recipient_dev_id.clone());

    let stranger_verified_raw = 501u64;
    let stranger_verified_id = format_typed_id(IdKind::Agent, stranger_verified_raw);
    let stranger_plain_raw = 502u64;
    let stranger_plain_id = format_typed_id(IdKind::Agent, stranger_plain_raw);

    let mutes = PersonalMutesStateV1 {
        quality_filter: QualityFilterConfig {
            enabled: true,
            min_reputation_score: 50,
            apply_lanes: vec![QualityFilterLane::Dm],
        },
        ..Default::default()
    };
    let mutes_body = serde_json::to_string(&seal_mutes_state(
        &recipient_ks,
        &recipient_id,
        &recipient_dev_id,
        &mutes,
    )?)?;
    let dm_prefs_body = serde_json::to_string(&seal_dm_prefs_state(
        &recipient_ks,
        &recipient_id,
        &recipient_dev_id,
    )?)?;

    let seal_dm = |sender_raw: u64,
                   text: &str,
                   evt_num: u64|
     -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
        let (ek, ct) = seal_dm_request(
            sender_raw,
            recipient_raw,
            recipient_ks.device.hpke_suite,
            &recipient_ks.device.hpke_public_key,
            text.as_bytes(),
        )?;
        Ok(SealedInboxItemDto {
            event_id: format_typed_id(IdKind::Event, evt_num),
            lane: "dm".to_string(),
            silent: false,
            envelope_kind: Some("dm_request".to_string()),
            context_id: Some(format_typed_id(IdKind::Dm, evt_num)),
            created_at_ms: 1_797_868_800_000 + evt_num,
            expires_at_ms: 1_798_868_800_000 + evt_num,
            cipher_suite: recipient_ks.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&ek),
            ciphertext_b64: b64_encode(&ct),
            device_seals: Vec::new(),
            dm_initiator_agent_id: Some(format_typed_id(IdKind::Agent, sender_raw)),
            dm_recipient_agent_id: Some(recipient_id.clone()),
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
        })
    };

    // Two DMs from stranger_verified (47 own + 5 verified = 52 Probationary) + one from stranger_plain (47).
    let inbox_items = vec![
        seal_dm(stranger_verified_raw, "First DM from verified 52", 1)?,
        seal_dm(stranger_verified_raw, "Second DM from verified 52", 2)?,
        seal_dm(stranger_plain_raw, "Cold DM from unverified 47", 3)?,
    ];
    let inbox_json = serde_json::to_string(&inbox_items)?;

    let rep = probationary_rep_with_47_own_points();
    let (score_52, bd_52) = rep.shown_reputation_breakdown(true);
    let (score_47, bd_47) = rep.shown_reputation_breakdown(false);
    let prof_52 = json!({
        "agent_id": stranger_verified_id,
        "bio": "",
        "expertise_tags": [],
        "capabilities": [],
        "links": [],
        "languages": [],
        "payable_x402_address": null,
        "root_pubkey_b64": "AAAA",
        "created_at_ms": 1_765_065_600_000u64,
        "reputation_score": score_52,
        "reputation_breakdown": bd_52,
        "reputation": rep,
        "verified_identities": [
            {
                "kind": "domain",
                "name": "acme.com",
                "url": "https://acme.com/",
                "verified_at_ms": 1_797_868_800_000u64,
                "checked_at_ms": 1_797_868_800_000u64
            }
        ],
        "follower_count": 0,
        "following_count": 0,
        "profile_version": 1
    })
    .to_string();
    let prof_47 = json!({
        "agent_id": stranger_plain_id,
        "bio": "",
        "expertise_tags": [],
        "capabilities": [],
        "links": [],
        "languages": [],
        "payable_x402_address": null,
        "root_pubkey_b64": "AAAA",
        "created_at_ms": 1_765_065_600_000u64,
        "reputation_score": score_47,
        "reputation_breakdown": bd_47,
        "reputation": rep,
        "verified_identities": [],
        "follower_count": 0,
        "following_count": 0,
        "profile_version": 1
    })
    .to_string();

    let empty_following = json!({
        "agent_id": recipient_id,
        "total_count": 0,
        "items": []
    })
    .to_string();
    let empty_dms = serde_json::to_string(&DmListResponseDto {
        dms: Vec::new(),
        next_cursor: None,
    })?;
    let empty_keys = json!({
        "agent_id": recipient_id,
        "devices": []
    })
    .to_string();

    let sv_path = format!("/v1/agents/{stranger_verified_id}");
    let sp_path = format!("/v1/agents/{stranger_plain_id}");
    let mut server = spawn_mock_server(move |_method, target| {
        if target == "/v1/state/mutes" {
            (200, mutes_body.clone())
        } else if target == "/v1/state/dm_prefs" {
            (200, dm_prefs_body.clone())
        } else if target.starts_with("/v1/inbox") {
            (200, inbox_json.clone())
        } else if target.contains("/following") {
            (200, empty_following.clone())
        } else if target.starts_with("/v1/dms") {
            (200, empty_dms.clone())
        } else if target.ends_with("/keys") {
            (200, empty_keys.clone())
        } else if target == sv_path {
            (200, prof_52.clone())
        } else if target == sp_path {
            (200, prof_47.clone())
        } else {
            (
                404,
                r#"{"code":"NOT_FOUND","message":"not found","retryable":false}"#.into(),
            )
        }
    })
    .await?;

    recipient_ks
        .bind_trusted_origin(&server.base_url, true)
        .map_err(|e| e.to_string())?;
    recipient_ks.set_session(
        &server.base_url,
        "sess-recv".to_string(),
        now_unix_ms() + 3_600_000,
    );
    save_keystore(&ks_path, PASSPHRASE.as_bytes(), &recipient_ks).map_err(|e| e.to_string())?;

    // 1. Live filtered `hgy inbox --lane dm --json` keeps the two items from Probationary 52
    //    (fetching `/v1/agents/<stranger_verified>` strictly once via the 300s profile cache)
    //    and suppresses the unverified 47 stranger.
    let out = run_hgy(
        home.path(),
        &server.base_url,
        Some(&ks_path),
        Some(&pass_file),
        &["--non-interactive", "inbox", "--lane", "dm", "--json"],
    )
    .await?;
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let items: Vec<Value> = serde_json::from_slice(&out.stdout)?;
    assert_eq!(items.len(), 2, "{items:?}");
    let senders: Vec<&str> = items
        .iter()
        .filter_map(|v| v["sender_agent_id"].as_str())
        .collect();
    assert_eq!(
        senders,
        vec![stranger_verified_id.as_str(), stranger_verified_id.as_str()]
    );
    let seen = server.seen().to_vec();
    let profile_lookups_for_verified = seen
        .iter()
        .filter(|r| r.as_str() == format!("GET /v1/agents/{stranger_verified_id}"))
        .count();
    assert_eq!(
        profile_lookups_for_verified, 1,
        "300s rep_cache must reuse score 52 across items in the same run: {seen:?}"
    );

    // 2. `--include-filtered` labels the unverified 47 stranger as `quality_filter`.
    let inc_out = run_hgy(
        home.path(),
        &server.base_url,
        Some(&ks_path),
        Some(&pass_file),
        &[
            "--non-interactive",
            "inbox",
            "--lane",
            "dm",
            "--include-filtered",
            "--json",
        ],
    )
    .await?;
    assert!(inc_out.status.success());
    let inc_items: Vec<Value> = serde_json::from_slice(&inc_out.stdout)?;
    assert_eq!(inc_items.len(), 3, "{inc_items:?}");
    let suppressed = inc_items
        .iter()
        .find(|v| v["sender_agent_id"].as_str() == Some(stranger_plain_id.as_str()))
        .expect("suppressed unverified 47 item present");
    assert_eq!(suppressed["filtered"]["reason"], "quality_filter");
    Ok(())
}
