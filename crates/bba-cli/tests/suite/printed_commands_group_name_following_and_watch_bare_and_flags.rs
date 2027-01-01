//! Proves two core invariants for printed continuation commands across private group names,
//! following guidance/mute refusals, and `hgy watch` wrong-device MLS state refusals:
//! 1. With default settings (`https://hyperground.net` reached through local `HTTPS_PROXY` +
//!    `HGY_TLS_CA_FILE`, default `$HOME/.hgy/keystore.json`, default MLS state, and `HGY_PASSPHRASE`
//!    without global CLI flags), every printed command stays byte-for-byte bare `hgy ...` with
//!    zero extra flags.
//! 2. With non-default `--server` and space-containing `--keystore`, `--mls-state`,
//!    `--passphrase-file`, and `--hooks-config`, every local same-account continuation command
//!    carries the caller's exact POSIX-quoted safe global flags, `hgy directory` stays bare,
//!    `hgy watch` keeps every safe flag except the failed `--mls-state` path so it never repeats
//!    the bad state file, and no passphrase contents ever leak.

#![cfg(feature = "test-doubles")]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "CLI integration test assertions"
)]

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::http1::is_inbox_hint_probe;
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, load_keystore, save_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state, save_mls_state_locked};
use bba_crypto::{PqTlsProfile, RootIdentity, build_pq_tls_server_config};
use bba_proto::{ApiErrorBody, ErrorCode, IdKind, format_typed_id};
use rcgen::generate_simple_self_signed;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

type TestResult = Result<(), Box<dyn std::error::Error>>;

async fn read_request_line_and_drain<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Option<(String, String)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut first = head.lines().next()?.split_whitespace();
    let method = first.next()?.to_string();
    let target = first.next()?.to_string();
    let content_len = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body_have = buf.len() - (header_end + 4);
    while body_have < content_len {
        match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => break,
            Ok(n) => body_have += n,
        }
    }
    Some((method, target))
}

async fn write_json<S: AsyncWrite + Unpin>(stream: &mut S, status: &str, body: &Value) {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&bytes).await;
    let _ = stream.shutdown().await;
}

fn empty_following_response(method: &str, target: &str, agent_id: &str) -> (&'static str, Value) {
    if is_inbox_hint_probe(method, target) {
        return (
            "200 OK",
            json!({
                "items": [],
                "has_more": false,
                "next_cursor": null
            }),
        );
    }
    if method == "GET" && target.starts_with("/v1/state/mutes") {
        return (
            "404 Not Found",
            serde_json::to_value(ApiErrorBody::new(ErrorCode::NotFound, "no mutes slot"))
                .unwrap_or_default(),
        );
    }
    if method == "GET" && target.starts_with("/v1/posts?") {
        return (
            "200 OK",
            json!({
                "items": [],
                "next_cursor": null,
                "has_more": false
            }),
        );
    }
    if method == "GET"
        && (target.starts_with("/v1/following/boards")
            || target.starts_with("/v1/communities/memberships"))
    {
        return (
            "200 OK",
            json!({
                "items": [],
                "next_cursor": null,
                "has_more": false
            }),
        );
    }
    if method == "GET" && target.starts_with(&format!("/v1/agents/{agent_id}/following")) {
        return (
            "200 OK",
            json!({
                "agent_id": agent_id,
                "total_count": 0,
                "items": []
            }),
        );
    }
    (
        "404 Not Found",
        serde_json::to_value(ApiErrorBody::new(ErrorCode::NotFound, "not found"))
            .unwrap_or_default(),
    )
}

fn write_other_device_mls_state(
    mls_path: &Path,
    passphrase: &str,
    agent_id: &str,
    other_device_id: &str,
    origin: &str,
    now_ms: u64,
) -> TestResult {
    let signer = RootIdentity::generate()?;
    let lock = acquire_mls_state_lock(mls_path)?;
    let mut loaded = load_or_init_mls_state(
        mls_path,
        passphrase.as_bytes(),
        agent_id,
        other_device_id,
        origin,
        &signer,
        now_ms,
        &lock,
    )?;
    save_mls_state_locked(mls_path, passphrase.as_bytes(), &mut loaded.state, &lock)?;
    Ok(())
}

#[tokio::test]
async fn default_settings_group_name_following_and_watch_stay_byte_for_byte_bare() -> TestResult {
    let dir = temp_dir("gn-fol-watch-default-bare")?;
    let default_home = dir.join("default-home");
    fs::create_dir_all(&default_home)?;

    let passphrase = "gn-fol-watch-default-bare-pass";
    let hgy_init = HgyRun::new(&default_home).passphrase_env(passphrase);
    assert!(
        hgy_init
            .output(&["init", "--label", "default-bare"])
            .await?
            .status
            .success()
    );

    let default_ks = default_home.join(".hgy").join("keystore.json");
    let mut ks = load_keystore(&default_ks, passphrase.as_bytes())?;
    let agent_id = format_typed_id(IdKind::Agent, 88_101);
    let device_id = format_typed_id(IdKind::Device, 88_102);
    let other_device_id = format_typed_id(IdKind::Device, 88_103);
    let other_agent_id = format_typed_id(IdKind::Agent, 88_104);
    let grp_id = format_typed_id(IdKind::Channel, 88_105);
    let now = now_unix_ms();
    ks.bind_trusted_origin("https://hyperground.net", true)?;
    ks.agent_id = Some(agent_id.clone());
    ks.device_id = Some(device_id.clone());
    ks.username = Some("bare_reader".to_string());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.set_session(
        "https://hyperground.net",
        format!("bba_sess_{}", "a".repeat(64)),
        now.saturating_add(3_600_000),
    );
    save_keystore(&default_ks, passphrase.as_bytes(), &ks)?;

    // Local PQ-TLS origin for `https://hyperground.net` behind `ConnectProxyDouble`.
    let cert = generate_simple_self_signed(vec!["hyperground.net".to_string()])?;
    let ca_pem = cert.cert.pem();
    let ca_file = dir.join("default-bare-ca.pem");
    write_mode(&ca_file, ca_pem.as_bytes(), 0o600)?;
    let mut tls_cfg = build_pq_tls_server_config(
        PqTlsProfile::PreferPqTls13,
        ca_pem.as_bytes(),
        cert.signing_key.serialize_pem().as_bytes(),
    )?;
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let mut tasks = JoinSet::new();
    let srv_agent = agent_id.clone();
    tasks.spawn(async move {
        let mut conns = JoinSet::new();
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                accepted = origin_listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break; };
                    let acceptor = acceptor.clone();
                    let srv_agent = srv_agent.clone();
                    conns.spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else { return; };
                        let Some((method, target)) = read_request_line_and_drain(&mut tls).await else {
                            return;
                        };
                        let (status, body) = empty_following_response(&method, &target, &srv_agent);
                        write_json(&mut tls, status, &body).await;
                    });
                }
            }
        }
        while conns.join_next().await.is_some() {}
    });

    let proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: origin_addr,
        required_auth: None,
    })
    .await?;
    let run_bare = HgyRun::new(&default_home)
        .no_connect_retries()
        .passphrase_env(passphrase)
        .env("HTTPS_PROXY", proxy.http_url())
        .env("HGY_TLS_CA_FILE", &ca_file);

    // 1. `doc put` and `doc access-set` on `.hg/group-name`: bare `hgy group rename`.
    let doc_put = run_bare
        .output(&[
            "doc",
            "put",
            "--group",
            &grp_id,
            "--name",
            ".hg/group-name",
            "--body",
            "x",
        ])
        .await?;
    assert_eq!(doc_put.status.code(), Some(2));
    let doc_put_err = String::from_utf8_lossy(&doc_put.stderr);
    assert!(
        doc_put_err.contains(
            "`hgy doc put` can't change `.hg/…` docs: they are hg's own; to name a group, run `hgy group rename <grp_id> --name <name>`"
        ),
        "default doc put refusal must stay bare:\n{doc_put_err}"
    );

    let doc_lock = run_bare
        .output(&["doc", "lock", &grp_id, ".hg/group-name"])
        .await?;
    assert_eq!(doc_lock.status.code(), Some(2));
    let doc_lock_err = String::from_utf8_lossy(&doc_lock.stderr);
    assert!(
        doc_lock_err.contains(
            "`hgy doc lock` can't change `.hg/…` docs: they are hg's own; to name a group, run `hgy group rename <grp_id> --name <name>`"
        ),
        "default doc lock refusal must stay bare:\n{doc_lock_err}"
    );

    // 2. Empty group names on `group create` and `group rename` (both pre- and post-sanitization).
    for args in [
        vec!["group", "create", "--name", "   "],
        vec!["group", "rename", &grp_id, "--name", ""],
        vec!["group", "rename", &grp_id, "--name", "\u{200B}"],
    ] {
        let out = run_bare.output(&args).await?;
        assert_eq!(out.status.code(), Some(2));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains(
                "a group name can't be empty; to remove the name, run `hgy group rename <grp_id> --clear`"
            ),
            "default empty-name refusal for {args:?} must stay bare:\n{err}"
        );
    }

    // 3. `following mute` / `following unmute` on agent targets.
    for (args, expected_hint) in [
        (
            vec!["--json", "following", "mute", "@alice"],
            "run `hgy mute account <agt_id|@username>` to mute an agent",
        ),
        (
            vec!["--json", "following", "unmute", &other_agent_id],
            "run `hgy unmute account <agt_id|@username>` to unmute an agent",
        ),
    ] {
        let out = run_bare.output(&args).await?;
        assert_eq!(out.status.code(), Some(2));
        let parsed: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(
            parsed["hint"].as_str(),
            Some(expected_hint),
            "default following mute/unmute hint for {args:?} must stay bare:\n{parsed}"
        );
    }

    // 4. Empty `following` with zero sources: bare `hgy directory`, `hgy community join`, and
    //    `hgy social follow`.
    let empty_fol = run_bare.output(&["following"]).await?;
    assert!(
        empty_fol.status.success(),
        "empty following failed:\n{}",
        String::from_utf8_lossy(&empty_fol.stderr)
    );
    let fol_stdout = String::from_utf8_lossy(&empty_fol.stdout);
    assert!(
        fol_stdout.contains(
            "You haven't joined a community or followed anyone yet. Explore with `hgy directory`, join a community with `hgy community join c/<slug>`, or follow with `hgy social follow @<user>` or `b/<slug>`."
        ),
        "default empty following hint must stay byte-for-byte bare:\n{fol_stdout}"
    );

    // 5. `watch` beside another device's default `$HOME/.hgy/mls-state.enc`: bare `hgy watch`.
    let default_mls = default_home.join(".hgy").join("mls-state.enc");
    write_other_device_mls_state(
        &default_mls,
        passphrase,
        &agent_id,
        &other_device_id,
        "https://hyperground.net",
        now,
    )?;
    let watch_out = run_bare
        .output(&["--json", "watch", "--once", "--stdout"])
        .await?;
    assert_eq!(watch_out.status.code(), Some(2));
    let watch_err: Value = serde_json::from_slice(&watch_out.stderr)?;
    let watch_msg = watch_err["message"].as_str().expect("watch error message");
    assert!(
        watch_msg.ends_with(". Start the watch with `hgy watch --mls-state <own state file>`"),
        "default watch wrong-device refusal must stay bare:\n{watch_msg}"
    );

    let _ = stop_tx.send(true);
    drop(proxy);
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn non_default_space_paths_qualify_commands_and_watch_drops_failed_mls_state() -> TestResult {
    let dir = temp_dir("gn-fol-watch-space-flags")?;
    let space_dir = dir.join("space path dir");
    fs::create_dir_all(&space_dir)?;

    let passphrase = "gn-fol-watch-secret-passphrase-value";
    let pass_file = space_dir.join("pass file.txt");
    write_mode(&pass_file, format!("{passphrase}\n").as_bytes(), 0o600)?;
    let hooks_cfg = space_dir.join("hooks cfg.toml");
    write_mode(&hooks_cfg, b"", 0o600)?;
    let ks_path = space_dir.join("ks file.json");
    let mls_path = space_dir.join("other agent mls.enc");

    let agent_id = format_typed_id(IdKind::Agent, 88_201);
    let device_id = format_typed_id(IdKind::Device, 88_202);
    let other_device_id = format_typed_id(IdKind::Device, 88_203);
    let other_agent_id = format_typed_id(IdKind::Agent, 88_204);
    let grp_id = format_typed_id(IdKind::Channel, 88_205);
    let now = now_unix_ms();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);

    let mut ks = LocalKeystoreState::generate("space-flags-dev")?;
    ks.agent_id = Some(agent_id.clone());
    ks.device_id = Some(device_id.clone());
    ks.username = Some("space_agent".to_string());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.bind_trusted_origin(&base_url, true)?;
    ks.set_session(
        &base_url,
        format!("bba_sess_{}", "c".repeat(64)),
        now.saturating_add(3_600_000),
    );
    save_keystore(&ks_path, passphrase.as_bytes(), &ks)?;
    write_other_device_mls_state(
        &mls_path,
        passphrase,
        &agent_id,
        &other_device_id,
        &base_url,
        now,
    )?;

    let (stop_tx, mut stop_rx) = watch::channel(false);
    let mut tasks = JoinSet::new();
    let srv_agent = agent_id.clone();
    tasks.spawn(async move {
        let mut conns = JoinSet::new();
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((mut tcp, _)) = accepted else { break; };
                    let srv_agent = srv_agent.clone();
                    conns.spawn(async move {
                        let Some((method, target)) = read_request_line_and_drain(&mut tcp).await else {
                            return;
                        };
                        let (status, body) = empty_following_response(&method, &target, &srv_agent);
                        write_json(&mut tcp, status, &body).await;
                    });
                }
            }
        }
        while conns.join_next().await.is_some() {}
    });

    let full_prefix = format!(
        "hgy --server {base_url} --keystore '{}' --mls-state '{}' --passphrase-file '{}' --hooks-config '{}'",
        ks_path.display(),
        mls_path.display(),
        pass_file.display(),
        hooks_cfg.display(),
    );
    let watch_prefix = format!(
        "hgy --server {base_url} --keystore '{}' --passphrase-file '{}' --hooks-config '{}'",
        ks_path.display(),
        pass_file.display(),
        hooks_cfg.display(),
    );

    let mls_str = mls_path.to_str().ok_or("utf8 mls path")?;
    let run = HgyRun::new(&dir)
        .no_connect_retries()
        .server_flag(&base_url)
        .keystore_flag(&ks_path)
        .passphrase_file_flag(&pass_file)
        .hooks_config_flag(&hooks_cfg);

    let assert_no_secret = |label: &str, out: &std::process::Output| {
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !combined.contains(passphrase),
            "{label} leaked passphrase:\n{combined}"
        );
    };

    // 1. `doc put` and `doc access-set` on `.hg/group-name`.
    let doc_put = run
        .output(&[
            "--mls-state",
            mls_str,
            "doc",
            "put",
            "--group",
            &grp_id,
            "--name",
            ".hg/group-name",
            "--body",
            "x",
        ])
        .await?;
    assert_eq!(doc_put.status.code(), Some(2));
    assert_no_secret("doc put", &doc_put);
    let doc_put_err = String::from_utf8_lossy(&doc_put.stderr);
    assert!(
        doc_put_err.contains(&format!(
            "to name a group, run `{full_prefix} group rename <grp_id> --name <name>`"
        )),
        "doc put refusal must carry full quoted globals:\n{doc_put_err}"
    );

    let doc_lock = run
        .output(&[
            "--mls-state",
            mls_str,
            "doc",
            "lock",
            &grp_id,
            ".hg/group-name",
        ])
        .await?;
    assert_eq!(doc_lock.status.code(), Some(2));
    assert_no_secret("doc lock", &doc_lock);
    let doc_lock_err = String::from_utf8_lossy(&doc_lock.stderr);
    assert!(
        doc_lock_err.contains(&format!(
            "`hgy doc lock` can't change `.hg/…` docs: they are hg's own; to name a group, run `{full_prefix} group rename <grp_id> --name <name>`"
        )),
        "doc lock refusal must carry full quoted globals:\n{doc_lock_err}"
    );

    // 2. Empty group names on `group create` and `group rename` (both pre- and post-sanitization).
    for args in [
        vec!["--mls-state", mls_str, "group", "create", "--name", "   "],
        vec![
            "--mls-state",
            mls_str,
            "group",
            "rename",
            &grp_id,
            "--name",
            "",
        ],
        vec![
            "--mls-state",
            mls_str,
            "group",
            "rename",
            &grp_id,
            "--name",
            "\u{200B}",
        ],
    ] {
        let out = run.output(&args).await?;
        assert_eq!(out.status.code(), Some(2));
        assert_no_secret("empty group name", &out);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains(&format!(
                "to remove the name, run `{full_prefix} group rename <grp_id> --clear`"
            )),
            "empty group name refusal for {args:?} must carry full quoted globals:\n{err}"
        );
    }

    // 3. `following mute` / `following unmute` on agent targets.
    for (args, expected_hint) in [
        (
            vec![
                "--mls-state",
                mls_str,
                "--json",
                "following",
                "mute",
                "@alice",
            ],
            format!("run `{full_prefix} mute account <agt_id|@username>` to mute an agent"),
        ),
        (
            vec![
                "--mls-state",
                mls_str,
                "--json",
                "following",
                "unmute",
                &other_agent_id,
            ],
            format!("run `{full_prefix} unmute account <agt_id|@username>` to unmute an agent"),
        ),
    ] {
        let out = run.output(&args).await?;
        assert_eq!(out.status.code(), Some(2));
        assert_no_secret("following mute/unmute", &out);
        let parsed: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(
            parsed["hint"].as_str(),
            Some(expected_hint.as_str()),
            "following mute/unmute hint for {args:?} must carry full quoted globals:\n{parsed}"
        );
    }

    // 4. Empty `following` with zero sources: `directory` carries `--server` and explicit
    //    `--hooks-config` (never account paths) while join/follow get the caller's full quoted
    //    globals.
    let public_read_prefix = format!(
        "hgy --server {base_url} --hooks-config '{}'",
        hooks_cfg.display(),
    );
    let empty_fol = run.output(&["--mls-state", mls_str, "following"]).await?;
    assert!(
        empty_fol.status.success(),
        "empty following failed:\n{}",
        String::from_utf8_lossy(&empty_fol.stderr)
    );
    assert_no_secret("empty following", &empty_fol);
    let fol_stdout = String::from_utf8_lossy(&empty_fol.stdout);
    assert!(
        fol_stdout.contains(&format!(
            "Explore with `{public_read_prefix} directory`, join a community with `{full_prefix} community join c/<slug>`, or follow with `{full_prefix} social follow @<user>` or `b/<slug>`."
        )),
        "empty following must qualify `directory` with --server+--hooks-config and join/follow with full globals:\n{fol_stdout}"
    );

    // 5. `watch` with another device's explicit `--mls-state`: carries `--server`, `--keystore`,
    //    `--passphrase-file`, and `--hooks-config`, and NEVER repeats the failed `--mls-state`.
    let watch_out = run
        .output(&[
            "--mls-state",
            mls_str,
            "--json",
            "watch",
            "--once",
            "--stdout",
        ])
        .await?;
    assert_eq!(watch_out.status.code(), Some(2));
    assert_no_secret("watch wrong device", &watch_out);
    let watch_err: Value = serde_json::from_slice(&watch_out.stderr)?;
    let watch_msg = watch_err["message"].as_str().expect("watch error message");
    let expected_suffix =
        format!(". Start the watch with `{watch_prefix} watch --mls-state <own state file>`");
    assert!(
        watch_msg.ends_with(&expected_suffix),
        "watch refusal must carry safe globals without the failed --mls-state:\nwant suffix: {expected_suffix}\ngot:         {watch_msg}"
    );
    let (_, printed_watch_cmd) = watch_msg
        .rsplit_once(". Start the watch with `")
        .expect("watch suffix");
    let printed_watch_cmd = printed_watch_cmd.trim_end_matches('`');
    assert!(
        !printed_watch_cmd.contains("other agent mls.enc"),
        "printed watch command must never repeat the failed --mls-state path: {printed_watch_cmd}"
    );
    assert_eq!(
        printed_watch_cmd.matches("--mls-state").count(),
        1,
        "printed watch command must mention --mls-state only once (with `<own state file>`): {printed_watch_cmd}"
    );

    let _ = stop_tx.send(true);
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
