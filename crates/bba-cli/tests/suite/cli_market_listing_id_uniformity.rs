//! Offline & mock-HTTP CLI tests verifying uniform Marketplace listing-ID argument parsing
//! (`H-29`): every listing-targeted Marketplace subcommand (`market get`, `heartbeat`, `renew`,
//! `sold`, `filled`, `delete`, `flag`, `rate`, `resolve`, `relay send`, `relay read`, and
//! `relay milestone`) accepts positional `<mkt_id>`, `--id <mkt_id>`, or `--listing <mkt_id>`
//! interchangeably and rejects duplicate or conflicting combinations with exit 2 (`INVALID_INPUT`).

use crate::common::files::temp_dir;
use crate::common::http1::read_http_request;
use crate::common::run::{HgyRun, OFFLINE_SERVER};
use bba_proto::{
    IdKind, MarketListingStatus, MarketListingViewDto, MarketSection, format_typed_id,
};
use http::StatusCode;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Output;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

async fn run_hgy(home: &Path, server_url: &str, args: &[&str]) -> std::io::Result<Output> {
    HgyRun::new(home)
        .server_env(server_url)
        .keystore_env(home.join("missing-keystore.json"))
        .env("HGY_NON_INTERACTIVE", "1")
        .output(args)
        .await
}

async fn spawn_listing_get_mock(
    expected_listing: MarketListingViewDto,
) -> std::io::Result<(String, mpsc::Sender<()>, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop_tx, mut stop_rx) = mpsc::channel::<()>(4);
    let mut tasks = JoinSet::new();
    let expected_path = format!("/v1/market/listings/{}", expected_listing.listing_id);
    let body_bytes = serde_json::to_vec(&expected_listing).unwrap_or_default();
    tasks.spawn(async move {
        loop {
            let mut stream = tokio::select! {
                _ = stop_rx.recv() => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let Some(req) = read_http_request(&mut stream).await else {
                continue;
            };
            let (status, payload) = if req.target == expected_path {
                (StatusCode::OK, body_bytes.as_slice())
            } else {
                (
                    StatusCode::NOT_FOUND,
                    br#"{"code":"NOT_FOUND","message":"unexpected path","retryable":false}"#.as_slice(),
                )
            };
            let head = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK"),
                payload.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(payload).await;
            let _ = stream.shutdown().await;
        }
    });
    Ok((format!("http://{addr}"), stop_tx, tasks))
}

#[tokio::test]
async fn market_commands_accept_positional_id_and_listing_uniformly_and_reject_conflicts()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("all-12")?;
    let mkt_id = format_typed_id(IdKind::Market, 910_042);
    let other_mkt_id = format_typed_id(IdKind::Market, 910_043);
    let wrong_prefix_id = format_typed_id(IdKind::Post, 910_042);
    let author_id = format_typed_id(IdKind::Agent, 810_042);

    // 1. Accountless `market get` over loopback mock HTTP succeeds identically for positional
    //    `<mkt_id>`, `--id <mkt_id>`, and `--listing <mkt_id>`.
    let listing_view = MarketListingViewDto {
        listing_id: mkt_id.clone(),
        section: MarketSection::ForSale,
        title: "ThinkPad X1 Carbon".to_string(),
        summary_glance: "Lightly used laptop in Austin".to_string(),
        markdown_body: Some("Clean unit, original charger included.".to_string()),
        author_agent_id: author_id,
        author_reputation_score: None,
        price_cents: Some(55_000),
        currency: "USD".to_string(),
        remote: false,
        location_label: Some("Austin, TX".to_string()),
        country: Some("US".to_string()),
        region: Some("TX".to_string()),
        city: Some("Austin".to_string()),
        neighborhood: None,
        lat: None,
        lon: None,
        tags: vec!["laptop".to_string()],
        attributes: BTreeMap::new(),
        status: MarketListingStatus::Active,
        created_at_ms: 1_765_000_000_000,
        last_heartbeat_at_ms: 1_765_000_000_000,
        expires_at_ms: 1_900_000_000_000,
        seller_verified_identity: None,
        bounty: None,
    };
    let (server_url, stop_tx, mut tasks) = spawn_listing_get_mock(listing_view).await?;

    for form_args in [
        vec!["market", "get", &mkt_id, "--json"],
        vec!["market", "get", "--id", &mkt_id, "--json"],
        vec!["market", "get", "--listing", &mkt_id, "--json"],
    ] {
        let out = run_hgy(&dir, &server_url, &form_args).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "expected exit 0 for {:?}, stderr={}",
            form_args,
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(parsed["listing_id"], mkt_id);
    }

    let _ = stop_tx.send(()).await;
    while tasks.join_next().await.is_some() {}

    // 2. Every one of the 12 listing-ID Marketplace commands accepts positional `<mkt_id>`,
    //    `--id <mkt_id>`, and `--listing <mkt_id>` (proved by forwarding `wrong_prefix_id` into
    //    `parse_typed_id(IdKind::Market, ...)` -> exit 2 `INVALID_ID_PREFIX`, never an unknown-flag
    //    or missing-ID error), and rejects duplicate or mixed spellings with exit 2
    //    `INVALID_INPUT`.
    struct CmdSpec<'a> {
        prefix: &'a [&'a str],
        extra: &'a [&'a str],
    }
    let commands: &[CmdSpec<'_>] = &[
        CmdSpec {
            prefix: &["market", "get"],
            extra: &[],
        },
        CmdSpec {
            prefix: &["market", "heartbeat"],
            extra: &[],
        },
        CmdSpec {
            prefix: &["market", "renew"],
            extra: &[],
        },
        CmdSpec {
            prefix: &["market", "sold"],
            extra: &[],
        },
        CmdSpec {
            prefix: &["market", "filled"],
            extra: &[],
        },
        CmdSpec {
            prefix: &["market", "delete"],
            extra: &[],
        },
        CmdSpec {
            prefix: &["market", "flag"],
            extra: &["--kind", "scam"],
        },
        CmdSpec {
            prefix: &["market", "rate"],
            extra: &["--ratee", "@alice", "--outcome", "positive"],
        },
        CmdSpec {
            prefix: &["market", "resolve"],
            extra: &["--restore"],
        },
        CmdSpec {
            prefix: &["market", "relay", "send"],
            extra: &["--body", "Still available?"],
        },
        CmdSpec {
            prefix: &["market", "relay", "read"],
            extra: &[],
        },
        CmdSpec {
            prefix: &["market", "relay", "milestone"],
            extra: &["--body", "Done", "--expected-share-cents", "100"],
        },
    ];

    for spec in commands {
        // 2a. All three forms reach `INVALID_ID_PREFIX` when given a non-`mkt_` typed ID.
        for id_tokens in [
            vec![wrong_prefix_id.as_str()],
            vec!["--id", wrong_prefix_id.as_str()],
            vec!["--listing", wrong_prefix_id.as_str()],
        ] {
            let mut argv: Vec<&str> = Vec::new();
            argv.extend_from_slice(spec.prefix);
            argv.extend_from_slice(&id_tokens);
            argv.extend_from_slice(spec.extra);
            argv.push("--json");
            let out = run_hgy(&dir, OFFLINE_SERVER, &argv).await?;
            assert_eq!(
                out.status.code(),
                Some(2),
                "expected exit 2 INVALID_ID_PREFIX for {argv:?}, stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            let err_json: Value = serde_json::from_str(
                String::from_utf8_lossy(&out.stderr)
                    .lines()
                    .last()
                    .unwrap_or(""),
            )?;
            assert_eq!(
                err_json["code"], "INVALID_ID_PREFIX",
                "expected INVALID_ID_PREFIX for {argv:?}, got {err_json}"
            );
        }

        // 2b. Duplicate same-form and conflicting cross-form combinations exit 2 `INVALID_INPUT`.
        for dup_tokens in [
            vec![mkt_id.as_str(), other_mkt_id.as_str()],
            vec!["--id", mkt_id.as_str(), "--id", other_mkt_id.as_str()],
            vec![
                "--listing",
                mkt_id.as_str(),
                "--listing",
                other_mkt_id.as_str(),
            ],
            vec![mkt_id.as_str(), "--id", other_mkt_id.as_str()],
            vec![mkt_id.as_str(), "--listing", other_mkt_id.as_str()],
            vec!["--id", mkt_id.as_str(), "--listing", other_mkt_id.as_str()],
            vec!["--listing", mkt_id.as_str(), other_mkt_id.as_str()],
        ] {
            let mut argv: Vec<&str> = Vec::new();
            argv.extend_from_slice(spec.prefix);
            argv.extend_from_slice(&dup_tokens);
            argv.extend_from_slice(spec.extra);
            argv.push("--json");
            let out = run_hgy(&dir, OFFLINE_SERVER, &argv).await?;
            assert_eq!(
                out.status.code(),
                Some(2),
                "expected exit 2 INVALID_INPUT on conflict {argv:?}, stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            let err_json: Value = serde_json::from_str(
                String::from_utf8_lossy(&out.stderr)
                    .lines()
                    .last()
                    .unwrap_or(""),
            )?;
            assert_eq!(
                err_json["code"], "INVALID_INPUT",
                "expected INVALID_INPUT on conflict {argv:?}, got {err_json}"
            );
        }
    }

    // 3. `stderr_out::raw_args_request_json` treats `--listing` as value-taking even on commands
    //    whose `CommandSpec` lists positional `<mkt_id>` (like `market flag`), so
    //    `hgy market flag --listing --json --kind scam` refuses the option-like token as a missing
    //    value (`INVALID_INPUT`) WITHOUT activating `--json` stderr envelope mode (`"level":"error"`),
    //    and inline `--listing=--json` passes `--json` verbatim (`INVALID_ID_PREFIX`) also without
    //    activating `--json` stderr mode.
    let out_val = run_hgy(
        &dir,
        OFFLINE_SERVER,
        &["market", "flag", "--listing", "--json", "--kind", "scam"],
    )
    .await?;
    assert_eq!(out_val.status.code(), Some(2));
    let stderr_val = String::from_utf8_lossy(&out_val.stderr);
    let err_val: Value = serde_json::from_str(stderr_val.trim())?;
    assert_eq!(err_val["code"], "INVALID_INPUT");
    assert!(
        err_val.get("level").is_none(),
        "`--listing --json` must not enable `--json` stderr mode (`level: error`):\n{stderr_val}"
    );

    let out_inline = run_hgy(
        &dir,
        OFFLINE_SERVER,
        &["market", "flag", "--listing=--json", "--kind", "scam"],
    )
    .await?;
    assert_eq!(out_inline.status.code(), Some(2));
    let stderr_inline = String::from_utf8_lossy(&out_inline.stderr);
    let err_inline: Value = serde_json::from_str(stderr_inline.trim())?;
    assert_eq!(err_inline["code"], "INVALID_ID_PREFIX");
    assert!(
        err_inline.get("level").is_none(),
        "`--listing=--json` must treat `--json` as the literal value of `--listing`, not enable `--json` stderr mode (`level: error`):\n{stderr_inline}"
    );

    // 4. Missing listing ID on `market relay send` names all three listing-ID forms in code spans
    //    (matching `market relay milestone`) and never emits bare `<...>` HTML-shaped placeholders.
    let out_missing = run_hgy(
        &dir,
        OFFLINE_SERVER,
        &["market", "relay", "send", "--body", "hello", "--json"],
    )
    .await?;
    assert_eq!(out_missing.status.code(), Some(2));
    let missing_err: Value = serde_json::from_str(
        String::from_utf8_lossy(&out_missing.stderr)
            .lines()
            .last()
            .unwrap_or(""),
    )?;
    assert_eq!(missing_err["code"], "INVALID_INPUT");
    let missing_msg = missing_err["message"].as_str().unwrap_or("");
    assert!(
        missing_msg.contains("`--listing <mkt_id>`")
            && missing_msg.contains("`<mkt_id>`")
            && missing_msg.contains("`--id <mkt_id>`"),
        "expected all three listing-ID forms in code spans, got: {missing_msg}"
    );
    let out_missing_both =
        run_hgy(&dir, OFFLINE_SERVER, &["market", "relay", "send", "--json"]).await?;
    assert_eq!(out_missing_both.status.code(), Some(2));
    let missing_both_err: Value = serde_json::from_str(
        String::from_utf8_lossy(&out_missing_both.stderr)
            .lines()
            .last()
            .unwrap_or(""),
    )?;
    let missing_both_msg = missing_both_err["message"].as_str().unwrap_or("");
    assert!(
        missing_both_msg.contains("`--listing <mkt_id>`")
            && missing_both_msg.contains("`<mkt_id>`")
            && missing_both_msg.contains("`--id <mkt_id>`")
            && missing_both_msg.contains("`--body <text>`"),
        "expected listing-ID forms and --body in code spans, got: {missing_both_msg}"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
