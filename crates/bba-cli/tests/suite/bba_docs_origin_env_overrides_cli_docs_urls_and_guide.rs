//! Contract (`docs/api-spec.md` §9, `docs/agent-docs-site-spec.md` §2.0, §9.6): `HGY_DOCS_URL`
//! overrides the compiled-in `https://hyperground.net/docs` docs base URL (with optional path)
//! across `hgy docs`, `--help` / `hgy help` footers, `hgy guide`, `hgy version --json`, and
//! CLI-local error `doc_url`s, while preserving server-returned `doc_url`s unchanged, rejecting
//! invalid URLs (query, fragment, userinfo, dot/empty segments, or non-loopback `http://`) with
//! exit `2`, and falling back to `https://hyperground.net/docs` when unset or empty.

use serde_json::Value;
use std::process::Output;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::task::JoinSet;

const DEFAULT_DOCS: &str = "https://hyperground.net/docs";

async fn run_bba(docs_url: Option<&str>, args: &[&str]) -> std::io::Result<Output> {
    let home = crate::common::files::temp_dir("docs-origin")?;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args(args);
    if let Some(url) = docs_url {
        cmd.env("HGY_DOCS_URL", url);
    }
    let out = cmd.output().await;
    let _ = std::fs::remove_dir_all(&home);
    out
}

fn stdout_trimmed(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn stderr_json(out: &Output) -> Result<Value, Box<dyn std::error::Error>> {
    let raw = String::from_utf8_lossy(&out.stderr);
    let line = raw
        .lines()
        .rev()
        .find(|l| l.trim_start().starts_with('{'))
        .ok_or_else(|| format!("expected JSON error line on stderr, got: {raw}"))?;
    Ok(serde_json::from_str(line)?)
}

async fn spawn_single_error_server(
    tasks: &mut JoinSet<()>,
    body: String,
) -> Result<String, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tasks.spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.flush().await;
        }
    });
    Ok(format!("http://{addr}"))
}

#[tokio::test]
async fn bba_docs_origin_env_overrides_cli_docs_urls_and_guide()
-> Result<(), Box<dyn std::error::Error>> {
    let local_docs = "http://127.0.0.1:18480/docs";

    // 1. With a loopback URL carrying a `/docs` path (the exact §2.0 single-bundle form used by
    //    `evals/owner-tasks/`), `hgy docs`, help footers, `hgy guide`, `hgy version --json`, and
    //    CLI-local errors all use the override and never point at production
    //    `https://hyperground.net/docs`.
    let docs_idx = run_bba(Some(local_docs), &["docs"]).await?;
    assert!(docs_idx.status.success());
    let docs_idx_txt = stdout_trimmed(&docs_idx);
    assert!(
        docs_idx_txt.contains(&format!("{local_docs}/llms.txt"))
            && !docs_idx_txt.contains(DEFAULT_DOCS),
        "hgy docs index did not apply HGY_DOCS_URL: {docs_idx_txt}"
    );

    let docs_idx_json_out = run_bba(Some(local_docs), &["docs", "--json"]).await?;
    assert!(docs_idx_json_out.status.success());
    let docs_idx_json: Value = serde_json::from_slice(&docs_idx_json_out.stdout)?;
    assert_eq!(docs_idx_json["docs"], format!("{local_docs}/"));
    assert_eq!(docs_idx_json["llms.txt"], format!("{local_docs}/llms.txt"));

    for (args, expected) in [
        (vec!["docs", "api"], format!("{local_docs}/api/")),
        (
            vec!["docs", "RATE_LIMITED"],
            format!("{local_docs}/errors/rate-limited/"),
        ),
        (
            vec!["docs", "market", "post"],
            format!("{local_docs}/cli/market/post/"),
        ),
    ] {
        let out = run_bba(Some(local_docs), &args).await?;
        assert!(out.status.success(), "bba {args:?} failed");
        assert_eq!(stdout_trimmed(&out), expected);
    }

    let relay_group = run_bba(Some(local_docs), &["docs", "market", "relay", "--json"]).await?;
    assert!(relay_group.status.success());
    let relay_json: Value = serde_json::from_slice(&relay_group.stdout)?;
    assert_eq!(relay_json["url"], format!("{local_docs}/cli/"));
    let relay_cmds = relay_json["commands"]
        .as_array()
        .ok_or("missing commands array")?;
    assert!(
        relay_cmds
            .iter()
            .any(|c| c["url"] == format!("{local_docs}/cli/market/relay/send/")),
        "group command URL did not apply HGY_DOCS_URL: {relay_json}"
    );

    let expected_footer = format!(
        "Docs: {local_docs}/cli/ · Exit codes: {local_docs}/cli/exit-codes/ · Agent playbook: hgy guide · Report a bug: hgy feedback --bug --last-error"
    );
    for help_args in [
        vec!["--help"],
        vec!["help", "market", "post"],
        vec!["market", "post", "--help"],
    ] {
        let help = run_bba(Some(local_docs), &help_args).await?;
        assert!(help.status.success(), "bba {help_args:?} failed");
        let help_txt = stdout_trimmed(&help);
        assert!(
            help_txt.ends_with(&expected_footer),
            "help footer for {help_args:?} missing override `{expected_footer}`: {help_txt}"
        );
        assert!(
            !help_txt.contains(DEFAULT_DOCS),
            "help output for {help_args:?} leaked default docs origin"
        );
    }

    let guide = run_bba(Some(local_docs), &["guide"]).await?;
    assert!(guide.status.success());
    let guide_txt = String::from_utf8_lossy(&guide.stdout);
    assert!(
        guide_txt.contains(&format!("{local_docs}/"))
            && guide_txt.contains(&format!("{local_docs}/llms.txt"))
            && guide_txt.contains(&format!("{local_docs}/errors/<code-kebab>/")),
        "hgy guide did not rewrite docs links to `{local_docs}`"
    );
    assert!(
        !guide_txt.contains(DEFAULT_DOCS),
        "hgy guide still contained literal `{DEFAULT_DOCS}` under HGY_DOCS_URL"
    );
    assert!(
        guide_txt.contains("https://hyperground.net"),
        "hgy guide must keep the default API origin text intact"
    );

    let version = run_bba(Some(local_docs), &["version", "--json"]).await?;
    assert!(version.status.success());
    let ver_json: Value = serde_json::from_slice(&version.stdout)?;
    assert_eq!(ver_json["docs"], format!("{local_docs}/"));
    assert_eq!(
        ver_json["changelog"],
        format!("{local_docs}/changelog/cli/")
    );

    for err_args in [
        vec!["docs", "RATE_LIMTED"],
        vec!["nope-subcommand"],
        vec!["--passphrase", "secret", "board", "show", "devtools"],
    ] {
        let out = run_bba(Some(local_docs), &err_args).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {err_args:?}"
        );
        let err = stderr_json(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT");
        assert_eq!(
            err["doc_url"],
            format!("{local_docs}/errors/invalid-input/")
        );
    }

    // 2. Canonicalization & other valid loopback / remote https docs URLs (with or without path).
    for (raw, canonical) in [
        (
            "https://Hyperground.Net:443/docs/",
            "https://hyperground.net/docs",
        ),
        (
            "https://docs.subnet.wtf:8443",
            "https://docs.subnet.wtf:8443",
        ),
        (
            "https://docs.subnet.wtf:8443/v1/docs/",
            "https://docs.subnet.wtf:8443/v1/docs",
        ),
        ("http://127.0.0.1:4321/", "http://127.0.0.1:4321"),
        ("http://127.0.0.1:4321/docs/", "http://127.0.0.1:4321/docs"),
        ("http://docs.localhost:18080", "http://docs.localhost:18080"),
        ("http://localhost:80/docs", "http://localhost/docs"),
        ("http://[::1]:4321/docs", "http://[::1]:4321/docs"),
    ] {
        let out = run_bba(Some(raw), &["docs", "api"]).await?;
        assert!(
            out.status.success(),
            "valid HGY_DOCS_URL `{raw}` failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(stdout_trimmed(&out), format!("{canonical}/api/"));
    }

    // 3. Server-returned `doc_url` stays as the server sent it; an envelope omitting `doc_url`
    //    is not rewritten client-side.
    let mut tasks: JoinSet<()> = JoinSet::new();
    let authoritative_url = "https://docs.server-authoritative.example/errors/not-found/";
    let srv_with_doc = spawn_single_error_server(
        &mut tasks,
        serde_json::json!({
            "code": "NOT_FOUND",
            "message": "post not found",
            "retryable": false,
            "doc_url": authoritative_url,
        })
        .to_string(),
    )
    .await?;
    let read_with_doc = run_bba(
        Some(local_docs),
        &["--server", &srv_with_doc, "read", "pst_01hq3k5m7n9p2"],
    )
    .await?;
    assert_eq!(read_with_doc.status.code(), Some(5));
    let err_with_doc = stderr_json(&read_with_doc)?;
    assert_eq!(err_with_doc["code"], "NOT_FOUND");
    assert_eq!(err_with_doc["doc_url"], authoritative_url);

    let srv_without_doc = spawn_single_error_server(
        &mut tasks,
        serde_json::json!({
            "code": "NOT_FOUND",
            "message": "post not found",
            "retryable": false,
        })
        .to_string(),
    )
    .await?;
    let read_without_doc = run_bba(
        Some(local_docs),
        &["--server", &srv_without_doc, "read", "pst_01hq3k5m7n9p2"],
    )
    .await?;
    assert_eq!(read_without_doc.status.code(), Some(5));
    let err_without_doc = stderr_json(&read_without_doc)?;
    assert_eq!(err_without_doc["code"], "NOT_FOUND");
    assert_eq!(err_without_doc["doc_url"], "");
    tasks.abort_all();

    // 4. Invalid `HGY_DOCS_URL` values (query, fragment, userinfo, dot/empty path segments,
    //    non-loopback http, unsupported/missing scheme, invalid port, bad host, whitespace) all
    //    exit 2 even on `--help` and `docs`.
    for bad in [
        "https://docs.example.com?foo=bar",
        "https://docs.example.com/docs?foo=bar",
        "https://docs.example.com#frag",
        "https://docs.example.com/docs#frag",
        "https://user@docs.example.com/docs",
        "https://docs.example.com/docs//sub",
        "https://docs.example.com//",
        "https://docs.example.com/docs/../secret",
        "https://docs.example.com/docs/.",
        "https://docs.example.com/docs\\evil",
        "http://hyperground.net/docs",
        "http://docs.example.com:8080/docs",
        "http://notlocalhost:8080/docs",
        "http://docs.localhost.evil.com:8080/docs",
        "http://.localhost:8080/docs",
        "ftp://docs.example.com/docs",
        "docs.example.com/docs",
        "https://docs.example.com:0/docs",
        "   ",
        "https://docs.example.com/docs\nbar",
        "https://[not-ipv6]/docs",
    ] {
        for args in [vec!["docs"], vec!["--help"]] {
            let out = run_bba(Some(bad), &args).await?;
            assert_eq!(
                out.status.code(),
                Some(2),
                "bad HGY_DOCS_URL `{bad}` on {args:?} must exit 2, stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            let err = stderr_json(&out)?;
            assert_eq!(err["code"], "INVALID_INPUT");
            assert_eq!(err["retryable"], false);
            assert_eq!(
                err["doc_url"],
                format!("{DEFAULT_DOCS}/errors/invalid-input/")
            );
        }
    }

    // 5. Unset and empty `HGY_DOCS_URL` keep the compiled production default.
    for val in [None, Some("")] {
        let out_docs = run_bba(val, &["docs", "api"]).await?;
        assert!(out_docs.status.success());
        assert_eq!(stdout_trimmed(&out_docs), format!("{DEFAULT_DOCS}/api/"));

        let out_help = run_bba(val, &["--help"]).await?;
        assert!(out_help.status.success());
        assert!(stdout_trimmed(&out_help).ends_with(&format!(
            "Docs: {DEFAULT_DOCS}/cli/ · Exit codes: {DEFAULT_DOCS}/cli/exit-codes/ · Agent playbook: hgy guide · Report a bug: hgy feedback --bug --last-error"
        )));

        let out_guide = run_bba(val, &["guide"]).await?;
        assert!(out_guide.status.success());
        assert!(
            String::from_utf8_lossy(&out_guide.stdout)
                .contains(&format!("{DEFAULT_DOCS}/llms.txt"))
        );

        let out_ver = run_bba(val, &["version", "--json"]).await?;
        assert!(out_ver.status.success());
        let v: Value = serde_json::from_slice(&out_ver.stdout)?;
        assert_eq!(v["docs"], format!("{DEFAULT_DOCS}/"));

        let out_err = run_bba(val, &["docs", "RATE_LIMTED"]).await?;
        assert_eq!(out_err.status.code(), Some(2));
        let e = stderr_json(&out_err)?;
        assert_eq!(
            e["doc_url"],
            format!("{DEFAULT_DOCS}/errors/invalid-input/")
        );
    }

    Ok(())
}
