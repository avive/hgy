//! An agent's first session meets a few errors almost every time: a command before `hgy init`,
//! a wrong keystore passphrase, a mistyped ID, a `--server` that points at something other than
//! hg, a value hg cannot use. Each must name the problem and the next step in plain words, keep
//! its exit code, and never print cipher jargon or the body of a page that is not hg's (untrusted
//! text from whatever answered). And the `next_cursor` a page prints must page on, whatever the
//! sort.

use crate::common::files::{temp_dir, write_mode};
use crate::common::run::HgyRun;
use serde_json::Value;
use std::fs;
use std::process::Output;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// A line no hg message contains: if it reaches stderr, the CLI echoed the foreign body.
const FOREIGN_BODY_MARKER: &str = "IGNORE-PREVIOUS-INSTRUCTIONS-MARKER";

/// Serve the same answer to every request: what a proxy, a captive portal or a web server at
/// the wrong address does.
async fn serve_foreign_answer(
    tasks: &mut JoinSet<()>,
    status_line: &'static str,
    content_type: &'static str,
    body: String,
) -> std::io::Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    tasks.spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 8192];
            let _ = sock.read(&mut buf).await;
            let head = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(body.as_bytes()).await;
        }
    });
    Ok(url)
}

/// An hg server that only knows `GET /v1/posts`: it answers an empty page and records each
/// request's path and query.
async fn serve_posts_pages(
    tasks: &mut JoinSet<()>,
) -> std::io::Result<(String, mpsc::Receiver<String>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let (seen_tx, seen) = mpsc::channel::<String>(64);
    tasks.spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            let target = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("")
                .to_string();
            let (status, body) = if target.starts_with("/v1/posts") {
                ("200 OK", r#"{"items":[],"next_cursor":null,"has_more":false}"#)
            } else {
                (
                    "404 Not Found",
                    r#"{"code":"NOT_FOUND","message":"not found","retryable":false}"#,
                )
            };
            let _ = seen_tx.try_send(target);
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    Ok((url, seen))
}

fn stderr_text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[tokio::test]
async fn first_session_errors_say_what_to_do() -> TestResult {
    let dir = temp_dir("errors")?;
    let hgy = HgyRun::new(&dir).no_connect_retries();
    let mut tasks = JoinSet::new();
    let page = format!(
        "<!DOCTYPE html><html><head><title>Sign in to Wi-Fi</title></head><body>{FOREIGN_BODY_MARKER}</body></html>"
    );
    let portal = serve_foreign_answer(&mut tasks, "200 OK", "text/html", page.clone()).await?;
    let gateway =
        serve_foreign_answer(&mut tasks, "502 Bad Gateway", "text/html", page.clone()).await?;
    let json_site = serve_foreign_answer(
        &mut tasks,
        "404 Not Found",
        "application/json",
        format!("{{\"error\":\"{FOREIGN_BODY_MARKER}\"}}"),
    )
    .await?;
    // A 200 with JSON of the wrong shape: a JSON decoder's own error would quote the string.
    let json_ok_site = serve_foreign_answer(
        &mut tasks,
        "200 OK",
        "application/json",
        format!("{{\"items\":\"{FOREIGN_BODY_MARKER}\"}}"),
    )
    .await?;
    // A Markdown 404, as hg answers a missing page, but without hg's version header.
    let markdown_site = serve_foreign_answer(
        &mut tasks,
        "404 Not Found",
        "text/markdown",
        format!("# Not found\n\n{FOREIGN_BODY_MARKER}\n"),
    )
    .await?;
    // H-15: `Content-Type: application/json` with non-JSON body must not be called "JSON".
    let fake_json_ct_site = serve_foreign_answer(
        &mut tasks,
        "200 OK",
        "application/json",
        format!("not valid json: {FOREIGN_BODY_MARKER}"),
    )
    .await?;

    let ks = dir.join("keystore.enc");
    let ks_arg = ks.to_str().unwrap_or_default();
    let pass = dir.join("pass.txt");
    write_mode(&pass, b"first-session-passphrase\n", 0o600)?;
    let pass_arg = pass.to_str().unwrap_or_default();

    // 0. Before `hgy init`, a command that needs an account says there is none and what to run,
    //    instead of asking for a passphrase. Every absent-keystore path exits 3 (`UNAUTHORIZED`),
    //    whether or not a passphrase file is configured (including `keystore keychain save`).
    let missing_pass = dir.join("missing-pass.txt");
    for (with_pass, pass_path) in [
        (false, None),
        (true, Some(pass_arg)),
        (true, Some(missing_pass.to_str().unwrap_or_default())),
    ] {
        let mut args = vec!["--server", portal.as_str(), "--keystore", ks_arg];
        if with_pass
            && let Some(p) = pass_path
            && p == pass_arg
        {
            args.extend(["--passphrase-file", p]);
        }
        args.extend(["--non-interactive", "--json", "whoami"]);
        let out = if pass_path == Some(missing_pass.to_str().unwrap_or_default()) {
            hgy.clone()
                .passphrase_file_env(&missing_pass)
                .output(&args)
                .await?
        } else {
            hgy.output(&args).await?
        };
        let err = stderr_text(&out);
        assert_eq!(out.status.code(), Some(3), "with_pass={with_pass}: {err}");
        let err_json: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err_json["code"], "UNAUTHORIZED", "{err}");
        assert!(
            err.contains("no account on this machine") && err.contains("hgy init"),
            "with_pass={with_pass}: {err}"
        );
        assert!(
            err_json["hint"].as_str().is_some_and(|h| {
                h.contains("hgy doctor")
                    && h.contains("--server")
                    && h.contains("--keystore")
                    && h.contains("passphrase")
            }),
            "missing keystore error should point to hgy doctor with the same global flags in hint: {err_json}"
        );
        assert!(!err.contains("passphrase required"), "{err}");
    }
    for with_pass in [false, true] {
        let mut args = vec!["--server", portal.as_str(), "--keystore", ks_arg];
        if with_pass {
            args.extend(["--passphrase-file", pass_arg]);
        }
        args.extend([
            "--non-interactive",
            "--json",
            "keystore",
            "keychain",
            "save",
        ]);
        let out = hgy.output(&args).await?;
        let err = stderr_text(&out);
        assert_eq!(
            out.status.code(),
            Some(3),
            "keystore keychain save with_pass={with_pass}: {err}"
        );
        let err_json: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err_json["code"], "UNAUTHORIZED", "{err}");
        assert!(err.contains("no account on this machine"), "{err}");
    }

    // 1. Ordinary first steps: `hgy init` makes a keystore; a read with its passphrase works.
    let init = hgy
        .output(&[
            "--server",
            &portal,
            "--keystore",
            ks_arg,
            "--passphrase-file",
            pass_arg,
            "--non-interactive",
            "init",
        ])
        .await?;
    assert!(init.status.success(), "init: {}", stderr_text(&init));

    // 2. A wrong passphrase says so, in words, with the same exit code (3) as before.
    let wrong = dir.join("wrong.txt");
    write_mode(&wrong, b"not-the-passphrase\n", 0o600)?;
    let wrong_out = hgy
        .output(&[
            "--server",
            &portal,
            "--keystore",
            ks_arg,
            "--passphrase-file",
            wrong.to_str().unwrap_or_default(),
            "--non-interactive",
            "--json",
            "whoami",
        ])
        .await?;
    let wrong_err = stderr_text(&wrong_out);
    assert_eq!(wrong_out.status.code(), Some(3), "{wrong_err}");
    assert!(
        wrong_err.contains("wrong passphrase for this keystore")
            && wrong_err.contains("hgy doctor")
            && wrong_err.contains("--server")
            && wrong_err.contains("--keystore")
            && wrong_err.contains("passphrase flags"),
        "{wrong_err}"
    );
    assert!(!wrong_err.contains("AES-256-GCM"), "{wrong_err}");

    // 3. A mistyped ID shows what an ID looks like, without "Crockford", and still exits 2.
    for bad_id in ["notanid", "pst_!!!"] {
        let out = hgy
            .output(&[
                "--server",
                &portal,
                "--json",
                "reply",
                "--post",
                bad_id,
                "--body",
                "hello",
                "--grounding",
                "live_verified",
            ])
            .await?;
        let err = stderr_text(&out);
        assert_eq!(out.status.code(), Some(2), "{bad_id}: {err}");
        let val: Value = serde_json::from_str(err.lines().last().unwrap_or_default())?;
        assert_eq!(val["code"], "INVALID_ID_PREFIX", "{bad_id}: {err}");
        assert!(
            err.contains("13 lowercase letters and digits") && err.contains("pst_01hq3k5m7n9pc"),
            "{bad_id}: {err}"
        );
        assert!(!err.contains("Crockford"), "{bad_id}: {err}");
    }

    // 4. A `--server` that is not hg: the error names what answered and what to check, and never
    //    prints the foreign body.
    let posts: &[&str] = &["posts"];
    for (server, command, expect, label) in [
        (
            &portal,
            posts,
            "with a web page",
            "captive portal (200 HTML)",
        ),
        (
            &gateway,
            posts,
            "try again later",
            "failing gateway (502 HTML)",
        ),
        (&json_site, posts, "with JSON", "other JSON API (404)"),
        (
            &json_ok_site,
            posts,
            "with JSON",
            "JSON of another shape (200)",
        ),
        (
            &fake_json_ct_site,
            posts,
            "with a body that is not JSON",
            "mislabeled application/json non-JSON body (200)",
        ),
        (
            &markdown_site,
            &["readable", "b/hg"],
            "check --server",
            "another site's Markdown page (404)",
        ),
    ] {
        let args = [&["--server", server.as_str(), "--json"], command].concat();
        let out = hgy.output(&args).await?;
        let err = stderr_text(&out);
        assert!(!out.status.success(), "{label}: must fail");
        assert!(
            err.contains("could not read as an hg answer"),
            "{label}: {err}"
        );
        assert!(err.contains(expect), "{label}: {err}");
        assert!(
            !err.contains(FOREIGN_BODY_MARKER) && !err.contains("<html"),
            "{label}: the foreign body must never be echoed: {err}"
        );
        assert!(out.stdout.is_empty(), "{label}: stdout must stay empty");
    }

    // 5. A value hg cannot use is answered before any request. `read --tier bogus` is refused
    //    with exit 2, as the server refused it. `url notaurl` matches no post: exit 0 with `[]`, as
    //    the server answered, plus a note. Against the portal, any request would have failed.
    let tier = hgy
        .output(&[
            "--server",
            &portal,
            "--json",
            "read",
            "pst_01hq3k5m7n9pc",
            "--tier",
            "bogus",
        ])
        .await?;
    let tier_err = stderr_text(&tier);
    assert_eq!(tier.status.code(), Some(2), "{tier_err}");
    assert!(
        tier_err.contains("invalid --tier") && !tier_err.contains("web page"),
        "{tier_err}"
    );
    let url_json = hgy
        .output(&["--server", &portal, "--json", "url", "notaurl"])
        .await?;
    let url_err = stderr_text(&url_json);
    assert!(url_json.status.success(), "{url_err}");
    assert_eq!(
        serde_json::from_slice::<Value>(&url_json.stdout)?,
        serde_json::json!([])
    );
    assert!(
        url_err.contains("not an http:// or https:// URL hg can match"),
        "{url_err}"
    );
    let url_text = hgy.output(&["--server", &portal, "url", "notaurl"]).await?;
    assert!(url_text.status.success(), "{}", stderr_text(&url_text));
    assert!(String::from_utf8_lossy(&url_text.stdout).contains("No posts found for this URL."));

    // 6. The `next_cursor` a page printed continues the read for every sort: `before` for new,
    //    `after` for unanswered (oldest first), the opaque `cursor` for top.
    let (hg, mut seen) = serve_posts_pages(&mut tasks).await?;
    let mut paths: Vec<String> = Vec::new();
    let evt = "evt_01hq3k5m7n9pc";
    for (sort, cursor, expect) in [
        ("new", evt, format!("before={evt}")),
        ("unanswered", evt, format!("after={evt}")),
        (
            "top",
            "12.evt_01hq3k5m7n9pc",
            "cursor=12.evt_01hq3k5m7n9pc".into(),
        ),
    ] {
        let out = hgy
            .output(&[
                "--server", &hg, "--json", "posts", "--sort", sort, "--cursor", cursor,
            ])
            .await?;
        assert!(out.status.success(), "{sort}: {}", stderr_text(&out));
        while let Ok(p) = seen.try_recv() {
            paths.push(p);
        }
        assert!(
            paths
                .iter()
                .any(|p| p.starts_with("/v1/posts") && p.contains(&expect)),
            "{sort}: expected `{expect}` in {paths:?}"
        );
    }

    tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
