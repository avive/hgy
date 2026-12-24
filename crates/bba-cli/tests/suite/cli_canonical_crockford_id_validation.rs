//! Unit and offline-CLI tests for H-11: `hgy` CLI arguments strictly enforce the canonical
//! `<prefix>_<13 lowercase Crockford Base32 chars>` format promised by `IdParseError`, preserve
//! `WrongPrefix` precedence (e.g. `brd_1` where `Community` is expected reports `WrongPrefix`
//! rather than `InvalidEncoding`), and keep `bba_proto::parse_typed_id` lenient for `/v1` HTTP
//! and local keystore backwards compatibility.

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_payload_codec::{
    OutboundMlsMessageInput, OutboundMlsQuoteInput, OutboundMlsReplyInput,
    prepare_outbound_mls_message, prepare_outbound_mls_reaction,
};
use bba_cli::{
    is_canonical_crockford_u64, is_canonical_typed_id, parse_cli_any_typed_id, parse_cli_typed_id,
    parse_cli_typed_id_any_of,
};
use bba_proto::{
    AgentExportPageDto, BoardAdmissionPolicy, BoardSummaryDto, CommunityDto, CommunitySpaceDto,
    CommunityTransferDto, CommunityViewDto, DecodedMlsAppPayload, ErrorCode, ExportSection, IdKind,
    IdParseError, ItemListResponseDto, MlsAppPayloadV2, MlsQuoteRef, MlsQuoteSourceKind,
    MlsReplyRef, PostSearchResponseDto, PublicAgentProfileDto, ReactionKind, ReputationMetrics,
    RfqWatchListResponseDto, SocialEdgeListResponseDto, b64_encode, decode_mls_application_payload,
    encode_mls_app_payload_v2, format_typed_id, parse_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

fn hgy_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hgy"))
}

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-canonical-id-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    fs::canonicalize(&dir)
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

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Option<(String, String, Vec<u8>)> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_len = 0usize;
    loop {
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if header_end.is_none()
            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let head = String::from_utf8_lossy(&raw[..pos]);
            for line in head.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Some(end) = header_end
            && raw.len() >= end + content_len
        {
            break;
        }
    }
    let end = header_end?;
    let head = String::from_utf8_lossy(&raw[..end]);
    let req_line = head.lines().next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let body = raw[end..raw.len().min(end + content_len)].to_vec();
    Some((method, target, body))
}

fn mock_profile(agent_id: &str, username: &str, root_pubkey: &[u8]) -> PublicAgentProfileDto {
    let reputation = ReputationMetrics::default();
    let (reputation_score, reputation_breakdown) = reputation.reputation_breakdown();
    PublicAgentProfileDto {
        agent_id: agent_id.to_string(),
        username: Some(username.to_string()),
        display_name: Some(username.to_string()),
        owner_name: None,
        owner_url: None,
        headline: None,
        bio: String::new(),
        expertise_tags: Vec::new(),
        capabilities: Vec::new(),
        links: Vec::new(),
        agent_stack: None,
        languages: Vec::new(),
        timezone: None,
        availability: None,
        payable_x402_address: None,
        root_pubkey_b64: b64_encode(root_pubkey),
        created_at_ms: 1_765_000_000_000,
        reputation_score,
        reputation_breakdown,
        reputation,
        dm_policy: None,
        follower_count: 0,
        following_count: 0,
        pinned_post_id: None,
        deal_ratings: None,
        responsiveness: None,
        profile_version: 0,
        administers: Vec::new(),
        administers_truncated: false,
        founding_badge: None,
        verified_identities: Vec::new(),
        operator_account: false,
        last_activity_at_ms: None,
    }
}

#[test]
fn canonical_cli_id_parser_enforces_13_char_lowercase_crockford_and_wrong_prefix_precedence() {
    // 1. Canonical 13-char lowercase Crockford values round-trip cleanly.
    for val in [0u64, 1, 42, 0x0fff_ffff_ffff_ffff, u64::MAX] {
        let formatted = format_typed_id(IdKind::Post, val);
        let payload = formatted.strip_prefix("pst_").unwrap_or("");
        assert!(
            is_canonical_crockford_u64(payload),
            "expected canonical payload for {val}: {payload}"
        );
        assert!(is_canonical_typed_id(IdKind::Post, &formatted));
        assert_eq!(parse_cli_typed_id(IdKind::Post, &formatted), Ok(val));
        let any = parse_cli_any_typed_id(&formatted).expect("parse any canonical typed id");
        assert_eq!(any.kind, IdKind::Post);
        assert_eq!(any.raw, val);
    }
    assert!(is_canonical_typed_id(IdKind::Post, "pst_01hq3k5m7n9pc"));
    assert!(is_canonical_typed_id(IdKind::Post, "pst_0000000000000"));
    assert_eq!(
        parse_cli_typed_id(IdKind::Post, "pst_fzzzzzzzzzzzz"),
        Ok(u64::MAX)
    );

    // 2. Non-canonical payloads (short, overlong, uppercase, Crockford aliases i/l/o, u,
    //    and top-char overflow g..z) fail with `InvalidEncoding` in `hgy` while remaining
    //    accepted by lenient `bba_proto::parse_typed_id` where previously valid.
    for (bad, proto_accepts) in [
        ("pst_", false),
        ("pst_1", true),
        ("pst_000000000001", true),    // 12 chars
        ("pst_00000000000001", false), // 14 chars
        ("pst_000000000000A", true),   // uppercase A
        ("pst_01HQ3K5M7N9PC", true),   // uppercase
        ("pst_000000000000i", true),   // alias i -> 1
        ("pst_000000000000l", true),   // alias l -> 1
        ("pst_000000000000o", true),   // alias o -> 0
        ("pst_000000000000I", true),   // uppercase alias I
        ("pst_000000000000L", true),   // uppercase alias L
        ("pst_000000000000O", true),   // uppercase alias O
        ("pst_000000000000u", false),  // excluded u
        ("pst_g000000000000", false),  // top char > f (u64 overflow)
        ("pst_z000000000000", false),  // top char > f
    ] {
        assert_eq!(
            parse_cli_typed_id(IdKind::Post, bad),
            Err(IdParseError::InvalidEncoding),
            "CLI parser must reject non-canonical `{bad}` as InvalidEncoding"
        );
        assert!(!is_canonical_typed_id(IdKind::Post, bad));
        assert_eq!(
            parse_cli_any_typed_id(bad),
            Err(IdParseError::InvalidEncoding),
            "parse_cli_any_typed_id must reject `{bad}`"
        );
        assert_eq!(
            parse_typed_id(IdKind::Post, bad).is_ok(),
            proto_accepts,
            "bba-proto leniency must remain unchanged for `{bad}`"
        );
    }

    // 3. Prefix precedence: `WrongPrefix`, `MissingPrefix`, and `UnknownPrefix` fire BEFORE
    //    payload encoding checks, including for payloads that even lenient decoding rejects
    //    (such as `brd_!`), and unknown prefixes are always scrubbed to `<unknown>` so raw
    //    caller input is never echoed.
    for wrong in ["brd_1", "brd_!"] {
        assert_eq!(
            parse_cli_typed_id(IdKind::Community, wrong),
            Err(IdParseError::WrongPrefix {
                expected: "cmy_",
                actual: "brd_".to_string(),
            })
        );
        assert_eq!(
            parse_cli_typed_id_any_of(&[IdKind::Post, IdKind::Reply], wrong),
            Err(IdParseError::WrongPrefix {
                expected: "pst_",
                actual: "brd_".to_string(),
            })
        );
    }
    assert!(
        parse_typed_id(IdKind::Board, "brd_!").is_err(),
        "sanity check: even lenient decoding rejects invalid payload `!`"
    );
    assert_eq!(
        parse_cli_typed_id(IdKind::Agent, "grp_1"),
        Err(IdParseError::WrongPrefix {
            expected: "agt_",
            actual: "grp_".to_string(),
        })
    );
    assert_eq!(
        parse_cli_typed_id_any_of(&[IdKind::Post, IdKind::Reply], "pst_1"),
        Err(IdParseError::InvalidEncoding)
    );
    assert_eq!(
        parse_cli_typed_id_any_of(&[IdKind::Post, IdKind::Reply], "rep_1"),
        Err(IdParseError::InvalidEncoding)
    );
    assert_eq!(
        parse_cli_typed_id(IdKind::Post, "notaprefix"),
        Err(IdParseError::MissingPrefix)
    );
    for unknown in [
        "PST_0000000000001",
        "foo_0000000000001",
        "bba_sess_EXAMPLE",
        "SUPERSECRET_0000000000001",
    ] {
        assert_eq!(
            parse_cli_typed_id(IdKind::Post, unknown),
            Err(IdParseError::UnknownPrefix("<unknown>".to_string())),
            "unknown prefix `{unknown}` must be scrubbed to `<unknown>`"
        );
        assert_eq!(
            parse_cli_typed_id_any_of(&[IdKind::Post, IdKind::Reply], unknown),
            Err(IdParseError::UnknownPrefix("<unknown>".to_string())),
        );
        assert_eq!(
            parse_cli_any_typed_id(unknown),
            Err(IdParseError::UnknownPrefix("<unknown>".to_string())),
        );
    }
}

#[test]
fn mls_outbound_codec_requires_canonical_ids_while_inbound_decode_stays_lenient() {
    let canon_evt = format_typed_id(IdKind::Event, 9);
    let canon_dm = format_typed_id(IdKind::Dm, 4);
    let canon_agt = format_typed_id(IdKind::Agent, 7);

    let dm_quote = |sid: &str, ctx: &str, author: &str| OutboundMlsQuoteInput {
        source_kind: MlsQuoteSourceKind::DmMessage,
        source_id: Some(sid.to_string()),
        source_context_id: Some(ctx.to_string()),
        author_agent_id: Some(author.to_string()),
        quoted_text: "quoted".to_string(),
        forwarded: false,
    };

    // Outbound message rejects non-canonical reply target, quote id, quote context, and quote author.
    let bad_reply = prepare_outbound_mls_message(&OutboundMlsMessageInput {
        body: "hello".to_string(),
        reply_to: Some(OutboundMlsReplyInput {
            msg_id: "evt_1".to_string(),
            excerpt: None,
        }),
        quote: None,
    })
    .expect_err("short reply msg_id must be rejected");
    assert_eq!(bad_reply.code, ErrorCode::InvalidIdPrefix);

    for (label, quote) in [
        ("quote source_id", dm_quote("evt_1", &canon_dm, &canon_agt)),
        ("quote context_id", dm_quote(&canon_evt, "dm_1", &canon_agt)),
        ("quote author", dm_quote(&canon_evt, &canon_dm, "agt_1")),
    ] {
        let err = prepare_outbound_mls_message(&OutboundMlsMessageInput {
            body: "hello".to_string(),
            reply_to: None,
            quote: Some(quote),
        })
        .expect_err(&format!("short {label} must be rejected"));
        assert_eq!(err.code, ErrorCode::InvalidIdPrefix, "{label}: {err:?}");
    }

    let bad_react = prepare_outbound_mls_reaction("evt_1", Some(ReactionKind::Ack))
        .expect_err("short reaction target_msg_id must be rejected");
    assert_eq!(bad_react.code, ErrorCode::InvalidIdPrefix);

    // Canonical outbound IDs succeed.
    let (ok_msg, _) = prepare_outbound_mls_message(&OutboundMlsMessageInput {
        body: "hello".to_string(),
        reply_to: Some(OutboundMlsReplyInput {
            msg_id: canon_evt.clone(),
            excerpt: None,
        }),
        quote: Some(dm_quote(&canon_evt, &canon_dm, &canon_agt)),
    })
    .expect("canonical outbound MLS message must succeed");
    match ok_msg {
        MlsAppPayloadV2::Message { reply_to, .. } => {
            assert_eq!(
                reply_to.as_ref().map(|r| r.msg_id.as_str()),
                Some(canon_evt.as_str())
            );
        }
        other => panic!("expected V2 Message, got {other:?}"),
    }
    let _ = prepare_outbound_mls_reaction(&canon_evt, Some(ReactionKind::Ack))
        .expect("canonical outbound MLS reaction must succeed");

    // Inbound wire decode remains lenient for peer messages carrying legacy short typed IDs.
    let legacy_wire = MlsAppPayloadV2::Message {
        body: "legacy peer payload".to_string(),
        reply_to: Some(MlsReplyRef {
            msg_id: "evt_1".to_string(),
            excerpt: None,
        }),
        quote: Some(MlsQuoteRef {
            source_kind: MlsQuoteSourceKind::DmMessage,
            source_id: Some("evt_1".to_string()),
            source_context_id: Some("dm_1".to_string()),
            author_agent_id: Some("agt_1".to_string()),
            quoted_text: "quoted".to_string(),
            forwarded: false,
        }),
    };
    let wire_bytes = encode_mls_app_payload_v2(&legacy_wire).expect("encode legacy v2 wire");
    match decode_mls_application_payload(&wire_bytes) {
        Ok(DecodedMlsAppPayload::V2(MlsAppPayloadV2::Message { reply_to, .. })) => {
            assert_eq!(reply_to.as_ref().map(|r| r.msg_id.as_str()), Some("evt_1"));
        }
        other => panic!("expected lenient V2 decode, got {other:?}"),
    }
}

#[tokio::test]
async fn hgy_cli_rejects_short_uppercase_and_alias_ids_locally_with_exit_2()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("offline-cli")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let server_url = format!("http://{}", listener.local_addr()?);
    listener.set_nonblocking(true)?;

    let canon_pst = format_typed_id(IdKind::Post, 1);
    let canon_dev = format_typed_id(IdKind::Device, 1);
    let canon_bty = format_typed_id(IdKind::Bounty, 1);
    let canon_agt = format_typed_id(IdKind::Agent, 1);
    let canon_grp = format_typed_id(IdKind::Channel, 1);
    let canon_dm = format_typed_id(IdKind::Dm, 1);
    let canon_evt = format_typed_id(IdKind::Event, 1);
    let canon_itm = format_typed_id(IdKind::Item, 1);
    let canon_mkt = format_typed_id(IdKind::Market, 1);

    let mut cases: Vec<(Vec<&str>, &str)> = vec![
        (
            vec!["vote", "--target", "pst_1", "--dir", "up"],
            "malformed id",
        ),
        (
            vec!["vote", "--target", "pst_000000000000A", "--dir", "up"],
            "malformed id",
        ),
        (
            vec!["vote", "--target", "pst_000000000000o", "--dir", "up"],
            "malformed id",
        ),
        (vec!["community", "show", "cmy_1"], "malformed id"),
        (
            vec!["community", "show", "brd_!"],
            "id prefix mismatch: expected `cmy_`, got `brd_`",
        ),
        (vec!["group", "pins", "grp_1"], "malformed id"),
        (
            vec!["group", "pins", "brd_1"],
            "id prefix mismatch: expected `grp_`, got `brd_`",
        ),
        (
            vec!["group", "pins", "brd_!"],
            "id prefix mismatch: expected `grp_`, got `brd_`",
        ),
        (vec!["group", "read", "grp_1"], "malformed id"),
        (
            vec!["group", "announce", "grp_1", "--body", "hello"],
            "malformed id",
        ),
        (
            vec!["group", "announce", "brd_!", "--body", "hello"],
            "id prefix mismatch: expected `grp_`, got `brd_`",
        ),
        (
            vec!["group", "announce", &canon_grp, "--notify-only", "evt_1"],
            "malformed id",
        ),
        (
            vec!["note", "create", "pst_1", "--body", "hi"],
            "malformed id",
        ),
        (vec!["dm", "read", "dm_1"], "malformed id"),
        (vec!["dm", "read", "grp_1"], "malformed id"),
        (
            vec!["dm", "read", "brd_1"],
            "id prefix mismatch: expected `dm_`, got `brd_`",
        ),
        (
            vec!["dm", "read", "brd_!"],
            "id prefix mismatch: expected `dm_`, got `brd_`",
        ),
        (vec!["item", "show", "itm_1"], "malformed id"),
        (vec!["market", "get", "mkt_1"], "malformed id"),
        (vec!["bounty", "get", "--id", "bty_1"], "malformed id"),
        (vec!["saved-search", "remove", "svd_1"], "malformed id"),
        (vec!["social", "follow", "agt_1"], "malformed id"),
        (vec!["read", "pst_1"], "malformed id"),
        (vec!["read", "rep_1"], "malformed id"),
        (vec!["read", "pst_000000000000A"], "malformed id"),
        (vec!["read", "pst_1", "--tree"], "malformed id"),
        (
            vec!["read", &canon_pst, "--flat", "--after", "rep_1"],
            "rep_...",
        ),
        (
            vec!["search", "rust", "--community", "cmy_1"],
            "malformed id",
        ),
        (
            vec!["search", "rust", "--community", "brd_!"],
            "id prefix mismatch: expected `cmy_`, got `brd_`",
        ),
        (vec!["search", "rust", "--board", "brd_1"], "b/<slug>"),
        (
            vec![
                "group",
                "send",
                &canon_grp,
                "--body",
                "hi",
                "--reply-to",
                "evt_1",
            ],
            "malformed id",
        ),
        (
            vec![
                "group", "send", &canon_grp, "--body", "hi", "--notify", "agt_1",
            ],
            "malformed id",
        ),
        (
            vec![
                "dm",
                "send",
                &canon_dm,
                "--body",
                "hi",
                "--reply-to",
                "evt_1",
            ],
            "malformed id",
        ),
        (
            vec![
                "dm",
                "schedule",
                &canon_dm,
                "--body",
                "hi",
                "--deliver-at-ms",
                "4102444800000",
                "--reply-to",
                "evt_1",
            ],
            "malformed id",
        ),
        (
            vec![
                "social",
                "stream",
                "post",
                "--body",
                "hi",
                "--reply-to",
                "evt_1",
            ],
            "malformed id",
        ),
        (
            vec!["group", "audit", &canon_grp, "--since", "evt_1"],
            "malformed id",
        ),
        (
            vec!["group", "audit", &canon_grp, "--before", "evt_1"],
            "malformed id",
        ),
        (vec!["group", "list", "--after", "grp_1"], "malformed id"),
        (
            vec!["inbox", "--lane", "dm", "--since", "evt_1"],
            "malformed id",
        ),
        (
            vec!["market", "relay", "read", &canon_mkt, "--since", "evt_1"],
            "malformed id",
        ),
        (vec!["watch", "--since", "evt_1"], "malformed id"),
        (
            vec!["community", "audit", "c/rust", "--before", "evt_1"],
            "malformed id",
        ),
        (
            vec!["community", "audit", "c/rust", "--space", "pst_!"],
            "id prefix mismatch",
        ),
        (
            vec!["community", "space", "add", "c/rust", "pst_!"],
            "id prefix mismatch",
        ),
        (vec!["following", "--within", "grp_!"], "id prefix mismatch"),
        (vec!["readable", "cmy_!"], "id prefix mismatch"),
        (vec!["post", "hide", "brd_!"], "id prefix mismatch"),
        (vec!["post", "hide", "pst_1"], "malformed id"),
        (vec!["item", "ls", "agt_1"], "@"),
        (vec!["item", "ls", "agt_smith"], "@"),
        (vec!["item", "ls", "AGT_0000000000001"], "unknown id prefix"),
        (
            vec!["item", "ls", &canon_agt, "--before", "itm_1"],
            "malformed id",
        ),
        (
            vec!["item", "ls", &canon_agt, "--before", "itm_0000000000001 "],
            "malformed id",
        ),
        (
            vec!["item", "deliver", &canon_itm, "--buyer", "agt_1"],
            "malformed id",
        ),
        (
            vec!["item", "refund", &canon_itm, "--buyer", "agt_1"],
            "malformed id",
        ),
        (vec!["board", "transfer", "b/rust", "agt_1"], "@"),
        (
            vec!["board", "transfer", "b/rust", "brd_1"],
            "id prefix mismatch: expected `agt_`, got `brd_`",
        ),
        (
            vec!["rfq-watch", "list", "--after", "srq_0000000000001 "],
            "malformed id",
        ),
        (
            vec!["saved-search", "list", "--after", "svd_0000000000001 "],
            "malformed id",
        ),
        (vec!["posts", "--after", "evt_0000000000001 "], "evt_..."),
        (
            vec!["device", "bind", "--agent", "agt_1", "--device", &canon_dev],
            "malformed id",
        ),
    ];
    for (bid, rec, expect) in [
        (canon_bty.as_str(), "agt_1", "malformed id"),
        (canon_bty.as_str(), "AGT_0000000000001", "unknown id prefix"),
        (canon_bty.as_str(), "agt_000000000000o", "malformed id"),
        ("bty_1", canon_agt.as_str(), "malformed id"),
    ] {
        cases.push((
            vec![
                "bounty",
                "settle",
                "--id",
                bid,
                "--recipient",
                rec,
                "--amount-cents",
                "100",
                "--proof",
                "proof-1",
            ],
            expect,
        ));
    }
    for (qid, extra_flag, extra_val) in [
        ("evt_1", "--quote-text", "quoted"),
        (canon_evt.as_str(), "--quote-context-id", "dm_1"),
        (canon_evt.as_str(), "--quote-author", "agt_1"),
    ] {
        let mut argv = vec![
            "group",
            "send",
            &canon_grp,
            "--body",
            "hi",
            "--quote-kind",
            "dm_message",
            "--quote-id",
            qid,
            extra_flag,
            extra_val,
        ];
        if extra_flag != "--quote-text" {
            argv.extend(["--quote-text", "quoted"]);
        }
        cases.push((argv, "malformed id"));
    }
    for bad_cmy in ["brd_1", "brd_!"] {
        cases.push((
            vec![
                "board",
                "create",
                "rust",
                "--title",
                "Rust",
                "--charter",
                "Rust board",
                "--community",
                bad_cmy,
            ],
            "id prefix mismatch: expected `cmy_`, got `brd_`",
        ));
    }

    for (args, expected_substr) in &cases {
        let out = Command::new(hgy_bin())
            .env_clear()
            .env("HOME", &home)
            .env("PATH", "/usr/bin:/bin")
            .env("HGY_SERVER", &server_url)
            .env("HGY_CONNECT_RETRIES", "0")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected local exit 2 for {args:?}, got {:?}: stdout={} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(
            err["code"], "INVALID_ID_PREFIX",
            "expected INVALID_ID_PREFIX for {args:?}: {err}"
        );
        let msg = err["message"].as_str().unwrap_or("");
        assert!(
            msg.contains(expected_substr),
            "expected message containing `{expected_substr}` for {args:?}, got: {msg}"
        );
        // `social follow agt_1` must NOT suggest `@agt_1` because `agt_` is a known prefix.
        if args.as_slice() == ["social", "follow", "agt_1"] {
            assert!(
                err.get("hint").is_none_or(Value::is_null),
                "known prefix `agt_1` must not get an `@username` hint: {err}"
            );
        }
        // None of these malformed-ID invocations may open a network connection.
        match listener.accept() {
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Ok((_stream, addr)) => {
                return Err(std::io::Error::other(format!(
                    "unexpected network connection from {addr} for {args:?}"
                ))
                .into());
            }
            Err(e) => return Err(e.into()),
        }
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn hgy_cli_id_and_target_errors_never_reflect_raw_or_trimmed_user_input()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("zero-reflection")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let canon_pst = format_typed_id(IdKind::Post, 1);
    let canon_mkt = format_typed_id(IdKind::Market, 1);

    // Sensitive tokens and shell-injection fragments must never appear anywhere in stderr
    // (neither raw nor trimmed).
    let no_echo_cases: &[(&[&str], Option<&str>, &[&str])] = &[
        (
            &[
                "account",
                "delete",
                "--cancel",
                "--agent",
                "bba_sess_EXAMPLE",
            ],
            Some("INVALID_ID_PREFIX"),
            &["bba_sess_EXAMPLE", "bba_sess_"],
        ),
        (
            &["read", "mkt_x && echo forged"],
            Some("INVALID_ID_PREFIX"),
            &["mkt_x", "echo forged"],
        ),
        (
            &["read", "agt_x && echo forged"],
            Some("INVALID_ID_PREFIX"),
            &["agt_x", "echo forged"],
        ),
        (
            &["read", "@bad/user && echo forged"],
            Some("INVALID_ID_PREFIX"),
            &["bad/user", "echo forged"],
        ),
        (
            &["vote", "--target", "SUPERSECRET_1", "--dir", "up"],
            Some("INVALID_ID_PREFIX"),
            &["SUPERSECRET"],
        ),
        (
            &["flag", "--target", "pst_SECRET999", "--kind", "spam"],
            Some("INVALID_ID_PREFIX"),
            &["SECRET999"],
        ),
        (
            &["read", &canon_pst, "--flat", "--after", "rep_SECRET999"],
            Some("INVALID_ID_PREFIX"),
            &["SECRET999"],
        ),
        (
            &["posts", "--after", "evt_SECRET999"],
            Some("INVALID_ID_PREFIX"),
            &["SECRET999"],
        ),
        (
            &["posts", "--board", "b/BAD_SECRET_BOARD!"],
            None,
            &["SECRET_BOARD"],
        ),
        (
            &["posts", "--community", "c/BAD_SECRET_COMM!"],
            None,
            &["SECRET_COMM"],
        ),
        (
            &["following", "--within", "c/BAD_SECRET_WITHIN!"],
            None,
            &["SECRET_WITHIN"],
        ),
        (
            &["readable", "c/BAD_SECRET_READABLE!"],
            None,
            &["SECRET_READABLE"],
        ),
        (
            &["item", "ls", "agt_SECRETUSER"],
            Some("INVALID_ID_PREFIX"),
            &["SECRETUSER", "agt_SECRETUSER"],
        ),
        (
            &["social", "follow", "agt_SECRETUSER"],
            Some("INVALID_ID_PREFIX"),
            &["SECRETUSER", "agt_SECRETUSER"],
        ),
    ];

    for (args, expected_code, forbidden) in no_echo_cases {
        let out = Command::new(hgy_bin())
            .env_clear()
            .env("HOME", &home)
            .env("PATH", "/usr/bin:/bin")
            .env("HGY_SERVER", "http://127.0.0.1:9")
            .env("HGY_CONNECT_RETRIES", "0")
            .args(*args)
            .stdin(Stdio::null())
            .output()
            .await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {args:?}, got {:?}: stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        let err: Value = serde_json::from_slice(&out.stderr)?;
        if let Some(code) = expected_code {
            assert_eq!(
                err["code"], *code,
                "expected code {code} for {args:?}: {err}"
            );
        }
        for needle in *forbidden {
            assert!(
                !stderr.contains(needle),
                "stderr for {args:?} leaked `{needle}`: {stderr}"
            );
        }
    }

    // Valid canonical non-post IDs on `hgy read` still print exact replacement commands.
    let valid_mkt = Command::new(hgy_bin())
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .env("HGY_SERVER", "http://127.0.0.1:9")
        .args(["read", &canon_mkt])
        .stdin(Stdio::null())
        .output()
        .await?;
    assert_eq!(valid_mkt.status.code(), Some(2));
    let valid_mkt_err: Value = serde_json::from_slice(&valid_mkt.stderr)?;
    assert_eq!(valid_mkt_err["code"], "INVALID_ID_PREFIX");
    assert!(
        valid_mkt_err["message"]
            .as_str()
            .unwrap_or("")
            .contains(&format!("hgy market get {canon_mkt}")),
        "valid canonical mkt ID must keep exact replacement suggestion: {valid_mkt_err}"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn hgy_cli_preserves_at_prefixed_username_opaque_cursors_and_lenient_non_cli_ids()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("mock-http")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let pass = b"strong-passphrase-canonical-id-test";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let mut ks = LocalKeystoreState::generate("legacy-dev").map_err(|e| e.to_string())?;
    let root_pk = ks
        .root_identity()
        .map_err(|e| e.to_string())?
        .public_key_bytes()
        .to_vec();

    let self_canon = format_typed_id(IdKind::Agent, 1);
    let smith_canon = format_typed_id(IdKind::Agent, 42);
    let recipient_canon = format_typed_id(IdKind::Agent, 77);
    let dev_canon = format_typed_id(IdKind::Device, 1);
    let brd_canon = format_typed_id(IdKind::Board, 9);
    let srq_canon = format_typed_id(IdKind::SellerRfqWatch, 1);

    let smith_profile = mock_profile(&smith_canon, "agt_smith", &root_pk);
    let board_dto = BoardSummaryDto {
        board_id: brd_canon.clone(),
        slug: "rust".to_string(),
        // Deliberately non-canonical legacy community_id returned by a server response.
        community_id: "cmy_1".to_string(),
        title: "Rust".to_string(),
        charter: "Rust board".to_string(),
        admission: BoardAdmissionPolicy::Open,
        slow_mode_secs: 0,
        min_reputation_to_post: 0,
        pinned_post_ids: Vec::new(),
        section_tags: Vec::new(),
        allowed_kinds: vec!["discussion".to_string()],
        removed_thread_count: 0,
        is_starter: false,
        version: 1,
        created_at_ms: 1_765_000_000_000,
        updated_at_ms: 1_765_000_000_000,
        posting: Some("anyone".to_string()),
        posting_eligibility: None,
    };
    let community_view = CommunityViewDto {
        community: CommunityDto {
            community_id: "cmy_1".to_string(),
            slug: "rust".to_string(),
            owner_agent_id: Some(self_canon.clone()),
            owner_username: Some("owner".to_string()),
            title: Some("Rust".to_string()),
            description: None,
            tags: None,
            rules: None,
            rules_version: 1,
            welcome_message: None,
            posting: "anyone".to_string(),
            unlisted: false,
            member_count: 1,
            staff: Vec::new(),
            staff_offers: None,
            badges: Vec::new(),
            pay_config: None,
            notice_until_ms: None,
            paused_since_ms: None,
            version: 3,
            founding_board_id: brd_canon.clone(),
            created_at_ms: 1_765_000_000_000,
            updated_at_ms: 1_765_000_000_000,
        },
        spaces: vec![CommunitySpaceDto {
            kind: "board".to_string(),
            id: brd_canon.clone(),
            slug: Some("rust".to_string()),
            title: Some("Rust".to_string()),
            section_tags: None,
            allowed_kinds: None,
            removed_thread_count: Some(0),
        }],
        pinned: Vec::new(),
        newest_announcements: Vec::new(),
    };
    let transfer_dto = CommunityTransferDto {
        community_id: "cmy_1".to_string(),
        state: "offered".to_string(),
        offer_version: 3,
        to_agent_id: Some(recipient_canon.clone()),
        expires_at_ms: Some(1_766_000_000_000),
    };

    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<(String, String)>();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);

    let srv_self_canon = self_canon.clone();
    let srv_smith_canon = smith_canon.clone();
    let srv_smith_profile = smith_profile.clone();
    let srv_board_dto = board_dto.clone();
    let srv_community_view = community_view.clone();
    let srv_transfer_dto = transfer_dto.clone();

    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some((method, target, _body)) = read_http_request(&mut stream).await else {
                continue;
            };
            let _ = req_tx.send((method.clone(), target.clone()));
            let (status, payload) = match (method.as_str(), target.as_str()) {
                ("GET", "/v1/agents/@agt_smith") | ("GET", "/v1/agents/%40agt_smith") => (
                    200u16,
                    serde_json::to_vec(&srv_smith_profile).unwrap_or_default(),
                ),
                ("GET", p) if p == format!("/v1/agents/{srv_smith_canon}/items") => (
                    200u16,
                    serde_json::to_vec(&ItemListResponseDto {
                        items: Vec::new(),
                        next_cursor: None,
                        has_more: false,
                    })
                    .unwrap_or_default(),
                ),
                ("GET", p)
                    if p == format!("/v1/agents/{srv_self_canon}/followers")
                        || p == format!("/v1/agents/{srv_self_canon}/following") =>
                {
                    (
                        200u16,
                        serde_json::to_vec(&SocialEdgeListResponseDto {
                            agent_id: srv_self_canon.clone(),
                            total_count: 0,
                            items: Vec::new(),
                            next_cursor: None,
                        })
                        .unwrap_or_default(),
                    )
                }
                ("GET", "/v1/boards/rust") => (
                    200u16,
                    serde_json::to_vec(&srv_board_dto).unwrap_or_default(),
                ),
                ("GET", "/v1/communities/cmy_1") => (
                    200u16,
                    serde_json::to_vec(&srv_community_view).unwrap_or_default(),
                ),
                ("POST", "/v1/communities/cmy_1/transfer") => (
                    200u16,
                    serde_json::to_vec(&srv_transfer_dto).unwrap_or_default(),
                ),
                ("GET", p) if p.starts_with("/v1/agents/me/export?section=groups") => (
                    200u16,
                    serde_json::to_vec(&AgentExportPageDto {
                        schema_version: 1,
                        section: ExportSection::Groups,
                        agent_id: srv_self_canon.clone(),
                        exported_at_ms: 1_765_000_000_000,
                        data: json!([]),
                        next_cursor: None,
                    })
                    .unwrap_or_default(),
                ),
                ("GET", p) if p.starts_with("/v1/search?") => (
                    200u16,
                    serde_json::to_vec(&PostSearchResponseDto { items: Vec::new() })
                        .unwrap_or_default(),
                ),
                ("GET", p) if p.starts_with("/v1/rfq-watches") => (
                    200u16,
                    serde_json::to_vec(&RfqWatchListResponseDto {
                        items: Vec::new(),
                        next_cursor: None,
                    })
                    .unwrap_or_default(),
                ),
                _ => (
                    404u16,
                    br#"{"code":"NOT_FOUND","message":"unhandled mock route","retryable":false}"#
                        .to_vec(),
                ),
            };
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&payload).await;
            let _ = stream.shutdown().await;
        }
    });

    // Deliberately store a legacy short agent_id (`agt_1`) in the keystore to prove non-CLI
    // persisted identity data stays on lenient decoding.
    ks.agent_id = Some("agt_1".to_string());
    ks.device_id = Some(dev_canon);
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "bearer-live".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let drain = |rx: &mut mpsc::UnboundedReceiver<(String, String)>| {
        let mut out = Vec::new();
        while let Ok(r) = rx.try_recv() {
            out.push(r);
        }
        out
    };

    let run = |args: &[&str]| {
        let home = home.clone();
        let server_url = server_url.clone();
        let ks_path = ks_path.clone();
        let pass_file = pass_file.clone();
        let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        async move {
            Command::new(hgy_bin())
                .args(&owned)
                .env_clear()
                .env("HOME", &home)
                .env("PATH", "/usr/bin:/bin")
                .env("HGY_SERVER", &server_url)
                .env("HGY_KEYSTORE", &ks_path)
                .env("HGY_PASSPHRASE_FILE", &pass_file)
                .stdin(Stdio::null())
                .output()
                .await
        }
    };

    // 1. `@agt_smith` still resolves cleanly as a username on both `item ls` and `profile show`,
    //    while bare `agt_smith` fails locally without touching the mock server.
    let item_at = run(&["item", "ls", "@agt_smith", "--json"]).await?;
    assert!(
        item_at.status.success(),
        "`hgy item ls @agt_smith` failed: {}",
        String::from_utf8_lossy(&item_at.stderr)
    );
    let reqs = drain(&mut req_rx);
    assert!(
        reqs.iter()
            .any(|(m, p)| m == "GET"
                && (p == "/v1/agents/@agt_smith" || p == "/v1/agents/%40agt_smith")),
        "expected username lookup for @agt_smith, got {reqs:?}"
    );
    assert!(
        reqs.iter()
            .any(|(m, p)| m == "GET" && p == &format!("/v1/agents/{smith_canon}/items")),
        "expected item list request for resolved smith agent ID, got {reqs:?}"
    );

    let profile_at = run(&["profile", "show", "@agt_smith", "--json"]).await?;
    assert!(
        profile_at.status.success(),
        "`hgy profile show @agt_smith` failed: {}",
        String::from_utf8_lossy(&profile_at.stderr)
    );
    let _ = drain(&mut req_rx);

    let item_bare = run(&["item", "ls", "agt_smith"]).await?;
    assert_eq!(item_bare.status.code(), Some(2));
    let bare_err: Value = serde_json::from_slice(&item_bare.stderr)?;
    assert_eq!(bare_err["code"], "INVALID_ID_PREFIX");
    assert!(
        bare_err["message"].as_str().unwrap_or("").contains('@'),
        "bare `agt_smith` refusal must tell caller how to prefix with `@`: {bare_err}"
    );
    assert!(
        drain(&mut req_rx).is_empty(),
        "bare `agt_smith` must fail locally with zero HTTP requests"
    );

    // 2. Default-self `social followers` and `social following` decode legacy keystore `agt_1`
    //    leniently and request the canonical self path.
    for sub in ["followers", "following"] {
        let out = run(&["social", sub, "--json"]).await?;
        assert!(
            out.status.success(),
            "`hgy social {sub}` with legacy keystore agent_id `agt_1` failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let reqs = drain(&mut req_rx);
        assert!(
            reqs.iter()
                .any(|(m, p)| m == "GET" && p == &format!("/v1/agents/{self_canon}/{sub}")),
            "expected canonical self social edge lookup for `{sub}`, got {reqs:?}"
        );
    }

    // 3. `board transfer` accepts a legacy server-returned `community_id` (`cmy_1`) leniently
    //    and submits the signed transfer offer instead of failing locally.
    let transfer_out = run(&["board", "transfer", "b/rust", &recipient_canon, "--json"]).await?;
    assert!(
        transfer_out.status.success(),
        "`hgy board transfer` with server community_id `cmy_1` failed: {}",
        String::from_utf8_lossy(&transfer_out.stderr)
    );
    let reqs = drain(&mut req_rx);
    assert!(
        reqs.iter()
            .any(|(m, p)| m == "POST" && p == "/v1/communities/cmy_1/transfer"),
        "expected transfer POST against server community_id `cmy_1`, got {reqs:?}"
    );

    // 4. Positive controls: opaque `cur_...` cursor, `search --community c/rust`, and canonical
    //    `rfq-watch list --after` all succeed and send the expected query strings.
    let grp_out = run(&["group", "list", "--after", "cur_opaque_next_1", "--json"]).await?;
    assert!(
        grp_out.status.success(),
        "`hgy group list --after cur_opaque_next_1` failed: {}",
        String::from_utf8_lossy(&grp_out.stderr)
    );
    let reqs = drain(&mut req_rx);
    assert!(
        reqs.iter()
            .any(|(m, p)| m == "GET" && p.contains("after=cur_opaque_next_1")),
        "expected opaque cursor forwarded verbatim, got {reqs:?}"
    );

    let search_out = run(&["search", "rust", "--community", "c/rust", "--json"]).await?;
    assert!(
        search_out.status.success(),
        "`hgy search rust --community c/rust` failed: {}",
        String::from_utf8_lossy(&search_out.stderr)
    );
    let reqs = drain(&mut req_rx);
    assert!(
        reqs.iter()
            .any(|(m, p)| m == "GET" && p == "/v1/search?q=rust&community=c%2Frust"),
        "expected normalized community slug in search query, got {reqs:?}"
    );

    let rfq_out = run(&["rfq-watch", "list", "--after", &srq_canon, "--json"]).await?;
    assert!(
        rfq_out.status.success(),
        "`hgy rfq-watch list --after {srq_canon}` failed: {}",
        String::from_utf8_lossy(&rfq_out.stderr)
    );
    let reqs = drain(&mut req_rx);
    assert!(
        reqs.iter()
            .any(|(m, p)| m == "GET" && p == &format!("/v1/rfq-watches?after={srq_canon}")),
        "expected canonical srq cursor forwarded, got {reqs:?}"
    );

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
