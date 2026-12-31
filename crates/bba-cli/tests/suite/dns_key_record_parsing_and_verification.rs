//! Unit coverage for `hgy keys confirm --domain` domain validation, `key=<agt_id>:<96 hex>`
//! TXT record parsing, and dual-resolver answer evaluation (design doc 32 §4.4 and §13 row 9).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "unit test assertions"
)]

use bba_cli::key_check::dns::{
    DohFetchError, DualDnsAnswers, MAX_KEY_DOMAIN_BYTES, evaluate_dns_answers, key_txt_name,
    normalize_key_domain, parse_key_txt_record,
};
use bba_cli::mls_state::KeyHash;
use bba_proto::{DnsTxtAnswer, ErrorCode, IdKind, format_typed_id};

fn hex48(byte: u8) -> String {
    format!("{byte:02x}").repeat(48)
}

fn hash48(byte: u8) -> KeyHash {
    KeyHash([byte; 48])
}

fn ok_answer(records: &[&str], ad: bool) -> Result<DnsTxtAnswer, DohFetchError> {
    Ok(DnsTxtAnswer {
        records: records.iter().map(|s| (*s).to_string()).collect(),
        authentic_data: ad,
    })
}

fn dual(
    first: Result<DnsTxtAnswer, DohFetchError>,
    second: Result<DnsTxtAnswer, DohFetchError>,
) -> DualDnsAnswers {
    DualDnsAnswers {
        first_name: "dns.google".to_string(),
        second_name: "cloudflare-dns.com".to_string(),
        first,
        second,
    }
}

#[test]
fn domain_validation_rejects_local_private_ip_url_and_overlong_names() {
    assert_eq!(
        normalize_key_domain("acme.com").as_deref(),
        Some("acme.com")
    );
    assert_eq!(
        normalize_key_domain("Sub.ACME.Example").as_deref(),
        Some("sub.acme.example")
    );
    assert_eq!(key_txt_name("acme.com"), "_hyperground-key.acme.com");

    for bad in [
        "",
        "localhost",
        "api.localhost",
        "printer.local",
        "svc.internal",
        "box.localdomain",
        "router.home.arpa",
        "127.0.0.1",
        "192.168.1.1",
        "::1",
        "https://acme.com",
        "acme.com:443",
        "acme.com.",
        ".acme.com",
        "acme..com",
        "singlelabel",
        "-bad.com",
        "bad-.com",
        "acme.1234",
        "acme.com/path",
        " acme.com",
    ] {
        assert_eq!(
            normalize_key_domain(bad),
            None,
            "domain `{bad}` must be rejected"
        );
    }

    // 236 bytes fits `_hyperground-key.` (17 bytes) within 253; 237 bytes must be refused.
    let overlong = format!(
        "{}.{}.{}.{}.com",
        "a".repeat(60),
        "b".repeat(60),
        "c".repeat(60),
        "d".repeat(55)
    );
    assert!(overlong.len() > MAX_KEY_DOMAIN_BYTES);
    assert_eq!(normalize_key_domain(&overlong), None);
}

#[test]
fn key_txt_record_parser_accepts_canonical_records_and_ignores_unrelated_or_malformed() {
    let agt_id = format_typed_id(IdKind::Agent, 42);
    let h = hex48(0xab);
    let rec = format!("key={agt_id}:{h}");
    assert_eq!(parse_key_txt_record(&rec), Some((42, hash48(0xab))));

    // Uppercase hex is decoded into the same 48-byte hash.
    let upper = format!("key={agt_id}:{}", h.to_ascii_uppercase());
    assert_eq!(parse_key_txt_record(&upper), Some((42, hash48(0xab))));

    // Unrelated and malformed records return None so callers ignore them.
    for ignored in [
        "v=spf1 include:_spf.example.com ~all",
        &format!("agent={agt_id}"),
        &format!("key={agt_id}:{}", &h[..94]),
        &format!("key={agt_id}:{h}00"),
        &format!("key={agt_id}:{}", "z".repeat(96)),
        &format!("key={agt_id}:{h}:extra"),
        &format!("key=dev_0000000000001:{h}"),
        &format!("key={}:{h}", agt_id.to_ascii_uppercase()),
        "key=bad",
        "",
    ] {
        assert_eq!(
            parse_key_txt_record(ignored),
            None,
            "record `{ignored}` must not parse as a key record"
        );
    }
}

#[test]
fn dual_resolver_evaluation_handles_agreement_multi_agent_duplicates_missing_and_failures() {
    let agt_1 = format_typed_id(IdKind::Agent, 101);
    let agt_2 = format_typed_id(IdKind::Agent, 202);
    let rec_1a = format!("key={agt_1}:{}", hex48(0x11));
    let rec_1b = format!("key={agt_1}:{}", hex48(0x22));
    let rec_2 = format!("key={agt_2}:{}", hex48(0x33));

    // 1. Happy path: single record + unrelated TXT record; DNSSEC true only when both AD=true.
    let resolved = evaluate_dns_answers(
        "acme.com",
        None,
        &dual(
            ok_answer(&["v=spf1 ~all", &rec_1a, "key=malformed"], true),
            ok_answer(&[&rec_1a], true),
        ),
        "",
    )
    .expect("matching single record");
    assert_eq!(resolved.agent_raw, 101);
    assert_eq!(resolved.agent_id, agt_1);
    assert_eq!(resolved.identity_hash, hash48(0x11));
    assert!(resolved.dnssec);

    let unsigned = evaluate_dns_answers(
        "acme.com",
        Some(101),
        &dual(ok_answer(&[&rec_1a], true), ok_answer(&[&rec_1a], false)),
        "",
    )
    .expect("matching record with one AD=false");
    assert!(!unsigned.dnssec);

    // 2. Two agents at one domain: omitted target lists both IDs; explicit target picks that one.
    let multi_err = evaluate_dns_answers(
        "acme.com",
        None,
        &dual(
            ok_answer(&[&rec_2, &rec_1a], true),
            ok_answer(&[&rec_1a, &rec_2], true),
        ),
        "--keystore ks.json ",
    )
    .expect_err("multiple agents without target");
    let hint = multi_err.body.hint.as_deref();
    assert!(
        hint.is_some_and(|hint| hint
            .contains("`hgy --keystore ks.json keys confirm --domain acme.com <agent_id>`")),
        "{hint:?}"
    );
    assert_eq!(multi_err.body.code, ErrorCode::InvalidInput);
    assert!(
        multi_err.body.message.contains(&agt_1) && multi_err.body.message.contains(&agt_2),
        "must list both agent IDs: {}",
        multi_err.body.message
    );

    let picked = evaluate_dns_answers(
        "acme.com",
        Some(202),
        &dual(
            ok_answer(&[&rec_1a, &rec_2], true),
            ok_answer(&[&rec_2, &rec_1a], true),
        ),
        "",
    )
    .expect("explicit target selects agt_2");
    assert_eq!(picked.agent_raw, 202);
    assert_eq!(picked.identity_hash, hash48(0x33));

    // 3. Two records for the same agent (different OR identical duplicates) -> INVALID_INPUT.
    for dup_records in [
        &[rec_1a.as_str(), rec_1b.as_str()][..],
        &[rec_1a.as_str(), rec_1a.as_str()][..],
    ] {
        let dup_err = evaluate_dns_answers(
            "acme.com",
            Some(101),
            &dual(ok_answer(dup_records, true), ok_answer(&[&rec_1a], true)),
            "",
        )
        .expect_err("duplicate records for same agent must fail");
        assert_eq!(dup_err.body.code, ErrorCode::InvalidInput);
        assert!(dup_err.body.message.contains("More than one key record"));
    }

    // 4. No record (empty, unrelated only, or only another agent's record) -> NOT_FOUND.
    let no_rec = evaluate_dns_answers(
        "acme.com",
        None,
        &dual(ok_answer(&["v=spf1 ~all"], false), ok_answer(&[], false)),
        "--keystore ks.json ",
    )
    .expect_err("no records");
    assert_eq!(no_rec.body.code, ErrorCode::NotFound);
    // The domain's owner runs this one, at another computer.
    let hint = no_rec.body.hint.as_deref();
    assert!(
        hint.is_some_and(|hint| hint.contains("`hgy keys show --domain acme.com`")),
        "{hint:?}"
    );

    let no_rec_for_agent = evaluate_dns_answers(
        "acme.com",
        Some(202),
        &dual(ok_answer(&[&rec_1a], true), ok_answer(&[&rec_1a], true)),
        "",
    )
    .expect_err("no record for requested agent");
    assert_eq!(no_rec_for_agent.body.code, ErrorCode::NotFound);

    // 5. One or both services failing / unreadable / over-limit -> SERVICE_UNAVAILABLE (retryable).
    for err_kind in [
        DohFetchError::TimedOut,
        DohFetchError::Transport,
        DohFetchError::HttpStatus(302),
        DohFetchError::TooLarge,
        DohFetchError::Unreadable,
    ] {
        let res = evaluate_dns_answers(
            "acme.com",
            None,
            &dual(ok_answer(&[&rec_1a], true), Err(err_kind.clone())),
            "",
        )
        .expect_err("one failing resolver must fail");
        assert_eq!(res.body.code, ErrorCode::ServiceUnavailable);
        assert!(res.body.retryable);
        assert!(res.body.message.contains("cloudflare-dns.com"));
    }

    let both_fail = evaluate_dns_answers(
        "acme.com",
        None,
        &dual(Err(DohFetchError::TimedOut), Err(DohFetchError::Transport)),
        "--keystore ks.json ",
    )
    .expect_err("both failing");
    let hint = both_fail.body.hint.as_deref();
    assert!(
        hint.is_some_and(|hint| hint.contains("`hgy --keystore ks.json keys confirm`")),
        "{hint:?}"
    );
    assert_eq!(both_fail.body.code, ErrorCode::ServiceUnavailable);
    assert!(both_fail.body.message.contains("dns.google"));
    assert!(both_fail.body.message.contains("cloudflare-dns.com"));

    // 6. Two services disagree (different hashes or one missing) -> SERVICE_UNAVAILABLE.
    let disagree_hash = evaluate_dns_answers(
        "acme.com",
        Some(101),
        &dual(ok_answer(&[&rec_1a], true), ok_answer(&[&rec_1b], true)),
        "",
    )
    .expect_err("disagreeing hashes");
    assert_eq!(disagree_hash.body.code, ErrorCode::ServiceUnavailable);
    assert!(disagree_hash.body.retryable);
    assert!(disagree_hash.body.message.contains("disagreed"));

    let disagree_presence = evaluate_dns_answers(
        "acme.com",
        Some(101),
        &dual(ok_answer(&[&rec_1a], true), ok_answer(&[], true)),
        "",
    )
    .expect_err("one has record and other does not");
    assert_eq!(disagree_presence.body.code, ErrorCode::ServiceUnavailable);
}
