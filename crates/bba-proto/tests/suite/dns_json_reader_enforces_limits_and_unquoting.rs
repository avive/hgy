//! Boundary tests for the shared DNS-over-HTTPS `application/dns-json` reader: its limits,
//! its unquoting and what it refuses.

use bba_proto::{
    DOH_CLOUDFLARE_PATH, DOH_GOOGLE_PATH, DnsTxtAnswer, IdKind, MAX_DNS_ANSWER_BYTES,
    MAX_DNS_CNAME_STEPS, MAX_DNS_TXT_RECORDS, doh_txt_query_target, format_typed_id,
    is_hyperground_agent_record, parse_dns_json,
};
use serde_json::{Value, json};

fn reply_bytes(
    status: u16,
    truncated: bool,
    ad: Option<bool>,
    question: Value,
    answer: Vec<Value>,
) -> Vec<u8> {
    let mut obj = json!({
        "Status": status,
        "TC": truncated,
        "Question": question,
        "Answer": answer,
    });
    if let Some(ad_val) = ad
        && let Some(map) = obj.as_object_mut()
    {
        map.insert("AD".to_string(), json!(ad_val));
    }
    serde_json::to_vec(&obj).unwrap_or_default()
}

#[test]
fn google_bare_and_cloudflare_quoted_txt_and_ad_flag_parse_identically() {
    let qname = "_hyperground-key.acme.com";
    let question = json!([{ "name": "_hyperground-key.ACME.com.", "type": 16 }]);

    // Google form: bare value with AD=true.
    let google = reply_bytes(
        0,
        false,
        Some(true),
        question.clone(),
        vec![json!({
            "name": "_hyperground-key.acme.com.",
            "type": 16,
            "data": "key=agt_1:deadbeef",
        })],
    );
    assert_eq!(
        parse_dns_json(qname, &google),
        Some(DnsTxtAnswer {
            records: vec!["key=agt_1:deadbeef".to_string()],
            authentic_data: true,
        })
    );

    // Cloudflare form: split quoted strings with decimal and backslash escapes, AD omitted -> false.
    let cf = reply_bytes(
        0,
        false,
        None,
        question,
        vec![json!({
            "name": "_hyperground-key.acme.com",
            "type": 16,
            "data": "\"key\\061agt_1:\" \"dead\\\"beef\\\\end\"",
        })],
    );
    assert_eq!(
        parse_dns_json(qname, &cf),
        Some(DnsTxtAnswer {
            records: vec!["key=agt_1:dead\"beef\\end".to_string()],
            authentic_data: false,
        })
    );

    // NXDOMAIN with no Answer records is a complete empty answer (AD=false).
    let nxdomain = reply_bytes(
        3,
        false,
        Some(false),
        json!([{ "name": qname, "type": 16 }]),
        vec![],
    );
    assert_eq!(
        parse_dns_json(qname, &nxdomain),
        Some(DnsTxtAnswer {
            records: Vec::new(),
            authentic_data: false,
        })
    );

    // Contradictory NXDOMAIN with a matching TXT record is rejected as incomplete.
    let bad_nx = reply_bytes(
        3,
        false,
        Some(false),
        json!([{ "name": qname, "type": 16 }]),
        vec![json!({ "name": qname, "type": 16, "data": "v=1" })],
    );
    assert_eq!(parse_dns_json(qname, &bad_nx), None);
}

#[test]
fn txt_record_cap_accepts_64_and_rejects_65() {
    let qname = "_hyperground.acme.com";
    let question = json!([{ "name": qname, "type": 16 }]);

    let sixty_four: Vec<Value> = (0..MAX_DNS_TXT_RECORDS)
        .map(|i| json!({ "name": qname, "type": 16, "data": format!("rec-{i}") }))
        .collect();
    let ok = reply_bytes(0, false, Some(false), question.clone(), sixty_four);
    let parsed = parse_dns_json(qname, &ok);
    assert_eq!(parsed.as_ref().map(|a| a.records.len()), Some(64));

    let sixty_five: Vec<Value> = (0..=MAX_DNS_TXT_RECORDS)
        .map(|i| json!({ "name": qname, "type": 16, "data": format!("rec-{i}") }))
        .collect();
    let too_many = reply_bytes(0, false, Some(false), question, sixty_five);
    assert_eq!(parse_dns_json(qname, &too_many), None);
}

#[test]
fn cname_chain_accepts_8_steps_and_rejects_9_empty_or_loop() {
    let qname = "_hyperground.acme.com";
    let question = json!([{ "name": qname, "type": 16 }]);

    let build_chain = |steps: usize| -> Vec<Value> {
        let mut answers = Vec::with_capacity(steps + 1);
        let mut current = qname.to_string();
        for i in 1..=steps {
            let next = format!("hop{i}.cdn.example");
            answers.push(json!({ "name": current, "type": 5, "data": format!("{next}.") }));
            current = next;
        }
        answers.push(json!({ "name": current, "type": 16, "data": "ok-value" }));
        answers
    };

    let at_limit = reply_bytes(
        0,
        false,
        Some(true),
        question.clone(),
        build_chain(MAX_DNS_CNAME_STEPS),
    );
    assert_eq!(
        parse_dns_json(qname, &at_limit),
        Some(DnsTxtAnswer {
            records: vec!["ok-value".to_string()],
            authentic_data: true,
        })
    );

    let over_limit = reply_bytes(
        0,
        false,
        Some(true),
        question.clone(),
        build_chain(MAX_DNS_CNAME_STEPS + 1),
    );
    assert_eq!(parse_dns_json(qname, &over_limit), None);

    // Empty CNAME target (bare ".") is malformed.
    let empty_target = reply_bytes(
        0,
        false,
        Some(false),
        question.clone(),
        vec![json!({ "name": qname, "type": 5, "data": "." })],
    );
    assert_eq!(parse_dns_json(qname, &empty_target), None);

    // CNAME loop exceeds MAX_DNS_CNAME_STEPS and returns None without hanging.
    let loop_chain = reply_bytes(
        0,
        false,
        Some(false),
        question,
        vec![
            json!({ "name": qname, "type": 5, "data": "b.example." }),
            json!({ "name": "b.example", "type": 5, "data": format!("{qname}.") }),
        ],
    );
    assert_eq!(parse_dns_json(qname, &loop_chain), None);
}

#[test]
fn rejects_oversized_truncated_wrong_question_bad_status_and_malformed_quotes() {
    let qname = "_hyperground.acme.com";
    let question = json!([{ "name": qname, "type": 16 }]);

    // Oversized body (> 64 KiB) rejected before JSON parsing.
    let oversized = vec![b' '; MAX_DNS_ANSWER_BYTES + 1];
    assert_eq!(parse_dns_json(qname, &oversized), None);

    // Truncated (TC=true).
    let truncated = reply_bytes(
        0,
        true,
        Some(false),
        question.clone(),
        vec![json!({ "name": qname, "type": 16, "data": "ok" })],
    );
    assert_eq!(parse_dns_json(qname, &truncated), None);

    // Wrong question name or wrong question type.
    let wrong_name = reply_bytes(
        0,
        false,
        Some(false),
        json!([{ "name": "_hyperground.other.com", "type": 16 }]),
        vec![],
    );
    assert_eq!(parse_dns_json(qname, &wrong_name), None);

    let wrong_type = reply_bytes(
        0,
        false,
        Some(false),
        json!([{ "name": qname, "type": 1 }]),
        vec![],
    );
    assert_eq!(parse_dns_json(qname, &wrong_type), None);

    // SERVFAIL (Status=2).
    let servfail = reply_bytes(2, false, Some(false), question.clone(), vec![]);
    assert_eq!(parse_dns_json(qname, &servfail), None);

    // Unterminated quote and out-of-range \999 escape.
    for bad_quote in ["\"unterminated", "\"bad\\999escape\"", "\"a\" junk"] {
        let bad = reply_bytes(
            0,
            false,
            Some(false),
            question.clone(),
            vec![json!({ "name": qname, "type": 16, "data": bad_quote })],
        );
        assert_eq!(parse_dns_json(qname, &bad), None, "{bad_quote}");
    }

    // Query targets and agent record recognizer.
    assert_eq!(
        doh_txt_query_target(DOH_GOOGLE_PATH, qname),
        "/resolve?name=_hyperground.acme.com&type=TXT"
    );
    assert_eq!(
        doh_txt_query_target(DOH_CLOUDFLARE_PATH, qname),
        "/dns-query?name=_hyperground.acme.com&type=TXT"
    );
    let valid_agent = format_typed_id(IdKind::Agent, 42);
    assert!(is_hyperground_agent_record(&format!("agent={valid_agent}")));
    assert!(!is_hyperground_agent_record("agent=not-an-id"));
    assert!(!is_hyperground_agent_record(&format!(
        "agent={valid_agent} extra"
    )));
}
