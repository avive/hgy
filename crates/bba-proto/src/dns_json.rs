//! DNS-over-HTTPS `application/dns-json` answer parser and shared limits for Hyperground TXT
//! lookups, shared identically between `bba-server` (verified domains) and `hgy` (DNS key check).

use crate::{IdKind, parse_typed_id};
use serde::Deserialize;

/// Public Google DNS-over-HTTPS host.
pub const DOH_GOOGLE_HOST: &str = "dns.google";
/// Public Google DNS-over-HTTPS `application/dns-json` path.
pub const DOH_GOOGLE_PATH: &str = "/resolve";
/// Public Cloudflare DNS-over-HTTPS host.
pub const DOH_CLOUDFLARE_HOST: &str = "cloudflare-dns.com";
/// Public Cloudflare DNS-over-HTTPS `application/dns-json` path.
pub const DOH_CLOUDFLARE_PATH: &str = "/dns-query";
/// HTTP `Accept` header requested from DNS-over-HTTPS JSON resolvers.
pub const DOH_ACCEPT_HEADER: &str = "application/dns-json";
/// Per-resolver HTTPS request timeout in seconds.
pub const DOH_REQUEST_TIMEOUT_SECS: u64 = 5;

/// Largest DNS answer read from a resolver.
pub const MAX_DNS_ANSWER_BYTES: usize = 64 * 1024;
/// Most TXT records one name may hold; an answer with more is not complete.
pub const MAX_DNS_TXT_RECORDS: usize = 64;
/// Longest CNAME chain followed inside one answer.
pub const MAX_DNS_CNAME_STEPS: usize = 8;

const TYPE_CNAME: u16 = 5;
const TYPE_TXT: u16 = 16;
const STATUS_NO_ERROR: u16 = 0;
const STATUS_NO_SUCH_NAME: u16 = 3;

/// One resolver's complete answer: every TXT string at the name asked. An empty list means the name
/// or its TXT records don't exist, which is a complete answer too.
pub type TxtRecords = Vec<String>;

/// One resolver's parsed `application/dns-json` TXT answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsTxtAnswer {
    /// Every unquoted TXT record at the final CNAME target of the asked name.
    pub records: TxtRecords,
    /// Whether the resolver reported DNSSEC validation (`AD: true`).
    pub authentic_data: bool,
}

/// Format the request path and query string for a TXT lookup against a DNS-over-HTTPS JSON
/// endpoint. `name` must already be a validated DNS hostname so it needs no escaping in the query.
#[must_use]
pub fn doh_txt_query_target(path: &str, name: &str) -> String {
    format!("{path}?name={name}&type=TXT")
}

#[derive(Deserialize)]
struct DnsJson {
    #[serde(rename = "Status")]
    status: u16,
    #[serde(rename = "TC")]
    truncated: bool,
    #[serde(rename = "AD", default)]
    authentic_data: bool,
    #[serde(rename = "Question")]
    question: Vec<DnsQuestion>,
    #[serde(rename = "Answer", default)]
    answer: Vec<DnsRecord>,
}

#[derive(Deserialize)]
struct DnsQuestion {
    name: String,
    #[serde(rename = "type")]
    kind: u16,
}

#[derive(Deserialize)]
struct DnsRecord {
    name: String,
    #[serde(rename = "type")]
    kind: u16,
    data: Option<String>,
}

/// DNS names compare without case and with or without the final dot.
fn canonical_name(raw: &str) -> String {
    raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase()
}

/// Read one resolver's JSON answer for `name`, or `None` when it is not complete: an answer larger
/// than [`MAX_DNS_ANSWER_BYTES`], a different question, a truncated answer, a status other than
/// "found" or "no such name", a CNAME chain that is too long or has no target, a TXT record without
/// a value, or more than [`MAX_DNS_TXT_RECORDS`].
#[must_use]
pub fn parse_dns_json(name: &str, body: &[u8]) -> Option<DnsTxtAnswer> {
    if body.len() > MAX_DNS_ANSWER_BYTES {
        return None;
    }
    let reply: DnsJson = serde_json::from_slice(body).ok()?;
    let asked = canonical_name(name);
    let question_is_ours = matches!(
        reply.question.as_slice(),
        [q] if q.kind == TYPE_TXT && canonical_name(&q.name) == asked
    );
    if !question_is_ours || reply.truncated {
        return None;
    }
    if !matches!(reply.status, STATUS_NO_ERROR | STATUS_NO_SUCH_NAME) {
        return None;
    }
    let mut at = asked;
    let mut steps = 0;
    while let Some(alias) = reply
        .answer
        .iter()
        .find(|r| r.kind == TYPE_CNAME && canonical_name(&r.name) == at)
    {
        steps += 1;
        if steps > MAX_DNS_CNAME_STEPS {
            return None;
        }
        // A chain without a target is malformed, not the end of a chain.
        at = canonical_name(alias.data.as_deref()?);
        if at.is_empty() {
            return None;
        }
    }
    let mut out = Vec::new();
    for record in &reply.answer {
        if record.kind != TYPE_TXT || canonical_name(&record.name) != at {
            continue;
        }
        if out.len() >= MAX_DNS_TXT_RECORDS {
            return None;
        }
        out.push(unquote_txt(record.data.as_deref()?)?);
    }
    // "No such name" with a value for that name contradicts itself.
    if reply.status == STATUS_NO_SUCH_NAME && !out.is_empty() {
        return None;
    }
    Some(DnsTxtAnswer {
        records: out,
        authentic_data: reply.authentic_data,
    })
}

/// The value of one TXT record. Cloudflare sends the zone-file form (`"part one" "part two"`, with
/// `\"`, `\\` and `\DDD` escapes); Google sends the joined value without quotes. `None` for a
/// quoted form that doesn't parse.
fn unquote_txt(data: &str) -> Option<String> {
    if !data.starts_with('"') {
        return Some(data.to_string());
    }
    let mut out: Vec<u8> = Vec::with_capacity(data.len());
    let mut bytes = data.bytes().peekable();
    loop {
        while bytes.next_if_eq(&b' ').is_some() {}
        match bytes.next() {
            None => break,
            Some(b'"') => {}
            Some(_) => return None,
        }
        loop {
            match bytes.next()? {
                b'"' => break,
                b'\\' => match bytes.next()? {
                    hundreds @ b'0'..=b'9' => {
                        let tens = bytes.next().filter(u8::is_ascii_digit)?;
                        let ones = bytes.next().filter(u8::is_ascii_digit)?;
                        let code = [hundreds, tens, ones]
                            .iter()
                            .fold(0u16, |n, d| n * 10 + u16::from(d - b'0'));
                        out.push(u8::try_from(code).ok()?);
                    }
                    escaped => out.push(escaped),
                },
                plain => out.push(plain),
            }
        }
    }
    // A record that is not text can't be one of ours, but it must not hide the others.
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// `true` for a well-formed `agent=agt_…` record, whichever agent it names.
#[must_use]
pub fn is_hyperground_agent_record(value: &str) -> bool {
    value
        .strip_prefix("agent=")
        .is_some_and(|id| parse_typed_id(IdKind::Agent, id).is_ok())
}
