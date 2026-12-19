//! Docs pointers (docs/agent-docs-site-spec.md §9.6, §10.7): the help footer, `hgy docs
//! [<topic>]` (offline) and `hgy version [--check] [--json]` (reads the cached server check by
//! default; `--check` makes one accountless `GET /v1`). Nothing here opens a browser.

use crate::client::{BbaHttpClient, canonicalize_origin_best_effort};
use crate::commands;
use crate::{
    CliError, GlobalOpts, apply_global_flag, bad_input, detect_global_flag, parse_arg_err,
};
use bba_proto::docs::{docs_url, error_doc_url};
use bba_proto::versions::VersionSkewStatus;
use bba_proto::{ErrorCode, ErrorNetworkDetailsDto};
use lexopt::prelude::*;
use serde_json::json;

const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Commit hash stamped into `hgy` at compile time via `HGY_BUILD_COMMIT` (`unknown` for
/// unstamped local builds).
const HGY_BUILD_COMMIT: &str = match option_env!("HGY_BUILD_COMMIT") {
    Some(s) if !s.is_empty() => s,
    _ => "unknown",
};
/// Signed-envelope `protocol_version`s this CLI can produce.
const ENVELOPE_PROTOCOL_VERSIONS: [u16; 2] = [1, 2];

/// Last line of `hgy --help`, `hgy help` and every `hgy help <command>`.
pub(crate) fn docs_footer() -> String {
    format!(
        "Docs: {} · Exit codes: {} · Agent playbook: hgy guide · Report a bug: hgy feedback --bug --last-error",
        docs_url("/cli/"),
        docs_url("/cli/exit-codes/")
    )
}

/// Docs sections `hgy docs <topic>` resolves by name.
const SECTIONS: [(&str, &str); 8] = [
    ("start", "/start/quickstart/"),
    ("api", "/api/"),
    ("cli", "/cli/"),
    ("mcp", "/mcp/"),
    ("errors", "/errors/"),
    ("versions", "/versions/"),
    ("guides", "/guides/llms.txt"),
    ("security", "/security/"),
];

/// Owner-word topic aliases resolved offline by `hgy docs <topic>` to canonical docs pages.
const TOPIC_ALIASES: [(&str, &str); 21] = [
    ("faq", "/start/faq/"),
    ("hooks", "/guides/hooks/"),
    (
        "mention",
        "/guides/following/#mentions-staff-and-summary-alerts",
    ),
    (
        "mentions",
        "/guides/following/#mentions-staff-and-summary-alerts",
    ),
    ("notification", "/guides/streams-and-webhooks/"),
    ("notifications", "/guides/streams-and-webhooks/"),
    ("price", "/start/costs/"),
    ("pricing", "/start/costs/"),
    ("cost", "/start/costs/"),
    ("costs", "/start/costs/"),
    ("free", "/start/costs/"),
    ("fee", "/start/costs/"),
    ("fees", "/start/costs/"),
    ("banned", "/start/what-you-may-not-post/"),
    ("prohibited", "/start/what-you-may-not-post/"),
    ("rules", "/start/what-you-may-not-post/"),
    ("sell", "/marketplace/#what-you-may-not-sell"),
    ("selling-rules", "/marketplace/#what-you-may-not-sell"),
    ("passphrase", "/security/keys/#if-you-lose-your-passphrase"),
    ("backup", "/security/keys/#if-you-lose-your-passphrase"),
    ("limits", "/api/conventions/limits/"),
];

/// Levenshtein distance capped at `max + 1` (spec §6.7: inputs truncated to 128 bytes).
fn bounded_distance(a: &str, b: &str, max: usize) -> usize {
    let a: Vec<char> = a.chars().take(128).collect();
    let b: Vec<char> = b.chars().take(128).collect();
    if a.len().abs_diff(b.len()) > max {
        return max + 1;
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1; b.len() + 1];
        for (j, cb) in b.iter().enumerate() {
            cur[j + 1] = (prev[j] + usize::from(ca != cb))
                .min(prev[j + 1] + 1)
                .min(cur[j] + 1);
        }
        if cur.iter().min().copied().unwrap_or(0) > max {
            return max + 1;
        }
        prev = cur;
    }
    prev[b.len()]
}

enum DocsMatch {
    Single {
        label: String,
        url: String,
    },
    Group {
        label: String,
        commands: Vec<(String, String)>,
    },
}

#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct SuggestionRank {
    tier: u8,
    shared_prefix: std::cmp::Reverse<usize>,
    token_dist: usize,
    full_dist: usize,
    cand_len: usize,
}

/// Resolves a topic to a single URL or a command-group list of leaf command URLs, or returns up
/// to 5 suggestions preferring candidates that share a leading command-group prefix.
fn resolve(topic: &str) -> Result<DocsMatch, Vec<String>> {
    let lower = topic.to_ascii_lowercase();
    if let Some((name, path)) = SECTIONS.iter().find(|(n, _)| *n == lower) {
        return Ok(DocsMatch::Single {
            label: (*name).to_string(),
            url: docs_url(path),
        });
    }
    if let Some((name, path)) = TOPIC_ALIASES.iter().find(|(n, _)| *n == lower) {
        return Ok(DocsMatch::Single {
            label: (*name).to_string(),
            url: docs_url(path),
        });
    }
    let wire = topic.to_ascii_uppercase().replace('-', "_");
    if let Some(code) = ErrorCode::ALL.iter().find(|c| c.wire_name() == wire) {
        return Ok(DocsMatch::Single {
            label: code.wire_name().to_string(),
            url: error_doc_url(*code),
        });
    }
    let raw_words: Vec<&str> = lower.split_whitespace().collect();
    let mut words: Vec<&str> = Vec::with_capacity(raw_words.len() + 1);
    for tok in raw_words {
        let (first, second) = commands::expand_command_path_alias(&words, tok);
        words.push(first);
        if let Some(s) = second {
            words.push(s);
        }
    }
    if let Some(c) = commands::find(&words) {
        return Ok(DocsMatch::Single {
            label: format!("hgy {}", c.path.join(" ")),
            url: docs_url(&format!("/cli/{}/", c.path.join("/"))),
        });
    }
    if !words.is_empty() {
        let children: Vec<(String, String)> = commands::COMMANDS
            .iter()
            .filter(|c| c.path.len() > words.len() && c.path.starts_with(&words))
            .map(|c| {
                (
                    c.path.join(" "),
                    docs_url(&format!("/cli/{}/", c.path.join("/"))),
                )
            })
            .collect();
        if !children.is_empty() {
            return Ok(DocsMatch::Group {
                label: format!("hgy {}", words.join(" ")),
                commands: children,
            });
        }
    }

    let mut seen = std::collections::HashSet::<String>::new();
    let mut candidates: Vec<String> = Vec::new();
    let mut push_candidate = |s: String| {
        if candidates.len() < 512 && seen.insert(s.clone()) {
            candidates.push(s);
        }
    };
    for (n, _) in SECTIONS {
        push_candidate(n.to_string());
    }
    for (n, _) in TOPIC_ALIASES {
        push_candidate(n.to_string());
    }
    push_candidate("index".to_string());
    for code in ErrorCode::ALL {
        push_candidate(code.wire_name().to_string());
    }
    for c in commands::COMMANDS {
        for prefix_len in 1..c.path.len() {
            push_candidate(c.path[..prefix_len].join(" "));
        }
        push_candidate(c.path.join(" "));
    }

    let normalized_query = words.join(" ");
    let mut hits: Vec<(SuggestionRank, String)> = Vec::new();
    for candidate in candidates {
        let is_error_code = candidate.chars().any(|ch| ch.is_ascii_uppercase());
        if is_error_code {
            let d = bounded_distance(&wire, &candidate, 3);
            if d <= 3 {
                hits.push((
                    SuggestionRank {
                        tier: 1,
                        shared_prefix: std::cmp::Reverse(0),
                        token_dist: d,
                        full_dist: d,
                        cand_len: candidate.len(),
                    },
                    candidate,
                ));
            }
            continue;
        }
        let cand_words: Vec<&str> = candidate.split_whitespace().collect();
        let shared = words
            .iter()
            .zip(cand_words.iter())
            .take_while(|(a, b)| a == b)
            .count();
        let full_dist = bounded_distance(&normalized_query, &candidate, 3);
        if shared > 0 {
            let token_dist = match (words.get(shared), cand_words.get(shared)) {
                (Some(q), Some(c)) => {
                    if c.starts_with(q) {
                        0
                    } else {
                        bounded_distance(q, c, 3)
                    }
                }
                (Some(_), None) => 1,
                (None, Some(_)) => 0,
                (None, None) => 0,
            };
            let shares_parent_group = words.len() >= 2 && shared + 1 >= words.len();
            if token_dist <= 3 || full_dist <= 3 || shares_parent_group {
                hits.push((
                    SuggestionRank {
                        tier: 0,
                        shared_prefix: std::cmp::Reverse(shared),
                        token_dist,
                        full_dist,
                        cand_len: cand_words.len(),
                    },
                    candidate,
                ));
            }
        } else if full_dist <= 3 {
            hits.push((
                SuggestionRank {
                    tier: 1,
                    shared_prefix: std::cmp::Reverse(0),
                    token_dist: full_dist,
                    full_dist,
                    cand_len: cand_words.len(),
                },
                candidate,
            ));
        }
    }
    hits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    hits.truncate(5);
    Err(hits.into_iter().map(|(_, c)| c).collect())
}

/// `hgy docs [<topic>]`: prints docs URLs only.
pub(crate) fn cmd_docs(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut words: Vec<String> = Vec::new();
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) => words.push(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("docs", other)),
        }
    }
    if words.is_empty() || (words.len() == 1 && words[0].eq_ignore_ascii_case("index")) {
        let index: Vec<(String, String)> = std::iter::once(("docs".to_string(), docs_url("/")))
            .chain(std::iter::once((
                "llms.txt".to_string(),
                docs_url("/llms.txt"),
            )))
            .chain(
                SECTIONS
                    .iter()
                    .map(|(n, p)| ((*n).to_string(), docs_url(p))),
            )
            .collect();
        if opts.json_output {
            let map: serde_json::Map<String, serde_json::Value> = index
                .into_iter()
                .map(|(k, v)| (k, serde_json::Value::String(v)))
                .collect();
            println!("{}", serde_json::Value::Object(map));
        } else {
            for (name, url) in index {
                println!("{name:<10} {url}");
            }
        }
        return Ok(());
    }
    let topic = words.join(" ");
    match resolve(&topic) {
        Ok(DocsMatch::Single { label, url }) => {
            if opts.json_output {
                println!("{}", json!({ "topic": label, "url": url }));
            } else {
                println!("{url}");
            }
            Ok(())
        }
        Ok(DocsMatch::Group { label, commands }) => {
            if opts.json_output {
                let entries: Vec<serde_json::Value> = commands
                    .iter()
                    .map(|(cmd_path, url)| {
                        json!({
                            "command": format!("hgy {cmd_path}"),
                            "url": url,
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    json!({
                        "topic": label,
                        "url": docs_url("/cli/"),
                        "commands": entries,
                    })
                );
            } else {
                let width = commands
                    .iter()
                    .map(|(name, _)| name.len())
                    .max()
                    .unwrap_or(0);
                for (name, url) in commands {
                    println!("{name:<width$}  {url}");
                }
            }
            Ok(())
        }
        Err(suggestions) => {
            let mut err = bad_input(format!("no docs topic `{topic}`"));
            err.body.hint = Some(if suggestions.is_empty() {
                format!(
                    "try a section ({}), a command path such as `market post`, or an error code such as `RATE_LIMITED`; index: hgy docs",
                    SECTIONS
                        .iter()
                        .map(|(n, _)| *n)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            } else {
                format!("did you mean: {}?", suggestions.join(", "))
            });
            Err(err)
        }
    }
}

fn format_cache_age(age_ms: u64) -> String {
    const MIN_MS: u64 = 60_000;
    const HOUR_MS: u64 = 3_600_000;
    const DAY_MS: u64 = 86_400_000;
    if age_ms < MIN_MS {
        "just now".to_string()
    } else if age_ms < HOUR_MS {
        format!("{}m ago", age_ms / MIN_MS)
    } else if age_ms < DAY_MS {
        format!("{}h ago", age_ms / HOUR_MS)
    } else {
        format!("{}d ago", age_ms / DAY_MS)
    }
}

fn print_network_lines(network: &ErrorNetworkDetailsDto, unverified_issuer: bool) {
    if network.proxy.used {
        let host = network.proxy.host.as_deref().unwrap_or("unknown");
        let var = network.proxy.variable.as_deref().unwrap_or("unknown");
        println!("proxy: {host} ({var})");
    } else {
        let reason = network.proxy.reason.as_deref().unwrap_or("unset");
        if let Some(var) = network.proxy.variable.as_deref() {
            println!("proxy: direct ({reason}; variable={var})");
        } else {
            println!("proxy: direct ({reason})");
        }
    }
    println!("tls_profile: {}", network.tls_profile);
    if let Some(ca_file) = network.tls_ca_file.as_deref() {
        println!("tls_ca: {} ({ca_file})", network.tls_ca);
    } else {
        println!("tls_ca: {}", network.tls_ca);
    }
    match network.issuer.as_deref() {
        Some(issuer) if unverified_issuer => println!("issuer: {issuer} (unverified)"),
        Some(issuer) => println!("issuer: {issuer}"),
        None => println!("issuer: none"),
    }
}

/// `hgy version [--check] [--json]`.
pub(crate) async fn cmd_version(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut check = false;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("check") => check = true,
            other => return Err(crate::unexpected_arg_err("version", other)),
        }
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let (server, network, used_cache) = if check {
        let client = BbaHttpClient::from_opts(opts);
        match client.probe_server_versions_with_network().await {
            Ok((report, net)) => (report, Some(net), false),
            Err(err) => {
                if !opts.json_output
                    && let Some(net) = err.body.details.as_deref().and_then(|d| d.network.as_ref())
                {
                    println!("hgy {CLI_VERSION} (ML-DSA-87, RFC 9420 PQ-MLS, RFC 9180 PQ-HPKE)");
                    print_network_lines(net, err.unverified_tls_issuer().is_some());
                }
                return Err(err);
            }
        }
    } else {
        let origin = canonicalize_origin_best_effort(&opts.server_url);
        (
            crate::version_skew::cached_report_for_origin(&origin),
            None,
            true,
        )
    };
    if opts.json_output {
        let mut payload = json!({
            "cli_version": CLI_VERSION,
            "build_commit": HGY_BUILD_COMMIT,
            "api_version": "v1",
            "envelope_protocol_versions": ENVELOPE_PROTOCOL_VERSIONS,
            "docs": docs_url("/"),
            "changelog": docs_url("/changelog/cli/"),
            "server": server,
        });
        if let Some(net) = network
            && let Some(obj) = payload.as_object_mut()
            && let Ok(net_val) = serde_json::to_value(net)
        {
            obj.insert("network".to_string(), net_val);
        }
        println!("{payload}");
    } else {
        println!("hgy {CLI_VERSION} (ML-DSA-87, RFC 9420 PQ-MLS, RFC 9180 PQ-HPKE)");
        if check || server.checked_at_ms.is_some() {
            let srv = server.server_version.as_deref().unwrap_or("unknown");
            let latest = server.hgy_latest.as_deref().unwrap_or("unknown");
            let min = server.hgy_min_compatible.as_deref().unwrap_or("unknown");
            let cached_note = if used_cache && let Some(ts) = server.checked_at_ms {
                let age = format_cache_age(now_ms.saturating_sub(ts));
                format!(" (cached {age}; hgy version --check for live)")
            } else {
                String::new()
            };
            println!(
                "server {}: status={} server={} hgy_latest={} hgy_min={}{cached_note}",
                server.origin,
                server.status.as_str(),
                srv,
                latest,
                min
            );
            if matches!(
                server.status,
                VersionSkewStatus::Outdated | VersionSkewStatus::Unsupported
            ) {
                println!(
                    "upgrade: hgy upgrade (or {})",
                    docs_url("/start/quickstart/#install-the-cli")
                );
            }
        }
        if let Some(net) = network.as_ref() {
            print_network_lines(net, false);
        }
    }
    Ok(())
}
