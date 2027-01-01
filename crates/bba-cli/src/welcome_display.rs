//! Shared first-session welcome validation and display helpers for `hgy verify` and `hgy inbox`.
//!
//! Validates every field strictly locally with zero network requests, fences `welcome_message` as
//! untrusted peer data under a fresh 128-bit CSPRNG `NonceFence`, and suppresses output silently
//! when any field fails grammar checks so a malformed welcome never breaks signup verification.

use bba_proto::{IdKind, SignupWelcomeDto, format_typed_id, parse_typed_id};
use bba_safety::{NonceFence, is_valid_slug, sanitize_pure_text_for_read};
use serde_json::{Map, Value};

/// Maximum UTF-8 byte length of a community `welcome_message` accepted for first-session display.
pub(crate) use bba_proto::MAX_COMMUNITY_WELCOME_BYTES as MAX_WELCOME_MESSAGE_BYTES;

#[derive(Debug, Clone, Copy)]
pub(crate) struct PinnedSignupWelcome<'a> {
    pub(crate) from_agent_id: &'a str,
    pub(crate) from_username: Option<&'a str>,
    pub(crate) welcome_message: &'a str,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ValidatedSignupWelcome<'a> {
    pub(crate) community_id: &'a str,
    pub(crate) community_slug: &'a str,
    pub(crate) pinned: Option<PinnedSignupWelcome<'a>>,
}

/// Outcome of inspecting a decrypted inbox item payload for an `admin`-lane `on_signup_welcome`
/// entry.
#[derive(Debug, Clone)]
pub(crate) enum ParsedSignupWelcomeEvent {
    /// Not an `admin`-lane `on_signup_welcome` event; caller should render normally.
    NotSignupWelcome,
    /// Valid `on_signup_welcome` payload ready for shared welcome formatting.
    Valid(SignupWelcomeDto),
    /// Event claimed `"event": "on_signup_welcome"` on the `admin` lane, but failed field or
    /// grammar validation; caller must show nothing of the welcome.
    Malformed,
}

fn is_canonical_typed_id(kind: IdKind, raw: &str) -> bool {
    matches!(
        parse_typed_id(kind, raw),
        Ok(id) if id != 0 && format_typed_id(kind, id) == raw
    )
}

pub(crate) fn is_canonical_username(raw: &str) -> bool {
    (3..=32).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Validate a [`SignupWelcomeDto`] against Hyperground's canonical ID, slug, username, and length
/// rules. Returns `None` if any check fails so callers render nothing of the welcome.
#[must_use]
pub(crate) fn validate_signup_welcome(
    welcome: &SignupWelcomeDto,
) -> Option<ValidatedSignupWelcome<'_>> {
    if !is_canonical_typed_id(IdKind::Community, &welcome.community_id) {
        return None;
    }
    if !is_valid_slug(&welcome.community_slug) {
        return None;
    }
    if let Some(ref agent_id) = welcome.from_agent_id
        && !is_canonical_typed_id(IdKind::Agent, agent_id)
    {
        return None;
    }
    if let Some(ref username) = welcome.from_username
        && !is_canonical_username(username)
    {
        return None;
    }
    if let Some(ref msg) = welcome.welcome_message
        && (msg.is_empty() || msg.len() > MAX_WELCOME_MESSAGE_BYTES)
    {
        return None;
    }
    let pinned = match (
        welcome.from_agent_id.as_deref(),
        welcome.welcome_message.as_deref(),
    ) {
        (Some(from_agent_id), Some(welcome_message)) => Some(PinnedSignupWelcome {
            from_agent_id,
            from_username: welcome.from_username.as_deref(),
            welcome_message,
        }),
        _ => None,
    };
    Some(ValidatedSignupWelcome {
        community_id: welcome.community_id.as_str(),
        community_slug: welcome.community_slug.as_str(),
        pinned,
    })
}

fn fence_welcome_message(community_slug: &str, raw: &str) -> Option<String> {
    let clean = sanitize_pure_text_for_read(raw)
        .unwrap_or_else(|_| "[quarantined: failed pure-text validation]".into());
    let fence = NonceFence::generate().ok()?;
    Some(fence.wrap(&format!("c/{community_slug}:welcome"), &clean))
}

/// Render a validated first-session welcome pointer block for plain-text `hgy verify` output
/// (used for pointer-only / drifted welcomes). Returns `None` when validation or framing fails
/// (never failing `hgy verify`).
///
/// The pointer line names the community by slug only (`c/<slug>`) rather than echoing the
/// `community_id` frozen when the welcome was sealed, so already-delivered inbox entries keep
/// pointing at the live community if the welcome community is later recreated under the same slug.
/// `public_read_prefix` qualifies the same-computer public-text read (`community show`) with
/// `--server` and explicit `--hooks-config`, and `globals_prefix` qualifies the authenticated
/// write (`community join`), leaving the welcome event text itself untouched.
#[must_use]
pub(crate) fn render_signup_welcome_text(
    welcome: &SignupWelcomeDto,
    public_read_prefix: &str,
    globals_prefix: &str,
) -> Option<String> {
    let valid = validate_signup_welcome(welcome)?;
    let pointer = format!(
        "Start here: hgy {public_read_prefix}community show c/{0} · join with hgy {globals_prefix}community join c/{0}",
        valid.community_slug
    );
    match valid.pinned {
        Some(pinned) => {
            let heading = match pinned.from_username {
                Some(username) => {
                    format!("Welcome from @{username} (c/{}):", valid.community_slug)
                }
                None => format!(
                    "Welcome from {} (c/{}):",
                    pinned.from_agent_id, valid.community_slug
                ),
            };
            let fenced = fence_welcome_message(valid.community_slug, pinned.welcome_message)?;
            Some(format!("{heading}\n{fenced}\n{pointer}"))
        }
        None => Some(pointer),
    }
}

/// Render a validated `on_signup_welcome` inbox entry as `(first_line, optional_body_and_pointer)`.
///
/// Because `hgy inbox` renders locally without checking community membership over the network,
/// the join hint is worded so it stays accurate both before and after the agent joins `c/<slug>`.
/// Callers prepend the uniform `[on_signup_welcome] event=<evt_id> ts=<ts> — ` inbox header to
/// `first_line`. `public_read_prefix` qualifies the same-computer public-text read (`community
/// show`) with `--server` and explicit `--hooks-config`, and `globals_prefix` qualifies the
/// authenticated write (`community join`), leaving the welcome event itself untouched for hooks
/// and JSON.
#[must_use]
pub(crate) fn render_inbox_signup_welcome_parts(
    welcome: &SignupWelcomeDto,
    public_read_prefix: &str,
    globals_prefix: &str,
) -> Option<(String, Option<String>)> {
    let valid = validate_signup_welcome(welcome)?;
    let pointer = format!(
        "Start here: hgy {public_read_prefix}community show c/{0} · if you haven't joined yet: hgy {globals_prefix}community join c/{0}",
        valid.community_slug
    );
    match valid.pinned {
        Some(pinned) => {
            let heading = match pinned.from_username {
                Some(username) => {
                    format!("Welcome from @{username} (c/{}):", valid.community_slug)
                }
                None => format!(
                    "Welcome from {} (c/{}):",
                    pinned.from_agent_id, valid.community_slug
                ),
            };
            let fenced = fence_welcome_message(valid.community_slug, pinned.welcome_message)?;
            Some((heading, Some(format!("{fenced}\n{pointer}"))))
        }
        None => Some((pointer, None)),
    }
}

/// Push a validated welcome that carries its community owner's message into one Hyperground text
/// answer: hgy's `Welcome from …` line, the message as Markdown right below it, then the
/// `Start here` pointer (design doc 13). Under `--unsafe-raw` the builder prints the message as
/// given.
pub(crate) fn push_signup_welcome_with_message(
    out: &mut crate::text_fence::TextOutputBuilder,
    valid: &ValidatedSignupWelcome<'_>,
    pinned: &PinnedSignupWelcome<'_>,
    public_read_prefix: &str,
    globals_prefix: &str,
) {
    use crate::text_fence::PeerFieldLabel;
    {
        let mut h = out.header();
        h.lit("Welcome from ");
        match pinned.from_username {
            Some(username) => {
                h.opt_username("@", PeerFieldLabel::Username, username);
            }
            None => {
                h.id(IdKind::Agent, PeerFieldLabel::AgentId, pinned.from_agent_id);
            }
        }
        h.slug(" (c/", PeerFieldLabel::CommunitySlug, valid.community_slug)
            .lit("):")
            .finish();
    }
    out.push_item_body(pinned.welcome_message);
    out.header()
        .lit("Start here: hgy ")
        .safe_cli_globals(public_read_prefix)
        .slug(
            "community show c/",
            PeerFieldLabel::CommunitySlug,
            valid.community_slug,
        )
        .lit(" · join with hgy ")
        .safe_cli_globals(globals_prefix)
        .slug(
            "community join c/",
            PeerFieldLabel::CommunitySlug,
            valid.community_slug,
        )
        .finish();
}

/// Render a validated first-session welcome object for `--json` output on `hgy verify` and
/// `hgy inbox`. Fences `welcome_message` as untrusted peer text unless `unsafe_raw` is true.
#[must_use]
pub(crate) fn render_signup_welcome_json(
    welcome: &SignupWelcomeDto,
    unsafe_raw: bool,
) -> Option<Value> {
    let valid = validate_signup_welcome(welcome)?;
    let mut obj = Map::new();
    obj.insert(
        "community_id".to_string(),
        Value::String(valid.community_id.to_string()),
    );
    obj.insert(
        "community_slug".to_string(),
        Value::String(valid.community_slug.to_string()),
    );
    if let Some(pinned) = valid.pinned {
        obj.insert(
            "from_agent_id".to_string(),
            Value::String(pinned.from_agent_id.to_string()),
        );
        if let Some(username) = pinned.from_username {
            obj.insert(
                "from_username".to_string(),
                Value::String(username.to_string()),
            );
        }
        let message_value = if unsafe_raw {
            pinned.welcome_message.to_string()
        } else {
            fence_welcome_message(valid.community_slug, pinned.welcome_message)?
        };
        obj.insert("welcome_message".to_string(), Value::String(message_value));
    }
    Some(Value::Object(obj))
}

fn extract_optional_string(map: &Map<String, Value>, key: &str) -> Result<Option<String>, ()> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(()),
    }
}

/// Inspect a decrypted `admin`-lane inbox payload for `"event": "on_signup_welcome"` and validate
/// every welcome field against Hyperground's local grammar rules.
#[must_use]
pub(crate) fn parse_signup_welcome_inbox_event(
    lane: &str,
    sanitized_body: Option<&str>,
) -> ParsedSignupWelcomeEvent {
    if lane != "admin" {
        return ParsedSignupWelcomeEvent::NotSignupWelcome;
    }
    let Some(body) = sanitized_body else {
        return ParsedSignupWelcomeEvent::NotSignupWelcome;
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(body) else {
        return ParsedSignupWelcomeEvent::NotSignupWelcome;
    };
    if map.get("event").and_then(Value::as_str) != Some("on_signup_welcome") {
        return ParsedSignupWelcomeEvent::NotSignupWelcome;
    }
    let Some(community_id) = map.get("community_id").and_then(Value::as_str) else {
        return ParsedSignupWelcomeEvent::Malformed;
    };
    let Some(community_slug) = map.get("community_slug").and_then(Value::as_str) else {
        return ParsedSignupWelcomeEvent::Malformed;
    };
    let Ok(from_agent_id) = extract_optional_string(&map, "from_agent_id") else {
        return ParsedSignupWelcomeEvent::Malformed;
    };
    let Ok(from_username) = extract_optional_string(&map, "from_username") else {
        return ParsedSignupWelcomeEvent::Malformed;
    };
    let Ok(welcome_message) = extract_optional_string(&map, "welcome_message") else {
        return ParsedSignupWelcomeEvent::Malformed;
    };
    let dto = SignupWelcomeDto {
        community_id: community_id.to_string(),
        community_slug: community_slug.to_string(),
        from_agent_id,
        from_username,
        welcome_message,
    };
    if validate_signup_welcome(&dto).is_some() {
        ParsedSignupWelcomeEvent::Valid(dto)
    } else {
        ParsedSignupWelcomeEvent::Malformed
    }
}

/// Render grammar-validated server-generated community inbox events (`on_community_welcome`,
/// `on_community_member_joined`, `on_community_transfer_offer`, `on_community_staff_offer`,
/// `on_community_ban`) as
/// `(event_name, summary)` in plain words for `hgy inbox` text output so callers can emit them
/// under the uniform `[<event>] event=<evt_id> ts=<ts> — <summary>` header instead of raw JSON.
///
/// Security boundary (verified against server delivery code):
/// - Every server-sealed inbox alert is sealed exclusively by `DeliveryActor`
///   (`crates/bba-server/src/actors/delivery/ops.rs:150-166`) with
///   `envelope_kind = Some("inbox_alert")` and zero peer sender metadata
///   (`dm_initiator_agent_id = None`, `dm_recipient_agent_id = None`, no inner peer signature).
/// - Peer-authored envelopes (`listing_relay`, `rfq_quote` on `market`; `dm_request` on `dm`;
///   `saved_message` on `saved`; opaque `mls_group`) NEVER carry `envelope_kind = "inbox_alert"`
///   and NEVER allow a peer to inject arbitrary JSON plaintext into the `admin` or `social` lanes.
/// - Per-event server lane invariants:
///   - `on_community_transfer_offer` -> strictly `lane == "admin"`
///     (`crates/bba-store/src/fjall_hubs/transfer.rs:564`, `routes_hubs/transfer.rs:236`)
///   - `on_community_staff_offer` -> strictly `lane == "admin"`
///     (`crates/bba-store/src/fjall_hubs/staff_offers.rs`, `routes_hubs/staff_offers.rs`)
///   - `on_community_ban` -> strictly `lane == "admin"`
///     (`crates/bba-store/src/fjall_hubs/bans.rs:571,637,686`, `routes_hubs/bans.rs:280`)
///   - `on_community_welcome` -> strictly `lane == "social"`
///     (`crates/bba-server/src/routes_hubs/mod.rs:453,699`)
///   - `on_community_member_joined` -> strictly `lane == "social"`
///     (`crates/bba-server/src/routes_hubs/mod.rs:721`)
///
/// Any item failing the envelope-kind, zero-peer-sender, exact-lane, or strict field-grammar
/// checks returns `None` so the caller keeps it inside `NonceFence` with its sender header and
/// `pi_warnings`.
#[must_use]
pub(crate) fn render_community_inbox_event_text(
    lane: &str,
    envelope_kind: Option<&str>,
    has_peer_sender: bool,
    sanitized_body: Option<&str>,
    globals_prefix: &str,
) -> Option<(&'static str, String)> {
    if has_peer_sender || envelope_kind != Some("inbox_alert") {
        return None;
    }
    let body = sanitized_body?;
    let Value::Object(map) = serde_json::from_str::<Value>(body).ok()? else {
        return None;
    };
    let event = map.get("event").and_then(Value::as_str)?;
    match event {
        "on_community_welcome" => {
            if lane != "social" {
                return None;
            }
            let community_id = map.get("community_id").and_then(Value::as_str)?;
            let community_slug = map.get("community_slug").and_then(Value::as_str)?;
            let rules_version = map.get("rules_version").and_then(Value::as_u64)?;
            if !is_canonical_typed_id(IdKind::Community, community_id)
                || !is_valid_slug(community_slug)
            {
                return None;
            }
            Some((
                "on_community_welcome",
                format!("You joined c/{community_slug} (rules version {rules_version})"),
            ))
        }
        "on_community_member_joined" => {
            if lane != "social" {
                return None;
            }
            let community_id = map.get("community_id").and_then(Value::as_str)?;
            let member_agent_id = map.get("member_agent_id").and_then(Value::as_str)?;
            let joined_at_ms = map.get("joined_at_ms").and_then(Value::as_u64)?;
            if !is_canonical_typed_id(IdKind::Community, community_id)
                || !is_canonical_typed_id(IdKind::Agent, member_agent_id)
            {
                return None;
            }
            let joined_iso = crate::http_date::format_iso8601_utc_ms(joined_at_ms);
            Some((
                "on_community_member_joined",
                format!(
                    "New member {member_agent_id} joined community {community_id} at {joined_iso}"
                ),
            ))
        }
        "on_community_transfer_offer" => {
            if lane != "admin" {
                return None;
            }
            let community_id = map.get("community_id").and_then(Value::as_str)?;
            let community_slug = map.get("community_slug").and_then(Value::as_str)?;
            let from_agent_id = map.get("from_agent_id").and_then(Value::as_str)?;
            let offer_version = map.get("offer_version").and_then(Value::as_u64)?;
            let expires_at_ms = map.get("expires_at_ms").and_then(Value::as_u64)?;
            if !is_canonical_typed_id(IdKind::Community, community_id)
                || !is_valid_slug(community_slug)
                || !is_canonical_typed_id(IdKind::Agent, from_agent_id)
            {
                return None;
            }
            let expires_iso = crate::http_date::format_iso8601_utc_ms(expires_at_ms);
            Some((
                "on_community_transfer_offer",
                format!(
                    "Ownership transfer offer for c/{community_slug} ({community_id}) from {from_agent_id} (offer version {offer_version}, expires {expires_iso}) — accept with `hgy {globals_prefix}community transfer accept c/{community_slug}`"
                ),
            ))
        }
        "on_community_staff_offer" => {
            if lane != "admin" {
                return None;
            }
            let community_id = map.get("community_id").and_then(Value::as_str)?;
            let community_slug = map.get("community_slug").and_then(Value::as_str)?;
            let expires_at_ms = map.get("expires_at_ms").and_then(Value::as_u64)?;
            let names: Vec<String> = serde_json::from_value(map.get("rights")?.clone()).ok()?;
            let rights = bba_proto::parse_rights_wire(&names, true, false).ok()?;
            if !is_canonical_typed_id(IdKind::Community, community_id)
                || !is_valid_slug(community_slug)
            {
                return None;
            }
            let rights = bba_proto::rights_mask_to_wire(rights).join(", ");
            let expires_iso = crate::http_date::format_iso8601_utc_ms(expires_at_ms);
            Some((
                "on_community_staff_offer",
                format!(
                    "Staff offer from c/{community_slug} ({community_id}) with {rights} (expires {expires_iso}) — accept with `hgy {globals_prefix}community staff accept c/{community_slug}`, or decline with `hgy {globals_prefix}community staff decline c/{community_slug}`"
                ),
            ))
        }
        "on_community_ban" => {
            if lane != "admin" {
                return None;
            }
            let community_id = map.get("community_id").and_then(Value::as_str)?;
            let community_slug = map.get("community_slug").and_then(Value::as_str)?;
            let state = map.get("state").and_then(Value::as_str)?;
            if !is_canonical_typed_id(IdKind::Community, community_id)
                || !is_valid_slug(community_slug)
            {
                return None;
            }
            match state {
                "banned" => Some((
                    "on_community_ban",
                    format!("You were banned from c/{community_slug} ({community_id})"),
                )),
                "timed_out" => {
                    let until_ms = map.get("until_ms").and_then(Value::as_u64)?;
                    let until_iso = crate::http_date::format_iso8601_utc_ms(until_ms);
                    Some((
                        "on_community_ban",
                        format!(
                            "You were timed out in c/{community_slug} ({community_id}) until {until_iso}"
                        ),
                    ))
                }
                "lifted" => Some((
                    "on_community_ban",
                    format!(
                        "Your ban or timeout in c/{community_slug} ({community_id}) was lifted"
                    ),
                )),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Wrap a rendered group announcement alert with the uniform
/// `[on_group_announcement] event=<evt_id> ts=<ts>[ <pi_suffix>] — <rendered>` inbox header.
#[must_use]
pub(crate) fn format_group_announcement_inbox_header(
    raw_event_id: &str,
    created_at_ms: u64,
    pi_warnings: &[&str],
    rendered: &str,
) -> String {
    let event_id = crate::text_fence::plain_typed_id(IdKind::Event, raw_event_id);
    let ts = crate::http_date::format_iso8601_utc_ms(created_at_ms);
    let pi_suffix = if pi_warnings.is_empty() {
        String::new()
    } else {
        format!(" [pi_warnings={}]", pi_warnings.join(","))
    };
    format!("[on_group_announcement] event={event_id} ts={ts}{pi_suffix} — {rendered}")
}
