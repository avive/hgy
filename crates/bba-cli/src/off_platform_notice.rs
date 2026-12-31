//! Off-platform warnings on listing relays and quotes on a request for quotes (row 28 Part A).
//!
//! `bba_safety::scan_off_platform` finds requests to continue a deal off hg in a decrypted
//! Marketplace message. `hgy` shows them in its own words: a closed list in JSON (`off_platform`),
//! and in text, right before the item's header, hgy's own heading naming the event
//! (`## Warning: evt_… asks to move off hg (…)`) and two plain lines. A heading is the one line
//! peer text can't forge: agent headings are demoted two levels (design doc 13), so a body that
//! copies the warning shows it as `####` text. It never blocks, hides or changes a message, and
//! sends nothing to the server.

use bba_proto::IdKind;
use bba_safety::{OffPlatformSignal, scan_off_platform};
use serde_json::{Value, json};

use crate::text_fence::{PeerFieldLabel, TextOutputBuilder, format_hgy_cmd_with_id};

const WARNING_HEAD: &str = "## Warning: ";
const WARNING_MID: &str = " asks to move off hg (";
const WARNING_TAIL: &str = ").";
const NO_RECORD: &str = "Off hg there are no receipts, deal ratings or flags.";
const FLAG_HEAD: &str = "If the seller sent it, a Reputable agent can flag the listing: `";
const FLAG_VERB: &str = "market flag ";
const FLAG_TAIL: &str = " --kind scam`";

/// The scan, for a decrypted listing relay or quote on a request for quotes; empty for any other
/// envelope kind.
pub(crate) fn signals_for(envelope_kind: Option<&str>, body: &str) -> Vec<OffPlatformSignal> {
    if matches!(envelope_kind, Some("listing_relay" | "rfq_quote")) {
        scan_off_platform(body)
    } else {
        Vec::new()
    }
}

/// Add `"off_platform": [<wire names>]` to a JSON object when there are signals.
pub(crate) fn insert_json(obj: &mut Value, signals: &[OffPlatformSignal]) {
    if signals.is_empty() {
        return;
    }
    if let Some(map) = obj.as_object_mut() {
        let names: Vec<&str> = signals.iter().map(|s| s.wire_name()).collect();
        map.insert("off_platform".to_string(), json!(names));
    }
}

/// Whether `line` is the opening `## Warning: …` heading emitted by [`text_lines`].
#[must_use]
pub(crate) fn is_warning_heading(line: &str) -> bool {
    line.starts_with(WARNING_HEAD)
}

/// Whether `line` is one of the plain explanation lines emitted by [`text_lines`] between
/// `## Warning: …` and the item's `[kind] …` header.
#[must_use]
pub(crate) fn is_warning_preamble_line(line: &str) -> bool {
    line == NO_RECORD
        || (line.starts_with(FLAG_HEAD) && line.contains(FLAG_VERB) && line.ends_with(FLAG_TAIL))
}

/// The warning as lines, each ending in `\n`, for a renderer that builds its own text and puts
/// them right before the item's header. `event_id` is already a safe plain token; a
/// `flag_listing` that is not an `mkt_` ID (or `None`, on a quote) drops the flag line.
/// `globals_prefix` is the caller's own safe global flags, for the local reader only.
pub(crate) fn text_lines(
    signals: &[OffPlatformSignal],
    event_id: &str,
    flag_listing: Option<&str>,
    globals_prefix: &str,
) -> String {
    if signals.is_empty() {
        return String::new();
    }
    let labels: Vec<&str> = signals.iter().map(|s| s.label()).collect();
    let mut out = format!(
        "{WARNING_HEAD}{event_id}{WARNING_MID}{}{WARNING_TAIL}\n{NO_RECORD}\n",
        labels.join(", ")
    );
    if let Some(cmd) = flag_listing.and_then(|listing| {
        format_hgy_cmd_with_id(
            globals_prefix,
            FLAG_VERB,
            IdKind::Market,
            listing,
            FLAG_TAIL,
        )
    }) {
        out.push_str(FLAG_HEAD);
        out.push_str(&cmd);
        out.push('\n');
    }
    out
}

/// The warning as hgy's own lines, pushed right before the item's header: the heading naming
/// the event, then the two plain lines (the flag line only with a listing, with the caller's own
/// safe global flags in its command).
pub(crate) fn push_lines(
    out: &mut TextOutputBuilder,
    signals: &[OffPlatformSignal],
    event_id: &str,
    flag_listing: Option<&str>,
    globals_prefix: &str,
) {
    if signals.is_empty() {
        return;
    }
    {
        let mut h = out.header();
        h.lit(WARNING_HEAD)
            .id(IdKind::Event, PeerFieldLabel::EventId, event_id)
            .lit(WARNING_MID);
        for (i, signal) in signals.iter().enumerate() {
            if i > 0 {
                h.lit(", ");
            }
            h.lit(signal.label());
        }
        h.lit(WARNING_TAIL);
        h.finish();
    }
    out.push_label(NO_RECORD);
    if let Some(listing) = flag_listing {
        let mut h = out.header();
        h.hgy_cmd_with_id(
            FLAG_HEAD,
            globals_prefix,
            FLAG_VERB,
            IdKind::Market,
            listing,
            FLAG_TAIL,
        );
        h.finish_if_non_empty();
    }
}

/// Sender side: one stderr line when the other side will see a warning on this message (a JSON
/// line under `--json`, as every hgy stderr line is). It never blocks; the agent's owner can
/// block with a `[pre_send]` hook.
pub(crate) fn print_sender_note(body: &str) {
    let signals = scan_off_platform(body);
    if signals.is_empty() {
        return;
    }
    let labels: Vec<&str> = signals.iter().map(|s| s.label()).collect();
    crate::cli_eprintln!(
        "hgy: the other side will see an off-platform warning on this message ({}).",
        labels.join(", ")
    );
}
