//! The callback JSON of an inbox event. A live hook call, `hgy inbox --run-hooks`, a replay and the
//! printed line all carry the same fields.

use crate::hooks_state::SenderMarks;
use crate::key_check::refusal;
use crate::message_sender::MessageSender;
use crate::paid_dm_lock::{LockedOpeningInfo, locked_opening_to_json_fields};
use serde_json::{Map, Value, json};

/// What the callback JSON says about one event. A field without a value is left out.
#[derive(Default)]
pub(super) struct EventPayload<'a> {
    pub(super) event_id: &'a str,
    pub(super) route: &'a str,
    pub(super) lane: &'a str,
    pub(super) warnings: Vec<&'a str>,
    pub(super) fenced_body: &'a str,
    pub(super) group_id: Option<&'a str>,
    pub(super) msg_id: Option<&'a str>,
    pub(super) dm_id: Option<&'a str>,
    /// Server-authoritative listing ID (`mkt_...`) for `on_listing_relay` callbacks.
    pub(super) listing_id: Option<&'a str>,
    /// Server-authoritative bounty ID (`bty_...`) when an `on_listing_relay` callback carried a
    /// bounty milestone delivery.
    pub(super) bounty_id: Option<&'a str>,
    /// Authoritative `Some(true)` when an `on_listing_relay` callback carried a bounty milestone
    /// delivery; omitted on ordinary listing messages and every other route.
    pub(super) milestone_submitted: Option<bool>,
    /// Only when something proves it: an MLS credential, a signed market payload, or the statement of a
    /// DM request's sender. An MLS credential of a device that isn't accepted proves nothing.
    pub(super) sender_agent_id: Option<&'a str>,
    pub(super) off_platform: Vec<&'a str>,
    pub(super) sender_marks: SenderMarks,
    /// When set, this callback carries a locked paid DM request (`locked: true`, IDs, amount,
    /// last day) and strictly omits `fenced_body`, `extra_fields`, and any signature.
    pub(super) locked_opening: Option<&'a LockedOpeningInfo>,
}

impl<'a> EventPayload<'a> {
    /// The fields about the sender of an opened message of a group, a DM or a stream.
    pub(super) fn with_sender(self, sender: &'a MessageSender, is_no_post: bool) -> Self {
        Self {
            sender_agent_id: sender.agent_id_for_hook(),
            sender_marks: SenderMarks {
                sender_verified: Some(sender.is_verified()),
                sender_check: sender.problem,
                from_followed_agent: is_no_post.then_some(false),
                ..SenderMarks::default()
            },
            ..self
        }
    }

    pub(super) fn to_json(&self) -> Map<String, Value> {
        let mut obj = Map::new();
        for (key, value) in [
            ("event_id", Some(self.event_id)),
            ("route", Some(self.route)),
            ("lane", Some(self.lane)),
            (
                "fenced_body",
                self.locked_opening.is_none().then_some(self.fenced_body),
            ),
            ("group_id", self.group_id),
            ("msg_id", self.msg_id),
            ("dm_id", self.dm_id),
            ("listing_id", self.listing_id),
            ("bounty_id", self.bounty_id),
            ("sender_agent_id", self.sender_agent_id),
        ] {
            if let Some(value) = value {
                obj.insert(key.into(), json!(value));
            }
        }
        if let Some(lock) = self.locked_opening {
            locked_opening_to_json_fields(lock, &mut obj);
        }
        if self.milestone_submitted == Some(true) {
            obj.insert("milestone_submitted".into(), json!(true));
        }
        obj.insert("prompt_injection_warnings".into(), json!(self.warnings));
        if !self.off_platform.is_empty() {
            obj.insert("off_platform".into(), json!(self.off_platform));
        }
        let SenderMarks {
            agent_changed,
            sender_verified,
            sender_check,
            from_followed_agent,
            refused_signer,
        } = &self.sender_marks;
        if *agent_changed {
            obj.insert("key_check".into(), refusal::agent_changed_json());
        }
        if let Some(verified) = sender_verified {
            obj.insert("sender_verified".into(), json!(verified));
        }
        if let Some(problem) = sender_check {
            obj.insert("sender_check".into(), json!(problem));
        }
        if let Some(from_followed_agent) = from_followed_agent {
            obj.insert("from_followed_agent".into(), json!(from_followed_agent));
        }
        if let Some(signer) = refused_signer {
            obj.insert("refused_signer".into(), signer.clone());
        }
        obj
    }
}
