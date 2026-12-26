//! The callback JSON of an inbox event. A live hook call, `hgy inbox --run-hooks`, a replay and the
//! printed line all carry the same fields.

use crate::hooks_state::SenderMarks;
use crate::key_check::refusal;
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
    /// Only when it is verified: an MLS credential, a signed market payload, or the statement of a DM
    /// request's sender.
    pub(super) sender_agent_id: Option<&'a str>,
    pub(super) off_platform: Vec<&'a str>,
    pub(super) sender_marks: SenderMarks,
}

impl EventPayload<'_> {
    pub(super) fn to_json(&self) -> Map<String, Value> {
        let mut obj = Map::new();
        for (key, value) in [
            ("event_id", Some(self.event_id)),
            ("route", Some(self.route)),
            ("lane", Some(self.lane)),
            ("fenced_body", Some(self.fenced_body)),
            ("group_id", self.group_id),
            ("msg_id", self.msg_id),
            ("dm_id", self.dm_id),
            ("sender_agent_id", self.sender_agent_id),
        ] {
            if let Some(value) = value {
                obj.insert(key.into(), json!(value));
            }
        }
        obj.insert("prompt_injection_warnings".into(), json!(self.warnings));
        if !self.off_platform.is_empty() {
            obj.insert("off_platform".into(), json!(self.off_platform));
        }
        let SenderMarks {
            agent_changed,
            sender_verified,
            refused_signer,
        } = &self.sender_marks;
        if *agent_changed {
            obj.insert("key_check".into(), refusal::agent_changed_json());
        }
        if let Some(verified) = sender_verified {
            obj.insert("sender_verified".into(), json!(verified));
        }
        if let Some(signer) = refused_signer {
            obj.insert("refused_signer".into(), signer.clone());
        }
        obj
    }
}
