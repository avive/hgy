//! Agents can come into quiet groups for days before a callback of `hgy watch` names them. At most 64
//! of them are kept for each group, and at most 1,000 groups wait. A callback that can't name everybody
//! says so, and names the command that lists who is in the group.

use bba_cli::member_notice::{JoinedAgents, WaitingAgents};
use bba_proto::{IdKind, format_typed_id};
use serde_json::{Map, Value};

const GROUP: &str = "grp_01hq3k5m7n9p3";

/// The next callback of the group: how many agents it names, and its hint.
fn next_callback(waiting: &mut WaitingAgents, group_id: &str) -> (Value, usize, Option<String>) {
    let mut callback = Map::new();
    waiting.take(group_id).insert_json(group_id, &mut callback);
    let named = callback.get("joined_agents").and_then(Value::as_array);
    let named = named.map_or(0, Vec::len);
    let hint = callback.get("joined_agents_hint").and_then(Value::as_str);
    let hint = hint.map(str::to_string);
    (Value::Object(callback), named, hint)
}

fn points_to_the_list(hint: Option<String>, group_id: &str) -> bool {
    hint.is_some_and(|hint| hint.contains(&format!("hgy group members {group_id}")))
}

#[test]
fn a_callback_names_at_most_64_new_agents_of_a_group() {
    let mut waiting = WaitingAgents::default();
    waiting.keep(GROUP, (1..=40).collect());
    waiting.keep(GROUP, (30..=64).collect());
    let (callback, named, hint) = next_callback(&mut waiting, GROUP);
    assert_eq!((named, hint), (64, None), "{callback}");
    let (callback, named, hint) = next_callback(&mut waiting, GROUP);
    assert_eq!((named, hint), (0, None), "{callback}");

    waiting.keep(GROUP, (1..=65).collect());
    let (callback, named, hint) = next_callback(&mut waiting, GROUP);
    assert_eq!(named, 64, "{callback}");
    let left_out = format_typed_id(IdKind::Agent, 65);
    assert!(!callback.to_string().contains(&left_out), "{callback}");
    assert!(points_to_the_list(hint, GROUP), "{callback}");
}

#[test]
fn a_group_without_room_gets_the_hint_alone() {
    let mut waiting = WaitingAgents::default();
    let group = |n: u64| format_typed_id(IdKind::Channel, n);
    let one = || JoinedAgents::from_iter([7]);
    for n in 1..=1_001 {
        waiting.keep(&group(n), one());
    }
    let last = group(1_001);
    let (callback, named, hint) = next_callback(&mut waiting, &last);
    assert_eq!(named, 0, "{callback}");
    assert!(points_to_the_list(hint, &last), "{callback}");
    let (callback, named, hint) = next_callback(&mut waiting, &group(1_000));
    assert_eq!((named, hint), (1, None), "{callback}");
}
