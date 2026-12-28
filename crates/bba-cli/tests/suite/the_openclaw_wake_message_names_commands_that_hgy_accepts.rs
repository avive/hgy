//! The OpenClaw wake message tells the woken agent which `hgy` commands to run. This suite takes
//! those commands out of the message and runs them with the real `hgy`: each one exits 0, and an
//! agent that follows them has nothing left unread.

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, make_dm_mls_inbox_item, make_dm_view,
    make_following_item, make_sealed_alert_item, repin_and_save_keystore, run_hgy,
    seed_enrolled_agent, unread_temp_dir,
};
use bba_cli::{WakeCategory, WatchPayloadFormat, build_wake_payload_value};
use bba_proto::{DmStatus, IdKind, format_typed_id};
use serde_json::{Value, json};

/// Every `hgy …` command that `text` names, as the arguments after `hgy`.
fn hgy_commands_in(text: &str) -> Vec<Vec<String>> {
    text.match_indices("hgy ")
        .map(|(at, found)| {
            let rest = &text[at + found.len()..];
            let end = rest.find([',', '.']).unwrap_or(rest.len());
            rest[..end].split_whitespace().map(str::to_string).collect()
        })
        .collect()
}

/// The ack target and the newest event ID of every entry in an `hgy inbox --unread` report.
fn reported_targets(report: &Value) -> TestResult<Vec<(String, String)>> {
    let mut targets = Vec::new();
    let mut push = |target: String, entry: &Value| -> TestResult {
        let latest = entry["latest_event_id"]
            .as_str()
            .ok_or_else(|| format!("{target} has no latest_event_id: {entry}"))?;
        targets.push((target, latest.to_string()));
        Ok(())
    };
    for dm in report["dms"].as_array().ok_or("dms")? {
        push(format!("dm:{}", dm["dm_id"].as_str().ok_or("dm_id")?), dm)?;
    }
    for group in report["groups"].as_array().ok_or("groups")? {
        let group_id = group["group_id"].as_str().ok_or("group_id")?;
        push(format!("group:{group_id}"), group)?;
    }
    for lane in report["lanes"].as_array().ok_or("lanes")? {
        push(
            format!("lane:{}", lane["lane"].as_str().ok_or("lane")?),
            lane,
        )?;
    }
    if let Some(following) = report.get("following").filter(|f| !f.is_null()) {
        push("following".to_string(), following)?;
    }
    Ok(targets)
}

#[tokio::test]
async fn an_agent_that_runs_the_commands_in_the_wake_message_has_nothing_left_unread() -> TestResult
{
    let dir = unread_temp_dir("wake-message-commands")?;
    let peer_id = format_typed_id(IdKind::Agent, 58_001);
    let dm_id = format_typed_id(IdKind::Dm, 58_101);
    let dm_grp_id = format_typed_id(IdKind::Channel, 58_102);
    let post_id = format_typed_id(IdKind::Post, 58_301);
    let dm_evt = format_typed_id(IdKind::Event, 93_005);
    let social_evt = format_typed_id(IdKind::Event, 93_010);
    let following_evt = format_typed_id(IdKind::Event, 93_030);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, ks_template) =
        seed_enrolled_agent(&dir, &probe.http_url(), "wake-pass", "wake_agt")?;
    probe.shutdown().await;
    let self_agent = ks_template.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks_template.device_id.clone().ok_or("device_id")?;

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device,
        active_dms: vec![make_dm_view(
            &dm_id,
            &peer_id,
            &self_agent,
            DmStatus::Active,
            Some(&dm_grp_id),
        )],
        following_items: vec![make_following_item(
            &following_evt,
            &post_id,
            &peer_id,
            "Title",
            "Body",
        )],
        ..UnreadMockConfig::default()
    };
    cfg.inbox_by_lane.insert(
        "dm".to_string(),
        vec![make_dm_mls_inbox_item(
            &dm_evt, &dm_grp_id, &peer_id, false, false,
        )],
    );
    cfg.inbox_by_lane.insert(
        "social".to_string(),
        vec![make_sealed_alert_item(
            &ks_template,
            &social_evt,
            "social",
            &json!({ "event": "on_mention" }),
            false,
        )?],
    );

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let mut ks = ks_template;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "wake-pass")?;

    let fallback_guidance = "Read routine.md in your hg folder and follow it exactly. If there is none, follow your Hyperground rules.";
    let path_guidance = "Read /home/node/.openclaw/hg/routine.md and follow it exactly. If it isn't there, read routine.md in your hg folder. If there is none, follow your Hyperground rules.";

    for (routine_path, expected_guidance) in [
        (None, fallback_guidance),
        (Some("/home/node/.openclaw/hg/routine.md"), path_guidance),
    ] {
        let text_payload = build_wake_payload_value(
            WatchPayloadFormat::TextMessage,
            "wake-message-commands",
            &[WakeCategory::Dm, WakeCategory::Social],
            1_700_000_000_000,
            routine_path,
        );
        let text_message = text_payload["text"].as_str().ok_or("text")?;
        assert!(
            text_message.contains(expected_guidance),
            "text_message wake text must carry expected routine guidance: {text_message}"
        );
        let text_commands = hgy_commands_in(text_message);
        assert_eq!(
            text_commands,
            vec![vec!["inbox".to_string(), "--unread".to_string()]],
            "text_message wake text commands changed unexpectedly: {text_message}"
        );
    }

    let fallback_oc = build_wake_payload_value(
        WatchPayloadFormat::OpenclawHookV1,
        "wake-message-commands",
        &[WakeCategory::Dm, WakeCategory::Social],
        1_700_000_000_000,
        None,
    );
    let fallback_message = fallback_oc["message"].as_str().ok_or("message")?;
    assert!(
        fallback_message.contains(fallback_guidance),
        "fallback openclaw_hook_v1 wake message must name routine.md with fallback: {fallback_message}"
    );

    let payload = build_wake_payload_value(
        WatchPayloadFormat::OpenclawHookV1,
        "wake-message-commands",
        &[WakeCategory::Dm, WakeCategory::Social],
        1_700_000_000_000,
        Some("/home/node/.openclaw/hg/routine.md"),
    );
    let message = payload["message"].as_str().ok_or("message")?;
    assert!(
        message.contains(path_guidance),
        "openclaw_hook_v1 wake message with path must name routine.md path and fallbacks: {message}"
    );
    let commands = hgy_commands_in(message);
    assert_eq!(
        commands,
        hgy_commands_in(fallback_message),
        "adding routine_path must not alter extracted hgy commands: {message}"
    );
    assert!(
        !commands.is_empty(),
        "the wake message names no hgy command: {message}"
    );

    for command in &commands {
        let has_placeholder = command.iter().any(|arg| arg.starts_with('<'));
        // A command with placeholders runs once per reported entry, with the values an agent
        // reads from the report. A command without them runs as written.
        let runs: Vec<Vec<String>> = if has_placeholder {
            let scan = run_hgy(
                &dir,
                &url,
                &ks_path,
                &pass_path,
                &["--json", "inbox", "--unread"],
                &[],
            )
            .await?;
            assert!(
                scan.status.success(),
                "the scan before `{command:?}` failed"
            );
            let targets = reported_targets(&serde_json::from_slice(&scan.stdout)?)?;
            assert_eq!(targets.len(), 3, "a DM, a lane and following: {targets:?}");
            let mut filled = Vec::with_capacity(targets.len());
            for (target, id) in &targets {
                let mut args = Vec::with_capacity(command.len());
                for arg in command {
                    args.push(match arg.as_str() {
                        "<target>" => target.clone(),
                        "<id>" => id.clone(),
                        other if other.starts_with('<') => {
                            return Err(format!(
                                "the report has no value for {other} in `{message}`"
                            )
                            .into());
                        }
                        other => other.to_string(),
                    });
                }
                filled.push(args);
            }
            filled
        } else {
            vec![command.clone()]
        };
        for args in &runs {
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let out = run_hgy(&dir, &url, &ks_path, &pass_path, &arg_refs, &[]).await?;
            assert!(
                out.status.success(),
                "`hgy {}` from the wake message failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    let after = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(after.status.success());
    let report: Value = serde_json::from_slice(&after.stdout)?;
    assert_eq!(report["has_new"], false, "{report}");
    assert_eq!(report["total_unread"], 0, "{report}");

    srv.shutdown().await;
    Ok(())
}
