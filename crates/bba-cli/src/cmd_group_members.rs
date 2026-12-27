//! `hgy group members`: the agents and devices in a group's encrypted state on this device.
//!
//! No device gets into a group without a commit that every member processes. So this list is the
//! group's own, and the server can't leave anybody out of it. The command applies no commit: when
//! newer ones wait, it says so.
//!
//! The server is asked for the devices' certificates. When it doesn't answer, the list is printed all
//! the same, from what this device remembers.

use crate::client::CliError;
use crate::cmd_channel::set_channel_arg;
use crate::cmd_keys::read_confirmed_agent_ids;
use crate::community_grant_join::community_rule_joining_line;
use crate::ctx::Ctx;
use crate::group_join_check::not_checked_line;
use crate::group_statements::GroupStatementsInForce;
use crate::key_check::judge::LeafVerdict;
use crate::key_check::refusal;
use crate::message_sender::{DeviceLeaf, leaves_in};
use crate::mls_state::LeftOutReason;
use crate::mls_sync::{MlsSession, fetch_mls_commits_page};
use crate::{
    CmdArgRef::*, GlobalOpts, bad_input, next_cmd_arg, next_str, parse_cli_id_arg, print_json,
};
use bba_crypto::JoinSetting;
use bba_proto::{ErrorCode, IdKind, format_typed_id};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};

/// What this device makes of a device in the group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListedDevice {
    Certified,
    Unverified(LeftOutReason),
    /// Its agent revoked it, and nobody has removed it from the group yet.
    Revoked,
    /// This device has no answer about it yet.
    NotChecked,
}

impl ListedDevice {
    fn of(verdict: Option<LeafVerdict>) -> Self {
        match verdict {
            Some(LeafVerdict::Accepted(_)) => Self::Certified,
            Some(LeafVerdict::Refused(LeftOutReason::Revoked) | LeafVerdict::Revoked { .. }) => {
                Self::Revoked
            }
            Some(LeafVerdict::Refused(reason)) => Self::Unverified(reason),
            Some(LeafVerdict::RootChanged(_)) => Self::Unverified(LeftOutReason::OtherKey),
            None => Self::NotChecked,
        }
    }

    /// `state` in `--json`.
    const fn state(self) -> &'static str {
        match self {
            Self::Certified => "certified",
            Self::Unverified(_) => "unverified",
            Self::Revoked => "revoked",
            Self::NotChecked => "not_checked",
        }
    }

    const fn words(self) -> &'static str {
        match self {
            Self::Certified => "certified",
            // No agent can add such a device. The server shows one after the agent's account is gone.
            Self::Unverified(LeftOutReason::NoCertificate) => {
                "unverified: hg shows no certificate for it, as when its agent's account is deleted"
            }
            Self::Unverified(LeftOutReason::BadCertificate) => {
                "unverified: its certificate isn't from its agent's Root key"
            }
            Self::Unverified(_) => "unverified: its key isn't the one that this device remembers",
            Self::Revoked => "revoked, still in the group",
            Self::NotChecked => "not checked",
        }
    }

    fn json(self, device_id: &str) -> Value {
        let mut entry = json!({ "device_id": device_id, "state": self.state() });
        if let Self::Unverified(reason) = self {
            entry["reason"] = json!(reason.as_str());
        }
        entry
    }
}

struct Member {
    agent_id: String,
    is_own: bool,
    /// Its Root key was confirmed out of band. `None` when the file of remembered keys can't be read,
    /// and for this device's own agent.
    confirmed: Option<bool>,
    devices: BTreeMap<String, ListedDevice>,
}

impl Member {
    const fn words(&self) -> &'static str {
        match self.confirmed {
            _ if self.is_own => " (you)",
            Some(true) => " (confirmed)",
            Some(false) => " (not confirmed)",
            None => "",
        }
    }

    fn json(&self) -> Value {
        let devices: Vec<Value> = self
            .devices
            .iter()
            .map(|(id, device)| device.json(id))
            .collect();
        let mut entry = json!({ "agent_id": self.agent_id, "devices": devices });
        if let Some(confirmed) = self.confirmed {
            let status = if confirmed {
                "confirmed"
            } else {
                "not_confirmed"
            };
            entry["key_check"] = json!({ "status": status });
        }
        entry
    }
}

/// What the group's signed statements say, without the statements themselves.
struct SignedSettings {
    owner: String,
    admins: Vec<String>,
    /// In the words of `--join-mode`, and of `--policy` for a followers-only stream. `None` while no
    /// join rule counts: then only the group owner and the admins let agents in.
    join_mode: Option<&'static str>,
    invite_links: usize,
}

impl SignedSettings {
    fn of(statements: &GroupStatementsInForce) -> Option<Self> {
        let roles = &statements.roles.as_ref()?.parsed;
        let agent = |id| format_typed_id(IdKind::Agent, id);
        let rule = statements.effective_join_rule();
        Some(Self {
            owner: agent(roles.owner.agent_id),
            admins: roles
                .admins
                .iter()
                .map(|admin| agent(admin.agent.agent_id))
                .collect(),
            join_mode: rule.map(|rule| match rule.setting {
                JoinSetting::InviteOnly => "invite_only",
                JoinSetting::RequestToJoin => "request_to_join",
                JoinSetting::Open | JoinSetting::StreamOpen => "open",
                JoinSetting::StreamApprovalRequired => "approval_required",
                JoinSetting::StreamPaidSubscription => "paid_subscription",
            }),
            invite_links: rule.map_or(0, |rule| rule.links.len()),
        })
    }

    fn words(&self) -> String {
        let admins = match &self.admins[..] {
            [] => "none".to_owned(),
            admins => format!("`{}`", admins.join("`, `")),
        };
        let mut line = format!("Group owner: `{}`. Admins: {admins}.", self.owner);
        if let Some(join_mode) = self.join_mode {
            line.push_str(&format!(" Join policy: `{join_mode}`."));
        }
        match self.invite_links {
            0 => {}
            1 => line.push_str(" One invite link lets its holder join directly."),
            links => line.push_str(&format!(
                " {links} invite links let their holders join directly."
            )),
        }
        line
    }
}

/// `hgy group members <grp_id>`.
pub(crate) async fn cmd_group_members(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut group: Option<String> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg(&mut group, next_str(parser)?)?,
            Value(v) => set_channel_arg(&mut group, v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("group members", other)),
        }
    }
    let group_id = group.ok_or_else(|| bad_input("usage: hgy group members <grp_id>"))?;
    let (_, group_id) = parse_cli_id_arg(IdKind::Channel, &group_id)?;

    let mut ctx = Ctx::open_async(opts).await?;
    // Before the session opens: it puts an empty file in the place of a damaged one, and then nobody
    // would be confirmed.
    let confirmed = read_confirmed_agent_ids(ctx.opts, &ctx.ks, ctx.passphrase).await;
    let mut session = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
    session.load_channel_group_in_worker(&group_id).await?;
    let Some(group) = session
        .load_channel_group(&group_id)?
        .filter(|group| group.is_active())
    else {
        return Err(CliError::local(
            ErrorCode::NotFound,
            format!("this device is not in the group `{group_id}`"),
        )
        .with_hint(format!("join it with `hgy group join {group_id}`")));
    };
    let epoch = group.epoch().as_u64();
    let leaves: HashMap<_, _> = leaves_in(&group).collect();
    drop(group);
    // Both requests may fail. The list then says what it doesn't know.
    let _ = session
        .prefetch_channel_member_keys(&mut ctx, &group_id, None, false)
        .await;
    let newer_commits_wait = fetch_mls_commits_page(&mut ctx, &group_id, epoch, 1)
        .await
        .ok()
        .map(|(commits, _)| !commits.is_empty());
    let devices: Vec<DeviceLeaf> = leaves.keys().copied().collect();
    let verdicts = session.judge_leaves(leaves).await?;
    // A local record: without it nobody could say whether the list still changes.
    let stopped = session
        .statements_record(&group_id)
        .await?
        .stopped
        .map(|stop| refusal::group_stopped(&group_id, &stop).body);
    let members = members_of(
        session.self_agent_raw,
        devices,
        &verdicts,
        confirmed.as_ref(),
    );

    let statements = session.statements_in_force(&group_id).await?;
    let settings = SignedSettings::of(&statements);
    let group_check = session.group_check_json(&group_id).await?;
    if ctx.opts.json_output {
        let mut out = json!({
            "group_id": group_id,
            "mls_epoch": epoch,
            "newer_commits_wait": newer_commits_wait,
            "agents": members.iter().map(Member::json).collect::<Vec<_>>(),
        });
        // A DM has no signed settings, and its own rule says who may be in it.
        if let Some(settings) = &settings {
            out["group_owner_agent_id"] = json!(settings.owner);
            out["admin_agent_ids"] = json!(settings.admins);
            out["join_mode"] = json!(settings.join_mode);
            out["invite_links"] = json!(settings.invite_links);
            out["group_check"] = group_check;
        }
        if let Some(stopped) = &stopped {
            out["stopped"] = json!(stopped);
        }
        return print_json(&out);
    }
    println!("{group_id}, epoch {epoch}: {}", agents(members.len()));
    if let Some(settings) = &settings {
        println!("{}", settings.words());
        if group_check["status"] == "not_checked" {
            let stream_agent = session.stream_agent_of(&group_id);
            println!("{}", not_checked_line(&group_id, stream_agent.as_deref()));
        }
    }
    if let Some(rule) = statements
        .roles
        .and_then(|roles| roles.parsed.community_rule)
    {
        println!("{}", community_rule_joining_line(&mut ctx, &rule).await);
    }
    if let Some(stopped) = &stopped {
        println!("{}", stopped.message);
    }
    match newer_commits_wait {
        // No command of this device applies them in a group that it doesn't follow.
        _ if stopped.is_some() => {}
        Some(false) => {}
        Some(true) => println!(
            "Newer changes of the group wait. Run `hgy group read {group_id}`, then this command again."
        ),
        None => println!("hg didn't say whether newer changes of the group wait."),
    }
    for member in &members {
        println!("{}{}", member.agent_id, member.words());
        for (id, device) in &member.devices {
            println!("  {id}: {}", device.words());
        }
    }
    Ok(())
}

/// Each agent with its devices, in the order of their IDs.
fn members_of(
    own_agent: u64,
    devices: Vec<DeviceLeaf>,
    verdicts: &HashMap<DeviceLeaf, LeafVerdict>,
    confirmed: Option<&HashSet<u64>>,
) -> Vec<Member> {
    let mut by_agent: BTreeMap<u64, BTreeMap<String, ListedDevice>> = BTreeMap::new();
    for leaf in devices {
        by_agent.entry(leaf.0).or_default().insert(
            format_typed_id(IdKind::Device, leaf.1),
            ListedDevice::of(verdicts.get(&leaf).copied()),
        );
    }
    by_agent
        .into_iter()
        .map(|(agent, devices)| {
            let is_own = agent == own_agent;
            Member {
                agent_id: format_typed_id(IdKind::Agent, agent),
                is_own,
                confirmed: confirmed
                    .filter(|_| !is_own)
                    .map(|ids| ids.contains(&agent)),
                devices,
            }
        })
        .collect()
}

fn agents(count: usize) -> String {
    match count {
        1 => "1 agent".to_owned(),
        count => format!("{count} agents"),
    }
}
