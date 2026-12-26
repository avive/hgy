//! The agents that `hgy group create --member` names: once the group exists, one invite for each of
//! them, then one add for all.
//!
//! The group stands whatever happens to its invites. The output says who was invited and who wasn't,
//! and names the command for the rest.

use crate::client::{CliError, percent_encode};
use crate::cmd_board_actions::is_ambiguous_write_error;
use crate::cmd_channel_invites::post_invite;
use crate::ctx::Ctx;
use crate::group_add::{AddOutcome, GroupAdd, Missing, MissingPart, insert_error, reason};
use crate::key_check::names::NamedAgent;
use crate::key_check::recipients::{CheckedAgent, SentTo, check_agent};
use bba_proto::GroupDto;
use serde_json::{Map, Value, json};

/// The most agents that one `hgy group create` invites.
pub(crate) const MAX_FIRST_MEMBERS: usize = 50;

/// How far an agent came.
enum Progress {
    /// With what the server answered. Without it, this agent's turn never came.
    NotInvited(Option<CliError>),
    /// The answer to its invite got lost, and the server didn't say afterwards whether it is there.
    Unknown(CliError),
    /// Its invite is there.
    Invited(SentTo),
}

struct FirstMember {
    agent: NamedAgent,
    keys: CheckedAgent,
    progress: Progress,
}

impl FirstMember {
    fn name(&self) -> String {
        match &self.agent.username {
            Some(name) => format!("@{name}"),
            None => self.agent.agent_id.clone(),
        }
    }
}

/// The agents named at `create`, with their keys checked.
pub(crate) struct FirstMembers {
    members: Vec<FirstMember>,
    /// Why some agents' turn never came.
    invites_stopped: Option<CliError>,
    /// How far the add of the invited agents came.
    add: Option<AddOutcome>,
}

impl FirstMembers {
    /// Check the keys of every agent. An error here means that the group must not be created.
    pub(crate) async fn check(
        ctx: &mut Ctx<'_>,
        agents: Vec<NamedAgent>,
    ) -> Result<Self, CliError> {
        let mut members = Vec::with_capacity(agents.len());
        for agent in agents {
            let keys = check_agent(ctx, agent.agent_raw).await?;
            keys.require_target()?;
            members.push(FirstMember {
                agent,
                keys,
                progress: Progress::NotInvited(None),
            });
        }
        Ok(Self {
            members,
            invites_stopped: None,
            add: None,
        })
    }

    /// Invite the agents to the new group, and add those whose invite went out.
    pub(crate) async fn invite_and_add(&mut self, ctx: &mut Ctx<'_>, group_id: &str) {
        if self.members.is_empty() {
            return;
        }
        let add = match GroupAdd::open_before_request(ctx, group_id).await {
            Ok(add) => add,
            Err(err) => {
                self.invites_stopped = Some(err);
                return;
            }
        };
        for member in &mut self.members {
            let agent_id = &member.agent.agent_id;
            let invited = match post_invite(ctx, group_id, agent_id).await {
                Ok(_) => Ok(()),
                // The server may have taken the invite before its answer got lost.
                Err(err) if is_ambiguous_write_error(&err) => {
                    match is_invited(ctx, group_id, agent_id).await {
                        Some(true) => Ok(()),
                        Some(false) => Err(err),
                        None => {
                            self.invites_stopped = Some(err.clone());
                            member.progress = Progress::Unknown(err);
                            break;
                        }
                    }
                }
                Err(err) if err.parsed_from_api_error => Err(err),
                Err(not_sent) => {
                    self.invites_stopped = Some(not_sent);
                    break;
                }
            };
            member.progress = match invited {
                Ok(()) => {
                    member.agent.remember(ctx).await;
                    let name = member.agent.username.as_deref();
                    Progress::Invited(member.keys.let_in(ctx, name).await)
                }
                // A refusal can be about this agent alone, also a rate limit: an agent that has just
                // declined an invite gets no other one for a while.
                Err(refused) => Progress::NotInvited(Some(refused)),
            };
        }
        let invited = self.ids(|progress| matches!(progress, Progress::Invited(_)));
        if invited.is_empty() {
            return;
        }
        self.add = Some(match add {
            Ok(mut add) => add.add_after_request(ctx, &invited).await,
            Err(not_yet) => AddOutcome::not_tried(group_id, not_yet),
        });
    }

    fn ids(&self, wanted: impl Fn(&Progress) -> bool) -> Vec<String> {
        self.members
            .iter()
            .filter(|member| wanted(&member.progress))
            .map(|member| member.agent.agent_id.clone())
            .collect()
    }

    /// Bring the server's answer to the `create` up to the invites and the add that came after it.
    pub(crate) fn show_invites(&self, group: &mut GroupDto) {
        group.pending_invite_agent_ids =
            self.ids(|progress| matches!(progress, Progress::Invited(_)));
        if let Some((mls_epoch, active_device_leaves)) = self.add.as_ref().and_then(|add| add.group)
        {
            group.mls_epoch = mls_epoch;
            group.active_device_leaves = active_device_leaves;
        }
    }

    fn invite_command(group_id: &str, member: &FirstMember) -> String {
        format!(
            "hgy group invite {group_id} --agent {}",
            member.agent.agent_id
        )
    }

    /// Why an agent wasn't invited, and the command that tries again when that can help.
    fn not_invited<'a>(
        &'a self,
        group_id: &str,
        member: &'a FirstMember,
        answer: Option<&'a CliError>,
    ) -> (Option<&'a CliError>, Option<String>) {
        let again = answer.is_none_or(|refused| refused.body.retryable);
        (
            answer.or(self.invites_stopped.as_ref()),
            again.then(|| Self::invite_command(group_id, member)),
        )
    }

    fn add_command<'a>(group_id: &str, agent_ids: impl Iterator<Item = &'a str>) -> String {
        let mut command = format!("hgy group add-member {group_id}");
        for agent_id in agent_ids {
            command.push_str(" --agent ");
            command.push_str(agent_id);
        }
        command
    }

    pub(crate) fn insert_json(&self, group_id: &str, out: &mut Map<String, Value>) {
        if self.members.is_empty() {
            return;
        }
        let members: Vec<Value> = self
            .members
            .iter()
            .map(|member| {
                let agent_id = &member.agent.agent_id;
                let mut entry = Map::new();
                entry.insert("agent_id".into(), json!(agent_id));
                entry.insert("invited".into(), json!(false));
                entry.insert("added".into(), json!(false));
                let (error, next_command) = match &member.progress {
                    Progress::Invited(sent) => {
                        entry.insert("invited".into(), json!(true));
                        entry.insert("key_check".into(), sent.json(&[]));
                        if let Some(add) = &self.add {
                            add.insert_json(agent_id, &mut entry);
                        }
                        (None, None)
                    }
                    Progress::Unknown(no_answer) => {
                        entry.insert("invited".into(), Value::Null);
                        let command = Self::invite_command(group_id, member);
                        (Some(no_answer), Some(command))
                    }
                    Progress::NotInvited(answer) => {
                        self.not_invited(group_id, member, answer.as_ref())
                    }
                };
                if let Some(err) = error {
                    insert_error(err, &mut entry);
                }
                if let Some(command) = next_command {
                    entry.insert("next_command".into(), json!(command));
                }
                Value::Object(entry)
            })
            .collect();
        out.insert("member_invites".into(), Value::Array(members));
    }

    /// The line for the owner: from when on the added agents can read.
    pub(crate) fn print_line(&self, group_id: &str) {
        let added: Vec<String> = self
            .members
            .iter()
            .filter(|member| {
                let add = self.add.as_ref();
                add.is_some_and(|add| add.is_in(&member.agent.agent_id))
            })
            .map(FirstMember::name)
            .collect();
        if !added.is_empty() {
            println!(
                "{} can read what is written in {group_id} from now on, once they join. You'll get an `on_group_member_joined` alert for each.",
                added.join(", ")
            );
        }
    }

    /// One warning for each agent that wasn't invited, and one for each part of the add that is
    /// missing.
    pub(crate) fn print_warnings(&self, group_id: &str) {
        for member in &self.members {
            let answer = match &member.progress {
                Progress::NotInvited(answer) => answer,
                Progress::Unknown(no_answer) => {
                    crate::cli_eprintln!(
                        "warning: group {group_id} created, but hg didn't say whether {} is invited ({}); run `{}`, which invites it only once",
                        member.name(),
                        reason(no_answer),
                        Self::invite_command(group_id, member)
                    );
                    continue;
                }
                Progress::Invited(_) => continue,
            };
            let (why, command) = self.not_invited(group_id, member, answer.as_ref());
            let why = why
                .map(|err| format!(" ({})", reason(err)))
                .unwrap_or_default();
            let next = command
                .map(|command| format!("; run `{command}`"))
                .unwrap_or_default();
            crate::cli_eprintln!(
                "warning: group {group_id} created, but {} isn't invited{why}{next}",
                member.name()
            );
        }
        let Some(add) = &self.add else {
            return;
        };
        let invited = self.ids(|progress| matches!(progress, Progress::Invited(_)));
        for (what, state) in [
            (
                MissingPart::Agent,
                "these agents are invited, but aren't in the encrypted group of",
            ),
            (
                MissingPart::Device,
                "these agents aren't with all their devices in the encrypted group of",
            ),
            (
                MissingPart::Document,
                "the new members can't read all documents of",
            ),
        ] {
            let missing: Vec<(&String, Missing<'_>)> = invited
                .iter()
                .filter_map(|id| Some((id, add.missing(id)?)))
                .filter(|(_, missing)| missing.what == what)
                .collect();
            let Some((_, first)) = missing.first() else {
                continue;
            };
            let command = if what == MissingPart::Document {
                first.next_command.clone()
            } else {
                Self::add_command(group_id, missing.iter().map(|(id, _)| id.as_str()))
            };
            crate::cli_eprintln!(
                "warning: {state} {group_id} yet ({}); run `{command}`",
                reason(first.error)
            );
        }
    }
}

/// Whether the group has an open invite for the agent, or the agent as a member. `None` when the
/// server doesn't say.
async fn is_invited(ctx: &mut Ctx<'_>, group_id: &str, agent_id: &str) -> Option<bool> {
    let path = format!("/v1/groups/{}", percent_encode(group_id));
    let group = ctx.get_json::<GroupDto>(&path).await.ok()?;
    let mut known = group
        .pending_invite_agent_ids
        .iter()
        .chain(&group.member_agent_ids);
    Some(known.any(|id| id == agent_id))
}
