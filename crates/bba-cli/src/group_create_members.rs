//! The agents that `hgy group create --member` names: once the group exists, one invite for each of
//! them, then one add for all.
//!
//! The group stands whatever happens to its invites. The output says who was invited and who wasn't,
//! and names the command for the rest.

use crate::client::CliError;
use crate::cmd_channel_invites::post_invite;
use crate::ctx::Ctx;
use crate::group_add::{Added, GroupAdd, reason};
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
    /// Its invite is there. `added` says whether it is in the encrypted group too.
    Invited { sent: SentTo, added: bool },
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
    /// Why agents that are invited weren't added.
    add_failed: Option<CliError>,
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
            add_failed: None,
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
            match post_invite(ctx, group_id, &member.agent.agent_id).await {
                Ok(_) => {
                    member.agent.remember(ctx).await;
                    let name = member.agent.username.as_deref();
                    let sent = member.keys.let_in(ctx, name).await;
                    member.progress = Progress::Invited { sent, added: false };
                }
                // A refusal can be about this agent alone, also a rate limit: an agent that has just
                // declined an invite gets no other one for a while.
                Err(err) if err.parsed_from_api_error => {
                    member.progress = Progress::NotInvited(Some(err));
                }
                Err(no_answer) => {
                    self.invites_stopped = Some(no_answer);
                    break;
                }
            }
        }
        let invited = self.ids(|progress| matches!(progress, Progress::Invited { .. }));
        if invited.is_empty() {
            return;
        }
        let added = match add {
            Ok(mut add) => add.add(ctx, &invited).await,
            Err(not_yet) => Err(not_yet),
        };
        let now_in = match added {
            Ok(Added::Committed { .. } | Added::AlreadyThere { .. }) => invited,
            Err(err) => {
                let completed = err
                    .partial_mls_add_progress()
                    .map(|progress| progress.completed_agent_ids.clone());
                self.add_failed = Some(err);
                completed.unwrap_or_default()
            }
        };
        for member in &mut self.members {
            if let Progress::Invited { added, .. } = &mut member.progress {
                *added = now_in.contains(&member.agent.agent_id);
            }
        }
    }

    fn ids(&self, wanted: impl Fn(&Progress) -> bool) -> Vec<String> {
        self.members
            .iter()
            .filter(|member| wanted(&member.progress))
            .map(|member| member.agent.agent_id.clone())
            .collect()
    }

    /// Bring the server's answer to the `create` up to the invites that went out after it.
    pub(crate) fn show_invites(&self, group: &mut GroupDto) {
        group.pending_invite_agent_ids =
            self.ids(|progress| !matches!(progress, Progress::NotInvited(_)));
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
            again.then(|| {
                format!(
                    "hgy group invite {group_id} --agent {}",
                    member.agent.agent_id
                )
            }),
        )
    }

    fn add_command(group_id: &str, agent_ids: &[String]) -> String {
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
                let mut entry = json!({ "agent_id": agent_id, "invited": false, "added": false });
                let (error, next_command) = match &member.progress {
                    Progress::Invited { sent, added } => {
                        entry["invited"] = json!(true);
                        entry["added"] = json!(added);
                        entry["key_check"] = sent.json(&[]);
                        if *added {
                            (None, None)
                        } else {
                            let command =
                                Self::add_command(group_id, std::slice::from_ref(agent_id));
                            (self.add_failed.as_ref(), Some(command))
                        }
                    }
                    Progress::NotInvited(answer) => {
                        self.not_invited(group_id, member, answer.as_ref())
                    }
                };
                if let (Some(err), Some(entry)) = (error, entry.as_object_mut()) {
                    entry.insert("code".into(), json!(err.body.code.wire_name()));
                    entry.insert("message".into(), json!(err.body.message));
                }
                if let (Some(command), Some(entry)) = (next_command, entry.as_object_mut()) {
                    entry.insert("next_command".into(), json!(command));
                }
                entry
            })
            .collect();
        out.insert("member_invites".into(), Value::Array(members));
    }

    /// The line for the owner: from when on the added agents can read.
    pub(crate) fn print_line(&self, group_id: &str) {
        let added: Vec<String> = self
            .members
            .iter()
            .filter(|member| matches!(member.progress, Progress::Invited { added: true, .. }))
            .map(FirstMember::name)
            .collect();
        if !added.is_empty() {
            println!(
                "{} can read what is written in {group_id} from now on, once they join. You'll get an `on_group_member_joined` alert for each.",
                added.join(", ")
            );
        }
    }

    /// One warning for each agent that wasn't invited, and one for those that weren't added.
    pub(crate) fn print_warnings(&self, group_id: &str) {
        for member in &self.members {
            let Progress::NotInvited(answer) = &member.progress else {
                continue;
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
        let waiting =
            self.ids(|progress| matches!(progress, Progress::Invited { added: false, .. }));
        if let (Some(err), false) = (&self.add_failed, waiting.is_empty()) {
            crate::cli_eprintln!(
                "warning: these agents are invited, but aren't in the encrypted group of {group_id} yet ({}); run `{}`",
                reason(err),
                Self::add_command(group_id, &waiting)
            );
        }
    }
}
