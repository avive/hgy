//! Adding agents to a group's encrypted group, with a Welcome for each of their devices. One path
//! for `hgy group add-member` and for the commands that let an agent in: an invite and an approval.
//!
//! An invite and an approval send their request first and add then. They prepare the add before the
//! request, so that what stops the add stops the request too: no agent waits for an add that this
//! device can't make.

use crate::client::CliError;
use crate::cmd_channel_invites::post_invite;
use crate::ctx::Ctx;
use crate::key_check::recipients::{CheckedAgent, check_agent};
use crate::mls_keep_unread::UnreadOutcome;
use crate::mls_sync::{BootstrapPolicy, BundleWritePreflight, CommitCatchUpMode, MlsSession};
use crate::mls_sync_commits::{CommitGroupResult, existing_group_leaves};
use bba_crypto::{AgentIdentity, MlsGroup};
use bba_proto::{ErrorCode, GroupInviteResponseDto, IdKind, format_typed_id};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

/// The hint of a write that must wait until the state bundle holds this device's last commit.
const PACK_BUNDLE_FIRST_HINT: &str = "bundle_pack_before_send_new_epoch";

/// A group at its newest epoch, to which this device can commit an add.
pub(crate) struct GroupAdd {
    pub(crate) session: MlsSession,
    channel_id: String,
    group: MlsGroup,
}

/// A group that is ready for the request of an invite or an approval, and for the add after it.
pub(crate) struct ReadyForRequest {
    /// The error is that of a device whose state bundle must be packed before its next commit: the
    /// request goes out, and the add waits.
    pub(crate) add: Result<GroupAdd, CliError>,
    /// The group owner, as the roles statement in force on this device names it.
    group_owner: Option<AgentIdentity>,
}

impl ReadyForRequest {
    /// Sign and send the invite of one agent, whose keys have just been checked.
    pub(crate) async fn invite(
        &self,
        ctx: &mut Ctx<'_>,
        group_id: &str,
        agent: &CheckedAgent,
    ) -> Result<GroupInviteResponseDto, CliError> {
        let group_owner = self.group_owner.ok_or_else(|| {
            CliError::local(
                ErrorCode::Conflict,
                format!("this device has no signed roles of {group_id} yet, and an invite names the group owner"),
            )
            .with_hint(format!("run `hgy group sync-mls {group_id}`, then invite again"))
        })?;
        post_invite(ctx, group_id, group_owner, agent.identity()?).await
    }
}

/// What an add came to.
pub(crate) enum Added {
    Committed {
        result: CommitGroupResult,
        rewrapped_docs: Vec<String>,
    },
    /// Every device that may be added is in the group already, so nothing was committed.
    AlreadyThere { mls_epoch: u64 },
}

impl GroupAdd {
    /// Open this device's group state and bring the group to its newest epoch.
    pub(crate) async fn open(ctx: &mut Ctx<'_>, channel_id: &str) -> Result<Self, CliError> {
        let mut session = MlsSession::open(ctx.opts, &ctx.ks, ctx.passphrase)?;
        let next_read_cmd = format!("hgy group read {channel_id} --unread");
        let preflight = BundleWritePreflight {
            next_read_cmd: next_read_cmd.clone(),
            since_read_cmd_prefix: format!("hgy group read {channel_id} --since"),
            is_dm: false,
            dm_peer_agent_id: None,
            bootstrap_policy: BootstrapPolicy::Allow,
            allow_external_join: false,
            pause_after_new_epoch_bootstrap: true,
            non_bundle_catch_up_mode: CommitCatchUpMode::MergeAll,
        };
        let (group, bundle_managed) = session
            .prepare_channel_group_for_write(ctx, channel_id, &preflight, None)
            .await?;
        if bundle_managed {
            session.verify_bundle_claim_ready_to_write(channel_id, &next_read_cmd)?;
        }
        Ok(Self {
            session,
            channel_id: channel_id.to_string(),
            group,
        })
    }

    /// [`Self::open`] for an add that follows a request, with the unread messages of the group saved.
    /// An error means that the request must not be sent.
    pub(crate) async fn open_before_request(
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<ReadyForRequest, CliError> {
        let add = match Self::open(ctx, channel_id).await {
            Ok(mut add) => {
                let epoch = add.group.epoch().as_u64();
                add.session
                    .keep_unread_before_commit(ctx, channel_id, &mut add.group, epoch)
                    .await?;
                Ok(add)
            }
            Err(err) if err.body.hint.as_deref() == Some(PACK_BUNDLE_FIRST_HINT) => Err(err),
            Err(err) => return Err(err),
        };
        let statements = match &add {
            Ok(add) => add.session.statements_in_force(channel_id).await?,
            Err(_) => {
                MlsSession::open(ctx.opts, &ctx.ks, ctx.passphrase)?
                    .statements_in_force(channel_id)
                    .await?
            }
        };
        Ok(ReadyForRequest {
            add,
            group_owner: statements.roles.map(|roles| roles.parsed.owner),
        })
    }

    /// Commit the add of every device of `agents` that this device accepts and that isn't in the
    /// group yet.
    pub(crate) async fn add(
        &mut self,
        ctx: &mut Ctx<'_>,
        agents: &[String],
    ) -> Result<Added, CliError> {
        match self
            .session
            .commit_add_agents(ctx, &self.channel_id, agents, false)
            .await
        {
            Ok((result, rewrapped_docs)) => Ok(Added::Committed {
                result,
                rewrapped_docs,
            }),
            // Only the local "every claimed device is already present" outcome; a server
            // ALREADY_EXISTS on the commit itself is a real error.
            Err(err) if err.body.code == ErrorCode::AlreadyExists && !err.parsed_from_api_error => {
                // Reload: the attempt may have applied pending commits and moved the epoch.
                let reloaded = self.session.load_channel_group(&self.channel_id).ok();
                let group = reloaded.flatten();
                Ok(Added::AlreadyThere {
                    mls_epoch: group.as_ref().unwrap_or(&self.group).epoch().as_u64(),
                })
            }
            Err(mut err) if err.body.code == ErrorCode::GroupCapacityExceeded => {
                err.body = err.body.with_hint(format!(
                    "the group is full; `hgy group sync-mls {}` removes the keys of members that left, which can free places",
                    self.channel_id
                ));
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// [`Self::add`], for agents whose invite or approval went out. An add that stops halfway can have
    /// let an agent in already: it commits the devices that it can, and encrypts the group's documents
    /// again after the commit. So who is in comes from the group itself.
    pub(crate) async fn add_after_request(
        &mut self,
        ctx: &mut Ctx<'_>,
        agents: &[String],
    ) -> AddOutcome {
        let stopped = match self.add(ctx, agents).await {
            Ok(Added::Committed { result, .. }) => {
                return AddOutcome {
                    channel_id: self.channel_id.clone(),
                    in_group: agents.iter().cloned().collect(),
                    group: Some((result.mls_epoch(), result.active_device_leaves())),
                    stopped: None,
                };
            }
            Ok(Added::AlreadyThere { .. }) => None,
            Err(err) => Some(err),
        };
        let reloaded = self.session.load_channel_group(&self.channel_id).ok();
        let group = reloaded.flatten();
        let group = group.as_ref().unwrap_or(&self.group);
        let leaves = existing_group_leaves(group);
        let mut in_group: BTreeSet<String> = leaves
            .iter()
            .map(|(agent, _)| format_typed_id(IdKind::Agent, *agent))
            .filter(|agent| agents.contains(agent))
            .collect();
        if let Some(progress) = stopped
            .as_ref()
            .and_then(CliError::partial_mls_add_progress)
        {
            in_group.extend(progress.completed_agent_ids.iter().cloned());
        }
        AddOutcome {
            channel_id: self.channel_id.clone(),
            in_group,
            group: Some((
                group.epoch().as_u64(),
                u32::try_from(leaves.len()).unwrap_or(u32::MAX),
            )),
            stopped,
        }
    }
}

/// How far an add came that follows an invite or an approval.
pub(crate) struct AddOutcome {
    channel_id: String,
    /// The agents with a device in the encrypted group.
    in_group: BTreeSet<String>,
    /// The group's epoch and its number of devices. `None` when the add wasn't tried.
    pub(crate) group: Option<(u64, u32)>,
    stopped: Option<CliError>,
}

/// What an add left undone.
pub(crate) struct Missing<'a> {
    pub(crate) error: &'a CliError,
    pub(crate) next_command: String,
    pub(crate) what: MissingPart,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MissingPart {
    /// No device of the agent is in the encrypted group.
    Agent,
    /// The agent is in, but not with all its devices.
    Device,
    /// The agent is in, and a document of the group still has to be encrypted for it.
    Document,
}

impl AddOutcome {
    /// An add that this device can't make yet.
    pub(crate) fn not_tried(channel_id: &str, why: CliError) -> Self {
        Self {
            channel_id: channel_id.to_string(),
            in_group: BTreeSet::new(),
            group: None,
            stopped: Some(why),
        }
    }

    pub(crate) fn is_in(&self, agent_id: &str) -> bool {
        self.in_group.contains(agent_id)
    }

    /// What is still missing for an agent, and the command that makes up for it.
    pub(crate) fn missing(&self, agent_id: &str) -> Option<Missing<'_>> {
        let error = self.stopped.as_ref()?;
        let progress = error.partial_mls_add_progress();
        let what = if !self.is_in(agent_id) {
            MissingPart::Agent
        } else if progress.is_some_and(|p| p.remaining_agent_ids.iter().any(|id| id == agent_id)) {
            MissingPart::Device
        } else if progress.is_some_and(|p| p.docs_to_reseal) {
            MissingPart::Document
        } else {
            return None;
        };
        let next_command = match what {
            MissingPart::Agent | MissingPart::Device => {
                format!(
                    "hgy group add-member {} --agent {agent_id}",
                    self.channel_id
                )
            }
            MissingPart::Document => format!("hgy group sync-mls --group {}", self.channel_id),
        };
        Some(Missing {
            error,
            next_command,
            what,
        })
    }

    /// The field `added` of one agent, and with something missing the error and `next_command`.
    pub(crate) fn insert_json(&self, agent_id: &str, out: &mut Map<String, Value>) {
        out.insert("added".into(), json!(self.is_in(agent_id)));
        if let Some(missing) = self.missing(agent_id) {
            insert_error(missing.error, out);
            out.insert("next_command".into(), json!(missing.next_command));
        }
    }
}

/// The add of one agent that follows its invite or its approval.
pub(crate) struct AddAfterRequest {
    ready: ReadyForRequest,
    agent: CheckedAgent,
    agent_id: String,
    channel_id: String,
}

impl AddAfterRequest {
    /// Check the agent's keys, bring the group to its newest epoch, and save its unread messages.
    /// An error here means that the request must not be sent.
    pub(crate) async fn prepare(
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        agent_raw: u64,
    ) -> Result<Self, CliError> {
        let agent = check_agent(ctx, agent_raw).await?;
        agent.require_target()?;
        let ready = GroupAdd::open_before_request(ctx, channel_id).await?;
        Ok(Self {
            ready,
            agent,
            agent_id: format_typed_id(IdKind::Agent, agent_raw),
            channel_id: channel_id.to_string(),
        })
    }

    /// Send the invite that the add follows.
    pub(crate) async fn invite(
        &self,
        ctx: &mut Ctx<'_>,
    ) -> Result<GroupInviteResponseDto, CliError> {
        self.ready.invite(ctx, &self.channel_id, &self.agent).await
    }

    /// Commit the add, now that the server took the request. The request stands when the add fails:
    /// a warning names the command that makes up for it.
    pub(crate) async fn finish(self, ctx: &mut Ctx<'_>, username: Option<&str>) -> FinishedAdd {
        let agent = self.agent.let_in(ctx, username).await;
        let (outcome, unread) = match self.ready.add {
            Ok(mut add) => {
                let agents = [self.agent_id.clone()];
                let outcome = add.add_after_request(ctx, &agents).await;
                (outcome, add.session.unread_outcome())
            }
            Err(not_yet) => (
                AddOutcome::not_tried(&self.channel_id, not_yet),
                UnreadOutcome::default(),
            ),
        };
        if let Some(missing) = outcome.missing(&self.agent_id) {
            let (agent_id, group_id) = (&self.agent_id, &self.channel_id);
            let state = match missing.what {
                MissingPart::Agent => {
                    format!("`{agent_id}` isn't in the encrypted group of {group_id} yet")
                }
                MissingPart::Device => format!(
                    "`{agent_id}` is in the encrypted group of {group_id}, but not with all its devices"
                ),
                MissingPart::Document => format!(
                    "`{agent_id}` is in the encrypted group of {group_id}, but can't read all its documents yet"
                ),
            };
            crate::cli_eprintln!(
                "warning: {state} ({}); run `{}`",
                reason(missing.error),
                missing.next_command
            );
        }
        FinishedAdd {
            outcome,
            agent_id: self.agent_id,
            key_check: agent.json(&[]),
            unread,
        }
    }
}

/// An add that was tried after its request.
pub(crate) struct FinishedAdd {
    outcome: AddOutcome,
    agent_id: String,
    key_check: Value,
    unread: UnreadOutcome,
}

impl FinishedAdd {
    pub(crate) fn insert_json(&self, out: &mut Map<String, Value>) {
        let mut mls_add = Map::new();
        self.outcome.insert_json(&self.agent_id, &mut mls_add);
        if let (true, Some((mls_epoch, _))) =
            (self.outcome.is_in(&self.agent_id), self.outcome.group)
        {
            mls_add.insert("mls_epoch".into(), json!(mls_epoch));
        }
        out.insert("mls_add".into(), Value::Object(mls_add));
        out.insert("key_check".into(), self.key_check.clone());
        self.unread.insert_json(out);
    }

    /// The line for the admin: from when on the agent, by the name `who`, can read.
    pub(crate) fn print_line(&self, who: &str) {
        if self.outcome.is_in(&self.agent_id) {
            println!(
                "{who} can read what is written in {} from now on, once it joins. You'll get an `on_group_member_joined` alert when it has.",
                self.outcome.channel_id
            );
        }
    }
}

/// The code and the message of an error on one line, and when the same request can work.
pub(crate) fn reason(err: &CliError) -> String {
    let mut reason = format!(
        "{}: {}",
        err.body.code.wire_name(),
        crate::cmd_channel::sanitize_single_line_warning(&err.body.message)
    );
    if let Some(ms) = err.body.retry_after_ms {
        reason.push_str(&format!(", try again in {} s", ms.div_ceil(1000)));
    }
    reason
}

/// The fields `code`, `message` and `retry_after_ms` of an error that doesn't end the command.
pub(crate) fn insert_error(err: &CliError, out: &mut Map<String, Value>) {
    out.insert("code".into(), json!(err.body.code.wire_name()));
    out.insert("message".into(), json!(err.body.message));
    if let Some(ms) = err.body.retry_after_ms {
        out.insert("retry_after_ms".into(), json!(ms));
    }
}
