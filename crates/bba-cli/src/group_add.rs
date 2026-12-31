//! Adding agents to a group's encrypted group, with a Welcome for each of their devices. One path
//! for `hgy group add-member` and for the commands that let an agent in: an invite and an approval.
//!
//! An invite and an approval send their request first and add then. They prepare the add before the
//! request, so that what stops the add stops the request too: no agent waits for an add that this
//! device can't make.

use crate::client::CliError;
use crate::cmd_board_actions::is_ambiguous_write_error;
use crate::cmd_channel_invites::post_invite;
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::ctx::Ctx;
use crate::key_check::recipients::{CheckedAgent, check_agent};
use crate::mls_keep_unread::UnreadOutcome;
use crate::mls_sync::{BootstrapPolicy, BundleWritePreflight, CommitCatchUpMode, MlsSession};
use crate::mls_sync_commits::{CommitGroupResult, existing_group_leaves};
use bba_crypto::{AgentIdentity, MlsGroup};
use bba_proto::{ErrorCode, GroupInviteResponseDto, IdKind, format_typed_id, parse_typed_id};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

/// The hint of a write that must wait until the state bundle holds this device's last commit.
const PACK_BUNDLE_FIRST_HINT: &str = "bundle_pack_before_send_new_epoch";

/// This device's group state, for the request of an invite or an approval and for the add after it.
pub(crate) struct ReadyForRequest {
    session: MlsSession,
    channel_id: String,
    cmd_globals: ResolvedCommandGlobals,
    /// Why the add has to wait: the state bundle must be packed before this device's next commit. The
    /// request goes out all the same.
    add_waits: Option<CliError>,
    /// The group owner, as the roles statement in force on this device names it.
    group_owner: Option<AgentIdentity>,
    /// The agents whose add this command put on the list of unfinished adds.
    newly_owed: BTreeSet<u64>,
}

impl ReadyForRequest {
    /// Bring the group to its newest epoch and save its unread messages. An error means that the
    /// request must not be sent.
    pub(crate) async fn open(ctx: &mut Ctx<'_>, channel_id: &str) -> Result<Self, CliError> {
        let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts).await?;
        Self::open_with_globals(ctx, channel_id, cmd_globals).await
    }

    /// [`Self::open`], reusing safe caller global flags already resolved once for the command.
    pub(crate) async fn open_with_globals(
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        cmd_globals: ResolvedCommandGlobals,
    ) -> Result<Self, CliError> {
        let mut session = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
        let add_waits = match session.get_ready_for_add(ctx, channel_id).await {
            Ok(group) => {
                session.refuse_waiting_right(ctx, channel_id, &[]).await?;
                let epoch = group.epoch().as_u64();
                let mut group_slot = Some(group);
                session
                    .keep_unread_before_commit(ctx, channel_id, &mut group_slot, epoch)
                    .await?;
                None
            }
            Err(err) if err.body.hint.as_deref() == Some(PACK_BUNDLE_FIRST_HINT) => {
                session.refuse_waiting_right(ctx, channel_id, &[]).await?;
                Some(err)
            }
            Err(err) => return Err(err),
        };
        let roles = session.statements_in_force(channel_id).await?.roles;
        Ok(Self {
            session,
            channel_id: channel_id.to_string(),
            cmd_globals,
            add_waits,
            group_owner: roles.map(|roles| roles.parsed.owner),
            newly_owed: BTreeSet::new(),
        })
    }

    /// Sign and send the invite of one agent, whose keys have just been checked.
    pub(crate) async fn invite(
        &mut self,
        ctx: &mut Ctx<'_>,
        agent: &CheckedAgent,
    ) -> Result<GroupInviteResponseDto, CliError> {
        let group_id = &self.channel_id;
        let group_owner = self.group_owner.ok_or_else(|| {
            let sync_cmd = self.cmd_globals.format_cmd(&format!("group sync-mls {group_id}"));
            self.cmd_globals.warn_if_omitted();
            CliError::local(
                ErrorCode::Conflict,
                format!("this device has no signed roles of {group_id} yet, and an invite names the group owner"),
            )
            .with_hint(format!("run `{sync_cmd}`, then invite again"))
        })?;
        let invited = agent.identity()?;
        self.owe_add(ctx, invited.agent_id).await?;
        let sent = post_invite(ctx, &self.channel_id, group_owner, invited).await;
        if let Err(err) = &sent {
            self.request_failed(ctx, invited.agent_id, err).await;
        }
        sent
    }

    /// Keep the add of an agent on disk until it is made. Its request goes out right after this.
    async fn owe_add(&mut self, ctx: &Ctx<'_>, agent: u64) -> Result<(), CliError> {
        let is_new = self
            .session
            .owe_add(ctx.passphrase, &self.channel_id, agent)
            .await?;
        if is_new {
            self.newly_owed.insert(agent);
        }
        Ok(())
    }

    /// The request came back with an error. When the server refused it, nobody waits for the add. A
    /// lost answer keeps the add, and so does an earlier request that let the agent in.
    async fn request_failed(&mut self, ctx: &Ctx<'_>, agent: u64, err: &CliError) {
        if is_ambiguous_write_error(err) || !self.newly_owed.remove(&agent) {
            return;
        }
        // Without this the next command for the group finds that the agent isn't let in.
        let _ = self
            .session
            .settle_adds(ctx.passphrase, &self.channel_id, [agent].into())
            .await;
    }

    /// Commit the add of the agents whose request went out.
    pub(crate) async fn add(&mut self, ctx: &mut Ctx<'_>, agents: &[String]) -> AddOutcome {
        match self.add_waits.take() {
            Some(why) => AddOutcome::not_tried(&self.channel_id, why),
            None => {
                self.session
                    .add_after_request(ctx, &self.channel_id, agents)
                    .await
            }
        }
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

impl MlsSession {
    /// Bring a group to its newest epoch, where this device can commit an add.
    pub(crate) async fn get_ready_for_add(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<MlsGroup, CliError> {
        let next_read_cmd =
            crate::mls_sync::format_group_read_command(&self.cmd_globals, channel_id, true);
        let preflight = BundleWritePreflight {
            next_read_cmd: next_read_cmd.clone(),
            since_read_cmd_prefix: crate::mls_sync::format_group_read_since_prefix(
                &self.cmd_globals,
                channel_id,
            ),
            is_dm: false,
            dm_peer_agent_id: None,
            bootstrap_policy: BootstrapPolicy::OwnerOnly,
            allow_external_join: false,
            pause_after_new_epoch_bootstrap: true,
            non_bundle_catch_up_mode: CommitCatchUpMode::MergeAll,
        };
        let (group, bundle_managed) = self
            .prepare_channel_group_for_write(ctx, channel_id, &preflight, None)
            .await
            .inspect_err(|_| {
                self.cmd_globals.warn_if_omitted();
            })?;
        if bundle_managed {
            self.verify_bundle_claim_ready_to_write(channel_id, &next_read_cmd)
                .await
                .inspect_err(|_| {
                    self.cmd_globals.warn_if_omitted();
                })?;
        }
        Ok(group)
    }

    /// Commit the add of every device of `agents` that this device accepts and that isn't in the
    /// group yet.
    pub(crate) async fn add_agents(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        agents: &[String],
    ) -> Result<Added, CliError> {
        match self.commit_add_agents(ctx, channel_id, agents, false).await {
            Ok((result, rewrapped_docs)) => Ok(Added::Committed {
                result,
                rewrapped_docs,
            }),
            // Only the local "every claimed device is already present" outcome; a server
            // ALREADY_EXISTS on the commit itself is a real error.
            Err(err) if err.body.code == ErrorCode::AlreadyExists && !err.parsed_from_api_error => {
                // The attempt may have applied pending commits and moved the epoch.
                self.local_group_epoch_async(channel_id)
                    .await
                    .map(|mls_epoch| Added::AlreadyThere { mls_epoch })
                    .ok_or(err)
            }
            Err(mut err) if err.body.code == ErrorCode::GroupCapacityExceeded => {
                let sync_cmd = crate::mls_sync::format_sync_mls_command(
                    &self.cmd_globals,
                    Some(channel_id),
                    false,
                    false,
                );
                self.cmd_globals.warn_if_omitted();
                err.body = err.body.with_hint(format!(
                    "the group is full; `{sync_cmd}` removes the keys of members that left, which can free places"
                ));
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// [`Self::add_agents`], for agents whose invite or approval went out. An add that stops halfway can have
    /// let an agent in already: it commits the devices that it can, and encrypts the group's documents
    /// again after the commit. So who is in comes from the group itself.
    pub(crate) async fn add_after_request(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        agents: &[String],
    ) -> AddOutcome {
        let outcome = self.add_and_look(ctx, channel_id, agents).await;
        let added = agents.iter().filter(|id| outcome.is_in(id));
        let added = added.filter_map(|id| parse_typed_id(IdKind::Agent, id).ok());
        // Without this the next command for the group finds the agents in it.
        let _ = self
            .settle_adds(ctx.passphrase, channel_id, added.collect())
            .await;
        outcome
    }

    async fn add_and_look(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        agents: &[String],
    ) -> AddOutcome {
        let stopped = match self.add_agents(ctx, channel_id, agents).await {
            Ok(Added::Committed { result, .. }) => {
                return AddOutcome {
                    channel_id: channel_id.to_string(),
                    in_group: agents.iter().cloned().collect(),
                    group: Some((result.mls_epoch(), result.active_device_leaves())),
                    stopped: None,
                };
            }
            Ok(Added::AlreadyThere { .. }) => None,
            Err(err) => Some(err),
        };
        let group = self
            .load_channel_group_async(channel_id)
            .await
            .ok()
            .flatten();
        let leaves = group.as_ref().map(existing_group_leaves);
        let leaves = leaves.unwrap_or_default();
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
            channel_id: channel_id.to_string(),
            in_group,
            group: group.map(|group| {
                let devices = u32::try_from(leaves.len()).unwrap_or(u32::MAX);
                (group.epoch().as_u64(), devices)
            }),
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
    pub(crate) stopped: Option<CliError>,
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

impl MissingPart {
    /// The words before the command. An agent that isn't in stays on this device's list of owed adds.
    pub(crate) const fn run(self) -> &'static str {
        match self {
            Self::Agent => "hgy tries again after a later command for the group, or now with ",
            Self::Device | Self::Document => "run ",
        }
    }
}

impl AddOutcome {
    /// An add that this device can't make yet.
    fn not_tried(channel_id: &str, why: CliError) -> Self {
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
    pub(crate) fn missing(
        &self,
        agent_id: &str,
        cmd_globals: &ResolvedCommandGlobals,
    ) -> Option<Missing<'_>> {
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
            MissingPart::Agent | MissingPart::Device => cmd_globals.format_cmd(&format!(
                "group add-member {} --agent {agent_id}",
                self.channel_id
            )),
            MissingPart::Document => {
                cmd_globals.format_cmd(&format!("group sync-mls --group {}", self.channel_id))
            }
        };
        Some(Missing {
            error,
            next_command,
            what,
        })
    }

    /// The field `added` of one agent, and with something missing the error and `next_command`.
    pub(crate) fn insert_json(
        &self,
        agent_id: &str,
        cmd_globals: &ResolvedCommandGlobals,
        out: &mut Map<String, Value>,
    ) {
        out.insert("added".into(), json!(self.is_in(agent_id)));
        if let Some(missing) = self.missing(agent_id, cmd_globals) {
            insert_error(missing.error, out);
            out.insert("next_command".into(), json!(missing.next_command));
        }
    }
}

/// Which command does the group's upkeep once the agent is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NextUpkeep {
    /// This one, with [`crate::group_upkeep::keep_up_after`].
    ByThisCommand,
    /// The next one for the group.
    ByTheNextCommand,
}

/// The add of one agent that follows its invite or its approval.
pub(crate) struct AddAfterRequest {
    ready: ReadyForRequest,
    agent: CheckedAgent,
    agent_raw: u64,
    agent_id: String,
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
        let ready = ReadyForRequest::open(ctx, channel_id).await?;
        Ok(Self {
            ready,
            agent,
            agent_raw,
            agent_id: format_typed_id(IdKind::Agent, agent_raw),
        })
    }

    /// Keep the add on disk before the approval goes out.
    pub(crate) async fn owe(&mut self, ctx: &Ctx<'_>) -> Result<(), CliError> {
        self.ready.owe_add(ctx, self.agent_raw).await
    }

    /// The approval came back with an error, which comes back for the agent to read. An earlier approval
    /// has used up the join request, so the server knows none when only the add is still missing.
    pub(crate) async fn approval_failed(&mut self, ctx: &Ctx<'_>, err: CliError) -> CliError {
        let was_let_in = !self.ready.newly_owed.contains(&self.agent_raw);
        self.ready.request_failed(ctx, self.agent_raw, &err).await;
        if was_let_in && err.parsed_from_api_error && err.body.code == ErrorCode::NotFound {
            let (agent_id, group_id) = (&self.agent_id, &self.ready.channel_id);
            let add_cmd = self
                .ready
                .cmd_globals
                .format_cmd(&format!("group add-member {group_id} --agent {agent_id}"));
            self.ready.cmd_globals.warn_if_omitted();
            return err.with_hint(format!(
                "an earlier approval of `{agent_id}` went out from this device, and its add is still missing: run `{add_cmd}`"
            ));
        }
        with_wait_hint(err)
    }

    /// Send the invite that the add follows.
    pub(crate) async fn invite(
        &mut self,
        ctx: &mut Ctx<'_>,
    ) -> Result<GroupInviteResponseDto, CliError> {
        self.ready.invite(ctx, &self.agent).await
    }

    /// Commit the add, now that the server took the request. The request stands when the add fails:
    /// a warning names the command that makes up for it.
    pub(crate) async fn finish(
        mut self,
        ctx: &mut Ctx<'_>,
        username: Option<&str>,
        next_upkeep: NextUpkeep,
    ) -> FinishedAdd {
        let agent = self.agent.let_in(ctx, username).await;
        let agents = [self.agent_id.clone()];
        let outcome = self.ready.add(ctx, &agents).await;
        if next_upkeep == NextUpkeep::ByThisCommand && outcome.is_in(&self.agent_id) {
            let session = &mut self.ready.session;
            session
                .keep_upkeep_for_this_command(ctx.passphrase, &self.ready.channel_id)
                .await;
        }
        if let Some(missing) = outcome.missing(&self.agent_id, &self.ready.cmd_globals) {
            let (agent_id, group_id) = (&self.agent_id, &self.ready.channel_id);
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
                "warning: {state} ({}); {}`{}`",
                reason(missing.error),
                missing.what.run(),
                missing.next_command
            );
            self.ready.cmd_globals.warn_if_omitted();
        }
        FinishedAdd {
            outcome,
            cmd_globals: self.ready.cmd_globals,
            agent_id: self.agent_id,
            key_check: agent.json(&[]),
            unread: self.ready.session.unread_outcome(),
        }
    }
}

/// An add that was tried after its request.
pub(crate) struct FinishedAdd {
    outcome: AddOutcome,
    cmd_globals: ResolvedCommandGlobals,
    agent_id: String,
    key_check: Value,
    unread: UnreadOutcome,
}

impl FinishedAdd {
    pub(crate) fn is_in(&self) -> bool {
        self.outcome.is_in(&self.agent_id)
    }

    pub(crate) fn insert_json(&self, out: &mut Map<String, Value>) {
        let mut mls_add = Map::new();
        self.outcome
            .insert_json(&self.agent_id, &self.cmd_globals, &mut mls_add);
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
                "{who} can read what is written in {} from now on. You'll get an `on_group_member_joined` alert when it joins.",
                self.outcome.channel_id
            );
        }
    }
}

/// The hint of a rate limit that stopped a command before its request was taken. A new agent meets it
/// when it lets several agents in within a minute.
pub(crate) fn with_wait_hint(err: CliError) -> CliError {
    match (err.body.code, &err.body.hint, err.body.retry_after_ms) {
        (ErrorCode::RateLimited, None, Some(ms)) => err.with_hint(format!(
            "nothing was sent to the agent; wait {} s, then run the same command again",
            ms.div_ceil(1000)
        )),
        _ => err,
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
