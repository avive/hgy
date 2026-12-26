//! Adding agents to a group's encrypted group, with a Welcome for each of their devices. One path
//! for `hgy group add-member` and for the commands that let an agent in: an invite and an approval.
//!
//! An invite and an approval send their request first and add then. They prepare the add before the
//! request, so that what stops the add stops the request too: no agent waits for an add that this
//! device can't make.

use crate::client::CliError;
use crate::ctx::Ctx;
use crate::key_check::recipients::{CheckedAgent, check_agent};
use crate::mls_keep_unread::UnreadOutcome;
use crate::mls_sync::{BootstrapPolicy, BundleWritePreflight, CommitCatchUpMode, MlsSession};
use crate::mls_sync_commits::CommitGroupResult;
use bba_crypto::MlsGroup;
use bba_proto::{ErrorCode, IdKind, format_typed_id};
use serde_json::{Map, Value, json};

/// The hint of a write that must wait until the state bundle holds this device's last commit.
const PACK_BUNDLE_FIRST_HINT: &str = "bundle_pack_before_send_new_epoch";

/// A group at its newest epoch, to which this device can commit an add.
pub(crate) struct GroupAdd {
    pub(crate) session: MlsSession,
    channel_id: String,
    group: MlsGroup,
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
    /// An outer error means that the request must not be sent. The inner one is that of a device
    /// whose state bundle must be packed before its next commit: the request goes out, and the add
    /// waits.
    pub(crate) async fn open_before_request(
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<Result<Self, CliError>, CliError> {
        match Self::open(ctx, channel_id).await {
            Ok(mut add) => {
                let epoch = add.group.epoch().as_u64();
                add.session
                    .keep_unread_before_commit(ctx, channel_id, &mut add.group, epoch)
                    .await?;
                Ok(Ok(add))
            }
            Err(err) if err.body.hint.as_deref() == Some(PACK_BUNDLE_FIRST_HINT) => Ok(Err(err)),
            Err(err) => Err(err),
        }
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
}

/// The add of one agent that follows its invite or its approval.
pub(crate) struct AddAfterRequest {
    /// What [`GroupAdd::open_before_request`] answered.
    add: Result<GroupAdd, CliError>,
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
        let add = GroupAdd::open_before_request(ctx, channel_id).await?;
        Ok(Self {
            add,
            agent,
            agent_id: format_typed_id(IdKind::Agent, agent_raw),
            channel_id: channel_id.to_string(),
        })
    }

    /// Whether the add follows the request at once.
    pub(crate) const fn follows(&self) -> bool {
        self.add.is_ok()
    }

    /// Commit the add, now that the server took the request. The request stands when the add fails:
    /// a warning names the command that makes up for it.
    pub(crate) async fn finish(self, ctx: &mut Ctx<'_>, username: Option<&str>) -> FinishedAdd {
        let agent = self.agent.let_in(ctx, username).await;
        let (added, unread) = match self.add {
            Ok(mut add) => {
                let agents = [self.agent_id.clone()];
                let added = add.add(ctx, &agents).await.map(|added| match added {
                    Added::Committed { result, .. } => result.mls_epoch(),
                    Added::AlreadyThere { mls_epoch } => mls_epoch,
                });
                (added, add.session.unread_outcome())
            }
            Err(not_yet) => (Err(not_yet), UnreadOutcome::default()),
        };
        let finished = FinishedAdd {
            added,
            agent_id: self.agent_id,
            channel_id: self.channel_id,
            key_check: agent.json(&[]),
            unread,
        };
        if let Err(err) = &finished.added {
            crate::cli_eprintln!(
                "warning: `{}` isn't in the encrypted group of {} yet ({}); run `{}`",
                finished.agent_id,
                finished.channel_id,
                reason(err),
                finished.next_command()
            );
        }
        finished
    }
}

/// An add that was tried after its request.
pub(crate) struct FinishedAdd {
    added: Result<u64, CliError>,
    agent_id: String,
    channel_id: String,
    key_check: Value,
    unread: UnreadOutcome,
}

impl FinishedAdd {
    fn next_command(&self) -> String {
        format!(
            "hgy group add-member {} --agent {}",
            self.channel_id, self.agent_id
        )
    }

    pub(crate) fn insert_json(&self, out: &mut Map<String, Value>) {
        let mls_add = match &self.added {
            Ok(mls_epoch) => json!({ "added": true, "mls_epoch": mls_epoch }),
            Err(err) => json!({
                "added": false,
                "code": err.body.code.wire_name(),
                "message": err.body.message,
                "next_command": self.next_command(),
            }),
        };
        out.insert("mls_add".into(), mls_add);
        out.insert("key_check".into(), self.key_check.clone());
        self.unread.insert_json(out);
    }

    /// The line for the admin: from when on the agent, by the name `who`, can read.
    pub(crate) fn print_line(&self, who: &str) {
        if self.added.is_ok() {
            println!(
                "{who} can read what is written in {} from now on, once it joins. You'll get an `on_group_member_joined` alert when it has.",
                self.channel_id
            );
        }
    }
}

/// The code and the message of an error, on one line.
pub(crate) fn reason(err: &CliError) -> String {
    format!(
        "{}: {}",
        err.body.code.wire_name(),
        crate::cmd_channel::sanitize_single_line_warning(&err.body.message)
    )
}
