//! The adds that this device still owes: its invite or its approval went out, and the add of the agent
//! didn't go through. `hgy` makes them at a later command for the group.
//!
//! The list is this device's own. hg says who is invited or approved too, and nobody is added because
//! hg says so: it could name an agent of its own. What hg says only ends an add, or makes a line for
//! this device's owner.

use crate::client::CliError;
use crate::ctx::Ctx;
use crate::group_add::reason;
use crate::mls_statements::ShownStatements;
use crate::mls_sync::MlsSession;
use crate::mls_sync_commits::existing_group_leaves;
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_proto::{ErrorCode, IdKind, format_typed_id};
use std::collections::{BTreeSet, VecDeque};

/// The most adds that a device remembers for one group. The invite or the approval of one more still
/// names the command that adds its agent.
const MAX_UNFINISHED_ADDS: usize = 256;

/// How the adds of one run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwedAdds {
    /// Nothing is left, or what is left waits for the device's own agent.
    Done,
    /// Messages have to be read first.
    LeftForUnread,
    /// It was reported on stderr, and is worth another try soon.
    Failed,
}

fn agent_ids(agents: &[u64]) -> Vec<String> {
    let typed = agents.iter().map(|id| format_typed_id(IdKind::Agent, *id));
    typed.collect()
}

/// Whether another try would end in the same way: the agent's keys have to be accepted first, or it
/// isn't let in any more.
fn is_refused_for_good(error: &CliError) -> bool {
    let code = error.body.code;
    code == ErrorCode::KeyCheckFailed
        || (error.parsed_from_api_error && code == ErrorCode::Forbidden)
}

fn tell(level: StderrLevel, code: &'static str, line: &str) {
    emit_structured(level, Some(code), line, None, &format!("hgy: {line}"));
}

impl MlsSession {
    /// Remember the add of an agent before the request that lets it in goes out. A command that stops
    /// in between leaves the add to the next one. Says whether the agent is new on the list: an earlier
    /// request may have let it in already.
    pub(crate) async fn owe_add(
        &mut self,
        passphrase: &[u8],
        channel_id: &str,
        agent: u64,
    ) -> Result<bool, CliError> {
        let owed = self.statements_record(channel_id).await?.unfinished_adds;
        if owed.contains(&agent) || owed.len() >= MAX_UNFINISHED_ADDS {
            return Ok(false);
        }
        self.change_statements_record(passphrase, channel_id, move |kept| {
            kept.unfinished_adds.push(agent);
            // The next command for the group makes it, without waiting for the hour.
            kept.next_check_at_ms = 0;
        })
        .await?;
        Ok(true)
    }

    /// Forget adds that are done or that nobody waits for any more.
    pub(crate) async fn settle_adds(
        &mut self,
        passphrase: &[u8],
        channel_id: &str,
        over: BTreeSet<u64>,
    ) -> Result<(), CliError> {
        self.change_statements_record(passphrase, channel_id, move |kept| {
            kept.unfinished_adds.retain(|agent| !over.contains(agent));
        })
        .await
    }

    /// The agents that this device let in and that it still has to add. An agent that is in the group,
    /// left it, or whose invite ended is taken off the list.
    pub(crate) async fn owed_adds(
        &mut self,
        passphrase: &[u8],
        channel_id: &str,
        shown: &ShownStatements,
    ) -> Result<Vec<u64>, CliError> {
        let mut owed = self.statements_record(channel_id).await?.unfinished_adds;
        if owed.is_empty() {
            return Ok(owed);
        }
        let group = self.load_channel_group_async(channel_id).await?;
        let leaves = group.as_ref().map(existing_group_leaves);
        let mut over: BTreeSet<u64> = leaves
            .into_iter()
            .flatten()
            .map(|(agent, _)| agent)
            .collect();
        if let Some(let_in) = &shown.let_in {
            over.extend(owed.iter().filter(|agent| !let_in.contains(agent)));
        }
        owed.retain(|agent| !over.contains(agent));
        self.settle_adds(passphrase, channel_id, over).await?;
        Ok(owed)
    }

    /// Make the adds that this device still owes in a group. The keys of ended invites are removed
    /// before, so that they don't take the places of the new devices.
    pub(crate) async fn make_owed_adds(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        owed: Vec<u64>,
        shown: &ShownStatements,
        commits_left: &mut usize,
    ) -> Result<OwedAdds, CliError> {
        // hg refuses a whole commit for one agent that isn't let in any more. Where it doesn't say who
        // is, as in a followers-only stream, each agent gets a commit of its own.
        let mut batches: VecDeque<Vec<u64>> = match shown.let_in {
            Some(_) => [owed].into(),
            None => owed.into_iter().map(|agent| vec![agent]).collect(),
        };
        let mut ended = OwedAdds::Done;
        while *commits_left > 0
            && let Some(batch) = batches.pop_front()
        {
            if self.has_unread_group_messages(ctx, channel_id).await? {
                return Ok(OwedAdds::LeftForUnread);
            }
            self.prepare_bundle_for_commit(ctx, channel_id).await?;
            let ids = agent_ids(&batch);
            let outcome = self.add_after_request(ctx, channel_id, &ids).await;
            *commits_left -= 1;
            for id in ids.iter().filter(|id| outcome.is_in(id)) {
                let line = format!(
                    "`{id}` was let into {channel_id} before, and is added now. It can read what is written there from now on."
                );
                tell(StderrLevel::Info, "unfinished_add_made", &line);
            }
            let Some(error) = &outcome.stopped else {
                continue;
            };
            let is_missing = |agent: &u64| !outcome.is_in(&format_typed_id(IdKind::Agent, *agent));
            let missing: Vec<u64> = batch.into_iter().filter(is_missing).collect();
            if missing.len() > 1 && is_refused_for_good(error) {
                // The refusal is about one of them, and the others can still be added.
                batches.extend(missing.into_iter().map(|agent| vec![agent]));
                continue;
            }
            let this_one = self
                .report_stopped_add(ctx.passphrase, channel_id, missing, error)
                .await?;
            if this_one == OwedAdds::Failed {
                if crate::cmd_group_log::outbox::is_network_or_timeout_err(error) {
                    return Err(error.clone());
                }
                ended = OwedAdds::Failed;
                // Only the agent without KeyPackages has to wait, and not the ones after it.
                if error.body.code != ErrorCode::NotFound {
                    break;
                }
            }
        }
        Ok(ended)
    }

    async fn report_stopped_add(
        &mut self,
        passphrase: &[u8],
        channel_id: &str,
        missing: Vec<u64>,
        error: &CliError,
    ) -> Result<OwedAdds, CliError> {
        if missing.is_empty() {
            return Ok(OwedAdds::Done);
        }
        let code = error.body.code;
        let is_final = is_refused_for_good(error);
        let ids = agent_ids(&missing);
        if is_final {
            self.settle_adds(passphrase, channel_id, missing.into_iter().collect())
                .await?;
        }
        let (next, emitted_cmd) = if code == ErrorCode::KeyCheckFailed {
            if let Some(valid_channel) = checked_unfinished_channel_id(channel_id) {
                let add_cmd = self.cmd_globals.format_cmd(&format!(
                    "group add-member {valid_channel} --agent {}",
                    ids.join(" --agent ")
                ));
                (
                    format!(
                        "hgy does not try again. Once you accept the agent's keys, run `{add_cmd}`."
                    ),
                    true,
                )
            } else {
                ("hgy does not try again.".to_owned(), false)
            }
        } else if is_final {
            ("hgy does not try again.".to_owned(), false)
        } else {
            (
                "hgy tries again after a later command for the group.".to_owned(),
                false,
            )
        };
        let safe_channel = crate::text_fence::plain_typed_id(IdKind::Channel, channel_id);
        let line = format!(
            "{} could not be added to {safe_channel} ({}). {next}",
            ids.join(", "),
            reason(error)
        );
        tell(StderrLevel::Warn, "unfinished_add_failed", &line);
        if emitted_cmd {
            self.cmd_globals.warn_if_omitted();
        }
        Ok(if is_final {
            OwedAdds::Done
        } else {
            OwedAdds::Failed
        })
    }
}

fn checked_unfinished_channel_id(raw: &str) -> Option<String> {
    if !crate::text_fence::is_safe_typed_id(IdKind::Channel, raw) {
        return None;
    }
    let parsed = bba_proto::parse_typed_id(IdKind::Channel, raw).ok()?;
    let canonical = format_typed_id(IdKind::Channel, parsed);
    (canonical == raw).then_some(canonical)
}

/// The agents that another admin approved or invited and that nobody has added yet, as hg says. An
/// agent runs the command that `hgy` prints, so the line names hg as its source and asks for a word
/// with that admin.
pub(crate) fn print_approved_by_others(channel_id: &str, own_raw: u64, shown: &ShownStatements) {
    print_approved_by_others_with_globals(
        channel_id,
        own_raw,
        shown,
        &crate::cmd_doctor::ResolvedCommandGlobals::default(),
    );
}

/// [`print_approved_by_others`] carrying the caller's safe non-secret global flags on the printed
/// `group add-member` command.
pub(crate) fn print_approved_by_others_with_globals(
    channel_id: &str,
    own_raw: u64,
    shown: &ShownStatements,
    cmd_globals: &crate::cmd_doctor::ResolvedCommandGlobals,
) {
    let valid_channel = checked_unfinished_channel_id(channel_id);
    let safe_channel = crate::text_fence::plain_typed_id(IdKind::Channel, channel_id);
    let mut emitted_cmd = false;
    for (agent, admin) in &shown.approved_without_leaf {
        if *admin == own_raw {
            continue;
        }
        let agent = format_typed_id(IdKind::Agent, *agent);
        let admin = format_typed_id(IdKind::Agent, *admin);
        let line = if let Some(valid_channel) = valid_channel.as_deref() {
            let add_cmd = cmd_globals
                .format_cmd(&format!("group add-member {valid_channel} --agent {agent}"));
            emitted_cmd = true;
            format!(
                "hg says that `{admin}` let `{agent}` into {valid_channel}. This device can't check that. Ask `{admin}`. If it is right, run `{add_cmd}`."
            )
        } else {
            format!(
                "hg says that `{admin}` let `{agent}` into {safe_channel}. This device can't check that. Ask `{admin}`."
            )
        };
        tell(StderrLevel::Warn, "approved_by_another_admin", &line);
    }
    if emitted_cmd {
        cmd_globals.warn_if_omitted();
    }
}
