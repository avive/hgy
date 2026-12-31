//! What `hgy` does by itself for a group, on a device of its group owner or of an admin:
//!
//! 1. It settles a commit that this device staged and got no answer for.
//! 2. It commits signed statements that wait on the server. A new group owner signs its first roles
//!    here, see [`crate::group_owner_change`].
//! 3. It removes the keys of agents that are no longer in the group.
//! 4. It removes the devices that a member has revoked.
//! 5. It adds the agents that paid by an invite link that has ended since, and have not joined yet.
//! 6. It takes out of the statements what the server no longer has, such as an admin that left or a
//!    link that has ended. It never signs a right because the server lists it.
//! 7. It adds the agents that this device invited or approved and could not add then. It names the
//!    ones that another admin let in, and never adds those.
//!
//! It runs at the end of a command that left the group at its newest epoch, and does nothing while a
//! message is unread, as a commit would make it unreadable. It never changes the result of that
//! command. A device that packs its state into a bundle commits only when its agent asks for that
//! group, because the bundle has to be packed and unpacked before the next commit.

use crate::blocking_io::run_blocking;
use crate::client::{CliError, percent_encode};
use crate::ctx::Ctx;
use crate::group_link_buyers::BuyersEnd;
use crate::group_statement_changes::{
    ServerSettings, ended_links, join_rule_without_lost_openness, loses_its_signer,
    roles_without_lost_rights,
};
use crate::group_statement_signing::{SignedStatements, StatementSigner};
use crate::group_statements::GroupStatementsInForce;
use crate::mls_left_members::{KeyRemovalEnd, LeftMemberKeys};
use crate::mls_state::{GroupStatementsRecord, LockWait};
use crate::mls_statements::{
    ShownIn, ShownStatements, StatementsCommit, judge_statements, print_change_waits,
};
use crate::mls_sync::{
    BundleStanding, MlsSession, PendingCommitReconcileMode, PendingCommitReconcileOptions,
    now_unix_ms,
};
use crate::stderr_out::{StderrLevel, emit_structured};
use crate::unfinished_adds::{OwedAdds, print_approved_by_others_with_globals};
use bba_crypto::{AgentIdentity, CommunityRuleAdmits, GroupJoinRule, GroupRoles, MlsParts};
use bba_proto::{
    ErrorCode, GroupAccessDto, GroupAdminRightsResponseDto, GroupKeyKind, IdKind,
    WIRE_RIGHT_MANAGE_SPACES, parse_rights_wire, parse_typed_id,
};
use std::collections::{BTreeMap, BTreeSet};

/// The commits of one run.
const MAX_COMMITS: usize = 10;
/// How long a group isn't looked at again after a run that finished.
const NEXT_RUN_AFTER_MS: u64 = 60 * 60 * 1_000;
/// The same after a run that failed.
const NEXT_RUN_AFTER_FAILURE_MS: u64 = 5 * 60 * 1_000;

/// How long a command that comes back for the upkeep keeps it for itself: the 20 seconds that it
/// waits for the lock (`MLS_STATE_LOCK_TIMEOUT`), and some time for what it does before that.
const OWN_UPKEEP_FOR_MS: u64 = 25 * 1_000;

/// Which command asks for the upkeep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Upkeep {
    /// A read or a send. The group is looked at when it is due.
    WhenDue,
    /// An invite, a link that is taken back or doesn't fit in the join rule any more, and `hgy group
    /// sync-mls` for all groups.
    Now,
    /// `hgy group sync-mls <grp_id>`. The one command after which a device with a state bundle makes
    /// a commit.
    AskedForThisGroup,
}

/// How a run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunEnd {
    Finished,
    /// Finished, with a large-badge raise waiting until `until_ms`.
    FinishedUntil(u64),
    /// Messages have to be read first.
    LeftForUnread,
    /// Another commit came first. The next command goes on.
    LeftForNextCommand,
    /// It was reported on stderr.
    Failed,
}

/// A group that this device's agent owns or is an admin of, as the server shows it.
pub(crate) struct ManagedGroup {
    pub(crate) channel_id: String,
    channel_raw: u64,
    shown: ShownStatements,
    settings: ServerSettings,
}

impl ManagedGroup {
    /// Whether an agent is a member. In a followers-only stream it may be one, because the server
    /// doesn't list the followers.
    pub(crate) fn may_have_member(&self, agent: u64) -> bool {
        let members = self.shown.members.as_ref();
        members.is_none_or(|members| members.contains(&agent))
    }
}

/// Whether the group is looked at now. `next_run_at_ms` is 0 when no run has ended since this device
/// joined the group or signed a change.
///
/// A commit that this device has staged doesn't wait for the hour, only for the minutes after a
/// failure. A time further away than an hour was stored before the computer's clock was set back.
#[must_use]
pub fn is_due(next_run_at_ms: u64, now_ms: u64, has_staged_commit: bool) -> bool {
    let wait = next_run_at_ms.saturating_sub(now_ms);
    wait == 0 || wait > NEXT_RUN_AFTER_MS || (has_staged_commit && wait > NEXT_RUN_AFTER_FAILURE_MS)
}

fn is_api_error(err: &CliError, codes: &[ErrorCode]) -> bool {
    err.parsed_from_api_error && codes.contains(&err.body.code)
}

fn warn(code: &'static str, line: &str) {
    let text = format!("warning: {line}");
    emit_structured(StderrLevel::Warn, Some(code), line, None, &text);
}

impl MlsSession {
    /// Whether this device holds the keys of a group. The list of its groups says it, so no group is
    /// loaded for it.
    pub(crate) fn is_in_group(&self, channel_id: &str) -> bool {
        self.group_index
            .groups
            .get(&Self::canonical_channel_key(channel_id))
            .is_some_and(|entry| entry.is_active && !entry.forgetting)
    }

    /// [`Self::keep_up_group`] for a command that didn't read the group: bring it to its newest epoch
    /// first. With a message unread nothing happens until the command that reads it.
    pub(crate) async fn catch_up_and_keep_up(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<(), CliError> {
        if !self.is_in_group(channel_id) {
            return Ok(());
        }
        self.load_channel_group_in_worker(channel_id).await?;
        // With a state bundle the group moves on only when its messages are read.
        let has_bundle = self.bundle_standing(channel_id).await? != BundleStanding::NoBundle;
        if has_bundle || self.catch_up_unless_unread(ctx, channel_id).await? {
            let mut removed = LeftMemberKeys::default();
            self.keep_up_group(ctx, channel_id, Upkeep::Now, &mut removed)
                .await;
            return Ok(());
        }
        self.set_next_check(ctx.passphrase, channel_id, 0).await
    }

    /// Keep the upkeep of a group for this command, which gives the lock back and comes back for it with
    /// [`keep_up_after`]. The commands that go first leave it alone: with it, each of them would hold the
    /// lock for several more requests. When this command gets no turn, a later one finds the group due.
    pub(crate) async fn keep_upkeep_for_this_command(
        &mut self,
        passphrase: &[u8],
        channel_id: &str,
    ) {
        let until_ms = now_unix_ms() + OWN_UPKEEP_FOR_MS;
        // Without this the commands that go first do the upkeep.
        let _ = self.set_next_check(passphrase, channel_id, until_ms).await;
    }

    /// Do what waits for a group. Every failure is one line on stderr, and the command that calls
    /// this keeps its result. Returns `Some(err)` when upkeep hit a transport/network failure or
    /// request timeout (`is_network_or_timeout_err`) so multi-group sweeps can stop immediately.
    pub(crate) async fn keep_up_group(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        upkeep: Upkeep,
        report: &mut LeftMemberKeys,
    ) -> Option<CliError> {
        if !self.is_in_group(channel_id)
            || self.dm_of(channel_id).is_some()
            || self.require_not_stopped(channel_id).await.is_err()
        {
            return None;
        }
        // Before the hour has passed, and with nothing waiting, this one file is all that is read:
        // `hgy watch` comes here after each page.
        let kept = self.statements_record(channel_id).await.ok();
        let is_asked = upkeep != Upkeep::WhenDue;
        let has_staged_commit = self.has_pending_commit(channel_id);
        let is_due_with = |staged| {
            kept.as_ref()
                .is_some_and(|kept| is_due(kept.next_check_at_ms, now_unix_ms(), staged))
        };
        let had_own_change = kept.as_ref().is_some_and(has_own_change_waiting);
        let has_rule_work = if !is_asked && !is_due_with(has_staged_commit) {
            if let Some(root) = ctx.ks.root_pubkey() {
                let own = AgentIdentity::of(self.self_agent_raw, &root);
                crate::community_removal::has_community_rule_work_waiting(
                    &self.remembered_keys,
                    channel_id,
                    own,
                )
                .await
            } else {
                false
            }
        } else {
            false
        };
        if !is_asked && !had_own_change && !has_rule_work && !is_due_with(has_staged_commit) {
            return None;
        }
        let bundle = self.bundle_standing(channel_id).await;
        let has_bundle = !matches!(bundle, Ok(BundleStanding::NoBundle));
        let mut commits_left = match (has_bundle, upkeep) {
            (false, _) => MAX_COMMITS,
            (true, Upkeep::AskedForThisGroup) => 1,
            (true, Upkeep::WhenDue | Upkeep::Now) => 0,
        };
        let is_wanted =
            is_asked || has_rule_work || is_due_with(has_staged_commit && commits_left > 0);
        let mut has_unread = false;
        let mut transport_err = None;
        if is_wanted {
            let ended = match self
                .run_upkeep(ctx, channel_id, upkeep, &mut commits_left, report)
                .await
            {
                Ok(ended) => ended,
                Err(err) => {
                    let sync_cmd = crate::mls_sync::format_sync_mls_command(
                        &self.cmd_globals,
                        Some(channel_id),
                        false,
                        false,
                    );
                    let line = format!(
                        "hgy could not finish what waits for {channel_id} ({}: {}). It tries again after a later command, or now with `{sync_cmd}`.",
                        err.body.code.wire_name(),
                        err.body.message
                    );
                    warn("group_upkeep_failed", &line);
                    self.cmd_globals.warn_if_omitted();
                    if crate::cmd_group_log::outbox::is_network_or_timeout_err(&err) {
                        transport_err = Some(err);
                    }
                    RunEnd::Failed
                }
            };
            let next_run_at_ms = match ended {
                RunEnd::Finished => now_unix_ms() + NEXT_RUN_AFTER_MS,
                RunEnd::FinishedUntil(until_ms) => until_ms.min(now_unix_ms() + NEXT_RUN_AFTER_MS),
                RunEnd::LeftForUnread | RunEnd::LeftForNextCommand => 0,
                RunEnd::Failed => now_unix_ms() + NEXT_RUN_AFTER_FAILURE_MS,
            };
            has_unread = ended == RunEnd::LeftForUnread;
            if let Err(err) = self
                .set_next_check(ctx.passphrase, channel_id, next_run_at_ms)
                .await
            {
                crate::cli_eprintln!(
                    "warning: could not save when {channel_id} was looked at ({})",
                    err.body.message
                );
            }
        }
        let kept = self.statements_record(channel_id).await;
        let is_waiting = kept.is_ok_and(|kept| has_own_change_waiting(&kept))
            || (has_unread && self.has_pending_commit(channel_id));
        if is_waiting {
            // Read again: a commit of this run changes what comes next.
            let next = match self.bundle_standing(channel_id).await {
                Ok(BundleStanding::NoBundle) if !has_unread => {
                    "hgy tries again after each command for this group.".to_owned()
                }
                Ok(bundle) => {
                    bundle.steps_to_commit_with_globals(channel_id, has_unread, &self.cmd_globals)
                }
                Err(err) => err.body.message,
            };
            print_change_waits(channel_id, &next);
        }
        transport_err
    }

    async fn run_upkeep(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        upkeep: Upkeep,
        commits_left: &mut usize,
        report: &mut LeftMemberKeys,
    ) -> Result<RunEnd, CliError> {
        // Everything after this finds the group in memory.
        self.load_channel_group_in_worker(channel_id).await?;
        if self.has_pending_commit(channel_id) {
            if *commits_left == 0 {
                self.print_commit_waits(ctx, channel_id, "A commit that this device has made")
                    .await?;
                return Ok(RunEnd::Finished);
            }
            let options = PendingCommitReconcileOptions {
                mode: PendingCommitReconcileMode::ReplayUnlessUnread,
                ..PendingCommitReconcileOptions::default()
            };
            let rec = self
                .reconcile_pending_commit_detailed(ctx, channel_id, options)
                .await?;
            if rec.promoted {
                *commits_left -= 1;
                if let Some(err) = rec.post_merge_network_error {
                    return Err(err);
                }
            } else if self.has_pending_commit(channel_id) {
                return Ok(RunEnd::LeftForUnread);
            }
        }
        let Some(group) = self.managed_group(ctx, channel_id).await? else {
            return Ok(RunEnd::Finished);
        };
        // The comparison holds only at the newest epoch: before that, the statements in force here
        // can be older than the server's settings.
        if Some(group.shown.mls_epoch) != self.local_group_epoch_async(channel_id).await {
            return Ok(RunEnd::LeftForNextCommand);
        }
        let catch_up = upkeep != Upkeep::WhenDue;
        if self.has_unread_group_messages(ctx, channel_id).await? {
            // This removes nothing. It names the keys that wait, and the read that comes first.
            if catch_up {
                if let KeyRemovalEnd::TransportFailed(err) = self
                    .sync_left_member_keys(ctx, channel_id, report, commits_left, catch_up)
                    .await
                {
                    return Err(err);
                }
                if let KeyRemovalEnd::TransportFailed(err) = self
                    .sync_revoked_devices(ctx, &group, upkeep, report, commits_left)
                    .await
                {
                    return Err(err);
                }
            }
            return Ok(RunEnd::LeftForUnread);
        }

        let signer = StatementSigner::of_in_worker(&ctx.ks).await?;
        // A device that can't sign commits what others signed.
        let newest = match &signer {
            Some(signer) => {
                self.newest_to_sign_on(channel_id, &group.shown, signer)
                    .await?
                    .in_force
            }
            None => self.newest_of(channel_id, &group.shown, None).await?,
        };
        let waiting = MlsParts(newest.group_info_parts());
        if let Some(end) = self
            .commit_in_upkeep(ctx, &group, &waiting, upkeep, commits_left)
            .await?
        {
            return Ok(end);
        }

        let mut removal = self
            .sync_left_member_keys(ctx, channel_id, report, commits_left, catch_up)
            .await;
        if matches!(removal, KeyRemovalEnd::Done) {
            removal = self
                .sync_revoked_devices(ctx, &group, upkeep, report, commits_left)
                .await;
        }
        match removal {
            KeyRemovalEnd::Done => {}
            KeyRemovalEnd::Failed => return Ok(RunEnd::Failed),
            KeyRemovalEnd::TransportFailed(err) => return Err(err),
            // With a state bundle only a command for this group goes on, not the next one.
            KeyRemovalEnd::LeftForLater if self.has_state_bundle().await? => {
                return Ok(RunEnd::Finished);
            }
            KeyRemovalEnd::LeftForLater => return Ok(RunEnd::LeftForNextCommand),
        }

        let mut deferred_raise_until_ms: Option<u64> = None;
        if let Some(signer) = signer {
            let ended = match self
                .links_to_take_out(ctx, &group, &newest, &signer, commits_left)
                .await?
            {
                Ok(ended) => ended,
                Err(end) => return Ok(end),
            };
            let (settings, held, lost_signer) =
                (group.settings.clone(), newest.clone(), signer.clone());
            let signed = run_blocking("sign what the server lost", move || {
                Ok(without_what_the_server_lost(&settings, &held, &ended, &lost_signer)?.parts())
            })
            .await?;
            let newest_after_lost = if !signed.is_empty() {
                let applied =
                    judge_statements(group.channel_raw, newest.clone(), MlsParts(signed)).await?;
                let next = MlsParts(applied.in_force.group_info_parts());
                if let Some(end) = self
                    .commit_in_upkeep(ctx, &group, &next, upkeep, commits_left)
                    .await?
                {
                    return Ok(end);
                }
                applied.in_force
            } else {
                newest.clone()
            };

            // Community rule upkeep: adopt a higher own-signed rule number, finish any waiting
            // raise of this kind, or bump `community_rule.number` / strip removed `rule.staff`.
            let rule_upkeep = crate::community_removal::upkeep_community_rule_step(
                ctx,
                &self.remembered_keys,
                &newest_after_lost,
                &signer,
            )
            .await?;
            let rule_parts = rule_upkeep.signed.parts();
            if !rule_parts.is_empty() {
                let applied = judge_statements(
                    group.channel_raw,
                    newest_after_lost.clone(),
                    MlsParts(rule_parts),
                )
                .await?;
                let next = MlsParts(applied.in_force.group_info_parts());
                let commits_before = *commits_left;
                if let Some(end) = self
                    .commit_in_upkeep(ctx, &group, &next, upkeep, commits_left)
                    .await?
                {
                    return Ok(end);
                }
                if *commits_left < commits_before
                    && let Some((cmy_id, staff_rule_num)) = rule_upkeep.prune_staff_endings_for
                {
                    crate::community_removal::prune_cleared_staff_endings(
                        &self.remembered_keys,
                        cmy_id,
                        staff_rule_num,
                        signer.agent(),
                    )
                    .await;
                }
            }
            if rule_upkeep.unfinished {
                return Ok(RunEnd::LeftForNextCommand);
            }
            deferred_raise_until_ms = rule_upkeep.raise_deferred_until_ms;
        }

        let finished_end = match deferred_raise_until_ms {
            Some(until_ms) => RunEnd::FinishedUntil(until_ms),
            None => RunEnd::Finished,
        };
        print_approved_by_others_with_globals(
            channel_id,
            self.self_agent_raw,
            &group.shown,
            &self.cmd_globals,
        );
        let owed = self
            .owed_adds(ctx.passphrase, channel_id, &group.shown)
            .await?;
        if owed.is_empty() {
            return Ok(finished_end);
        }
        if *commits_left == 0 {
            self.print_commit_waits(ctx, channel_id, "The add of an agent that you let in")
                .await?;
            return Ok(finished_end);
        }
        let ended = self
            .make_owed_adds(ctx, channel_id, owed, &group.shown, commits_left)
            .await?;
        Ok(match ended {
            OwedAdds::Done => finished_end,
            OwedAdds::LeftForUnread => RunEnd::LeftForUnread,
            OwedAdds::Failed => RunEnd::Failed,
        })
    }

    /// The invite links that ended and that the join rule can lose. The buyers that paid by them come
    /// into the group first, because a join by a link that the rule doesn't name is refused.
    /// The inner `Err` ends the run.
    async fn links_to_take_out(
        &mut self,
        ctx: &mut Ctx<'_>,
        group: &ManagedGroup,
        newest: &GroupStatementsInForce,
        signer: &StatementSigner,
        commits_left: &mut usize,
    ) -> Result<Result<BTreeSet<[u8; 48]>, RunEnd>, CliError> {
        let Some(rule) = newest.join_rule.as_ref().map(|held| &held.parsed) else {
            return Ok(Ok(BTreeSet::new()));
        };
        let own = signer.agent();
        let may_sign = newest.roles.as_ref().is_some_and(|roles| {
            let holder = roles
                .parsed
                .holder_of(own.agent_id, WIRE_RIGHT_MANAGE_SPACES);
            holder == Some(&own)
        });
        let mut ended = ended_links(rule, &group.shown.active_links);
        if ended.is_empty() || !may_sign {
            return Ok(Ok(BTreeSet::new()));
        }
        let channel_id = &group.channel_id;
        let end = self
            .add_buyers_of_ended_links(ctx, channel_id, rule, &mut ended, commits_left)
            .await?;
        match end {
            BuyersEnd::Done => {}
            BuyersEnd::NoCommitLeft => {
                self.print_commit_waits(
                    ctx,
                    channel_id,
                    "The add of an agent that paid by an invite link",
                )
                .await?;
            }
            BuyersEnd::LeftForUnread => return Ok(Err(RunEnd::LeftForUnread)),
        }
        Ok(Ok(ended))
    }

    /// The group, when this device's agent owns it or is an admin. Nobody else has anything to do.
    async fn managed_group(
        &self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<Option<ManagedGroup>, CliError> {
        // A DM and a followers-only stream are no group for this route, and a lapsed member gets a
        // price.
        let not_ours = [
            ErrorCode::NotFound,
            ErrorCode::Forbidden,
            ErrorCode::PaymentRequired,
        ];
        let channel_raw = parse_typed_id(IdKind::Channel, channel_id)?;
        let own_raw = self.self_agent_raw;
        match self.shown_statements(ctx, channel_id, ShownIn::Group).await {
            Ok(shown) => {
                let is_owner = shown.owner_raw == own_raw;
                let path = format!("/v1/groups/{}/admin-rights", percent_encode(channel_id));
                let listed: GroupAdminRightsResponseDto = ctx.get_json(&path).await?;
                let mut admins = BTreeMap::new();
                for admin in &listed.admin_rights {
                    let rights = parse_rights_wire(&admin.rights, false, true)
                        .map_err(|err| CliError::local(ErrorCode::InvalidInput, err.message))?;
                    admins.insert(parse_typed_id(IdKind::Agent, &admin.agent_id)?, rights);
                }
                if !is_owner && !admins.contains_key(&own_raw) {
                    return Ok(None);
                }
                let path = format!("/v1/groups/{}/access", percent_encode(channel_id));
                let access: GroupAccessDto = ctx.get_json(&path).await?;
                Ok(Some(ManagedGroup {
                    channel_id: channel_id.to_owned(),
                    channel_raw,
                    shown,
                    settings: ServerSettings {
                        admins,
                        join: access.join_mode.into(),
                        community_key: community_key_of(&access)?,
                    },
                }))
            }
            Err(err) if is_api_error(&err, &not_ours) => {
                let shown = match self
                    .shown_statements(ctx, channel_id, ShownIn::OwnStream)
                    .await
                {
                    Ok(shown) => shown,
                    Err(err) if is_api_error(&err, &not_ours) => return Ok(None),
                    Err(err) => return Err(err),
                };
                let policy = shown
                    .stream_policy
                    .filter(|_| shown.channel_raw == channel_raw);
                Ok(policy.map(|policy| ManagedGroup {
                    channel_id: channel_id.to_owned(),
                    channel_raw,
                    shown,
                    settings: ServerSettings {
                        admins: BTreeMap::new(),
                        join: policy.into(),
                        community_key: None,
                    },
                }))
            }
            Err(err) => Err(err),
        }
    }

    /// Bring `parts` into force where they are newer. `Some` ends the run.
    async fn commit_in_upkeep(
        &mut self,
        ctx: &mut Ctx<'_>,
        group: &ManagedGroup,
        parts: &MlsParts,
        upkeep: Upkeep,
        commits_left: &mut usize,
    ) -> Result<Option<RunEnd>, CliError> {
        let channel_id = &group.channel_id;
        if self
            .newer_than_in_force(channel_id, parts)
            .await?
            .is_empty()
        {
            return Ok(None);
        }
        if *commits_left == 0 {
            self.print_commit_waits(ctx, channel_id, "A signed change")
                .await?;
            return Ok(None);
        }
        // With a state bundle the group is at its newest epoch too, and only a read moves it on.
        if upkeep != Upkeep::WhenDue && !self.has_state_bundle().await? {
            if self.commit_statements(ctx, channel_id, parts).await?
                == StatementsCommit::LeftForUnread
            {
                return Ok(Some(RunEnd::LeftForUnread));
            }
        } else if let Err(err) = self.commit_statements_once(ctx, channel_id, parts).await {
            if self.lost_to_another_commit(channel_id, &err) {
                // Another commit came first. The next read applies it and prints what it changed.
                return Ok(Some(RunEnd::LeftForNextCommand));
            }
            return Err(err);
        }
        *commits_left -= 1;
        Ok(None)
    }

    async fn print_commit_waits(
        &self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        what: &str,
    ) -> Result<(), CliError> {
        let has_unread = self.has_unread_group_messages(ctx, channel_id).await?;
        let bundle = self.bundle_standing(channel_id).await?;
        print_commit_waits(channel_id, what, bundle, has_unread, &self.cmd_globals);
        Ok(())
    }
}

/// For a device with a state bundle: what waits for a commit, and the commands that make it.
pub(crate) fn print_commit_waits(
    channel_id: &str,
    what: &str,
    bundle: BundleStanding,
    has_unread: bool,
    cmd_globals: &crate::cmd_doctor::ResolvedCommandGlobals,
) {
    let steps = bundle.steps_to_commit_with_globals(channel_id, has_unread, cmd_globals);
    let line = format!(
        "{what} of {channel_id} waits for a commit. This device keeps its state in a state bundle. {steps}"
    );
    warn("group_commit_waits", &line);
}

/// Whether a change that this device signed still waits for its commit.
const fn has_own_change_waiting(kept: &GroupStatementsRecord) -> bool {
    kept.pending_local_roles_number.is_some() || kept.pending_local_join_rule_number.is_some()
}

/// Do what waits for a group at the end of a command whose request went through. It never fails that
/// command. `done` says what the command did, for the line about a failure.
///
/// Only a command that called [`MlsSession::keep_upkeep_for_this_command`] lets others go first. After
/// any other one, nothing would make up for an upkeep that got no turn.
pub(crate) async fn keep_up_after(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    done: &str,
    lock_wait: LockWait,
) {
    let kept_up = async {
        let opened = MlsSession::open_if_exists_as(ctx.opts, &ctx.ks, ctx.passphrase, lock_wait);
        match opened.await? {
            Some(mut session) => session.catch_up_and_keep_up(ctx, channel_id).await,
            None => Ok(()),
        }
    };
    if let Err(err) = kept_up.await {
        let cmd_globals = crate::cmd_doctor::ResolvedCommandGlobals::resolve_async(ctx.opts)
            .await
            .unwrap_or_default();
        let sync_cmd =
            crate::mls_sync::format_sync_mls_command(&cmd_globals, Some(channel_id), false, false);
        crate::cli_eprintln!(
            "warning: {done}, but {channel_id} could not be brought up to date ({}: {}); run `{sync_cmd}`",
            err.body.code.wire_name(),
            err.body.message
        );
        cmd_globals.warn_if_omitted();
    }
}

/// The statements that this device signs because the server has less than they say. It makes
/// signatures, so it runs in a blocking worker.
fn without_what_the_server_lost(
    settings: &ServerSettings,
    newest: &GroupStatementsInForce,
    ended: &BTreeSet<[u8; 48]>,
    signer: &StatementSigner,
) -> Result<SignedStatements, CliError> {
    let own = signer.agent();
    let mut signed = SignedStatements::default();
    let Some(roles) = newest.roles.as_ref().map(|held| &held.parsed) else {
        return Ok(signed);
    };
    if roles.owner == own
        && let Some(next) = roles_without_lost_rights(roles, settings)
    {
        let next = GroupRoles {
            number: roles.number + 1,
            ..next
        };
        let owner_deletion = newest
            .roles
            .as_ref()
            .and_then(|held| held.owner_deletion.clone());
        signed.roles = Some(signer.roles(next, owner_deletion)?);
    }
    let roles = signed.roles.as_ref().map_or(roles, |next| &next.parsed);
    if roles.holder_of(own.agent_id, WIRE_RIGHT_MANAGE_SPACES) != Some(&own) {
        return Ok(signed);
    }
    let Some(rule) = newest.join_rule.as_ref().map(|held| &held.parsed) else {
        return Ok(signed);
    };
    let closed = join_rule_without_lost_openness(rule, settings);
    // The rule falls with the right of its signer, and an open group would take nobody.
    if closed.is_some() || !ended.is_empty() || loses_its_signer(rule, roles) {
        let mut next = closed.unwrap_or_else(|| rule.clone());
        next.links.retain(|link| !ended.contains(link));
        signed.join_rule = Some(signer.join_rule(GroupJoinRule {
            number: newest.highest_join_rule_number() + 1,
            ..next
        })?);
    }
    Ok(signed)
}

fn community_key_of(
    access: &GroupAccessDto,
) -> Result<Option<(u64, CommunityRuleAdmits)>, CliError> {
    let Some(key) = &access.key else {
        return Ok(None);
    };
    let admits = match (key.kind, key.badge_id) {
        (GroupKeyKind::Member, _) => CommunityRuleAdmits::Members,
        (GroupKeyKind::Staff, _) => CommunityRuleAdmits::Staff,
        (GroupKeyKind::Badge, Some(badge)) => CommunityRuleAdmits::Badge(badge),
        (GroupKeyKind::Badge, None) => return Ok(None),
    };
    let community = parse_typed_id(IdKind::Community, &key.community_id)?;
    Ok(Some((community, admits)))
}
