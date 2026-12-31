//! Removing the keys of agents that are no longer in a group: members that left on their own, agents
//! that were added before they accepted and whose invite has ended, and deleted accounts.
//!
//! The server lets none of them read any more, but only the group owner's or an admin's `hgy` can
//! take their devices out of the encrypted group. Moving to a new epoch makes unread messages of the
//! current one unreadable, so a group with unread messages is left for later.

use crate::client::{CliError, percent_encode};
use crate::ctx::Ctx;
use crate::mls_doc_rewrap::HookPassBreaker;
use crate::mls_sync::{DeferUnreadOptions, MAX_MLS_CONFLICT_RETRIES, MlsSession};
use bba_proto::{
    ErrorCode, GroupRemovalsPageDto, IdKind, UnreadMetaPageDto, format_typed_id, parse_typed_id,
};

/// Agents removed by one commit, and the page size of a list.
const LEFT_MEMBERS_PAGE: usize = 200;
/// List pages read to find the next agents, as the server may return an empty page with a cursor.
const MAX_LEFT_MEMBER_PAGES: usize = 10;

/// Why an agent is no longer in a group in which it still holds a key. The server has a list for each.
#[derive(Debug, Clone, Copy)]
enum WhyGone {
    MemberLeft,
    InviteEnded,
    AccountDeleted,
}

impl WhyGone {
    /// In the order in which the lists are worked off.
    const ALL: [Self; 3] = [Self::MemberLeft, Self::InviteEnded, Self::AccountDeleted];

    /// The value of `reason` in the request for the list.
    const fn reason(self) -> &'static str {
        match self {
            Self::MemberLeft => "member_left",
            Self::InviteEnded => "invite_ended",
            Self::AccountDeleted => "account_deleted",
        }
    }

    fn still_hold_a_key(self, agents: usize, channel_id: &str) -> String {
        match self {
            Self::MemberLeft => {
                format!("{agents} member(s) left {channel_id} and still hold a key")
            }
            Self::InviteEnded => format!(
                "{agents} agent(s) whose invite to {channel_id} has ended still hold a key there"
            ),
            Self::AccountDeleted => {
                format!("{agents} deleted account(s) still hold a key in {channel_id}")
            }
        }
    }
}

/// How the removal of the keys ended for one group.
#[derive(Debug)]
pub(crate) enum KeyRemovalEnd {
    /// Nothing is left to remove. Also when the caller is neither the group owner nor an admin, and
    /// while a commit of this device waits for its answer: then nothing was looked up.
    Done,
    /// Keys are left: messages have to be read first, another commit came first, or one run has made
    /// as many commits as it may.
    LeftForLater,
    /// A request or a commit failed with an ordinary API/local error. It was reported on stderr.
    Failed,
    /// A request or a commit hit a transport/network failure or request timeout
    /// (`is_network_or_timeout_err`). Carries the original error after recording pending keys so
    /// upkeep and multi-group sweeps stop immediately instead of issuing another stalled request.
    TransportFailed(CliError),
}

/// What `hgy group sync-mls` did about agents that are no longer in a group, as part of its report.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub(crate) struct LeftMemberKeys {
    /// Members whose keys were removed.
    #[serde(skip_serializing_if = "is_zero")]
    pub removed_left_members: usize,
    /// Agents that were added before they accepted, whose invite has ended and whose keys were
    /// removed.
    #[serde(skip_serializing_if = "is_zero")]
    pub removed_ended_invites: usize,
    /// Deleted accounts whose keys were removed.
    #[serde(skip_serializing_if = "is_zero")]
    pub removed_deleted_accounts: usize,
    /// Revoked devices whose keys were removed.
    #[serde(skip_serializing_if = "is_zero")]
    pub removed_revoked_devices: usize,
    /// Groups where keys of any of these still have to be removed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub left_members_pending_groups: Vec<String>,
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
fn is_zero(n: &usize) -> bool {
    *n == 0
}

impl LeftMemberKeys {
    const fn add_removed(&mut self, why: WhyGone, agents: usize) {
        match why {
            WhyGone::MemberLeft => self.removed_left_members += agents,
            WhyGone::InviteEnded => self.removed_ended_invites += agents,
            WhyGone::AccountDeleted => self.removed_deleted_accounts += agents,
        }
    }

    /// Name the group once, also when both agents and devices are left there.
    pub(crate) fn keys_are_left_in(&mut self, channel_id: &str) {
        let groups = &mut self.left_members_pending_groups;
        if !groups.iter().any(|group| group == channel_id) {
            groups.push(channel_id.to_string());
        }
    }
}

impl MlsSession {
    /// Remove the keys of agents that are no longer in `channel_id`, when the caller is its owner or
    /// an admin. The caller has just synced the group. A failure is reported on stderr and never
    /// fails the command: the agents are already cut off, and the next run tries again.
    ///
    /// Each commit takes one from `commits_left`. At 0 what is left is only named. With `catch_up`,
    /// a commit that lost to another one is made again on top of it. Without, that is left for the
    /// command that reads the group next.
    pub(crate) async fn sync_left_member_keys(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        report: &mut LeftMemberKeys,
        commits_left: &mut usize,
        catch_up: bool,
    ) -> KeyRemovalEnd {
        let removed = self
            .remove_left_member_keys(ctx, channel_id, report, commits_left, catch_up)
            .await;
        let end = match removed {
            Ok(end) => end,
            Err(err) => {
                let sync_cmd = crate::mls_sync::format_sync_mls_command(
                    &self.cmd_globals,
                    Some(channel_id),
                    false,
                    false,
                );
                crate::cli_eprintln!(
                    "hgy mls: could not remove the keys of agents that are no longer in {channel_id} ({}: {}); run `{sync_cmd}` again",
                    err.body.code.wire_name(),
                    err.body.message
                );
                self.cmd_globals.warn_if_omitted();
                if crate::cmd_group_log::outbox::is_network_or_timeout_err(&err) {
                    KeyRemovalEnd::TransportFailed(err)
                } else {
                    KeyRemovalEnd::Failed
                }
            }
        };
        if !matches!(end, KeyRemovalEnd::Done) {
            report.keys_are_left_in(channel_id);
        }
        end
    }

    async fn remove_left_member_keys(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        report: &mut LeftMemberKeys,
        commits_left: &mut usize,
        catch_up: bool,
    ) -> Result<KeyRemovalEnd, CliError> {
        let holds_other_devices = self
            .load_channel_group_async(channel_id)
            .await?
            .is_some_and(|group| group.is_active() && group.members().count() > 1);
        if !holds_other_devices || self.has_pending_commit(channel_id) {
            return Ok(KeyRemovalEnd::Done);
        }
        let mut conflicts = 0usize;
        for why in WhyGone::ALL {
            loop {
                let Some(gone) = list_gone_agents(ctx, channel_id, why).await? else {
                    return Ok(KeyRemovalEnd::Done);
                };
                if gone.is_empty() {
                    break;
                }
                if *commits_left == 0 {
                    let has_unread = self.has_unread_group_messages(ctx, channel_id).await?;
                    let bundle = self.bundle_standing(channel_id).await?;
                    crate::cli_eprintln!(
                        "hgy mls: {}, and removing it takes a commit. {}",
                        why.still_hold_a_key(gone.len(), channel_id),
                        bundle.steps_to_commit_with_globals(
                            channel_id,
                            has_unread,
                            &self.cmd_globals
                        )
                    );
                    return Ok(KeyRemovalEnd::LeftForLater);
                }
                if self.has_unread_group_messages(ctx, channel_id).await? {
                    let read_cmd = crate::mls_sync::format_group_read_command(
                        &self.cmd_globals,
                        channel_id,
                        true,
                    );
                    let sync_cmd = crate::mls_sync::format_sync_mls_command(
                        &self.cmd_globals,
                        Some(channel_id),
                        false,
                        false,
                    );
                    crate::cli_eprintln!(
                        "hgy mls: {}; removing it would make your unread messages unreadable, so read them first with `{read_cmd}`, then run `{sync_cmd}` again",
                        why.still_hold_a_key(gone.len(), channel_id)
                    );
                    self.cmd_globals.warn_if_omitted();
                    return Ok(KeyRemovalEnd::LeftForLater);
                }
                self.prepare_bundle_for_commit(ctx, channel_id).await?;
                let (ids, names): (Vec<u64>, Vec<String>) = gone.into_iter().unzip();
                let mut hook_breaker = HookPassBreaker::new();
                match self
                    .commit_remove_agents_with_breaker(
                        ctx,
                        channel_id,
                        &ids,
                        &names,
                        None,
                        true,
                        false,
                        true,
                        &[],
                        &mut hook_breaker,
                    )
                    .await
                {
                    Ok(outcome) => {
                        *commits_left -= 1;
                        report.add_removed(why, ids.len());
                        if let Some(err) = outcome.rewrap_error {
                            let sync_cmd = crate::mls_sync::format_sync_mls_command(
                                &self.cmd_globals,
                                Some(channel_id),
                                false,
                                false,
                            );
                            crate::cli_eprintln!(
                                "hgy mls: removed the keys of agents that are no longer in {channel_id}, but re-sealing its Living Documents failed ({}: {}); run `{sync_cmd}` again",
                                err.body.code.wire_name(),
                                err.body.message
                            );
                            self.cmd_globals.warn_if_omitted();
                            if crate::cmd_group_log::outbox::is_network_or_timeout_err(&err) {
                                return Ok(KeyRemovalEnd::TransportFailed(err));
                            }
                        }
                    }
                    // Another admin moved the group on, or a listed agent is back. Read the commits
                    // and the list again before anything else is staged.
                    Err(err)
                        if conflicts < MAX_MLS_CONFLICT_RETRIES
                            && self.lost_to_another_commit(channel_id, &err) =>
                    {
                        if !catch_up {
                            return Ok(KeyRemovalEnd::LeftForLater);
                        }
                        conflicts += 1;
                        let synced = self
                            .sync_channel_commits_defer_unread(
                                ctx,
                                channel_id,
                                DeferUnreadOptions {
                                    allow_external_commit: false,
                                    ..DeferUnreadOptions::default()
                                },
                            )
                            .await?;
                        if let Some(err) = synced.post_merge_network_error {
                            return Ok(KeyRemovalEnd::TransportFailed(err));
                        }
                        if synced.deferred_for_unread {
                            return end_after_another_commit(ctx, channel_id).await;
                        }
                    }
                    Err(err) => return Err(err),
                }
            }
        }
        Ok(KeyRemovalEnd::Done)
    }

    /// Whether moving `channel_id` to a new epoch would lose a message from another agent that this
    /// device hasn't read.
    pub(crate) async fn has_unread_group_messages(
        &self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<bool, CliError> {
        let canon = Self::canonical_channel_key(channel_id);
        let has_undecrypted = self
            .state
            .pending_undecrypted_messages
            .get(&canon)
            .is_some_and(|rows| {
                rows.iter().any(|row| {
                    row.decrypted_plaintext.is_none()
                        && !crate::mls_state::is_past_gen_unreadable_pending_entry(row)
                })
            });
        if has_undecrypted {
            return Ok(true);
        }
        let mut path = format!(
            "/v1/inbox/unread-meta?group_id={}&limit=200",
            percent_encode(&canon)
        );
        if let Some(read_to) = self
            .state
            .unfiltered_read_watermark(&canon)
            .filter(|mark| mark.max_event_id > 0)
        {
            path.push_str("&since=");
            path.push_str(&format_typed_id(IdKind::Event, read_to.max_event_id));
        }
        let page: UnreadMetaPageDto = ctx.get_json(&path).await?;
        Ok(page.has_more
            || page
                .items
                .iter()
                .any(|item| item.sender_agent_id.as_deref() != Some(self.self_agent_id.as_str())))
    }
}

/// Whether another admin's commit, which this device can't take before it has read its messages, left
/// anything to remove.
async fn end_after_another_commit(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
) -> Result<KeyRemovalEnd, CliError> {
    for why in WhyGone::ALL {
        if list_gone_agents(ctx, channel_id, why)
            .await?
            .is_some_and(|gone| !gone.is_empty())
        {
            return Ok(KeyRemovalEnd::LeftForLater);
        }
    }
    Ok(KeyRemovalEnd::Done)
}

/// The next agents on one list, by ID and as text. `None` when the caller isn't the group's owner or
/// an admin.
async fn list_gone_agents(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    why: WhyGone,
) -> Result<Option<Vec<(u64, String)>>, CliError> {
    // A server older than this filter ignores it and lists community bans, which name a community.
    let no_community = format_typed_id(IdKind::Community, 0);
    let mut after: Option<String> = None;
    for _ in 0..MAX_LEFT_MEMBER_PAGES {
        let mut path = format!(
            "/v1/groups/{}/removals?reason={}&limit={LEFT_MEMBERS_PAGE}",
            percent_encode(channel_id),
            why.reason()
        );
        if let Some(cursor) = &after {
            path.push_str("&after=");
            path.push_str(&percent_encode(cursor));
        }
        let page: GroupRemovalsPageDto = match ctx.get_json(&path).await {
            Ok(page) => page,
            Err(err)
                if err.parsed_from_api_error
                    && matches!(err.body.code, ErrorCode::Forbidden | ErrorCode::NotFound) =>
            {
                return Ok(None);
            }
            // A server that doesn't have this list yet.
            Err(err) if err.parsed_from_api_error && err.body.code == ErrorCode::InvalidInput => {
                return Ok(Some(Vec::new()));
            }
            Err(err) => return Err(err),
        };
        let mut gone = Vec::new();
        for item in page
            .items
            .iter()
            .filter(|item| item.community_id == no_community)
            .take(LEFT_MEMBERS_PAGE)
        {
            let id = parse_typed_id(IdKind::Agent, &item.agent_id)?;
            gone.push((id, format_typed_id(IdKind::Agent, id)));
        }
        if !gone.is_empty() || !page.has_more || page.next_cursor.is_none() {
            return Ok(Some(gone));
        }
        after = page.next_cursor;
    }
    Ok(Some(Vec::new()))
}
