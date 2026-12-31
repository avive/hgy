//! Removing the leaves of revoked devices from a group, such as the one of a lost computer.
//!
//! A revoked device can't read any more, because the server refuses it. Its keys stay in the
//! encrypted group until the group owner's or an admin's `hgy` takes them out.
//!
//! The last leaf of an agent that is still a member stays: without it, the agent would be a member
//! that no text is sealed to. It goes once another device of the agent is in the group.

use crate::client::{CliError, percent_encode};
use crate::ctx::Ctx;
use crate::group_upkeep::{ManagedGroup, Upkeep};
use crate::mls_doc_rewrap::HookPassBreaker;
use crate::mls_left_members::{KeyRemovalEnd, LeftMemberKeys};
use crate::mls_sync::{BundleStanding, DeferUnreadOptions, MAX_MLS_CONFLICT_RETRIES, MlsSession};
use crate::mls_sync_commits::existing_group_leaves;
use bba_crypto::MlsPart;
use bba_proto::{ErrorCode, GroupRemovalsPageDto, IdKind, format_typed_id, parse_typed_id};
use std::collections::HashSet;

/// The page size of the list. An entry with its signature has about 6 KB, and one run makes at most
/// 10 commits.
const REVOKED_DEVICES_PAGE: usize = 10;
/// The pages that one run reads, as every device on a page may have to stay.
const MAX_REVOKED_DEVICE_PAGES: usize = 10;

/// The revoked devices of a group that still have a leaf there, as the server and this device's copy
/// of the group say. Each is an agent and a device ID.
#[derive(Default)]
struct RevokedLeaves {
    to_remove: Option<(u64, u64)>,
    /// Each is the last leaf of an agent that is still a member.
    stay: Vec<(u64, u64)>,
}

impl MlsSession {
    /// Remove the leaves of revoked devices from `group`, one commit for each. The group is at its
    /// newest epoch. A failure is reported on stderr and never fails the command: the devices are
    /// already cut off, and the next run tries again.
    ///
    /// Each commit takes one from `commits_left`. At 0 what is left is only named.
    pub(crate) async fn sync_revoked_devices(
        &mut self,
        ctx: &mut Ctx<'_>,
        group: &ManagedGroup,
        upkeep: Upkeep,
        report: &mut LeftMemberKeys,
        commits_left: &mut usize,
    ) -> KeyRemovalEnd {
        let channel_id = &group.channel_id;
        let removed = self
            .remove_revoked_devices(ctx, group, upkeep, report, commits_left)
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
                    "hgy mls: could not remove the revoked devices from {channel_id} ({}: {}); run `{sync_cmd}` again",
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

    async fn remove_revoked_devices(
        &mut self,
        ctx: &mut Ctx<'_>,
        group: &ManagedGroup,
        upkeep: Upkeep,
        report: &mut LeftMemberKeys,
        commits_left: &mut usize,
    ) -> Result<KeyRemovalEnd, CliError> {
        let channel_id = &group.channel_id;
        let mut conflicts = 0usize;
        loop {
            // Both are read again after each commit: it may have left an agent with one leaf.
            let leaves = self.leaves_of(channel_id).await?;
            let found = revoked_leaves(ctx, group, &leaves).await?;
            let Some(leaf) = found.to_remove else {
                if upkeep == Upkeep::AskedForThisGroup {
                    print_what_stays(channel_id, &found.stay);
                }
                return Ok(KeyRemovalEnd::Done);
            };
            if *commits_left == 0 {
                // Without a state bundle, the next command for the group goes on by itself.
                let bundle = self.bundle_standing(channel_id).await?;
                if bundle != BundleStanding::NoBundle {
                    let has_unread = self.has_unread_group_messages(ctx, channel_id).await?;
                    crate::cli_eprintln!(
                        "hgy mls: revoked devices still hold a key in {channel_id}, and removing them takes a commit. {}",
                        bundle.steps_to_commit_with_globals(
                            channel_id,
                            has_unread,
                            &self.cmd_globals
                        )
                    );
                }
                return Ok(KeyRemovalEnd::LeftForLater);
            }
            if self.has_unread_group_messages(ctx, channel_id).await? {
                let read_cmd =
                    crate::mls_sync::format_group_read_command(&self.cmd_globals, channel_id, true);
                let sync_cmd = crate::mls_sync::format_sync_mls_command(
                    &self.cmd_globals,
                    Some(channel_id),
                    false,
                    false,
                );
                crate::cli_eprintln!(
                    "hgy mls: revoked devices still hold a key in {channel_id}; removing them would make your unread messages unreadable, so read them first with `{read_cmd}`, then run `{sync_cmd}` again"
                );
                self.cmd_globals.warn_if_omitted();
                return Ok(KeyRemovalEnd::LeftForLater);
            }
            // The leaf goes also when the answer about the device has no signature that counts,
            // because the server lists it. Without an answer it waits for the next run: the members
            // would never get the revocation.
            let revocation = self.signed_revocation(ctx, leaf).await?;
            let parts: Vec<MlsPart> = revocation
                .map(MlsPart::DeviceRevocation)
                .into_iter()
                .collect();
            self.prepare_bundle_for_commit(ctx, channel_id).await?;
            let committed = self
                .commit_remove_agents_with_breaker(
                    ctx,
                    channel_id,
                    &[],
                    &[],
                    Some(leaf),
                    false,
                    false,
                    true,
                    &parts,
                    &mut HookPassBreaker::new(),
                )
                .await;
            let err = match committed {
                Ok(outcome) => {
                    *commits_left -= 1;
                    report.removed_revoked_devices += 1;
                    if let Some(err) = outcome.rewrap_error {
                        let sync_cmd = crate::mls_sync::format_sync_mls_command(
                            &self.cmd_globals,
                            Some(channel_id),
                            false,
                            false,
                        );
                        crate::cli_eprintln!(
                            "hgy mls: removed a revoked device from {channel_id}, but re-sealing its Living Documents failed ({}: {}); run `{sync_cmd}` again",
                            err.body.code.wire_name(),
                            err.body.message
                        );
                        self.cmd_globals.warn_if_omitted();
                        if crate::cmd_group_log::outbox::is_network_or_timeout_err(&err) {
                            return Ok(KeyRemovalEnd::TransportFailed(err));
                        }
                    }
                    continue;
                }
                Err(err) => err,
            };
            // Another commit came first: the server refused ours, or that commit took the leaf out
            // before ours was made.
            let is_second = if self.lost_to_another_commit(channel_id, &err) {
                true
            } else {
                !self.leaves_of(channel_id).await?.contains(&leaf)
            };
            if !is_second || conflicts == MAX_MLS_CONFLICT_RETRIES {
                return Err(err);
            }
            if upkeep == Upkeep::WhenDue {
                return Ok(KeyRemovalEnd::LeftForLater);
            }
            conflicts += 1;
            let options = DeferUnreadOptions {
                allow_external_commit: false,
                ..DeferUnreadOptions::default()
            };
            let synced = self
                .sync_channel_commits_defer_unread(ctx, channel_id, options)
                .await?;
            if let Some(err) = synced.post_merge_network_error {
                return Ok(KeyRemovalEnd::TransportFailed(err));
            }
            if synced.deferred_for_unread {
                return Ok(KeyRemovalEnd::LeftForLater);
            }
        }
    }

    /// The leaves in this device's copy of a group, by agent and device ID.
    async fn leaves_of(&mut self, channel_id: &str) -> Result<HashSet<(u64, u64)>, CliError> {
        let group = self.load_channel_group_async(channel_id).await?;
        Ok(group
            .as_ref()
            .map(existing_group_leaves)
            .unwrap_or_default())
    }
}

/// The first revoked device that is to be removed. When there is none, all that stay.
async fn revoked_leaves(
    ctx: &mut Ctx<'_>,
    group: &ManagedGroup,
    leaves: &HashSet<(u64, u64)>,
) -> Result<RevokedLeaves, CliError> {
    let mut found = RevokedLeaves::default();
    let mut after: Option<String> = None;
    for _ in 0..MAX_REVOKED_DEVICE_PAGES {
        let mut path = format!(
            "/v1/groups/{}/removals?reason=revoked_device&limit={REVOKED_DEVICES_PAGE}",
            percent_encode(&group.channel_id)
        );
        if let Some(cursor) = &after {
            path.push_str("&after=");
            path.push_str(&percent_encode(cursor));
        }
        let page: GroupRemovalsPageDto = match ctx.get_json(&path).await {
            Ok(page) => page,
            // The agent is no longer the group's owner or an admin.
            Err(err)
                if err.parsed_from_api_error
                    && matches!(err.body.code, ErrorCode::Forbidden | ErrorCode::NotFound) =>
            {
                return Ok(RevokedLeaves::default());
            }
            Err(err) => return Err(err),
        };
        for entry in &page.revoked_devices {
            let leaf = (
                parse_typed_id(IdKind::Agent, &entry.agent_id)?,
                parse_typed_id(IdKind::Device, &entry.device_id)?,
            );
            if !leaves.contains(&leaf) {
                continue;
            }
            let is_last = leaves.iter().filter(|other| other.0 == leaf.0).count() == 1;
            if !is_last || !group.may_have_member(leaf.0) {
                found.to_remove = Some(leaf);
                return Ok(found);
            }
            found.stay.push(leaf);
        }
        if !page.has_more || page.next_cursor.is_none() {
            break;
        }
        after = page.next_cursor;
    }
    Ok(found)
}

fn print_what_stays(channel_id: &str, stay: &[(u64, u64)]) {
    for (agent, device) in stay {
        let agent = format_typed_id(IdKind::Agent, *agent);
        let device = format_typed_id(IdKind::Device, *device);
        crate::cli_eprintln!(
            "hgy mls: {device} of {agent} is revoked and still in {channel_id}. It is the only device of {agent} there. It goes when {agent} joins with its new device."
        );
    }
}
