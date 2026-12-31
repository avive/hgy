//! Getting a DM ready for a text, so that the text is sealed only to devices that count.
//!
//! Every device in a DM's group belongs to one of its two agents ([`crate::dm_places`]). Two things
//! are settled before a text is sealed:
//!
//! - **A revoked device is removed from the group.** This is the ordinary case of a lost device: the
//!   one that replaces it joins beside it and can't remove it on the way in. Either agent may do it,
//!   and a removal only takes keys away.
//! - **A device that this `hgy` doesn't accept stops the text.** Reading goes on, and the DM sends
//!   again when the device's agent certifies or revokes it.

use crate::client::CliError;
use crate::ctx::Ctx;
use crate::key_check::judge::LeafVerdict;
use crate::key_check::refusal;
use crate::mls_sync::{CatchUpOptions, MlsSession};
use crate::mls_sync_commits::existing_group_leaves;
use bba_crypto::MlsGroup;
use bba_proto::{ErrorCode, IdKind, format_typed_id};

/// The most rounds of one send. Each removes one device, or adds the peer. The server lists at most
/// 32 revoked devices of an agent.
const MAX_ROUNDS: usize = 40;

/// What stands between a DM and its next text.
enum Obstacle {
    Revoked((u64, u64)),
    NotAccepted((u64, u64)),
    PeerMissing,
}

impl MlsSession {
    /// Get the group of a DM ready for a text, and return it as it is then. Another group comes back
    /// unchanged.
    ///
    /// On a device with a state bundle, a removal or an add starts an epoch that has to be packed. A
    /// removal ends the send with that error. After an add, the caller checks it before it seals
    /// anything.
    pub(crate) async fn dm_ready_to_send(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        mut group: MlsGroup,
    ) -> Result<MlsGroup, CliError> {
        let Some(dm) = self.dm_of(channel_id) else {
            return Ok(group);
        };
        for _ in 0..MAX_ROUNDS {
            match self.next_obstacle(ctx, channel_id, dm.peer, &group).await? {
                None => return Ok(group),
                Some(Obstacle::NotAccepted(leaf)) => {
                    return Err(refusal::unverified_device_in_dm(leaf));
                }
                Some(Obstacle::Revoked(leaf)) => {
                    let mut group_slot = Some(group);
                    self.commit_remove_device(ctx, channel_id, &mut group_slot, leaf)
                        .await?;
                    // With a state bundle, the next commit waits until this one is packed.
                    let dm_id = format_typed_id(IdKind::Dm, dm.dm_id);
                    let next_read_cmd = self
                        .cmd_globals
                        .format_cmd(&format!("dm read {dm_id} --unread"));
                    if let Err(err) = self
                        .verify_bundle_claim_ready_to_write(channel_id, &next_read_cmd)
                        .await
                    {
                        self.cmd_globals.warn_if_omitted();
                        return Err(err);
                    }
                    group = self.stored_group(channel_id).await?;
                }
                Some(Obstacle::PeerMissing) => {
                    let peer = format_typed_id(IdKind::Agent, dm.peer);
                    self.commit_add_agents(ctx, channel_id, std::slice::from_ref(&peer), true)
                        .await?;
                    group = self.stored_group(channel_id).await?;
                    if !Self::group_has_agent_leaf(&group, dm.peer) {
                        return Err(CliError::local(
                            ErrorCode::Conflict,
                            format!(
                                "no device of `{peer}` is in this DM's group yet. Nothing was sent."
                            ),
                        ));
                    }
                }
            }
        }
        let mut err = CliError::local(
            ErrorCode::Conflict,
            "the devices in this DM kept changing. Nothing was sent.",
        );
        err.body.retryable = true;
        Err(err)
    }

    /// Follow the group after the server refused a message for an epoch that has ended, and get it
    /// ready for the next try.
    pub(crate) async fn catch_up_for_next_try(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<MlsGroup, CliError> {
        self.follow_ended_epoch(ctx, channel_id).await?;
        let group = self.stored_group(channel_id).await?;
        self.dm_ready_to_send(ctx, channel_id, group).await
    }

    /// Follow the group after the server refused a message or a commit for an epoch that has ended.
    /// The other agent's devices may have changed with it, so in a DM the device lists that this
    /// command has read count no longer.
    pub(crate) async fn follow_ended_epoch(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<(), CliError> {
        if let Some(dm) = self.dm_of(channel_id) {
            self.ask_again_about([self.self_agent_raw, dm.peer]);
        }
        let _ = self
            .catch_up_commits(ctx, channel_id, CatchUpOptions::default())
            .await?;
        Ok(())
    }

    async fn next_obstacle(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        peer: u64,
        group: &MlsGroup,
    ) -> Result<Option<Obstacle>, CliError> {
        let mut leaves: Vec<(u64, u64)> = existing_group_leaves(group).into_iter().collect();
        leaves.sort_unstable();
        self.check_dm_agents(channel_id, leaves.iter().map(|leaf| leaf.0))?;
        let verdicts = self
            .check_dm_leaves(ctx, [self.self_agent_raw, peer], &leaves)
            .await?;
        let is_revoked =
            |leaf: &&(u64, u64)| matches!(verdicts.get(*leaf), Some(LeafVerdict::Revoked { .. }));
        let is_accepted =
            |leaf: &(u64, u64)| matches!(verdicts.get(leaf), Some(LeafVerdict::Accepted(_)));
        if let Some(leaf) = leaves.iter().find(is_revoked) {
            return Ok(Some(Obstacle::Revoked(*leaf)));
        }
        if let Some(leaf) = leaves.iter().find(|leaf| !is_accepted(leaf)) {
            return Ok(Some(Obstacle::NotAccepted(*leaf)));
        }
        let has_peer = leaves.iter().any(|leaf| leaf.0 == peer);
        Ok((!has_peer).then_some(Obstacle::PeerMissing))
    }

    async fn stored_group(&mut self, channel_id: &str) -> Result<MlsGroup, CliError> {
        self.load_channel_group_async(channel_id)
            .await?
            .ok_or_else(|| {
                CliError::local(
                    ErrorCode::InternalError,
                    format!("the MLS group {channel_id} is missing on this device"),
                )
            })
    }
}
