//! Removing one device from a group, and settling a removal whose outcome isn't known.

use crate::CliResultExt as _;
use crate::client::{CliError, percent_encode};
use crate::ctx::Ctx;
use crate::group_statements::stage_member_remove_or_update_commit;
use crate::mls_keep_unread::UnreadOnLeave;
use crate::mls_state::{PendingCommitReplayPayload, PendingLocalMlsCommit};
use crate::mls_sync::{
    MlsSession, PendingCommitReconcileMode, PendingCommitReconcileOptions,
    bundle_epoch_conflict_error, is_commit_cas_conflict, is_definitive_non_cas_commit_refusal,
    mls_group_mut, mls_group_ref,
};
use bba_crypto::{MlsGroup, sha384};
use bba_proto::{GroupDto, IdKind, format_typed_id};

impl MlsSession {
    /// Remove one device from the group of a DM. A DM has no Living Documents, so none is sealed
    /// again.
    ///
    /// `Ok` says that the group has moved on, by this commit or by another one. Both agents of a DM
    /// may remove the same device at once, so the caller loads the group and looks again.
    pub(crate) async fn commit_remove_device(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        group: &mut Option<MlsGroup>,
        leaf: (u64, u64),
    ) -> Result<(), CliError> {
        let expected_epoch = mls_group_ref(group)?.epoch().as_u64();
        self.keep_unread_before_commit(ctx, channel_id, group, expected_epoch)
            .await?;
        let leaves = u32::try_from(mls_group_ref(group)?.members().count()).unwrap_or(u32::MAX);
        let staged = stage_member_remove_or_update_commit(
            self.mls()?,
            &ctx.ks,
            mls_group_mut(group)?,
            &[leaf],
            Vec::new(),
            Vec::new(),
        )
        .internal_err()?;
        let header = PendingLocalMlsCommit {
            channel_id: channel_id.to_string(),
            expected_epoch,
            target_epoch: expected_epoch.saturating_add(1),
            commit_sha384: sha384(&staged.commit_bytes).to_vec(),
        };
        let payload = PendingCommitReplayPayload {
            new_active_device_leaves: leaves.saturating_sub(1),
            add_agent_ids: Vec::new(),
            remove_agent_ids: Vec::new(),
            remove_device_id: Some(format_typed_id(IdKind::Device, leaf.1)),
            remove_if_expired_only: false,
            commit_bytes: staged.commit_bytes.clone(),
            group_info_bytes: staged.group_info_bytes.clone(),
            ratchet_tree_bytes: staged.ratchet_tree_bytes.clone(),
            welcomes: Vec::new(),
        };
        let request =
            Self::build_replay_commit_request(&ctx.ks, channel_id, expected_epoch, &payload)?;
        // The commit is on disk before it is sent, so a lost answer never strands this device.
        self.stage_and_persist_pending_commit(channel_id, header, payload, ctx.passphrase)
            .await?;
        let path = format!("/v1/groups/{}/mls/commit", percent_encode(channel_id));
        let Err(refused) = ctx.post_json::<_, GroupDto>(&path, &request).await else {
            // On an error the commit stays staged, and the next send or read moves on.
            self.merge_own_accepted_commit(ctx, channel_id, group, UnreadOnLeave::Keep)
                .await?;
            return self
                .finish_merged_pending_commit(channel_id, ctx.passphrase, None)
                .await;
        };
        if is_definitive_non_cas_commit_refusal(&refused) {
            let landed = self
                .settle_originating_non_cas_commit_refusal(ctx, channel_id, group)
                .await?;
            return if landed { Ok(()) } else { Err(refused) };
        }
        let landed = self
            .reconcile_pending_commit(ctx, channel_id, PendingCommitReconcileOptions::default())
            .await;
        if !is_commit_cas_conflict(&refused) {
            // No answer, or a 5xx. An undecided commit stays staged, and the next send settles it.
            return if matches!(landed, Ok(true)) {
                Ok(())
            } else {
                Err(refused)
            };
        }
        if landed? {
            return Ok(());
        }
        if self.has_state_bundle().await? {
            return Err(bundle_epoch_conflict_error(refused));
        }
        if self.has_pending_commit(channel_id) {
            return Err(refused);
        }
        self.follow_ended_epoch(ctx, channel_id).await
    }

    /// Before a send: settle a staged removal whose answer was lost, and send it again when the
    /// server doesn't have it. Until then a text would still be sealed to who is being removed. A
    /// staged add is left as it is: a text at the current epoch reveals nothing to a new member.
    ///
    /// A state bundle can be an older copy, and only the copy that holds the device's state generation
    /// may change a group. So a device with a bundle first looks whether the server has the commit,
    /// which needs no claim, and claims the generation before it sends the commit again. A refused
    /// claim is the error, and leaves the commit staged.
    pub(crate) async fn settle_staged_removal(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        next_read_cmd: &str,
    ) -> Result<(), CliError> {
        if !self.has_unsettled_removal_commit(channel_id).await {
            return Ok(());
        }
        if self.has_state_bundle().await? {
            self.reconcile_staged_removal(ctx, channel_id, PendingCommitReconcileMode::ObserveOnly)
                .await?;
            if !self.has_unsettled_removal_commit(channel_id).await {
                return Ok(());
            }
            self.claim_device_state_generation_for_write(ctx, Some(channel_id), next_read_cmd)
                .await?;
        }
        self.reconcile_staged_removal(
            ctx,
            channel_id,
            PendingCommitReconcileMode::ReplayIfUndecided,
        )
        .await
    }

    async fn reconcile_staged_removal(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        mode: PendingCommitReconcileMode,
    ) -> Result<(), CliError> {
        let options = PendingCommitReconcileOptions {
            mode,
            ..PendingCommitReconcileOptions::default()
        };
        match self
            .reconcile_pending_commit(ctx, channel_id, options)
            .await
        {
            Ok(_) => Ok(()),
            Err(err) => Err(self
                .attach_unsettled_staged_commit_hint(err, channel_id, true)
                .await),
        }
    }
}
