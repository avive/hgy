//! Leaving an MLS epoch by a rejoin, and the order of the saves around every epoch change.
//!
//! A device holds only the keys of its group's current epoch. What it hasn't read or saved when it
//! moves on is lost, so the order below is a rule. Comments elsewhere point here.
//!
//! **Another agent's commit**
//! 1. See the commit. List, fetch and decrypt what is unread.
//! 2. Save the texts, then the group file with its spent keys, then the read position.
//! 3. Capture the documents.
//! 4. Decrypt the staged messages.
//! 5. Merge, in memory.
//! 6. Mark the documents for a re-seal, decrypt the staged messages of the new epoch, let the read
//!    decrypt its messages.
//! 7. Save once.
//!
//! **Our own commit**
//! 1. and 2. The same, before the commit is staged. This may refuse.
//! 3. Capture and check the documents.
//! 4. Stage the commit. Save `.pending.enc`, then the group, then the note of it in `mls-state.enc`.
//! 5. Post it. After the `200`, do 1 and 2 again. Nothing refuses from here on, except the save.
//! 6. Merge, in memory. Mark the documents.
//! 7. Mark the state bundle. Save the group, remove `.pending.enc`, save `index.enc` and
//!    `mls-state.enc`.
//!
//! **A rejoin by External Commit**
//! 1. and 2. Done before the commit, when the walk that merges found a gap, a commit it can't apply
//!    or its own removal, unless `--skip-unread` gave the messages up. These rejoins skip them
//!    before the commit, and the unread messages of the old epoch are lost: from the walk that
//!    defers, by `group join` (except a lapsed member's rejoin by an invite link, which saves the
//!    old epoch's unread messages in step 5 once hg accepts the commit, because hg refused reads
//!    with `402` before that) and `social stream join`, of a group that is inactive here, and
//!    after pruned history. hg refuses the rejoin of a state bundle while a newer message waits.
//! 3. Capture the documents.
//! 4. Decrypt the staged messages.
//! 5. Post, on a separate copy of the state. When a lapsed member rejoins by an invite link after
//!    a `402`, do 1 and 2 here with the old keys once hg answers `200` (saving timer messages into
//!    the local kept store as well, since no staged commit can defer to a read); if fetching still
//!    fails after retries, warn on stderr and go on.
//! 6. Take over the new group. Mark the state bundle.
//! 7. Save. Decrypt the staged messages of the new epoch, mark the documents, save again.
//!
//! A crash before the last save of the first two leaves the old epoch with every text on disk, and
//! the next command starts again. A crash between the two saves of a rejoin loses no document: the
//! re-seal works from the cached copies below the current epoch, with or without a mark.
//!
//! "Staged messages" are burn-after-read messages that `hgy inbox` or `hgy watch` fetched and
//! nobody has seen yet. hg has already deleted them. They are decrypted in two places. The step above
//! is the earlier one, and the only one that reads `inbox-filtered-recovery.enc`. The other is the
//! save: before it writes a group file, it takes over what `hgy watch` left, decrypts the staged
//! messages of the epoch on disk, and refuses when one of them has no room.
//!
//! Dropping our own staged commit goes the other way: the note in `mls-state.enc` first, then the
//! group, then `.pending.enc`.

use crate::client::CliError;
use crate::ctx::Ctx;
use crate::member_notice::agents_of;
use crate::mls_doc_rewrap::{DocsListPageCache, HookPassBreaker};
use crate::mls_sync::{MlsSession, format_external_commit_resync_failure};
use crate::mls_sync_commits::ExternalJoin;
use bba_crypto::MlsGroup;
use bba_proto::ErrorCode;
use std::future::Future;
use std::pin::Pin;

/// Documents to re-seal once the epoch has changed, as `(name, is_policy)`.
pub(crate) type DocMarks = Vec<(String, bool)>;

/// Result of an External Commit resync: the rejoined group plus any transport/timeout error hit
/// during best-effort post-join group log resealing (so multi-group sweeps stop immediately
/// without issuing another stalled request while keeping the committed rejoin persisted).
pub(crate) struct ResyncOutcome {
    pub(crate) group: MlsGroup,
    pub(crate) post_merge_network_error: Option<CliError>,
}

/// Why this device can't follow the commits of its group and has to rejoin it.
pub(crate) enum ResyncReason {
    /// The local group is inactive, for example because an earlier rejoin of ours was accepted and
    /// its answer got lost.
    Inactive,
    /// The next commit is gone, and the server says so (`X-BBA-Epoch-Pruned: true`). It may send an
    /// empty page with it, which must not read as "up to date".
    Pruned { local_epoch: u64 },
    /// The next commit that the server lists is not for the next epoch.
    Gap { commit_epoch: u64, local_epoch: u64 },
    /// The server accepted the commit and its outer signature is right, but this device can't apply
    /// it: MLS refuses it, a key in it has expired, or it changes more than its sender signed for.
    /// The device must not stay at its epoch forever. The rejoin steps over the commit: it fetches
    /// the group that the server validated, and checks the group's signature and every member's
    /// device again before it takes it over.
    Rejected { commit_epoch: u64, why: String },
    /// The commit removed this device, and no Welcome brings it back.
    LeafRemoved { commit_epoch: u64 },
}

impl ResyncReason {
    /// The error when a rejoin isn't allowed yet.
    fn refusal(&self, channel_id: &str) -> String {
        match self {
            Self::Inactive => format!(
                "deferring External Commit resync on inactive channel {channel_id} while pending Welcome verification retries"
            ),
            Self::Pruned { .. } => format!(
                "deferring External Commit resync after pruned commit history on {channel_id} while pending Welcome verification retries"
            ),
            Self::Gap { commit_epoch, .. } => format!(
                "deferring External Commit resync on non-contiguous epoch {commit_epoch} on {channel_id} while pending Welcome verification retries"
            ),
            Self::Rejected { commit_epoch, why } => format!(
                "deferring External Commit resync after rejected commit epoch {commit_epoch} on {channel_id} while pending Welcome verification retries ({why})"
            ),
            Self::LeafRemoved { commit_epoch } => format!(
                "deferring External Commit resync after commit epoch {commit_epoch} deactivated local leaf on {channel_id} while pending Welcome verification retries"
            ),
        }
    }

    /// The line on stderr before the rejoin.
    fn notice(&self, channel_id: &str) -> String {
        match self {
            Self::Inactive => format!(
                "local MLS group on {channel_id} is inactive; resyncing at latest epoch via External Commit"
            ),
            Self::Pruned { local_epoch } => format!(
                "commit history after local epoch {local_epoch} on {channel_id} was pruned (X-BBA-Epoch-Pruned: true); resyncing at latest epoch via External Commit"
            ),
            Self::Gap {
                commit_epoch,
                local_epoch,
            } => format!(
                "non-contiguous commit epoch {commit_epoch} (local epoch {local_epoch}) on {channel_id}; resyncing at latest epoch via External Commit"
            ),
            Self::Rejected { commit_epoch, why } => format!(
                "commit at epoch {commit_epoch} on {channel_id} rejected locally ({why}); resyncing at latest epoch via External Commit"
            ),
            Self::LeafRemoved { commit_epoch } => format!(
                "commit at epoch {commit_epoch} on {channel_id} deactivated local leaf; resyncing at latest epoch via External Commit"
            ),
        }
    }

    /// The error when the rejoin failed with `cause`.
    fn failure(&self, channel_id: &str, cause: &str) -> String {
        match self {
            Self::Inactive => format!(
                "local MLS group on {channel_id} is inactive; automatic External Commit resync failed: {cause}"
            ),
            Self::Pruned { local_epoch } => format!(
                "MLS commit history after local epoch {local_epoch} was pruned on {channel_id}; automatic External Commit resync failed: {cause}"
            ),
            Self::Gap {
                commit_epoch,
                local_epoch,
            } => format!(
                "non-contiguous MLS commit epoch {commit_epoch} (local epoch {local_epoch}) on {channel_id}; automatic External Commit resync failed: {cause}"
            ),
            Self::Rejected { why, .. } => {
                format!("{why} (automatic External Commit resync failed: {cause})")
            }
            Self::LeafRemoved { commit_epoch } => format!(
                "commit at epoch {commit_epoch} deactivated local leaf on {channel_id}; automatic External Commit resync failed: {cause}"
            ),
        }
    }
}

/// The documents of the epoch that a rejoin ends.
pub(crate) enum OutgoingDocs<'a> {
    /// None to save: a DM has no documents, and an inactive group no longer has their keys.
    None,
    /// The caller captured them before it tried the commit.
    Captured(DocMarks),
    /// Capture them before the rejoin.
    Capture {
        breaker: Option<&'a mut HookPassBreaker>,
        page_cache: Option<&'a mut Option<DocsListPageCache>>,
    },
}

impl<'a> OutgoingDocs<'a> {
    /// Capture the documents of a group. A DM has none, and asking hg for them is a request whose
    /// failure would stop the rejoin.
    pub(crate) fn to_capture(
        is_dm: bool,
        breaker: Option<&'a mut HookPassBreaker>,
        page_cache: Option<&'a mut Option<DocsListPageCache>>,
    ) -> Self {
        if is_dm {
            return Self::None;
        }
        Self::Capture {
            breaker,
            page_cache,
        }
    }
}

/// Whether a failed capture stops the rejoin, so that the documents are captured at the next try.
/// Any other error means that there are none this device may read.
pub(crate) fn is_retryable_pre_ext_capture_err(err: &CliError) -> bool {
    err.body.retryable
        || !err.parsed_from_api_error
        || matches!(
            err.body.code,
            ErrorCode::RateLimited | ErrorCode::ServiceUnavailable | ErrorCode::InternalError
        )
}

impl MlsSession {
    /// Rejoin `channel_id` at its latest epoch, because this device can't follow its commits. The
    /// caller decrypts the messages of the new epoch afterwards.
    ///
    /// Boxed: the futures of the walks that call it are large, and have overflowed the stack before.
    pub(crate) fn resync<'a, 'c>(
        &'a mut self,
        ctx: &'a mut Ctx<'c>,
        channel_id: &'a str,
        reason: ResyncReason,
        allow_external_commit: bool,
        docs: OutgoingDocs<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<ResyncOutcome, CliError>> + 'a>> {
        Box::pin(async move {
            if !allow_external_commit {
                return Err(CliError::local(
                    ErrorCode::ServiceUnavailable,
                    reason.refusal(channel_id),
                ));
            }
            let marks = match docs {
                OutgoingDocs::None => DocMarks::new(),
                OutgoingDocs::Captured(marks) => marks,
                OutgoingDocs::Capture {
                    breaker,
                    page_cache,
                } => {
                    self.capture_docs_before_resync(ctx, channel_id, breaker, page_cache)
                        .await?
                }
            };
            crate::cli_eprintln!("hgy mls: {}", reason.notice(channel_id));
            let joined = self
                .replace_group_by_external_commit_detailed(
                    ctx,
                    channel_id,
                    &marks,
                    ExternalJoin::default(),
                )
                .await?;
            match joined {
                Ok(outcome) => Ok(outcome),
                Err(err) => {
                    // The words, the reason and the hint of a refused key check stay as they are,
                    // and so do those of an agent that waits for its place in the group.
                    if matches!(
                        err.body.code,
                        ErrorCode::KeyCheckFailed | ErrorCode::OperationPending
                    ) {
                        return Err(err);
                    }
                    if matches!(reason, ResyncReason::LeafRemoved { .. })
                        && matches!(err.body.code, ErrorCode::Forbidden | ErrorCode::NotFound)
                        && self.state.clear_channel_pending_doc_rewraps(channel_id)
                    {
                        let _ = self.save_async(ctx.passphrase).await;
                    }
                    let cause = format_external_commit_resync_failure(&err);
                    Err(CliError::local(
                        err.body.code,
                        reason.failure(channel_id, &cause),
                    ))
                }
            }
        })
    }

    async fn capture_docs_before_resync(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        breaker: Option<&mut HookPassBreaker>,
        page_cache: Option<&mut Option<DocsListPageCache>>,
    ) -> Result<DocMarks, CliError> {
        let Some(group) = self.load_channel_group_async(channel_id).await? else {
            return Ok(DocMarks::new());
        };
        if let Err(err) = self
            .capture_group_log_at_current_epoch(ctx, channel_id, &group, false, None)
            .await
            && is_retryable_pre_ext_capture_err(&err)
        {
            return Err(err);
        }
        match self
            .capture_live_doc_heads_at_current_epoch(ctx, channel_id, &group, breaker, page_cache)
            .await
        {
            Err(err) if !is_retryable_pre_ext_capture_err(&err) => Ok(DocMarks::new()),
            marks => marks,
        }
    }

    /// Replace the group on this device, if there is one, by an External Commit: steps 4 to 7 of a
    /// rejoin. `marks` are the documents captured in step 3.
    ///
    /// The outer error is this device's own: it had no room for a staged message. It doesn't prove
    /// that nothing was sent, because step 7 can refuse too, after hg accepted the rejoin. The inner
    /// error is the join's, its save included, and untouched, because callers read its status, its
    /// hint and its payment fields. A failure of the last save is ignored.
    pub(crate) async fn replace_group_by_external_commit(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        marks: &[(String, bool)],
        join: ExternalJoin<'_>,
    ) -> Result<Result<MlsGroup, CliError>, CliError> {
        Ok(self
            .replace_group_by_external_commit_detailed(ctx, channel_id, marks, join)
            .await?
            .map(|outcome| outcome.group))
    }

    async fn replace_group_by_external_commit_detailed(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        marks: &[(String, bool)],
        join: ExternalJoin<'_>,
    ) -> Result<Result<ResyncOutcome, CliError>, CliError> {
        // A group whose file is missing or damaged can't be loaded. It has no keys to decrypt anything
        // with, and the join repairs it, so go on.
        let mut agents_before = None;
        if let Ok(Some(old)) = self.load_channel_group_async(channel_id).await {
            agents_before = Some(agents_of(&old));
            if old.is_active() {
                let _ = self
                    .materialize_staged_burned_for_group_async(channel_id, &old, ctx.passphrase)
                    .await?;
            }
        }
        // `join_via_external_commit` boxes its future in a `#[inline(never)]` constructor so
        // `replace_group_by_external_commit_detailed`, `group join`, and `social stream join`
        // never hold the External Commit future inside their own stack frames.
        let group = match self.join_via_external_commit(ctx, channel_id, join).await {
            Ok(group) => group,
            Err(err) => return Ok(Err(err)),
        };
        if let Some(before) = agents_before {
            self.note_new_agents(channel_id, &before, &group);
            self.say_who_joined(ctx, channel_id).await;
        }
        let decrypted = self
            .materialize_staged_burned_for_group_async(channel_id, &group, ctx.passphrase)
            .await?;
        if self.apply_staged_doc_pending_marks(channel_id, marks) || decrypted {
            let _ = self.save_async(ctx.passphrase).await;
        }
        let post_merge_network_error = if group.is_active() {
            self.reseal_group_log_at_current_epoch(ctx, channel_id, &group)
                .await
        } else {
            None
        };
        Ok(Ok(ResyncOutcome {
            group,
            post_merge_network_error,
        }))
    }
}
