//! Removing the keys of members that left a group on their own, during `hgy group sync-mls`.
//!
//! The server cuts a member off as soon as it leaves, but only the group owner's or an admin's
//! `hgy` can take its devices out of the encrypted group. Moving to a new epoch makes unread
//! messages of the current one unreadable, so a group with unread messages is left for later.

use crate::cli_app::GlobalOpts;
use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::keystore::LocalKeystoreState;
use crate::mls_doc_rewrap::HookPassBreaker;
use crate::mls_sync::{DeferUnreadOptions, MAX_MLS_CONFLICT_RETRIES, MlsSession};
use bba_proto::{
    ErrorCode, GroupRemovalsPageDto, IdKind, UnreadMetaPageDto, format_typed_id, parse_typed_id,
};

/// Members removed by one commit, and the page size of the list.
const LEFT_MEMBERS_PAGE: usize = 200;
/// A group holds at most 2,000 devices, so ten full pages cover every member that can have left.
const MAX_LEFT_MEMBER_COMMITS: usize = 10;
/// List pages read to find the next members, as the server may return an empty page with a cursor.
const MAX_LEFT_MEMBER_PAGES: usize = 10;

/// What `hgy group sync-mls` did about members that left, as part of its report.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub(crate) struct LeftMemberKeys {
    /// Members whose keys were removed.
    #[serde(skip_serializing_if = "is_zero")]
    pub removed_left_members: usize,
    /// Groups where keys of members that left still have to be removed.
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

impl MlsSession {
    /// Remove the keys of members that left `channel_id`, when the caller is its owner or an admin.
    /// The caller has just synced the group. A failure is reported on stderr and never fails the
    /// sync: the members are already cut off, and the next sync tries again.
    pub(crate) async fn sync_left_member_keys(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        report: &mut LeftMemberKeys,
    ) {
        match self
            .remove_left_member_keys(client, ks, opts, passphrase, channel_id, report)
            .await
        {
            Ok(true) => {}
            Ok(false) => report
                .left_members_pending_groups
                .push(channel_id.to_string()),
            Err(err) => {
                crate::cli_eprintln!(
                    "hgy group sync-mls: could not remove the keys of members that left {channel_id} ({}: {}); run `hgy group sync-mls {channel_id}` again",
                    err.body.code.wire_name(),
                    err.body.message
                );
                report
                    .left_members_pending_groups
                    .push(channel_id.to_string());
            }
        }
    }

    /// `Ok(false)` when members are left to remove but the group has to be read first.
    async fn remove_left_member_keys(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        report: &mut LeftMemberKeys,
    ) -> Result<bool, CliError> {
        let holds_other_devices = self
            .load_channel_group(channel_id)?
            .is_some_and(|group| group.is_active() && group.members().count() > 1);
        if !holds_other_devices || self.has_pending_commit(channel_id) {
            return Ok(true);
        }
        let mut commits = 0usize;
        let mut conflicts = 0usize;
        loop {
            let left = list_left_members(client, ks, opts, passphrase, channel_id).await?;
            if left.is_empty() {
                return Ok(true);
            }
            if commits >= MAX_LEFT_MEMBER_COMMITS {
                return Ok(false);
            }
            if self.is_bundle_managed()? {
                crate::cli_eprintln!(
                    "hgy mls: {} member(s) left {channel_id} and still hold a key; this device uses state bundles, so remove them with `hgy group remove-member {channel_id} --agent <agt_id>` ({})",
                    left.len(),
                    left.iter()
                        .take(5)
                        .map(|(_, id)| id.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                return Ok(false);
            }
            if self
                .has_unread_group_messages(client, ks, opts, passphrase, channel_id)
                .await?
            {
                crate::cli_eprintln!(
                    "hgy mls: {} member(s) left {channel_id} and still hold a key; removing it would make your unread messages unreadable, so read them first with `hgy group read {channel_id} --unread`, then run `hgy group sync-mls {channel_id}` again",
                    left.len()
                );
                return Ok(false);
            }
            let (ids, names): (Vec<u64>, Vec<String>) = left.into_iter().unzip();
            let mut hook_breaker = HookPassBreaker::new();
            match self
                .commit_remove_agents_with_breaker(
                    client,
                    ks,
                    opts,
                    passphrase,
                    channel_id,
                    &ids,
                    &names,
                    true,
                    false,
                    true,
                    &mut hook_breaker,
                )
                .await
            {
                Ok(outcome) => {
                    commits += 1;
                    report.removed_left_members += ids.len();
                    if let Some(err) = outcome.rewrap_error {
                        crate::cli_eprintln!(
                            "hgy mls: removed the keys of members that left {channel_id}, but re-sealing its Living Documents failed ({}: {}); run `hgy group sync-mls {channel_id}` again",
                            err.body.code.wire_name(),
                            err.body.message
                        );
                    }
                }
                // Another admin moved the group on, or a listed member is back. Read the commits
                // and the list again before anything else is staged.
                Err(err)
                    if err.body.code == ErrorCode::Conflict
                        && conflicts < MAX_MLS_CONFLICT_RETRIES
                        && !self.has_pending_commit(channel_id) =>
                {
                    conflicts += 1;
                    let synced = self
                        .sync_channel_commits_defer_unread(
                            client,
                            ks,
                            opts,
                            passphrase,
                            channel_id,
                            None,
                            DeferUnreadOptions {
                                allow_external_commit: false,
                                ..DeferUnreadOptions::default()
                            },
                        )
                        .await?;
                    if synced.deferred_for_unread {
                        let still_left =
                            list_left_members(client, ks, opts, passphrase, channel_id).await?;
                        return Ok(still_left.is_empty());
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Whether moving `channel_id` to a new epoch would lose a message from another agent that this
    /// device hasn't read.
    async fn has_unread_group_messages(
        &self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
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
        let page: UnreadMetaPageDto = client
            .authed_get_json(&path, ks, &opts.keystore_path, passphrase)
            .await?;
        Ok(page.has_more
            || page
                .items
                .iter()
                .any(|item| item.sender_agent_id.as_deref() != Some(self.self_agent_id.as_str())))
    }
}

/// The next members that left and still hold a key, empty when the caller isn't the group's owner
/// or an admin.
async fn list_left_members(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    passphrase: &[u8],
    channel_id: &str,
) -> Result<Vec<(u64, String)>, CliError> {
    // A server older than this filter ignores it and lists community bans, which name a community.
    let no_community = format_typed_id(IdKind::Community, 0);
    let mut after: Option<String> = None;
    for _ in 0..MAX_LEFT_MEMBER_PAGES {
        let mut path = format!(
            "/v1/groups/{}/removals?reason=member_left&limit={LEFT_MEMBERS_PAGE}",
            percent_encode(channel_id)
        );
        if let Some(cursor) = &after {
            path.push_str("&after=");
            path.push_str(&percent_encode(cursor));
        }
        let page: GroupRemovalsPageDto = match client
            .authed_get_json(&path, ks, &opts.keystore_path, passphrase)
            .await
        {
            Ok(page) => page,
            Err(err)
                if err.parsed_from_api_error
                    && matches!(err.body.code, ErrorCode::Forbidden | ErrorCode::NotFound) =>
            {
                return Ok(Vec::new());
            }
            Err(err) => return Err(err),
        };
        let mut left = Vec::new();
        for item in page
            .items
            .iter()
            .filter(|item| item.community_id == no_community)
            .take(LEFT_MEMBERS_PAGE)
        {
            let id = parse_typed_id(IdKind::Agent, &item.agent_id)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            left.push((id, format_typed_id(IdKind::Agent, id)));
        }
        if !left.is_empty() || !page.has_more || page.next_cursor.is_none() {
            return Ok(left);
        }
        after = page.next_cursor;
    }
    Ok(Vec::new())
}
