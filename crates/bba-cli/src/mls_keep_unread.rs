//! Saving the unread messages of an epoch before this device leaves it.
//!
//! A device holds only the keys of its group's current epoch, so a message it hasn't decrypted
//! when it moves on can never be read again. A read decrypts as it moves. A command that writes, or
//! that changes the members, saves the unread messages first and leaves them unread: they are
//! decrypted into the cache and pinned there until a read prints them.
//!
//! Nothing slips in between. The server takes a message only for the group's current epoch, so once
//! it has accepted the commit that ends an epoch, a fetch returns everything that epoch will hold.
//!
//! A message with a timer of its own is left to a read. When it was sent to be deleted after
//! reading, fetching it starts that timer, or deletes it on the server, before anyone has seen it.
//! A fixed expiry runs from the send, whoever fetches it, but the list of unread messages doesn't
//! tell the two apart.

use crate::CliResultExt as _;
use crate::cli_app::GlobalOpts;
use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::keystore::LocalKeystoreState;
use crate::keystore_err;
use crate::mls_chat::is_timer_mls_message;
use crate::mls_epoch_drain::{EpochRows, PinRule, is_scheduled_dm_row};
use crate::mls_state::is_staged_burned_kept_wire;
use crate::mls_sync::{MlsSession, bundle_send_conflict, now_unix_ms};
use bba_crypto::MlsGroup;
use bba_proto::{
    EncryptedGroupMessageViewDto, ErrorCode, IdKind, UnreadMetaItemDto, UnreadMetaPageDto,
    b64_decode, format_typed_id, parse_typed_id,
};
use serde_json::{Map, Value, json};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashSet};
use std::time::Duration;

/// The server's largest page of messages, and of their list.
const PAGE_MESSAGES: usize = 200;
/// Pages read for one epoch. The pins hold far fewer messages than this.
const MAX_PAGES: usize = 40;
/// Tries to save the messages after the server accepted our commit.
const ACCEPTED_TRIES: u32 = 3;
const ACCEPTED_RETRY_WAIT: Duration = Duration::from_millis(500);

/// What a step that leaves an epoch does about its unread messages.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnreadOnLeave {
    /// Save them first.
    #[default]
    Keep,
    /// The caller is a read, which prints them in this run.
    Read,
    /// Save them first, those with a timer of their own too: the groups worker of `hgy watch` reads
    /// the group next and hands them over. They keep their deadlines.
    KeepForWatch,
    /// Give them up: `hgy group sync-mls --skip-unread`.
    GiveUp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Nothing is accepted yet, so the command can still refuse.
    BeforeCommit,
    /// The server accepted our commit: save everything, or leave the commit unmerged.
    AfterAccepted,
    /// A read is running, or comes next, and prints what is saved.
    DuringRead,
}

/// What this command knows and did about the epochs it leaves.
#[derive(Debug, Default)]
pub(crate) struct EpochLeave {
    /// The agents that this command removes. Their messages never make it refuse, or a member
    /// could block its own removal.
    removing: BTreeSet<String>,
    /// Messages of theirs that didn't fit and are lost.
    given_up: usize,
    /// Groups where the server accepted our commit and this device moves on at its next read.
    pending: Vec<String>,
    /// The group last listed, and the epoch below which none of its messages wait. Joins make many
    /// epochs, and one list covers all that have ended.
    clear_below: Option<(String, u64)>,
}

/// What an owner or admin must know about unread messages after it changed the members.
#[derive(Debug, Clone, Default)]
pub struct UnreadOutcome {
    /// Unread messages from the removed agents that didn't fit and are lost.
    lost: usize,
    /// The groups that this device moves on in at its next read.
    pending: Vec<String>,
}

impl UnreadOutcome {
    pub(crate) fn add(&mut self, other: Self) {
        self.lost += other.lost;
        self.pending.extend(other.pending);
    }

    /// Add the `--json` fields. Nothing to report adds none.
    pub(crate) fn insert_json(&self, out: &mut Map<String, Value>) {
        if self.lost > 0 {
            out.insert("unread_messages_lost".into(), json!(self.lost));
        }
        if !self.pending.is_empty() {
            let commands: Vec<String> = self
                .pending
                .iter()
                .map(|group| format!("hgy group read {group} --unread"))
                .collect();
            out.insert("local_update_pending".into(), json!(true));
            out.insert("next_commands".into(), json!(commands));
        }
    }
}

impl MlsSession {
    /// What this command did about the unread messages of the epochs it left.
    pub(crate) fn unread_outcome(&self) -> UnreadOutcome {
        UnreadOutcome {
            lost: self.epoch_leave.given_up,
            pending: self.epoch_leave.pending.clone(),
        }
    }

    /// Name the agents that this command removes.
    pub(crate) fn set_removing_agents(&mut self, agents: &[u64]) {
        self.epoch_leave.removing = agents
            .iter()
            .map(|&raw| format_typed_id(IdKind::Agent, raw))
            .collect();
    }

    /// Save the unread messages of `group`'s current epoch before a command moves this device on.
    /// Refuses with `unread_messages_first` when that isn't possible, and then nothing has changed.
    /// `server_epoch` is an epoch that the server is known to have reached.
    #[allow(
        clippy::too_many_arguments,
        reason = "the session's usual request arguments, the group and its state"
    )]
    pub(crate) async fn keep_unread_before_commit(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        group: &mut MlsGroup,
        server_epoch: u64,
    ) -> Result<(), CliError> {
        self.keep_unread(
            client,
            ks,
            opts,
            passphrase,
            channel_id,
            group,
            Stage::BeforeCommit,
            server_epoch,
        )
        .await
    }

    /// Save the unread messages of `group`'s current epoch before this device follows a commit of
    /// another member. A read decrypts them by itself on the way.
    #[allow(
        clippy::too_many_arguments,
        reason = "the session's usual request arguments, the group, its state and what to save"
    )]
    pub(crate) async fn keep_unread_before_their_commit(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        group: &mut MlsGroup,
        server_epoch: u64,
        unread: UnreadOnLeave,
    ) -> Result<(), CliError> {
        let stage = match unread {
            UnreadOnLeave::Keep => Stage::BeforeCommit,
            UnreadOnLeave::KeepForWatch => Stage::DuringRead,
            UnreadOnLeave::Read | UnreadOnLeave::GiveUp => return Ok(()),
        };
        self.keep_unread(
            client,
            ks,
            opts,
            passphrase,
            channel_id,
            group,
            stage,
            server_epoch,
        )
        .await
    }

    /// Merge our own staged commit, which the server has accepted, after saving the unread messages
    /// of the epoch it ends. On an error the commit stays staged, and the next command that settles
    /// it starts here again.
    #[allow(
        clippy::too_many_arguments,
        reason = "the session's usual request arguments, the group and what to do with its messages"
    )]
    pub(crate) async fn merge_own_accepted_commit(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        group: &mut MlsGroup,
        unread: UnreadOnLeave,
    ) -> Result<(), CliError> {
        let stage = match unread {
            UnreadOnLeave::Keep => Some(Stage::AfterAccepted),
            UnreadOnLeave::Read | UnreadOnLeave::KeepForWatch => Some(Stage::DuringRead),
            UnreadOnLeave::GiveUp => None,
        };
        if let Some(stage) = stage {
            let mut tries = 1;
            let accepted = group.epoch().as_u64() + 1;
            while let Err(err) = self
                .keep_unread(
                    client, ks, opts, passphrase, channel_id, group, stage, accepted,
                )
                .await
            {
                if !err.body.retryable || tries == ACCEPTED_TRIES {
                    return Err(err);
                }
                tries += 1;
                tokio::time::sleep(ACCEPTED_RETRY_WAIT).await;
            }
        }
        self.mls.merge_pending_commit(group).internal_err()
    }

    /// Whether our accepted commit in `channel_id` waits for this device's next read.
    pub(crate) fn finishes_at_next_read(&self, channel_id: &str) -> bool {
        self.epoch_leave.pending.iter().any(|id| id == channel_id)
    }

    /// The server accepted our commit, and `err` kept its epoch's messages from being saved: leave
    /// the commit staged for the next read, and say so.
    pub(crate) async fn finish_at_next_read(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        err: &CliError,
    ) -> Result<(), CliError> {
        self.epoch_leave.pending.push(channel_id.to_string());
        self.save(passphrase)?;
        let (target, read) = self
            .unread_target(client, ks, opts, passphrase, channel_id)
            .await;
        crate::cli_eprintln!(
            "hgy mls: hg accepted the change to {target}, but this device could not save its unread messages first ({}); it moves on when you run `{read}`",
            err.body.message
        );
        Ok(())
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the session's usual request arguments, the group, the stage and the server's epoch"
    )]
    async fn keep_unread(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        group: &mut MlsGroup,
        stage: Stage,
        server_epoch: u64,
    ) -> Result<(), CliError> {
        // Alone in the group: nobody else can have written.
        if !group.is_active() || group.members().count() < 2 {
            return Ok(());
        }
        let canon = Self::canonical_channel_key(channel_id);
        let epoch = group.epoch().as_u64();
        let _ = self.materialize_staged_burned_for_group(&canon, group, passphrase)?;
        let given_up_before = self.epoch_leave.given_up;
        let mut kept = 0usize;
        let mut released: Vec<String> = Vec::new();
        let mut cursor = self
            .state
            .unfiltered_read_watermark(&canon)
            .map_or(0, |mark| mark.max_event_id);
        let mut pages = 0usize;
        let mut listed = self
            .epoch_leave
            .clear_below
            .as_ref()
            .is_some_and(|(id, below)| *id == canon && epoch < *below);
        while !listed {
            if pages == MAX_PAGES {
                if !self.epoch_leave.removing.is_empty() {
                    break;
                }
                return Err(self
                    .read_first(
                        client,
                        ks,
                        opts,
                        passphrase,
                        &canon,
                        "too many messages wait",
                    )
                    .await);
            }
            pages += 1;
            let list = list_unread(client, ks, opts, passphrase, &canon, cursor).await?;
            let epoch_of = |item: &UnreadMetaItemDto| item.mls_epoch.unwrap_or(epoch);
            // Messages from before this epoch can't be decrypted any more.
            let older = list
                .items
                .iter()
                .take_while(|i| epoch_of(i) < epoch)
                .count();
            if let Some(last) = older.checked_sub(1).and_then(|i| list.items.get(i)) {
                cursor = event_raw(&last.event_id)?;
            }
            let current: Vec<&UnreadMetaItemDto> = list
                .items
                .iter()
                .skip(older)
                .take_while(|i| epoch_of(i) == epoch)
                .collect();
            let next = list.items.get(older + current.len());
            let is_last = !list.has_more || next.is_some();
            let from_others = |item: &&&UnreadMetaItemDto| {
                item.sender_agent_id.as_deref() != Some(self.self_agent_id.as_str())
            };
            if current.iter().any(|item| from_others(&item)) {
                let timer_waits = current.iter().filter(from_others).any(|item| {
                    (item.disappearing == Some(true) || item.burn_on_read == Some(true))
                        && !item
                            .sender_agent_id
                            .as_ref()
                            .is_some_and(|id| self.epoch_leave.removing.contains(id))
                });
                if timer_waits && stage != Stage::DuringRead {
                    return Err(self
                        .read_first(
                            client,
                            ks,
                            opts,
                            passphrase,
                            &canon,
                            "a message with its own timer waits",
                        )
                        .await);
                }
                let (rows, server_now) =
                    fetch_messages(client, ks, opts, passphrase, &canon, cursor, current.len())
                        .await?;
                let fetched = rows.len();
                let last_raw = rows
                    .iter()
                    .rfind(|row| row.mls_epoch <= epoch)
                    .map(|row| event_raw(&row.msg_id))
                    .transpose()?;
                kept += self
                    .keep_rows(
                        client,
                        ks,
                        opts,
                        passphrase,
                        &canon,
                        group,
                        stage,
                        rows,
                        last_raw,
                        server_now,
                        &mut released,
                    )
                    .await?;
                // The server cuts a page of large messages short.
                if let Some(last_raw) = last_raw
                    && fetched < current.len()
                {
                    cursor = last_raw;
                    continue;
                }
            }
            if let Some(last) = current.last() {
                cursor = event_raw(&last.event_id)?;
            }
            if is_last {
                let below = next.map_or(server_epoch, epoch_of);
                self.epoch_leave.clear_below = Some((canon.clone(), below));
            }
            listed = is_last;
        }
        // What an earlier read stored of this epoch and couldn't decrypt then.
        kept += self
            .keep_rows(
                client,
                ks,
                opts,
                passphrase,
                &canon,
                group,
                stage,
                Vec::new(),
                None,
                None,
                &mut released,
            )
            .await?;

        self.epoch_leave.given_up += released
            .iter()
            .filter(|id| !self.state.cached_messages.contains_key(*id))
            .count();
        let given_up = self.epoch_leave.given_up - given_up_before;
        if given_up > 0 {
            crate::cli_eprintln!(
                "hgy mls: {given_up} unread message(s) from the agents being removed did not fit and are lost"
            );
        }
        if kept > 0 && stage != Stage::DuringRead {
            let (target, read) = self
                .unread_target(client, ks, opts, passphrase, &canon)
                .await;
            crate::cli_eprintln!(
                "hgy mls: saved {kept} unread message(s) of {target} from before its members changed; read them with `{read}`"
            );
        }
        Ok(())
    }

    /// Decrypt `rows`, and what the kept set holds of the same epoch up to `last_raw`, into this
    /// device's stores. Returns how many messages of other agents were saved.
    #[allow(
        clippy::too_many_arguments,
        reason = "the session's usual request arguments, the group, one page and its bounds"
    )]
    async fn keep_rows(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        canon: &str,
        group: &mut MlsGroup,
        stage: Stage,
        mut rows: Vec<EncryptedGroupMessageViewDto>,
        last_raw: Option<u64>,
        server_now: Option<u64>,
        released: &mut Vec<String>,
    ) -> Result<usize, CliError> {
        let epoch = group.epoch().as_u64();
        let now = now_unix_ms();
        let from_page: HashSet<String> = rows.iter().map(|row| row.msg_id.clone()).collect();
        rows.extend(
            self.state
                .pending_undecrypted_for_channel_by_local_deadline(canon, now)
                .into_iter()
                .filter(|row| !from_page.contains(&row.msg_id) && !is_staged_burned_kept_wire(row))
                // Decrypting a later message first would spend the keys of those before it.
                .filter(|row| {
                    last_raw.is_none_or(|last| event_raw(&row.msg_id).is_ok_and(|raw| raw <= last))
                }),
        );
        let has_text: HashSet<String> = self
            .state
            .kept_decrypted_messages_for_channel(canon, now, server_now)
            .into_iter()
            .map(|(row, ..)| row.msg_id)
            .collect();
        rows.retain(|row| {
            row.mls_epoch == epoch
                && !has_text.contains(&row.msg_id)
                && !self.state.cached_messages.contains_key(&row.msg_id)
        });
        rows.sort_by_key(|row| event_raw(&row.msg_id).unwrap_or(0));
        if rows.is_empty() {
            self.mark_fetched(canon, epoch, last_raw, passphrase)?;
            return Ok(0);
        }

        // The server may have deleted a message with a timer as it sent it: store it as received.
        let mut stored_timer = false;
        for row in rows.iter().filter(|row| is_timer_mls_message(row)) {
            self.state
                .record_pending_undecrypted_message_with_headroom_at_server_time(
                    canon, row, now, server_now, 0, 0,
                );
            stored_timer = true;
        }
        if stored_timer {
            self.save_core_only(passphrase)?;
        }

        let mut dm_id_raw = None;
        if rows.iter().any(is_scheduled_dm_row) {
            dm_id_raw = self
                .resolve_dm_id_for_channel(client, ks, opts, passphrase, canon)
                .await
                .and_then(|id| parse_typed_id(IdKind::Dm, &id).ok());
            if dm_id_raw.is_none() {
                return Err(self
                    .read_first(client, ks, opts, passphrase, canon, "a scheduled DM waits")
                    .await);
            }
            self.load_scheduled_sender_keys(client, ks, opts, passphrase, &rows)
                .await?;
        }

        if stage == Stage::BeforeCommit && !self.make_room(&mut rows, canon, released) {
            return Err(self
                .read_first(
                    client,
                    ks,
                    opts,
                    passphrase,
                    canon,
                    "more messages wait than this device can keep unread",
                )
                .await);
        }

        let self_device_pubkey = ks
            .device_signer()
            .map_err(keystore_err)?
            .public_key_bytes()
            .to_vec();
        let self_agent_id = self.self_agent_id.clone();
        let device_keys = self.device_keys_snapshot();
        let skipped = BTreeSet::new();
        let already_decrypted = RefCell::default();
        let sent_by_this_device_uncached = RefCell::default();
        let past_generation_unreadable = RefCell::default();
        let unpinned = RefCell::default();
        let mut decrypted = vec![None; rows.len()];
        let (mut changed, mut deferred) = (false, BTreeSet::new());
        EpochRows {
            rows: &rows,
            channel_id: canon,
            channel_id_raw: parse_typed_id(IdKind::Channel, canon).ok(),
            dm_id_raw,
            unresolved_scheduled_dms: &skipped,
            retained_past_generation: &skipped,
            device_keys: &device_keys,
            self_agent_id: &self_agent_id,
            self_device_pubkey: &self_device_pubkey,
            pins: if stage == Stage::BeforeCommit {
                PinRule::WithinLimit
            } else {
                PinRule::PastLimit
            },
            now,
            server_now,
            already_decrypted: &already_decrypted,
            sent_by_this_device_uncached: &sent_by_this_device_uncached,
            past_generation_unreadable: &past_generation_unreadable,
            unpinned: &unpinned,
        }
        .decrypt(
            &self.mls,
            &mut self.state,
            group,
            &mut decrypted,
            &mut changed,
            &mut deferred,
        );

        let mut kept = 0usize;
        for (idx, row) in rows.iter().enumerate() {
            if decrypted[idx].is_some() {
                kept += usize::from(row.sender_agent_id != self_agent_id);
            } else if past_generation_unreadable.borrow().contains(&idx) {
                self.state
                    .store_past_gen_unreadable_kept_message(canon, row, now, server_now);
            } else {
                let _ = self
                    .state
                    .remove_pending_undecrypted_message(canon, &row.msg_id);
            }
        }
        // The texts reach the disk before the group's own state, whose keys are now spent.
        self.save_core_only(passphrase)?;
        self.save(passphrase)?;
        self.mark_fetched(canon, epoch, last_raw, passphrase)?;
        Ok(kept)
    }

    /// Everything up to `last_raw` was fetched on this device. A read starts from the last
    /// acknowledged message, so this marks nothing as read.
    fn mark_fetched(
        &mut self,
        canon: &str,
        epoch: u64,
        last_raw: Option<u64>,
        passphrase: &[u8],
    ) -> Result<(), CliError> {
        if let Some(last_raw) = last_raw
            && self
                .state
                .record_unfiltered_read_watermark(canon, epoch, last_raw)
        {
            self.save_core_only(passphrase)?;
        }
        Ok(())
    }

    /// Whether the messages of `rows` fit in the pins. For a removal, the messages of the removed
    /// agents make room for the others: first those pinned before, then those in `rows`.
    fn make_room(
        &mut self,
        rows: &mut Vec<EncryptedGroupMessageViewDto>,
        canon: &str,
        released: &mut Vec<String>,
    ) -> bool {
        if self.fits_in_pins(rows) {
            return true;
        }
        if self.epoch_leave.removing.is_empty() {
            return false;
        }
        released.extend(
            self.state
                .release_unread_pins_of(&self.epoch_leave.removing),
        );
        if self.fits_in_pins(rows) {
            return true;
        }
        let removing = &self.epoch_leave.removing;
        let mut given_up = Vec::new();
        rows.retain(|row| {
            let give_up = removing.contains(&row.sender_agent_id) && !is_timer_mls_message(row);
            if give_up {
                given_up.push(row.msg_id.clone());
            }
            !give_up
        });
        self.epoch_leave.given_up += given_up.len();
        for id in &given_up {
            let _ = self.state.remove_pending_undecrypted_message(canon, id);
        }
        self.fits_in_pins(rows)
    }

    fn fits_in_pins(&self, rows: &[EncryptedGroupMessageViewDto]) -> bool {
        let (slots, bytes) = self.state.unread_pin_room();
        // A ciphertext is longer than its text.
        let (count, size) = rows
            .iter()
            .filter(|row| !is_timer_mls_message(row) && row.sender_agent_id != self.self_agent_id)
            .fold((0usize, 0usize), |(count, size), row| {
                (count + 1, size + row.ciphertext_b64.len() / 4 * 3)
            });
        count <= slots && size <= bytes
    }

    /// Fetch the signing keys that scheduled DMs are checked with. A device that no longer exists
    /// leaves its message unreadable. Any other failure can pass, so it stops the command.
    async fn load_scheduled_sender_keys(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        rows: &[EncryptedGroupMessageViewDto],
    ) -> Result<(), CliError> {
        for row in rows.iter().filter(|row| is_scheduled_dm_row(row)) {
            let Some(header) = b64_decode(&row.ciphertext_b64)
                .ok()
                .and_then(|bytes| bba_crypto::parse_scheduled_dm_exporter_header(&bytes).ok())
                .filter(|header| {
                    parse_typed_id(IdKind::Agent, &row.sender_agent_id).ok()
                        == Some(header.sender_agent_id)
                })
            else {
                continue;
            };
            if let Err(err) = self
                .resolve_device_pubkey(
                    client,
                    ks,
                    opts,
                    passphrase,
                    header.sender_agent_id,
                    header.sender_device_id,
                )
                .await
                && !(err.parsed_from_api_error && err.body.code == ErrorCode::NotFound)
            {
                return Err(err);
            }
        }
        Ok(())
    }

    /// The refusal of a command that would make unread messages unreadable.
    async fn read_first(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        canon: &str,
        why: &str,
    ) -> CliError {
        let (target, read) = self
            .unread_target(client, ks, opts, passphrase, canon)
            .await;
        bundle_send_conflict(
            format!(
                "{why} in {target}, and moving on would make unread messages unreadable on this device: read them first with `{read}`, then run this command again"
            ),
            "unread_messages_first",
        )
    }

    /// The group or DM as its reader names it, and the command that reads its unread messages.
    async fn unread_target(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
    ) -> (String, String) {
        match self
            .resolve_dm_id_for_channel(client, ks, opts, passphrase, channel_id)
            .await
        {
            Some(dm_id) => {
                let read = format!("hgy dm read {dm_id} --unread");
                (dm_id, read)
            }
            None => (
                channel_id.to_string(),
                format!("hgy group read {channel_id} --unread"),
            ),
        }
    }
}

fn event_raw(id: &str) -> Result<u64, CliError> {
    Ok(parse_typed_id(IdKind::Event, id)?)
}

fn since_query(cursor: u64) -> String {
    if cursor == 0 {
        String::new()
    } else {
        format!("&since={}", format_typed_id(IdKind::Event, cursor))
    }
}

/// List the messages after `cursor` without fetching them, so no timer starts.
async fn list_unread(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    passphrase: &[u8],
    canon: &str,
    cursor: u64,
) -> Result<UnreadMetaPageDto, CliError> {
    let path = format!(
        "/v1/inbox/unread-meta?group_id={}&limit={PAGE_MESSAGES}{}",
        percent_encode(canon),
        since_query(cursor)
    );
    client
        .authed_get_json(&path, ks, &opts.keystore_path, passphrase)
        .await
}

/// Fetch `limit` messages after `cursor`, with the server's clock.
async fn fetch_messages(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    passphrase: &[u8],
    canon: &str,
    cursor: u64,
    limit: usize,
) -> Result<(Vec<EncryptedGroupMessageViewDto>, Option<u64>), CliError> {
    let path = format!(
        "/v1/groups/{}/messages?limit={}{}",
        percent_encode(canon),
        limit.clamp(1, PAGE_MESSAGES),
        since_query(cursor)
    );
    let (rows, _headers, clock) = client
        .authed_get_json_with_response_headers_and_clock(&path, ks, &opts.keystore_path, passphrase)
        .await?;
    Ok((rows, clock.map(|anchor| anchor.now_ms())))
}
