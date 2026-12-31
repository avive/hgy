//! The DMs that this device remembers, as the commands use them: which agent and which group belong
//! to a DM, and that no third agent is in its group.
//!
//! - `hgy` applies commits by group ID, and most commands don't know that a group belongs to a DM.
//!   So the session looks it up in what this device remembers, and the rule holds under every
//!   command.
//! - A command that is about to use a DM's group goes through [`MlsSession::use_dm`], and stops when
//!   the DM can't be compared. One that shows every DM it reads, or has already sent its request,
//!   goes through [`changed_dms`].
//! - A command that may leave a request out only compares it, with [`compare_dms`] or
//!   [`is_changed_request`]. Once it is shown, [`remember_shown_dms`] or [`remember_shown_request`]
//!   remembers it. An accept skips its first read for a remembered request, so one that nobody saw
//!   must not count.
//!
//! The rule itself is in [`crate::key_check::places`].

use crate::blocking_io::run_blocking;
use crate::client::{CliError, percent_encode};
use crate::cmd_dm_opening::fetch_dm;
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::ctx::Ctx;
use crate::key_check::places::{
    DmPlace, PlaceConflict, ShownDm, peer_of, remember_dm, third_agent,
};
use crate::key_check::refusal;
use crate::keystore_err;
use crate::mls_chat::MlsChatTarget;
use crate::mls_state::{RememberedKeysFileV1, RememberedKeysStore, StoredKeys};
use crate::mls_sync::MlsSession;
use bba_crypto::MlsDeviceBindingCredential;
use bba_proto::{
    DmListResponseDto, DmViewDto, ErrorCode, IdKind, SealedInboxItemDto, format_typed_id,
    parse_typed_id,
};

pub(crate) const NOTHING_SENT: &str = "Nothing was sent.";
const MAX_DM_PAGES: usize = 8;

/// The IDs in an answer about a DM.
pub(crate) fn shown_dm(view: &DmViewDto) -> Result<ShownDm, CliError> {
    Ok(ShownDm {
        dm_id: parse_typed_id(IdKind::Dm, &view.dm_id)?,
        agents: [
            parse_typed_id(IdKind::Agent, &view.initiator_agent_id)?,
            parse_typed_id(IdKind::Agent, &view.recipient_agent_id)?,
        ],
        group_id: view
            .group_id
            .as_deref()
            .map(|id| parse_typed_id(IdKind::Channel, id))
            .transpose()?,
    })
}

/// The IDs in an inbox item that brings a DM request. `None` for another item.
fn shown_request(item: &SealedInboxItemDto) -> Option<ShownDm> {
    if !crate::paid_dm_lock::is_dm_request_envelope_kind(item.envelope_kind.as_deref()) {
        return None;
    }
    Some(ShownDm {
        dm_id: parse_typed_id(IdKind::Dm, item.context_id.as_deref()?).ok()?,
        agents: [
            parse_typed_id(IdKind::Agent, item.dm_initiator_agent_id.as_deref()?).ok()?,
            parse_typed_id(IdKind::Agent, item.dm_recipient_agent_id.as_deref()?).ok()?,
        ],
        group_id: None,
    })
}

impl MlsChatTarget {
    /// The target of a DM command, from the server's answer. `None` while the DM has no group. An
    /// answer that doesn't name `own_agent_id` as one of the two agents is refused.
    pub(crate) fn of_dm(view: &DmViewDto, own_agent_id: &str) -> Result<Option<Self>, CliError> {
        let shown = shown_dm(view)?;
        let own = parse_typed_id(IdKind::Agent, own_agent_id)?;
        let Some(peer) = peer_of(own, shown.agents) else {
            let conflict = PlaceConflict::NotOurs(shown);
            return Err(refusal::agent_changed(conflict, NOTHING_SENT));
        };
        Ok(view.group_id.clone().map(|channel_id| Self::Dm {
            dm_id: view.dm_id.clone(),
            channel_id,
            peer_agent_id: format_typed_id(IdKind::Agent, peer),
            auto_delete_ttl_ms: view.auto_delete_ttl_ms,
        }))
    }
}

impl MlsSession {
    /// The DM whose group this is, as far as this device knows.
    pub(crate) fn dm_of(&self, channel_id: &str) -> Option<DmPlace> {
        let group_id = parse_typed_id(IdKind::Channel, channel_id).ok()?;
        self.dms_by_group.get(&group_id).copied()
    }

    /// Whether the group is a DM's. One that this device doesn't know yet is looked up in hg's list of
    /// the agent's DMs, and remembered.
    pub(crate) async fn is_dm_group(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<bool, CliError> {
        if self.dm_of(channel_id).is_some() {
            return Ok(true);
        }
        let group_id = parse_typed_id(IdKind::Channel, channel_id)?;
        for dm in active_dms(ctx).await? {
            let shown = shown_dm(&dm)?;
            if shown.group_id == Some(group_id) {
                self.use_dm(ctx.passphrase, shown).await?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Compare DMs with what this device remembers, and remember the ones that fit. The others come
    /// back.
    async fn remember_dms(
        &mut self,
        passphrase: &[u8],
        shown: Vec<ShownDm>,
    ) -> Result<Vec<PlaceConflict>, CliError> {
        if self.new_remembered_keys.is_some() {
            self.save_core_only_async(passphrase).await?;
        }
        remember_in(self.remembered_keys.clone(), self.self_agent_raw, shown).await
    }

    /// [`Self::use_dm`] for the target of a chat command. A group's target passes.
    pub(crate) async fn use_dm_target(
        &mut self,
        passphrase: &[u8],
        target: &MlsChatTarget,
    ) -> Result<(), CliError> {
        let MlsChatTarget::Dm {
            dm_id,
            channel_id,
            peer_agent_id,
            ..
        } = target
        else {
            return Ok(());
        };
        let peer = parse_typed_id(IdKind::Agent, peer_agent_id)?;
        let shown = ShownDm {
            dm_id: parse_typed_id(IdKind::Dm, dm_id)?,
            agents: [self.self_agent_raw, peer],
            group_id: Some(parse_typed_id(IdKind::Channel, channel_id)?),
        };
        self.use_dm(passphrase, shown).await
    }

    /// Compare a DM with what this device remembers, before anything uses the answer, and remember
    /// it. Then its group on this device, if there is one, must hold no third agent. That is checked
    /// each time: a refusal isn't stored, so the next command meets the same group and refuses too.
    async fn use_dm(&mut self, passphrase: &[u8], shown: ShownDm) -> Result<(), CliError> {
        let conflicts = self.remember_dms(passphrase, vec![shown]).await?;
        if let Some(conflict) = conflicts.into_iter().next() {
            return Err(refusal::agent_changed(conflict, NOTHING_SENT));
        }
        let (Some(group_id), Some(peer)) =
            (shown.group_id, peer_of(self.self_agent_raw, shown.agents))
        else {
            return Ok(());
        };
        let place = DmPlace {
            dm_id: shown.dm_id,
            peer,
        };
        self.dms_by_group.insert(group_id, place);
        let channel_id = format_typed_id(IdKind::Channel, group_id);
        let Some(group) = self.load_channel_group_async(&channel_id).await? else {
            return Ok(());
        };
        let agents = group.members().filter_map(|member| {
            MlsDeviceBindingCredential::from_bytes(member.credential.serialized_content())
                .ok()
                .map(|leaf| leaf.agent_id)
        });
        self.check_dm_agents(&channel_id, agents)
    }

    /// When the group is a DM's, `agents` must be its two: the members of its group, or the agents
    /// that a commit names. Another group passes.
    pub(crate) fn check_dm_agents(
        &self,
        channel_id: &str,
        agents: impl IntoIterator<Item = u64>,
    ) -> Result<(), CliError> {
        let Some(dm) = self.dm_of(channel_id) else {
            return Ok(());
        };
        match third_agent([self.self_agent_raw, dm.peer], agents) {
            Some(third) => Err(refusal::third_agent_in_dm(third, dm)),
            None => Ok(()),
        }
    }
}

/// The agent's DMs that have a group, as hg lists them: the newest [`MAX_DM_PAGES`] pages.
pub(crate) async fn active_dms(ctx: &mut Ctx<'_>) -> Result<Vec<DmViewDto>, CliError> {
    let mut dms = Vec::new();
    let mut path = "/v1/dms?view=active&limit=100".to_string();
    for _ in 0..MAX_DM_PAGES {
        let page: DmListResponseDto = ctx.get_json(&path).await?;
        let is_empty = page.dms.is_empty();
        dms.extend(page.dms);
        match page.next_cursor {
            Some(next) if !is_empty => {
                path = format!(
                    "/v1/dms?view=active&limit=100&before={}",
                    percent_encode(&next)
                );
            }
            _ => break,
        }
    }
    Ok(dms)
}

async fn remember_in(
    store: RememberedKeysStore,
    own: u64,
    shown: Vec<ShownDm>,
) -> Result<Vec<PlaceConflict>, CliError> {
    run_blocking("remember DMs", move || {
        Ok(store.update(|memory| remember_each(memory, own, &shown))?)
    })
    .await
}

/// Compare each DM with `memory` and add the ones that fit. The others come back, and whether the
/// memory changed.
fn remember_each(
    memory: &mut RememberedKeysFileV1,
    own: u64,
    shown: &[ShownDm],
) -> (Vec<PlaceConflict>, bool) {
    let now_ms = crate::hooks_runtime::now_unix_ms();
    let mut changed = false;
    let mut conflicts = Vec::new();
    for shown in shown {
        match remember_dm(memory, own, shown, now_ms) {
            Ok(learned) => changed |= learned,
            Err(conflict) => conflicts.push(conflict),
        }
    }
    (conflicts, changed)
}

/// The DMs of an answer that don't fit what this device remembers. The others are remembered.
///
/// When they can't be compared, a warning says so and none comes back: the answer is shown, and
/// [`MlsSession::use_dm`] compares again before a text is sent. A request that couldn't be remembered
/// counts as never shown, so [`read_request_before_accept`] reads it again.
pub(crate) async fn changed_dms(ctx: &mut Ctx<'_>, shown: Vec<ShownDm>) -> Vec<PlaceConflict> {
    if shown.is_empty() {
        return Vec::new();
    }
    let compared = remember_dms(ctx, shown).await;
    conflicts_or_warning(compared)
}

fn conflicts_or_warning(compared: Result<Vec<PlaceConflict>, CliError>) -> Vec<PlaceConflict> {
    compared.unwrap_or_else(|err| {
        crate::cli_eprintln!(
            "warning: this device could neither compare nor remember the agents of these DMs: {}",
            err.body.message
        );
        Vec::new()
    })
}

/// [`changed_dms`] for a command that shows only some of the DMs it reads: nothing is remembered.
pub(crate) async fn compare_dms(ctx: &mut Ctx<'_>, shown: Vec<ShownDm>) -> Vec<PlaceConflict> {
    let compared = compare(ctx, shown).await;
    conflicts_or_warning(compared)
}

/// Remember the DMs that a command shows, once it has compared them and knows which ones it shows.
pub(crate) async fn remember_shown_dms(ctx: &mut Ctx<'_>, shown: Vec<ShownDm>) {
    changed_dms(ctx, shown).await;
}

/// [`changed_dms`] for a command that makes no local state. A device that remembers nothing yet stays
/// so, and [`read_request_before_accept`] then reads the request.
pub(crate) async fn changed_dms_when_remembering(
    ctx: &mut Ctx<'_>,
    shown: Vec<ShownDm>,
) -> Vec<PlaceConflict> {
    if shown.is_empty() || matches!(ctx.existing_remembered_keys().await, Ok(None)) {
        return Vec::new();
    }
    changed_dms(ctx, shown).await
}

/// Whether an inbox item is a DM request that names another agent than this device remembers for
/// that DM. Nothing is remembered: a mute or a setting can still hold the item back. When it can't
/// be compared, [`remember_shown_request`] prints the warning.
pub(crate) async fn is_changed_request(ctx: &mut Ctx<'_>, item: &SealedInboxItemDto) -> bool {
    let shown = shown_request(item).into_iter().collect();
    let compared = compare(ctx, shown).await;
    compared.is_ok_and(|conflicts| !conflicts.is_empty())
}

/// [`remember_shown_dms`] for an inbox item that is printed, given to a callback or written to a
/// file. Another item than a DM request passes.
pub(crate) async fn remember_shown_request(ctx: &mut Ctx<'_>, item: &SealedInboxItemDto) {
    let shown = shown_request(item).into_iter().collect();
    remember_shown_dms(ctx, shown).await;
}

/// [`changed_dms`] as an error, for a command that got `view` as its answer. `asked` is the agent
/// that this command asked for the DM: it is remembered first, so an answer that names another one is
/// refused. `sent` says what went out already.
///
/// An answer whose IDs can't be read is left to the command, which prints it. No text can be sent
/// into such a DM.
pub(crate) async fn refuse_changed_dm(
    ctx: &mut Ctx<'_>,
    view: &DmViewDto,
    asked: Option<[u64; 2]>,
    sent: &str,
) -> Result<(), CliError> {
    let Ok(answered) = shown_dm(view) else {
        return Ok(());
    };
    let asked = asked.map(|agents| ShownDm {
        dm_id: answered.dm_id,
        agents,
        group_id: None,
    });
    let shown = asked.into_iter().chain([answered]).collect();
    match changed_dms(ctx, shown).await.into_iter().next() {
        Some(conflict) => Err(refusal::agent_changed(conflict, sent)),
        None => Ok(()),
    }
}

/// Before an accept: a request that this device never showed is read and remembered. When it can't be
/// read, the error stops the accept.
///
/// The line that names the DM's agent comes back, for the command to print once the accept went
/// through: a command that fails has only its error on stderr.
pub(crate) async fn read_request_before_accept(
    ctx: &mut Ctx<'_>,
    dm_raw: u64,
) -> Result<Option<String>, CliError> {
    let store = ctx.remembered_keys().await?;
    let known = run_blocking("read remembered DMs", move || {
        Ok(match store.read()? {
            StoredKeys::Ours(file) => file.dms.get(&dm_raw).map(|dm| dm.agent_id),
            StoredKeys::Missing | StoredKeys::Unusable => None,
        })
    })
    .await?;
    let dm_id = format_typed_id(IdKind::Dm, dm_raw);
    if let Some(peer) = known {
        // The text of `hgy inbox --unread` shows a request without its agent. The answer in
        // `--json` names it.
        return Ok((!ctx.opts.json_output).then(|| {
            let peer = format_typed_id(IdKind::Agent, peer);
            format!("`{dm_id}` is a DM with `{peer}`.")
        }));
    }
    let Some(view) = fetch_dm(ctx, dm_raw).await? else {
        let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts).await?;
        cmd_globals.warn_if_omitted();
        let list_cmd = cmd_globals.format_cmd("dm list --view requests");
        return Err(CliError::local(
            ErrorCode::NotFound,
            format!("DM request `{dm_id}` was not found. Nothing was accepted."),
        )
        .with_hint(format!("list your open requests with `{list_cmd}`")));
    };
    let shown = shown_dm(&view)?;
    if let Some(conflict) = remember_dms(ctx, vec![shown]).await?.into_iter().next() {
        return Err(refusal::agent_changed(conflict, NOTHING_SENT));
    }
    Ok(peer_of(own_agent(ctx)?, shown.agents).map(|peer| {
        let peer = format_typed_id(IdKind::Agent, peer);
        format!("This device sees `{dm_id}` for the first time. It is a DM with `{peer}`.")
    }))
}

async fn remember_dms(
    ctx: &mut Ctx<'_>,
    shown: Vec<ShownDm>,
) -> Result<Vec<PlaceConflict>, CliError> {
    let own = own_agent(ctx)?;
    remember_in(ctx.remembered_keys().await?, own, shown).await
}

/// The DMs that don't fit what this device remembers. The file isn't written, and not made when
/// there is none.
async fn compare(ctx: &mut Ctx<'_>, shown: Vec<ShownDm>) -> Result<Vec<PlaceConflict>, CliError> {
    if shown.is_empty() {
        return Ok(Vec::new());
    }
    let own = own_agent(ctx)?;
    let store = ctx.existing_remembered_keys().await?;
    run_blocking("compare DMs", move || {
        let known = store.map(|store| store.read()).transpose()?;
        let Some(StoredKeys::Ours(mut memory)) = known else {
            let others = shown
                .into_iter()
                .filter(|dm| peer_of(own, dm.agents).is_none());
            return Ok(others.map(PlaceConflict::NotOurs).collect());
        };
        Ok(remember_each(&mut memory, own, &shown).0)
    })
    .await
}

fn own_agent(ctx: &Ctx<'_>) -> Result<u64, CliError> {
    let own = ctx
        .ks
        .agent_id
        .as_deref()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    Ok(parse_typed_id(IdKind::Agent, own)?)
}
