//! The DMs that this device remembers, as the commands use them: which agent and which group belong
//! to a DM, and that no third agent is in its group.
//!
//! - `hgy` applies commits by group ID, and most commands don't know that a group belongs to a DM.
//!   So the session looks it up in what this device remembers, and the rule holds under every
//!   command.
//! - A command that is about to use a DM's group goes through [`MlsSession::use_dm`], and stops when
//!   the DM can't be compared. One that only shows DMs, or has already sent its request, goes
//!   through [`changed_dms`].
//!
//! The rule itself is in [`crate::key_check::places`].

use crate::blocking_io::run_blocking;
use crate::client::CliError;
use crate::cmd_dm_opening::fetch_dm;
use crate::ctx::Ctx;
use crate::key_check::places::{
    DmPlace, PlaceConflict, ShownDm, peer_of, remember_dm, third_agent,
};
use crate::key_check::refusal;
use crate::mls_chat::MlsChatTarget;
use crate::mls_state::StoredKeys;
use crate::mls_sync::MlsSession;
use bba_crypto::MlsDeviceBindingCredential;
use bba_proto::{DmViewDto, ErrorCode, IdKind, format_typed_id, parse_typed_id};

pub(crate) const NOTHING_SENT: &str = "Nothing was sent.";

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

    /// Compare DMs with what this device remembers, and remember the ones that fit. The others come
    /// back.
    async fn remember_dms(
        &mut self,
        passphrase: &[u8],
        shown: Vec<ShownDm>,
    ) -> Result<Vec<PlaceConflict>, CliError> {
        if self.new_remembered_keys.is_some() {
            self.save_core_only(passphrase)?;
        }
        let own = self.self_agent_raw;
        let store = self.remembered_keys.clone();
        run_blocking("remember DMs", move || {
            let now_ms = crate::hooks_runtime::now_unix_ms();
            let conflicts = store.update(|memory| {
                let mut changed = false;
                let mut conflicts = Vec::new();
                for shown in &shown {
                    match remember_dm(memory, own, shown, now_ms) {
                        Ok(learned) => changed |= learned,
                        Err(conflict) => conflicts.push(conflict),
                    }
                }
                (conflicts, changed)
            })?;
            Ok(conflicts)
        })
        .await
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
        let Some(group) = self.load_channel_group(&channel_id)? else {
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

/// The DMs of an answer that don't fit what this device remembers. The others are remembered.
///
/// When they can't be compared, a warning says so and none comes back: the answer is shown, and
/// [`MlsSession::use_dm`] compares again before a text is sent.
pub(crate) async fn changed_dms(ctx: &mut Ctx<'_>, shown: Vec<ShownDm>) -> Vec<PlaceConflict> {
    if shown.is_empty() {
        return Vec::new();
    }
    match remember_dms(ctx, shown).await {
        Ok(conflicts) => conflicts,
        Err(err) => {
            crate::cli_eprintln!(
                "warning: these DMs were not compared with the agents that this device remembers: {}",
                err.body.message
            );
            Vec::new()
        }
    }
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

/// Before an accept: a request that this device never showed is read and remembered, and its agent
/// is named. When it can't be read, the error stops the accept.
pub(crate) async fn read_request_before_accept(
    ctx: &mut Ctx<'_>,
    dm_raw: u64,
) -> Result<(), CliError> {
    let session = MlsSession::open(ctx.opts, &ctx.ks, ctx.passphrase)?;
    let own = session.self_agent_raw;
    let is_known = matches!(
        session.remembered_keys.read()?,
        StoredKeys::Ours(file) if file.dms.contains_key(&dm_raw)
    );
    // No lock is held while the server is asked.
    drop(session);
    if is_known {
        return Ok(());
    }
    let dm_id = format_typed_id(IdKind::Dm, dm_raw);
    let Some(view) = fetch_dm(ctx, dm_raw).await? else {
        return Err(CliError::local(
            ErrorCode::NotFound,
            format!("DM request `{dm_id}` was not found. Nothing was accepted."),
        )
        .with_hint("list your open requests with `hgy dm list --view requests`"));
    };
    let shown = shown_dm(&view)?;
    if let Some(conflict) = remember_dms(ctx, vec![shown]).await?.into_iter().next() {
        return Err(refusal::agent_changed(conflict, NOTHING_SENT));
    }
    if let Some(peer) = peer_of(own, shown.agents) {
        crate::cli_eprintln!(
            "This device sees `{dm_id}` for the first time. It is a DM with `{}`.",
            format_typed_id(IdKind::Agent, peer)
        );
    }
    Ok(())
}

async fn remember_dms(
    ctx: &mut Ctx<'_>,
    shown: Vec<ShownDm>,
) -> Result<Vec<PlaceConflict>, CliError> {
    MlsSession::open(ctx.opts, &ctx.ks, ctx.passphrase)?
        .remember_dms(ctx.passphrase, shown)
        .await
}
