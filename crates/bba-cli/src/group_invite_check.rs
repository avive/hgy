//! Whose group this is: the check of an invite before it is accepted, and of the Welcome that lets
//! this device in.
//!
//! An invite carries the sender's statement of the agent that sent it. The statement names the group,
//! the group owner with its Root key, and this agent. So a good one says whose group it is, without the
//! server's word. This device remembers that group owner, and takes a Welcome only when the group's
//! signed roles name the same one, and when the group owner or an admin made the Welcome.

use crate::blocking_io::run_blocking;
use crate::client::{CliError, percent_encode};
use crate::community_grant_join::verify_card_statements;
use crate::ctx::Ctx;
use crate::group_commit_judge::named;
use crate::group_statements::{GroupStatementsInForce, apply_group_statements};
use crate::key_check::judge::day_of;
use crate::key_check::recipients::check_agent;
use crate::key_check::refusal;
use crate::key_check::signers::Signers;
use crate::keystore_err;
use crate::mls_state::{
    GroupOwnerSource, KeyHash, RememberedGroupOwner, RememberedKeysStore, StoredKeys,
};
use crate::mls_sync::MlsSession;
use crate::sender_statement::{SenderCheck, check_statement};
use bba_crypto::{AgentIdentity, SenderProofSubject, WelcomeFacts};
use bba_proto::{
    ErrorCode, IdKind, PendingGroupInvitesResponseDto, SenderProofDto, format_typed_id,
    parse_typed_id,
};
use serde_json::{Map, Value};
use std::collections::HashMap;

/// An invite as the server shows it, in the list of open invites or in an alert.
#[derive(Clone, Copy)]
struct ShownInvite<'a> {
    group_id: &'a str,
    inviter: Option<&'a str>,
    group_owner: Option<&'a str>,
    statement: Option<&'a SenderProofDto>,
}

impl ShownInvite<'_> {
    /// The agent that the server names as its sender. 0 when it names none.
    fn inviter_raw(&self) -> u64 {
        self.inviter.and_then(agent_raw).unwrap_or_default()
    }
}

fn agent_raw(agent_id: &str) -> Option<u64> {
    parse_typed_id(IdKind::Agent, agent_id).ok()
}

/// The checks of the invites in one read. Each agent is asked for once.
#[derive(Default)]
pub(crate) struct InviteChecks {
    signers: Signers,
    group_owners: HashMap<u64, Result<AgentIdentity, CliError>>,
}

impl InviteChecks {
    /// Check who sent an invite, whose group it is, and that it is for this agent. The group owner
    /// comes back only for a good one. An error is one of this device's own files.
    async fn check(
        &mut self,
        ctx: &mut Ctx<'_>,
        invite: ShownInvite<'_>,
    ) -> Result<(SenderCheck, Option<AgentIdentity>), CliError> {
        let Some(statement) = invite.statement else {
            return Ok((SenderCheck::NoStatement, None));
        };
        let (Ok(group_id), Some(owner)) = (
            parse_typed_id(IdKind::Channel, invite.group_id),
            invite.group_owner.and_then(agent_raw),
        ) else {
            return Ok((SenderCheck::WrongStatement, None));
        };
        let invited = own_identity(ctx)?;
        let owner = match self.group_owner(ctx, owner).await {
            Ok(owner) => owner,
            // The statement can't be about a Root key that this device doesn't accept.
            Err(error) if error.body.code == ErrorCode::KeyCheckFailed => {
                return Ok((SenderCheck::WrongStatement, None));
            }
            Err(error) => return Ok((SenderCheck::NotChecked(error), None)),
        };
        let subject = SenderProofSubject::GroupInvite {
            group_id,
            owner,
            invited,
        };
        let inviter = invite.inviter_raw();
        let check = check_statement(ctx, &mut self.signers, statement, inviter, &subject).await?;
        let owner = check.is_verified().then_some(owner);
        Ok((check, owner))
    }

    /// Put into the JSON of an invite what the check says, in place of the statement itself. The line
    /// for an invite that isn't good comes back. It stands in place of the accept command.
    pub(crate) async fn replace_statement(
        &mut self,
        ctx: &mut Ctx<'_>,
        invite: &mut Map<String, Value>,
    ) -> Result<Option<String>, CliError> {
        let statement: Option<SenderProofDto> = invite
            .remove("sender_proof")
            .and_then(|statement| serde_json::from_value(statement).ok());
        let text = |field: &str| invite.get(field).and_then(Value::as_str);
        let shown = ShownInvite {
            group_id: text("group_id").unwrap_or_default(),
            inviter: text("inviter_agent_id"),
            group_owner: text("group_owner_agent_id"),
            statement: statement.as_ref(),
        };
        let inviter = shown.inviter_raw();
        let (check, _) = self.check(ctx, shown).await?;
        // What the server wrote under these names is not this device's own word.
        invite.remove("sender_check");
        invite.remove("hint");
        check.insert_invite_json(invite, inviter);
        Ok(check.invite_line(inviter))
    }

    async fn group_owner(
        &mut self,
        ctx: &mut Ctx<'_>,
        agent: u64,
    ) -> Result<AgentIdentity, CliError> {
        if let Some(known) = self.group_owners.get(&agent) {
            return known.clone();
        }
        let shown = check_agent(ctx, agent)
            .await
            .and_then(|agent| agent.identity());
        self.group_owners.insert(agent, shown.clone());
        shown
    }
}

/// This device's own agent with its Root key.
pub(crate) fn own_identity(ctx: &Ctx<'_>) -> Result<AgentIdentity, CliError> {
    let missing =
        || keystore_err("keystore has no Root public key of its agent; complete signup first");
    let agent = ctx.ks.agent_id.as_deref().ok_or_else(missing)?;
    let root = ctx.ks.root_pubkey().ok_or_else(missing)?;
    Ok(AgentIdentity::of(
        parse_typed_id(IdKind::Agent, agent)?,
        &root,
    ))
}

/// What a command does with an invite. A refusal says what did not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InviteUse {
    Join,
    PayAndJoin,
    Pay,
}

impl InviteUse {
    pub(crate) const fn did_not_happen(self) -> &'static str {
        match self {
            Self::Join => "You did not join.",
            Self::PayAndJoin => "You did not join. Nothing was paid.",
            Self::Pay => "Nothing was paid.",
        }
    }
}

/// What stands behind an accept of an invite to a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InviteState {
    /// An open invite from this agent, which was checked.
    Good { inviter: u64 },
    /// The server lists no open invite, and this device remembers the group owner. The accept can still
    /// count, for example of an invite that ended after it was paid.
    NotListed,
    /// The server lists no open invite, and this device doesn't know whose group it is.
    NothingToAccept,
}

/// Check the open invite to a group, before it is accepted or paid for, and remember the group owner
/// that it names. An invite that isn't good is an error, and nothing is accepted.
///
/// A command with an open session lends its file of remembered keys first
/// (`MlsSession::lend_remembered_keys_async`).
pub(crate) async fn check_open_invite(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    used_for: InviteUse,
) -> Result<InviteState, CliError> {
    let path = format!("/v1/groups/invites?group_id={}", percent_encode(channel_id));
    let shown: PendingGroupInvitesResponseDto = ctx.get_json(&path).await?;
    let group_id = parse_typed_id(IdKind::Channel, channel_id)?;
    let Some(invite) = shown
        .invites
        .iter()
        .find(|invite| parse_typed_id(IdKind::Channel, &invite.group_id) == Ok(group_id))
    else {
        let store = ctx.remembered_keys().await?;
        return Ok(match remembered_group_owner(store, group_id).await? {
            Some(_) => InviteState::NotListed,
            None => InviteState::NothingToAccept,
        });
    };
    let invite = ShownInvite {
        group_id: &invite.group_id,
        inviter: invite.inviter_agent_id.as_deref(),
        group_owner: invite.group_owner_agent_id.as_deref(),
        statement: invite.sender_proof.as_ref(),
    };
    let inviter = invite.inviter_raw();
    match InviteChecks::default().check(ctx, invite).await? {
        (SenderCheck::Verified, Some(owner)) => {
            let store = ctx.remembered_keys().await?;
            remember_group_owner(store, group_id, owner, GroupOwnerSource::Invite)
                .await?
                .map_err(|known| {
                    refusal::invite_of_other_owner(
                        channel_id,
                        &known,
                        &owner,
                        used_for.did_not_happen(),
                    )
                })?;
            Ok(InviteState::Good { inviter })
        }
        (SenderCheck::NotChecked(unanswered), _) => Err(unanswered),
        _ => Err(refusal::invite_not_signed(
            channel_id,
            inviter,
            used_for.did_not_happen(),
        )),
    }
}

/// Check that the roles which the server shows before a payment or a note are those of the group owner
/// that this device remembers. A device that remembers none goes on. `outcome` says what a refusal
/// stopped.
pub(crate) async fn require_remembered_owner(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    shown: &AgentIdentity,
    outcome: &str,
) -> Result<(), CliError> {
    let group_id = parse_typed_id(IdKind::Channel, channel_id)?;
    // A device without the file remembers no group owner. Making the file here would wait for the lock of
    // an open session.
    let Some(store) = ctx.existing_remembered_keys().await? else {
        return Ok(());
    };
    match remembered_group_owner(store, group_id).await? {
        Some(known) if known != *shown => Err(refusal::other_owner_in_roles(
            channel_id,
            known.agent_id,
            shown.agent_id,
            outcome,
        )),
        _ => Ok(()),
    }
}

/// Before `hgy group pay`: check the roles that come with the price as [`require_remembered_owner`] does,
/// and remember their group owner when this device remembers none. An admin may have to add the agent
/// after it paid. The accept that follows then has to know whose group it is.
pub(crate) async fn remember_owner_before_payment(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    shown: AgentIdentity,
    outcome: &str,
) -> Result<(), CliError> {
    let group_id = parse_typed_id(IdKind::Channel, channel_id)?;
    let store = ctx.remembered_keys().await?;
    remember_group_owner(store, group_id, shown, GroupOwnerSource::ServerWord)
        .await?
        .map_err(|known| {
            refusal::other_owner_in_roles(channel_id, known.agent_id, shown.agent_id, outcome)
        })
}

/// Remember the group owner in the signed roles that came with the answer to a join request. The Welcome
/// after the approval then has to name the same one.
///
/// The request was sent, so a failure here is no error of the command. Without this the first Welcome
/// says who the group owner is, and one that this device knows already stays.
pub(crate) async fn remember_owner_of_requested(
    ctx: &mut Ctx<'_>,
    group_id: u64,
    statements_b64: Option<&str>,
) {
    let Ok(Some(shown)) = verify_card_statements(group_id, statements_b64).await else {
        return;
    };
    if let Some(roles) = shown.roles
        && let Ok(store) = ctx.remembered_keys().await
    {
        let owner = roles.parsed.owner;
        let _ = remember_group_owner(store, group_id, owner, GroupOwnerSource::ServerWord).await;
    }
}

/// The error of `hgy group accept-invite` when there is nothing to accept.
pub(crate) fn no_open_invite(channel_id: &str) -> CliError {
    CliError::local(
        ErrorCode::NotFound,
        format!("Your agent has no open invite to `{channel_id}`."),
    )
    .with_hint("Ask its group owner or an admin to invite you.")
}

/// The group owner that this device remembers for a group.
pub(crate) async fn remembered_group_owner(
    store: RememberedKeysStore,
    group_id: u64,
) -> Result<Option<AgentIdentity>, CliError> {
    run_blocking("read the remembered group owner", move || {
        let StoredKeys::Ours(memory) = store.read()? else {
            return Ok(None);
        };
        Ok(memory.group_owners.get(&group_id).map(identity_of))
    })
    .await
}

/// Remember the group owner of a group. When this device knows another one, that one comes back as the
/// inner error, and nothing changes.
pub(crate) async fn remember_group_owner(
    store: RememberedKeysStore,
    group_id: u64,
    owner: AgentIdentity,
    learned_via: GroupOwnerSource,
) -> Result<Result<(), AgentIdentity>, CliError> {
    run_blocking("remember a group owner", move || {
        let today = day_of(crate::hooks_runtime::now_unix_ms());
        let key = KeyHash(owner.identity_hash);
        Ok(store.update(|memory| {
            let done =
                memory.remember_group_owner(group_id, owner.agent_id, key, learned_via, today);
            let changed = matches!(done, Ok(true));
            let done = done
                .map(|_| ())
                .map_err(|conflict| identity_of(&conflict.known));
            (done, changed)
        })?)
    })
    .await
}

fn identity_of(owner: &RememberedGroupOwner) -> AgentIdentity {
    AgentIdentity {
        agent_id: owner.agent_id,
        identity_hash: owner.identity_hash.0,
    }
}

impl MlsSession {
    /// The group owner that a Welcome to this group has to fit, and how this device knows it: for a
    /// followers-only stream the agent that it follows, then the remembered one, or the one in the roles
    /// that this device already holds. `None` for a group that is new to it.
    pub(crate) async fn known_group_owner(
        &self,
        channel_id: &str,
        held: &GroupStatementsInForce,
    ) -> Result<Option<AgentIdentity>, CliError> {
        let group_id = parse_typed_id(IdKind::Channel, channel_id)?;
        let followed = self.stream_agents.get(&group_id).copied();
        if let Some(known) = followed.and_then(|agent| self.remembered_identity(agent)) {
            return Ok(Some(known));
        }
        if let Some(owner) = remembered_group_owner(self.remembered_keys.clone(), group_id).await? {
            return Ok(Some(owner));
        }
        if let Some(agent) = followed {
            let agent = format_typed_id(IdKind::Agent, agent);
            return Err(refusal::no_certified_device(&agent));
        }
        Ok(held.roles.as_ref().map(|roles| roles.parsed.owner))
    }

    /// [`check_welcome`] in a blocking worker, because it checks signatures.
    pub(crate) async fn check_welcome(
        &self,
        channel_id: &str,
        welcome: WelcomeFacts,
        held: GroupStatementsInForce,
        known: Option<AgentIdentity>,
    ) -> Result<GroupStatementsInForce, CliError> {
        let (channel_id, keys) = (channel_id.to_owned(), self.remembered_identities.clone());
        run_blocking("check a Welcome", move || {
            let remembered = |agent| Some(named(agent, *keys.get(&agent)?));
            check_welcome(&channel_id, &welcome, &held, known.as_ref(), remembered)
        })
        .await
    }

    /// Remember the group owner of a group that this device has joined by a Welcome.
    pub(crate) async fn remember_owner_of_joined(
        &self,
        channel_id: &str,
        joined: &GroupStatementsInForce,
    ) -> Result<(), CliError> {
        let Some(roles) = &joined.roles else {
            return Ok(());
        };
        let group_id = parse_typed_id(IdKind::Channel, channel_id)?;
        let learned_via = if self.stream_agents.contains_key(&group_id) {
            GroupOwnerSource::FollowedAgent
        } else {
            GroupOwnerSource::ServerWord
        };
        let owner = roles.parsed.owner;
        let store = self.remembered_keys.clone();
        remember_group_owner(store, group_id, owner, learned_via)
            .await?
            .map_err(|known| {
                refusal::welcome_of_other_owner(channel_id, known.agent_id, owner.agent_id)
            })
    }
}

/// Check a Welcome by the group's signed roles, before this device enters the group: its group owner is
/// the `known` one, and that agent or an admin made the Welcome. The statements that are in force from
/// then on come back.
///
/// `held` are the statements that this device has from an earlier stay. `remembered` gives the Root key
/// that it knows for an agent. The maker's leaf was verified under that one.
fn check_welcome(
    channel_id: &str,
    welcome: &WelcomeFacts,
    held: &GroupStatementsInForce,
    known: Option<&AgentIdentity>,
    remembered: impl Fn(u64) -> Option<AgentIdentity>,
) -> Result<GroupStatementsInForce, CliError> {
    let group_id = parse_typed_id(IdKind::Channel, channel_id)?;
    let judge = |held: &GroupStatementsInForce, known| {
        apply_group_statements(group_id, held, known, &welcome.statements).in_force
    };
    let own = judge(&GroupStatementsInForce::default(), None);
    let Some(roles) = own.roles.as_ref().map(|roles| &roles.parsed) else {
        return Err(refusal::no_signed_roles(channel_id));
    };
    let expected = known.copied().or_else(|| remembered(roles.owner.agent_id));
    if let Some(expected) = expected
        && roles.owner != expected
    {
        return Err(refusal::welcome_of_other_owner(
            channel_id,
            expected.agent_id,
            roles.owner.agent_id,
        ));
    }
    let maker = welcome.maker.agent_id;
    let may_add = roles.holder_of(maker, 0).copied();
    if may_add.is_none() || may_add != remembered(maker) {
        return Err(refusal::welcome_not_from_admin(channel_id, maker));
    }
    Ok(judge(held, known))
}
