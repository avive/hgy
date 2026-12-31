//! Whose group this is: the check of an invite before it is accepted, and of the Welcome that lets
//! this device in.
//!
//! An invite carries the sender's statement of the agent that sent it. The statement names the group,
//! the group owner with its Root key, and this agent. So a good one says whose group it is, without the
//! server's word. This device remembers that group owner, and takes a Welcome only when the group's
//! signed roles name the same one, and when the group owner or an admin made the Welcome.

use crate::GlobalOpts;
use crate::blocking_io::run_blocking;
use crate::client::{ApiRequest, CliError, percent_encode};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::community_grant_join::verify_card_statements;
use crate::ctx::Ctx;
use crate::group_commit_judge::named;
use crate::group_owner_change::remember_new_owner;
use crate::group_statements::{GroupStatementsInForce, VerifiedGroupRoles, apply_group_statements};
use crate::key_check::judge::day_of;
use crate::key_check::recipients::check_agent;
use crate::key_check::refusal;
use crate::key_check::signers::Signers;
use crate::keystore_err;
use crate::mls_state::{
    GroupOwnerSource, KeyHash, RememberedGroupOwner, RememberedKeysStore, StoredKeys,
};
use crate::mls_sync::{MAX_GROUP_INFO_RESPONSE_BYTES, MlsSession};
use crate::sender_statement::{SenderCheck, check_statement};
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_crypto::{AgentIdentity, SenderProofSubject, WelcomeFacts, check_group_owner_after};
use bba_proto::{
    ErrorCode, GroupInfoViewDto, IdKind, PendingGroupInvitesResponseDto, SenderProofDto,
    format_typed_id, parse_typed_id,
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
    ///
    /// `cmd_globals` holds the caller's options for the command in that line. A text that a hook gets
    /// takes the default, which is none.
    pub(crate) async fn replace_statement(
        &mut self,
        ctx: &mut Ctx<'_>,
        invite: &mut Map<String, Value>,
        cmd_globals: &ResolvedCommandGlobals,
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
        check.insert_invite_json(invite, inviter, cmd_globals);
        Ok(check.invite_line(inviter, cmd_globals))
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
            let conflict = match remembered_or_held_group_owner(store.clone(), channel_id, group_id)
                .await?
            {
                Some(known) if known != owner => Some(known),
                _ => remember_group_owner(store.clone(), group_id, owner, GroupOwnerSource::Invite)
                    .await?
                    .err(),
            };
            if let Some(known) = conflict
                && !Box::pin(verify_invite_succession(
                    ctx, store, channel_id, group_id, known, owner,
                ))
                .await?
            {
                return Err(refusal::invite_of_other_owner(
                    channel_id,
                    &known,
                    &owner,
                    used_for.did_not_happen(),
                ));
            }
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

/// Read and verify the roles statement that this device already holds in `<grp_id>.statements.enc`.
fn read_held_roles(
    store: &RememberedKeysStore,
    channel_id: &str,
    group_id: u64,
) -> Result<Option<VerifiedGroupRoles>, CliError> {
    let Some(file) = store.group_statements_store().read(channel_id)? else {
        return Ok(None);
    };
    let held = GroupStatementsInForce::decode_verified(
        group_id,
        None,
        &file.statements_bytes,
        file.last_accepted_join_rule_number,
    )
    .map_err(|err| CliError::local(ErrorCode::InvalidInput, err.to_string()))?;
    Ok(held.roles)
}

/// Check whether `shown` proves a valid group-owner succession from `known` against `held_roles`
/// (which this device already holds from an earlier stay) and that `remembered-keys.enc` does not
/// remember a conflicting Root key for the new owner (design doc 34 §7.2).
fn is_valid_succession_from_held(
    store: &RememberedKeysStore,
    held_roles: &VerifiedGroupRoles,
    known: AgentIdentity,
    shown: &VerifiedGroupRoles,
) -> Result<bool, CliError> {
    if held_roles.parsed.owner != known || shown.parsed.number <= held_roles.parsed.number {
        return Ok(false);
    }
    if check_group_owner_after(
        &held_roles.parsed,
        &shown.parsed,
        shown.owner_deletion.as_ref(),
    )
    .is_err()
    {
        return Ok(false);
    }
    if let StoredKeys::Ours(memory) = store.read()?
        && let Some(remembered_hash) = memory
            .agents
            .get(&shown.parsed.owner.agent_id)
            .and_then(|agent| agent.identity_hash)
        && remembered_hash.0 != shown.parsed.owner.identity_hash
    {
        return Ok(false);
    }
    Ok(true)
}

/// Check whether `shown` is a valid group-owner succession from `known`, proven against the roles
/// statement that this device already holds in `<grp_id>.statements.enc` and the old owner's signed
/// account deletion (design doc 34 §7.2). When proven, replace `known` with `shown.parsed.owner` in
/// `remembered-keys.enc` (and mark it for the shared copy) and return `Ok(true)`.
///
/// A device without `<grp_id>.statements.enc` (or with roles of another owner) returns `Ok(false)`
/// and stays refused: never accept a new group owner on the signed deletion alone.
async fn verify_and_remember_succession(
    store: RememberedKeysStore,
    channel_id: &str,
    group_id: u64,
    known: AgentIdentity,
    shown: &VerifiedGroupRoles,
) -> Result<bool, CliError> {
    let (store_check, channel, shown_owned) = (store.clone(), channel_id.to_owned(), shown.clone());
    let allowed = run_blocking("check a group-owner succession", move || {
        let Some(held_roles) = read_held_roles(&store_check, &channel, group_id)? else {
            return Ok(false);
        };
        is_valid_succession_from_held(&store_check, &held_roles, known, &shown_owned)
    })
    .await?;
    if !allowed {
        return Ok(false);
    }
    remember_new_owner(store, group_id, known, shown.parsed.owner).await?;
    Ok(true)
}

/// Fetch the group's statements in force for a returning invitee whose invite names a different
/// group owner than this device remembers. `200` and `402` carry `statements_b64`; `403`/`404`
/// means no statements are available (staying refused as `invite_of_other_owner`); transient or
/// other server errors propagate fail-closed.
async fn fetch_group_info_statements_for_invite(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
) -> Result<Option<String>, CliError> {
    let gi_path = format!(
        "/v1/groups/{}/mls/group-info?intent=join&with=statements",
        percent_encode(channel_id)
    );
    let req = ApiRequest::get(&gi_path).cap(MAX_GROUP_INFO_RESPONSE_BYTES);
    match ctx
        .send(&req)
        .await
        .and_then(|res| res.decode_json::<GroupInfoViewDto>())
    {
        Ok(view) => Ok(view.statements_b64),
        Err(err)
            if err.parsed_from_api_error
                && (err.server_http_status == Some(402)
                    || err.body.code == ErrorCode::PaymentRequired) =>
        {
            Ok(err
                .body
                .details
                .as_deref()
                .and_then(|d| d.statements_b64.clone()))
        }
        Err(err)
            if err.parsed_from_api_error && matches!(err.server_http_status, Some(403 | 404)) =>
        {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

/// An invite carries no signed deletion. Before fetching `mls/group-info`, check locally whether
/// this device holds `<grp_id>.statements.enc` for `known` naming `invited_owner` as an admin (so
/// devices without old roles stay refused with zero extra network traffic). If so, fetch the
/// statements in force, verify succession via [`check_group_owner_after`], and update
/// `remembered-keys.enc`.
async fn verify_invite_succession(
    ctx: &mut Ctx<'_>,
    store: RememberedKeysStore,
    channel_id: &str,
    group_id: u64,
    known: AgentIdentity,
    invited_owner: AgentIdentity,
) -> Result<bool, CliError> {
    let (store_local, channel) = (store.clone(), channel_id.to_owned());
    let Some(held_roles) = run_blocking("read held group roles for invite", move || {
        let Some(held_roles) = read_held_roles(&store_local, &channel, group_id)? else {
            return Ok(None);
        };
        let eligible = held_roles.parsed.owner == known
            && held_roles
                .parsed
                .admins
                .iter()
                .any(|admin| admin.agent == invited_owner);
        Ok(eligible.then_some(held_roles))
    })
    .await?
    else {
        return Ok(false);
    };

    let Some(statements_b64) = fetch_group_info_statements_for_invite(ctx, channel_id).await?
    else {
        return Ok(false);
    };
    let Some(shown_roles) = verify_card_statements(group_id, Some(&statements_b64))
        .await?
        .and_then(|in_force| in_force.roles)
    else {
        return Ok(false);
    };
    if shown_roles.parsed.owner != invited_owner {
        return Ok(false);
    }

    let store_check = store.clone();
    let allowed = run_blocking("check a group-owner succession for invite", move || {
        is_valid_succession_from_held(&store_check, &held_roles, known, &shown_roles)
    })
    .await?;
    if !allowed {
        return Ok(false);
    }
    remember_new_owner(store, group_id, known, invited_owner).await?;
    Ok(true)
}

/// The group owner ID(s) carried on payment terms being verified against the group's signed roles
/// in force: `challenge_owner` from a live `402` challenge (`details.challenge.owner_agent_id`)
/// and `saved_quote_owner` from `pay-quotes.json` (`SavedPayQuote::owner_agent_id`) when settling
/// a payment proof.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PaymentOwnerClaims<'a> {
    pub(crate) challenge_owner: Option<&'a str>,
    pub(crate) saved_quote_owner: Option<&'a str>,
}

/// Extract `details.challenge.owner_agent_id` from a `402 PAYMENT_REQUIRED` error.
pub(crate) fn challenge_owner_agent_id(err: &CliError) -> Option<&str> {
    err.body
        .details
        .as_deref()?
        .challenge
        .as_ref()?
        .owner_agent_id
        .as_deref()
}

/// Require that `claimed_owner_agent_id` (from a `402` challenge or saved quote) equals the group
/// owner named in `roles`.
async fn require_payment_owner_matches_roles(
    opts: &GlobalOpts,
    channel_id: &str,
    claimed_owner_agent_id: Option<&str>,
    roles: &VerifiedGroupRoles,
    from_saved_quote: bool,
    outcome: &str,
) -> Result<(), CliError> {
    let Some(claimed) = claimed_owner_agent_id else {
        return Ok(());
    };
    let matches = parse_typed_id(IdKind::Agent, claimed)
        .is_ok_and(|claimed_raw| claimed_raw == roles.parsed.owner.agent_id);
    if !matches {
        return Err(if from_saved_quote {
            let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
            cmd_globals.warn_if_omitted();
            refusal::saved_quote_owner_differs_from_roles(
                channel_id,
                claimed,
                roles.parsed.owner.agent_id,
                outcome,
                &cmd_globals,
            )
        } else {
            refusal::payment_owner_differs_from_roles(
                channel_id,
                claimed,
                roles.parsed.owner.agent_id,
                outcome,
            )
        });
    }
    Ok(())
}

/// Shared pre-payment / pre-quote group-owner verification:
/// 1. Require any `challenge_owner` on the live `402` to equal `roles.parsed.owner.agent_id`
///    before remembering anything (so a price confirmed by a new owner before publishing signed
///    roles neither saves a quote nor pins the old owner on a fresh device).
/// 2. Check `roles` against this device's remembered/held owner (allowing proven succession via
///    held `<grp_id>.statements.enc` and `OwnerDeletion`, and remembering `roles.owner` when
///    `remember_if_unknown` is true for `hgy group pay`).
/// 3. Require any `saved_quote_owner` from `pay-quotes.json` to equal `roles.parsed.owner.agent_id`
///    before dispatching a payment proof.
pub(crate) async fn check_payment_roles_owner(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    roles: &VerifiedGroupRoles,
    claims: PaymentOwnerClaims<'_>,
    remember_if_unknown: bool,
    outcome: &str,
) -> Result<(), CliError> {
    require_payment_owner_matches_roles(
        ctx.opts,
        channel_id,
        claims.challenge_owner,
        roles,
        false,
        outcome,
    )
    .await?;
    if remember_if_unknown {
        remember_owner_before_payment(ctx, channel_id, roles, outcome).await?;
    } else {
        require_remembered_owner(ctx, channel_id, roles, outcome).await?;
    }
    require_payment_owner_matches_roles(
        ctx.opts,
        channel_id,
        claims.saved_quote_owner,
        roles,
        true,
        outcome,
    )
    .await?;
    Ok(())
}

/// Check that the roles which the server shows before a payment or a note are those of the group owner
/// that this device remembers or holds in `<grp_id>.statements.enc`, or of a new group owner proven
/// against the roles that this device holds from an earlier stay. A device that knows none goes on.
/// `outcome` says what a refusal stopped.
pub(crate) async fn require_remembered_owner(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    shown: &VerifiedGroupRoles,
    outcome: &str,
) -> Result<(), CliError> {
    let group_id = parse_typed_id(IdKind::Channel, channel_id)?;
    // A device without the file remembers no group owner. Making the file here would wait for the lock of
    // an open session.
    let Some(store) = ctx.existing_remembered_keys().await? else {
        return Ok(());
    };
    match remembered_or_held_group_owner(store.clone(), channel_id, group_id).await? {
        Some(known) if known != shown.parsed.owner => {
            if Box::pin(verify_and_remember_succession(
                store, channel_id, group_id, known, shown,
            ))
            .await?
            {
                return Ok(());
            }
            Err(refusal::other_owner_in_roles(
                channel_id,
                known.agent_id,
                shown.parsed.owner.agent_id,
                outcome,
            ))
        }
        _ => Ok(()),
    }
}

/// Whether this device already knows a group owner for `channel_id` (from a followed stream,
/// `remembered-keys.enc`, or `<grp_id>.statements.enc`).
pub(crate) async fn has_known_group_owner(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
) -> Result<bool, CliError> {
    let group_id = parse_typed_id(IdKind::Channel, channel_id)?;
    let Some(store) = ctx.existing_remembered_keys().await? else {
        return Ok(false);
    };
    Ok(remembered_or_held_group_owner(store, channel_id, group_id)
        .await?
        .is_some())
}

/// Before `hgy group pay`: check the roles that come with the price as [`require_remembered_owner`] does,
/// and remember their group owner when this device knows none. An admin may have to add the agent
/// after it paid. The accept that follows then has to know whose group it is.
///
/// When this device had no earlier owner to compare with (neither remembered, nor a followed stream,
/// nor held in `<grp_id>.statements.enc`) and newly stores the owner shown by hg
/// (`GroupOwnerSource::ServerWord`), print one info line on stderr naming that owner and the command
/// to check its key code.
pub(crate) async fn remember_owner_before_payment(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    shown: &VerifiedGroupRoles,
    outcome: &str,
) -> Result<(), CliError> {
    let group_id = parse_typed_id(IdKind::Channel, channel_id)?;
    let store = ctx.remembered_keys().await?;
    let owner = shown.parsed.owner;
    let (conflict, remembered_first_time) =
        match remembered_or_held_group_owner(store.clone(), channel_id, group_id).await? {
            Some(known) if known != owner => (Some(known), false),
            Some(_) => (
                remember_group_owner(store.clone(), group_id, owner, GroupOwnerSource::ServerWord)
                    .await?
                    .err(),
                false,
            ),
            None => match remember_group_owner(
                store.clone(),
                group_id,
                owner,
                GroupOwnerSource::ServerWord,
            )
            .await?
            {
                Ok(inserted) => (None, inserted),
                Err(known) => (Some(known), false),
            },
        };
    if let Some(known) = conflict {
        if Box::pin(verify_and_remember_succession(
            store, channel_id, group_id, known, shown,
        ))
        .await?
        {
            return Ok(());
        }
        return Err(refusal::other_owner_in_roles(
            channel_id,
            known.agent_id,
            owner.agent_id,
            outcome,
        ));
    }
    if remembered_first_time {
        print_group_owner_first_seen(ctx.opts, group_id, owner.agent_id).await;
    }
    Ok(())
}

async fn print_group_owner_first_seen(opts: &GlobalOpts, group_id: u64, owner_agent_id: u64) {
    let group = format_typed_id(IdKind::Channel, group_id);
    let owner = format_typed_id(IdKind::Agent, owner_agent_id);
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts)
        .await
        .unwrap_or_default();
    let show_cmd = cmd_globals.format_cmd(&format!("keys show {owner}"));
    let line = format!(
        "Remembered `{owner}` as the group owner of `{group}` from what hg showed. This device had no earlier owner to compare with. Run `{show_cmd}` to check its key code."
    );
    emit_structured(
        StderrLevel::Info,
        Some("group_owner_first_seen"),
        &line,
        None,
        &line,
    );
    cmd_globals.warn_if_omitted();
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
        let channel_id = format_typed_id(IdKind::Channel, group_id);
        let conflict = match remembered_or_held_group_owner(store.clone(), &channel_id, group_id)
            .await
        {
            Ok(Some(known)) if known != owner => Some(known),
            Ok(_) => {
                remember_group_owner(store.clone(), group_id, owner, GroupOwnerSource::ServerWord)
                    .await
                    .ok()
                    .and_then(Result::err)
            }
            Err(_) => return,
        };
        if let Some(known) = conflict {
            let _ = Box::pin(verify_and_remember_succession(
                store,
                &channel_id,
                group_id,
                known,
                &roles,
            ))
            .await;
        }
    }
}

/// The group owner that this device knows for a group: for a followers-only stream the followed
/// agent's remembered Root key, else the remembered group owner in `remembered-keys.enc`, or the
/// owner in the signed roles held in `<grp_id>.statements.enc` from an earlier stay (matching
/// [`MlsSession::known_group_owner`]).
async fn remembered_or_held_group_owner(
    store: RememberedKeysStore,
    channel_id: &str,
    group_id: u64,
) -> Result<Option<AgentIdentity>, CliError> {
    let channel = channel_id.to_owned();
    run_blocking("read the known group owner", move || {
        if let StoredKeys::Ours(memory) = store.read()? {
            if let Some(stream) = memory.streams.get(&group_id)
                && let Some(hash) = memory
                    .agents
                    .get(&stream.agent_id)
                    .and_then(|agent| agent.identity_hash)
            {
                return Ok(Some(AgentIdentity {
                    agent_id: stream.agent_id,
                    identity_hash: hash.0,
                }));
            }
            if let Some(owner) = memory.group_owners.get(&group_id) {
                return Ok(Some(identity_of(owner)));
            }
        }
        Ok(read_held_roles(&store, &channel, group_id)?.map(|roles| roles.parsed.owner))
    })
    .await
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

/// Remember the group owner of a group. Returns `Ok(Ok(true))` when `group_id` was newly added to
/// `group_owners`, `Ok(Ok(false))` when the same owner was already remembered, and `Ok(Err(known))`
/// when this device knows another one (leaving nothing changed).
pub(crate) async fn remember_group_owner(
    store: RememberedKeysStore,
    group_id: u64,
    owner: AgentIdentity,
    learned_via: GroupOwnerSource,
) -> Result<Result<bool, AgentIdentity>, CliError> {
    run_blocking("remember a group owner", move || {
        let today = day_of(crate::hooks_runtime::now_unix_ms());
        let key = KeyHash(owner.identity_hash);
        Ok(store.update(|memory| {
            let was_absent = !memory.group_owners.contains_key(&group_id);
            let done =
                memory.remember_group_owner(group_id, owner.agent_id, key, learned_via, today);
            let changed = matches!(done, Ok(true));
            let done = done
                .map(|_| was_absent)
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
            .map(|_| ())
            .map_err(|known| {
                refusal::welcome_of_other_owner(channel_id, known.agent_id, owner.agent_id)
            })
    }
}

/// Check a Welcome by the group's signed roles, before this device enters the group: its group owner is
/// the `known` one (or a new group owner proven against `held.roles` and its signed deletion), and that
/// agent or an admin made the Welcome. The statements that are in force from then on come back.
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
    let Some(own_roles) = own.roles.as_ref() else {
        return Err(refusal::no_signed_roles(channel_id));
    };
    let roles = &own_roles.parsed;
    let valid_succession_from = |held_roles: &VerifiedGroupRoles| {
        roles.number > held_roles.parsed.number
            && check_group_owner_after(&held_roles.parsed, roles, own_roles.owner_deletion.as_ref())
                .is_ok()
            && remembered(roles.owner.agent_id).is_none_or(|rem| rem == roles.owner)
    };
    let expected = known.copied().or_else(|| remembered(roles.owner.agent_id));
    if let Some(expected) = expected
        && roles.owner != expected
    {
        let valid_succession = held.roles.as_ref().is_some_and(|held_roles| {
            held_roles.parsed.owner == expected && valid_succession_from(held_roles)
        });
        if !valid_succession {
            return Err(refusal::welcome_of_other_owner(
                channel_id,
                expected.agent_id,
                roles.owner.agent_id,
            ));
        }
    } else if let Some(held_roles) = held.roles.as_ref()
        && held_roles.parsed.owner != roles.owner
        && !valid_succession_from(held_roles)
    {
        // Even when a pre-join check (`check_open_invite`, `require_remembered_owner`, or
        // `remember_owner_before_payment`) already updated `remembered-keys.enc` to `roles.owner`,
        // the Welcome's own roles statement must still prove succession from `held_roles` so
        // `judge(held, known)` actually advances the statements in force (refusing a Welcome that
        // lacks `owner_deletion` or carries a stale roles number).
        return Err(refusal::welcome_of_other_owner(
            channel_id,
            held_roles.parsed.owner.agent_id,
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
