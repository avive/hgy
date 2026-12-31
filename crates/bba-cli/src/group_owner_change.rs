//! A group whose group owner deleted its account. The server makes an admin the new group owner, and
//! the members take that only from a roles statement of the new one that carries the deletion which the
//! one before signed ([`check_group_owner_after`]). So this device signs that statement by itself as
//! soon as it signs anything for the group, and no command has to run first.

use crate::blocking_io::run_blocking;
use crate::client::CliError;
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_social::resolve_agent_usernames_best_effort;
use crate::ctx::Ctx;
use crate::group_statement_changes::{loses_its_signer, roles_of_new_owner};
use crate::group_statement_signing::{SignedStatements, StatementSigner};
use crate::group_statements::{GroupStatementsInForce, apply_group_statements};
use crate::hooks_runtime::now_unix_ms;
use crate::key_check::shared::replace_group_owner_after_succession;
use crate::key_code_confirm::agent_display_with_id_quoted;
use crate::mls_state::RememberedKeysStore;
use crate::mls_statements::ShownStatements;
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_crypto::{
    AgentIdentity, CommunityRuleAdmits, GroupJoinRule, MlsParts, check_group_owner_after,
};
use bba_proto::{ErrorCode, IdKind, format_typed_id};

/// The statements that this device signs the next ones on.
#[derive(Debug, Clone, Default)]
pub(crate) struct NewestStatements {
    /// The newest ones, with `signed` in them.
    pub(crate) in_force: GroupStatementsInForce,
    /// What this device has signed just now as the new group owner. Nobody else has it yet, so it goes
    /// out with whatever is sent or committed next.
    pub(crate) signed: SignedStatements,
    /// The server names this agent as the group owner, and the members have no proof of it.
    pub(crate) is_unproven_owner: bool,
}

impl NewestStatements {
    /// The newest statements, or those with the roles of the new group owner when that is this agent.
    /// `held` are the ones that this device has. It checks and makes signatures, so it runs in a
    /// blocking worker.
    ///
    /// The new roles are the last ones that the group owner before signed, also when no commit has
    /// carried them yet: so a right that it took away stays away. The members check only that the new
    /// group owner is an admin in the roles in force.
    pub(crate) fn for_signer(
        held: &GroupStatementsInForce,
        shown: &ShownStatements,
        signer: &StatementSigner,
    ) -> Result<Self, CliError> {
        let own = signer.agent();
        let (committed, newest) = shown.newest_after(held, Some(&own));
        let group_id = shown.channel_raw;
        let with = |held: &GroupStatementsInForce, parts: &MlsParts| {
            apply_group_statements(group_id, held, None, parts).in_force
        };
        let last = with(&committed, &shown.waiting);
        let (Some(before), Some(last_roles)) = (&committed.roles, &last.roles) else {
            return Ok(Self::unchanged(newest));
        };
        if shown.owner_raw != own.agent_id || last_roles.parsed.owner == own {
            return Ok(Self::unchanged(newest));
        }
        let next = roles_of_new_owner(&last_roles.parsed, own);
        let deletion = shown.owner_deletion.as_ref();
        if check_group_owner_after(&before.parsed, &next, deletion).is_err() {
            return Ok(Self {
                is_unproven_owner: true,
                ..Self::unchanged(newest)
            });
        }
        let mut signed = SignedStatements {
            roles: Some(signer.roles(next, deletion.cloned())?),
            join_rule: None,
        };
        // A join rule of another admin that waits still counts under the new roles.
        let with_roles = with(&committed, &MlsParts(signed.parts()));
        let mut in_force = with(&with_roles, &shown.waiting);
        // One that the group owner before signed falls with its signer. It is signed again as it was,
        // without links: their keys come from the identity of the group owner before.
        if let Some(roles) = &in_force.roles
            && let Some(fallen) = &last.join_rule
            && loses_its_signer(&fallen.parsed, &roles.parsed)
        {
            signed.join_rule = Some(signer.join_rule(GroupJoinRule {
                number: last.highest_join_rule_number() + 1,
                links: Vec::new(),
                ..fallen.parsed.clone()
            })?);
            in_force = with(&in_force, &MlsParts(signed.parts()));
        }
        Ok(Self {
            in_force,
            signed,
            is_unproven_owner: false,
        })
    }

    fn unchanged(newest: GroupStatementsInForce) -> Self {
        Self {
            in_force: newest,
            ..Self::default()
        }
    }
}

/// The refusal of a change of the roles by a group owner whose right nobody can prove: hg deleted the
/// account of the one before, or this agent was no admin.
pub(crate) fn nobody_can_prove_the_owner(channel_id: &str) -> CliError {
    CliError::local(
        ErrorCode::Forbidden,
        format!(
            "hg deleted the account of this group's owner, so nobody can prove who owns `{channel_id}` now. Make a new group and invite its members."
        ),
    )
}

/// Remember the new group owner of a group in place of `before`, which this device has checked by the
/// signed deletion.
pub(crate) async fn remember_new_owner(
    store: RememberedKeysStore,
    group_id: u64,
    before: AgentIdentity,
    owner: AgentIdentity,
) -> Result<(), CliError> {
    run_blocking("remember the new group owner", move || {
        let now = now_unix_ms();
        Ok(store.update(|memory| {
            let changed =
                replace_group_owner_after_succession(memory, group_id, &before, &owner, now);
            ((), changed)
        })?)
    })
    .await
}

/// Say that a group has another group owner, when a commit has just brought its first roles into force.
/// `in_force` are the statements after that commit, and `before` is the agent that owned the group.
pub(crate) async fn print_owner_changed(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    before: u64,
    in_force: &GroupStatementsInForce,
) {
    let Some(roles) = in_force.roles.as_ref().map(|roles| &roles.parsed) else {
        return;
    };
    let before = format_typed_id(IdKind::Agent, before);
    let owner = format_typed_id(IdKind::Agent, roles.owner.agent_id);
    let line = if ctx.ks.agent_id.as_deref() == Some(owner.as_str()) {
        let access_cmd = ResolvedCommandGlobals::resolve_async(ctx.opts)
            .await
            .unwrap_or_default()
            .format_cmd(&format!("group access {channel_id}"));
        let grants = match roles.community_rule.as_ref().map(|rule| rule.admits) {
            Some(CommunityRuleAdmits::Staff) => format!(
                " From now on only your own signed grants let an agent in. To sign for the staff that hg lists, run `{access_cmd} --key staff`."
            ),
            Some(CommunityRuleAdmits::Badge(_)) => format!(
                " From now on only your own signed grants let an agent in. `{access_cmd}` shows the badge. To sign for the agents that hg lists with it, run `{access_cmd} --key badge:<name>`."
            ),
            Some(CommunityRuleAdmits::Members) | None => String::new(),
        };
        format!(
            "You are now the group owner of `{channel_id}`: `{before}`, the owner before, deleted its account. hgy has signed that for the group.{grants}"
        )
    } else {
        let (client, ks, _, _) = ctx.parts();
        let names = resolve_agent_usernames_best_effort(client, ks, [owner.as_str()]).await;
        let shown = agent_display_with_id_quoted(&owner, names.get(&owner).map(String::as_str));
        format!(
            "The group owner of `{channel_id}` is now {shown}. `{before}`, the owner before, deleted its account."
        )
    };
    emit_structured(
        StderrLevel::Info,
        Some("group_owner_changed"),
        &line,
        None,
        &line,
    );
}
