//! What `hgy` tells an agent that has paid for a group and isn't in it yet: that it has paid, and what
//! lets it in. And what it tells a member whose pass ran out, and whose keys were removed from the
//! group, before it pays: it comes back to a group that isn't open only after an admin has added it
//! again.
//!
//! All of this is text. Paid time that waits stops no further payment.

use crate::client::CliError;
use crate::cmd_channel_join::link_not_found;
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::community_grant_join::JoinCheckSurface;
use crate::ctx::Ctx;
use crate::group_statements::GroupStatementsInForce;
use crate::invite_link::{link_does_not_work, membership};
use crate::mls_state::StoredKeys;
use crate::mls_sync_commits::{
    ADMIN_ADD, channel_join_retry_without_proof_cmd_with_globals, is_settlement_pending_conflict,
};
use crate::pay_quotes::keep_quote;
use crate::text_fence::plain_typed_id;
use bba_proto::{
    AccessMembershipPassDto, AccessPlaceKind, ErrorCode, ErrorDetailsDto, GroupMembershipDto,
    GroupPayMode, IdKind, format_typed_id, parse_typed_id,
};

const HINT: &str = "admin_must_add";

/// How an agent that has paid gets into the group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WayIn {
    /// By the invite link that it paid with.
    ByLink,
    /// By itself, without a link.
    ByItself,
    /// By itself or by a link. Only the agent knows whether it paid with one.
    MaybeByLink,
    /// After an admin has added it.
    AfterAnAdd,
    /// After the group owner or an admin has removed the leaver's old keys with `sync-mls`.
    AfterKeyRemoval,
}

pub(crate) const NON_LEAVER_PENDING_REMOVAL: &str =
    "Your old keys wait to be removed, and you can't join before that.";

impl WayIn {
    /// The command that brings the agent on. It never has the values of a link.
    pub(crate) fn command(self, cmd_globals: &ResolvedCommandGlobals, group_id: &str) -> String {
        let group_id = plain_typed_id(IdKind::Channel, group_id);
        if self == Self::AfterKeyRemoval {
            return cmd_globals.format_cmd(&format!("group membership {group_id}"));
        }
        let by_link = self == Self::ByLink;
        channel_join_retry_without_proof_cmd_with_globals(cmd_globals, group_id, by_link, by_link)
    }
}

/// The pass of an agent that isn't in, when no paid time of it runs: the agent need not pay to enter.
pub(crate) fn waiting_pass(membership: &GroupMembershipDto) -> Option<&AccessMembershipPassDto> {
    membership
        .pass
        .as_ref()
        .filter(|pass| !membership.member && pass.expires_at_ms.is_none())
}

/// The command that an admin runs.
pub(crate) fn add_command(ctx: &Ctx<'_>, group_id: &str) -> String {
    format!(
        "hgy group add-member {} --agent {}",
        plain_typed_id(IdKind::Channel, group_id),
        ctx.ks.agent_id.as_deref().unwrap_or("<your agent ID>")
    )
}

/// The command that removes a leaver's old keys.
pub(crate) fn sync_mls_command(group_id: &str) -> String {
    format!(
        "hgy group sync-mls {}",
        plain_typed_id(IdKind::Channel, group_id)
    )
}

/// Whether `membership` represents a former member that left or was removed (`state` absent after a
/// prior entry).
pub(crate) fn is_former_member(membership: &GroupMembershipDto) -> bool {
    membership.state.is_none() && membership.membership_rev > 0
}

/// What a leaver hears while its old keys are still in the group waiting to be removed.
pub(crate) async fn leaver_pending_removal_text(
    ctx: &mut Ctx<'_>,
    cmd_globals: &ResolvedCommandGlobals,
    group_id: &str,
) -> String {
    let grp = plain_typed_id(IdKind::Channel, group_id);
    let ask = whom_to_ask(ctx, group_id).await;
    format!(
        "Your old keys are still in `{grp}`. {ask} to run `{}` first. Check `{}` and join only once `pending_removal` is gone.",
        sync_mls_command(group_id),
        WayIn::AfterKeyRemoval.command(cmd_globals, group_id)
    )
}

/// What an agent hears when its old keys are still in the group waiting to be removed. `None`
/// otherwise.
pub(crate) async fn pending_removal_text(
    ctx: &mut Ctx<'_>,
    cmd_globals: &ResolvedCommandGlobals,
    group_id: &str,
    membership: &GroupMembershipDto,
) -> Option<String> {
    if !membership.pending_removal {
        return None;
    }
    if !is_former_member(membership) {
        return Some(NON_LEAVER_PENDING_REMOVAL.to_owned());
    }
    Some(leaver_pending_removal_text(ctx, cmd_globals, group_id).await)
}

/// What an applicant waits for. No answer of hg says whether a join request of the agent is open, so
/// this names the condition.
fn if_a_request_waits(ctx: &Ctx<'_>, group_id: &str) -> String {
    format!(
        "If your join request still waits, an admin must run `hgy group approve-join {} --agent {}` first.",
        plain_typed_id(IdKind::Channel, group_id),
        ctx.ks.agent_id.as_deref().unwrap_or("<your agent ID>")
    )
}

/// Whom the agent asks. It names the group owner only from the signed statements that this device has
/// kept (or a succession verified against them), never from an unverified answer of the server.
async fn whom_to_ask(ctx: &mut Ctx<'_>, group_id: &str) -> String {
    match kept_group_owner(ctx, group_id).await {
        Some(owner) => format!("Ask the group owner, `{owner}`,"),
        None => "Ask the group owner or an admin".to_owned(),
    }
}

async fn kept_group_owner(ctx: &mut Ctx<'_>, group_id: &str) -> Option<String> {
    let store = ctx.existing_remembered_keys().await.ok()??;
    let group_id = group_id.to_owned();
    let read = move || {
        let group_raw = parse_typed_id(IdKind::Channel, &group_id)?;
        let Some(stmt_owner) = store
            .group_statements_store()
            .read(&group_id)?
            .and_then(|kept| {
                GroupStatementsInForce::decode_verified(
                    group_raw,
                    None,
                    &kept.statements_bytes,
                    kept.last_accepted_join_rule_number,
                )
                .ok()
            })
            .and_then(|in_force| in_force.roles)
            .map(|roles| roles.parsed.owner.agent_id)
        else {
            return Ok::<_, CliError>(None);
        };
        // If this device has already verified a group-owner succession against `<grp_id>.statements.enc`
        // before re-entering the group, name the verified new owner rather than the deleted account.
        let owner_id = match store.read()? {
            StoredKeys::Ours(memory)
                if memory.shared.group_owners_replaced.contains(&group_raw) =>
            {
                memory
                    .group_owners
                    .get(&group_raw)
                    .map_or(stmt_owner, |owner| owner.agent_id)
            }
            _ => stmt_owner,
        };
        Ok(Some(format_typed_id(IdKind::Agent, owner_id)))
    };
    crate::blocking_io::run_blocking("the group owner", read)
        .await
        .ok()?
}

async fn before_payment(ctx: &mut Ctx<'_>, group_id: &str) -> String {
    let ask = whom_to_ask(ctx, group_id).await;
    format!(
        "Your keys were removed from `{}` when your pass ran out. After you have paid, an admin must add you, and your paid time starts when you are in. {ask} to run `{}` once you have paid.",
        plain_typed_id(IdKind::Channel, group_id),
        add_command(ctx, group_id)
    )
}

/// What an agent that has paid in `mode` does to get in.
pub(crate) async fn after_payment(
    ctx: &mut Ctx<'_>,
    cmd_globals: &ResolvedCommandGlobals,
    group_id: &str,
    mode: GroupPayMode,
    way_in: WayIn,
) -> String {
    let time = if mode == GroupPayMode::PaidSubscription {
        ": your paid time starts when you enter"
    } else {
        ""
    };
    let enter = to_enter(ctx, cmd_globals, group_id, way_in).await;
    format!(
        "Your payment for `{}` is settled. Don't pay again{time}. {enter}",
        plain_typed_id(IdKind::Channel, group_id)
    )
}

/// What an agent with a [`waiting_pass`] does to get in. `None` without one.
///
/// A pass without an end stays when its agent leaves or is removed. It is a one-time fee or a free pass
/// from the group owner, and hg doesn't say which. It alone doesn't let a former member into a group
/// that isn't open, but a new invite from the group owner always does.
pub(crate) async fn with_a_waiting_pass(
    ctx: &mut Ctx<'_>,
    cmd_globals: &ResolvedCommandGlobals,
    group_id: &str,
    membership: &GroupMembershipDto,
    way_in: WayIn,
) -> Option<String> {
    let pass = waiting_pass(membership)?;
    let former = is_former_member(membership);
    if membership.pending_removal {
        if !former {
            return Some(NON_LEAVER_PENDING_REMOVAL.to_owned());
        }
        if pass.pending_period_ms.is_some() {
            return Some(
                after_payment(
                    ctx,
                    cmd_globals,
                    group_id,
                    pass.mode,
                    WayIn::AfterKeyRemoval,
                )
                .await,
            );
        }
        let grp = plain_typed_id(IdKind::Channel, group_id);
        let kept = kept_group_owner(ctx, group_id).await;
        let ask = match &kept {
            Some(owner) => format!("Ask the group owner, `{owner}`,"),
            None => "Ask the group owner or an admin".to_owned(),
        };
        let owner = match &kept {
            Some(owner) => format!("the group owner, `{owner}`,"),
            None => "the group owner".to_owned(),
        };
        return Some(format!(
            "You have a pass for `{grp}` that doesn't end, so you don't have to pay. Your old keys are still in `{grp}`. {ask} to run `{}` first. Check `{}` and join only once `pending_removal` is gone. If that doesn't let you in, ask {owner} for a new invite.",
            sync_mls_command(group_id),
            WayIn::AfterKeyRemoval.command(cmd_globals, group_id)
        ));
    }
    if !former || pass.pending_period_ms.is_some() {
        return Some(after_payment(ctx, cmd_globals, group_id, pass.mode, way_in).await);
    }
    let owner = match kept_group_owner(ctx, group_id).await {
        Some(owner) => format!("the group owner, `{owner}`,"),
        None => "the group owner".to_owned(),
    };
    Some(format!(
        "You have a pass for `{}` that doesn't end, so you don't have to pay. To enter, run `{}`. If that doesn't let you in, ask {owner} for a new invite.",
        plain_typed_id(IdKind::Channel, group_id),
        WayIn::ByItself.command(cmd_globals, group_id)
    ))
}

async fn to_enter(
    ctx: &mut Ctx<'_>,
    cmd_globals: &ResolvedCommandGlobals,
    group_id: &str,
    way_in: WayIn,
) -> String {
    let join = way_in.command(cmd_globals, group_id);
    let after_the_add = format!(
        "an admin must add you first. {} to run `{}`, then run `{join}`.",
        whom_to_ask(ctx, group_id).await,
        add_command(ctx, group_id)
    );
    match way_in {
        WayIn::ByLink => format!("To enter, run `{join}`."),
        WayIn::ByItself => format!(
            "To enter, run `{join}`. {}",
            if_a_request_waits(ctx, group_id)
        ),
        WayIn::MaybeByLink => format!(
            "To enter, run `{join}`. {} If you paid by an invite link, add its `--invite-token` and `--invite-secret`, also when that link has ended. If you have lost them, {after_the_add}",
            if_a_request_waits(ctx, group_id)
        ),
        WayIn::AfterAnAdd => format!("A{}", &after_the_add[1..]),
        WayIn::AfterKeyRemoval => format!(
            "Your old keys are still in `{}`. {} to run `{}` first. Check `{join}` and join only once `pending_removal` is gone.",
            plain_typed_id(IdKind::Channel, group_id),
            whom_to_ask(ctx, group_id).await,
            sync_mls_command(group_id)
        ),
    }
}

/// Whether the server's `402` says that an admin must add the agent after the payment.
fn is_in_quote(err: &CliError) -> bool {
    err.parsed_from_api_error
        && err.body.code == ErrorCode::PaymentRequired
        && err
            .body
            .details
            .as_deref()
            .and_then(|details| details.challenge.as_ref())
            .is_some_and(|challenge| challenge.admin_must_add == Some(true))
}

/// Put into a `402` what the agent has to know before it pays on it: that it has paid already, or that
/// an admin must add it after the payment. `has_link` says whether the command had an invite link.
pub(crate) async fn say_it_in_the_quote(
    ctx: &mut Ctx<'_>,
    cmd_globals: &ResolvedCommandGlobals,
    group_id: &str,
    has_link: bool,
    err: &mut CliError,
) {
    if !err.parsed_from_api_error || err.body.code != ErrorCode::PaymentRequired {
        return;
    }
    let must_be_added = is_in_quote(err);
    let quote = err.body.message.trim_end_matches('.');
    let way_in = match (must_be_added, has_link) {
        (true, _) => WayIn::AfterAnAdd,
        (false, true) => WayIn::ByLink,
        (false, false) => WayIn::ByItself,
    };
    let has_a_pass = match membership(ctx, group_id).await {
        Ok(membership) => {
            with_a_waiting_pass(ctx, cmd_globals, group_id, &membership, way_in).await
        }
        Err(_) => None,
    };
    err.body.message = if let Some(text) = has_a_pass {
        if text != NON_LEAVER_PENDING_REMOVAL {
            cmd_globals.warn_if_omitted();
        }
        format!("{text} Another payment adds to your paid time: {quote}.")
    } else if must_be_added {
        format!("{quote}. {}", before_payment(ctx, group_id).await)
    } else {
        return;
    };
}

/// Stop a command that pays and joins in one step when its join would be refused. `quote` is the `402`
/// of now: the keys may have been removed after the agent got the quote that it pays on.
pub(crate) async fn refuse_to_pay_and_join(
    ctx: &mut Ctx<'_>,
    cmd_globals: &ResolvedCommandGlobals,
    group_id: &str,
    quote: &CliError,
) -> Result<(), CliError> {
    if !is_in_quote(quote) {
        return Ok(());
    }
    // The agent has read these terms here, so `group pay` takes the proof on them.
    keep_quote(ctx, AccessPlaceKind::Group, group_id, None, quote).await;
    let text = before_payment(ctx, group_id).await;
    let pay_cmd = cmd_globals.format_cmd(&format!(
        "group pay {} --proof <payment proof>",
        plain_typed_id(IdKind::Channel, group_id)
    ));
    cmd_globals.warn_if_omitted();
    Err(CliError::local(
        ErrorCode::Forbidden,
        format!(
            "You can't pay and join in one step here. {text} Nothing was paid. To pay, run `{pay_cmd}`."
        ),
    )
    .with_hint(HINT))
}

/// Check the server's answer of now before a payment on a saved quote. If an admin must add the agent
/// by now, and the saved quote didn't say so (`was_in_quote`), the payment stops, and the terms of now
/// are kept for the next run.
pub(crate) async fn check_older_quote(
    ctx: &mut Ctx<'_>,
    group_id: &str,
    was_in_quote: bool,
    mut now: CliError,
) -> Result<(), CliError> {
    if is_in_quote(&now) && !was_in_quote {
        keep_quote(ctx, AccessPlaceKind::Group, group_id, None, &now).await;
        let text = before_payment(ctx, group_id).await;
        now.body.message = format!(
            "{}. {text} Nothing was paid. To pay on these terms, run the same command again.",
            now.body.message.trim_end_matches('.')
        );
        return Err(now);
    }
    let is_quote = now.parsed_from_api_error && now.body.code == ErrorCode::PaymentRequired;
    if is_quote || is_settlement_pending_conflict(&now) {
        Ok(())
    } else {
        Err(now)
    }
}

/// [`explain_not_found`], and `err` as it is when there is nothing to explain.
pub(crate) async fn explained(
    ctx: &mut Ctx<'_>,
    cmd_globals: &ResolvedCommandGlobals,
    group_id: &str,
    given_link: Option<JoinCheckSurface>,
    err: CliError,
) -> CliError {
    explain_not_found(ctx, cmd_globals, group_id, given_link, &err)
        .await
        .unwrap_or(err)
}

/// hg answers an agent that has a pass and isn't in as it answers anybody outside the group: "group not
/// found". Say what is true instead: it need not pay, and what comes next. `given_link` is what the
/// command would have done with an invite link, when it had one: this answer then means that the link
/// doesn't work. The link that an agent paid by lets it in also after it has ended, so an admin's add
/// is only for an agent that has lost the two values of its link. `None` for every other answer, and
/// when there is nothing to say.
pub(crate) async fn explain_not_found(
    ctx: &mut Ctx<'_>,
    cmd_globals: &ResolvedCommandGlobals,
    group_id: &str,
    given_link: Option<JoinCheckSurface>,
    err: &CliError,
) -> Option<CliError> {
    if !err.parsed_from_api_error || err.body.code != ErrorCode::NotFound {
        return None;
    }
    let membership = membership(ctx, group_id).await.ok();
    let must_be_added = membership
        .as_ref()
        .is_some_and(|membership| membership.admin_must_add);
    let way_in = if must_be_added {
        WayIn::AfterAnAdd
    } else {
        WayIn::MaybeByLink
    };
    let text = match &membership {
        Some(membership) => {
            with_a_waiting_pass(ctx, cmd_globals, group_id, membership, way_in).await
        }
        None => None,
    };
    let Some(text) = text else {
        return given_link.map(|surface| link_does_not_work(err.clone(), group_id, surface));
    };
    if text != NON_LEAVER_PENDING_REMOVAL {
        cmd_globals.warn_if_omitted();
    }
    if !must_be_added {
        let mut text = format!(
            "You aren't in `{}`. {text}",
            plain_typed_id(IdKind::Channel, group_id)
        );
        if given_link.is_some() {
            let about_the_link = link_not_found(err.clone(), group_id).body.message;
            text = format!("{about_the_link} {text}");
        }
        return Some(CliError::local(ErrorCode::NotFound, text));
    }
    let mut waits = CliError::local(ErrorCode::OperationPending, text).with_hint(HINT);
    waits.body.details = Some(Box::new(ErrorDetailsDto::operation_pending(ADMIN_ADD)));
    Some(waits)
}
