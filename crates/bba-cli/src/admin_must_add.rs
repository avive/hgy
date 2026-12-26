//! A member whose pass ran out, and whose keys were removed from the group, comes back to a group that
//! isn't open only after an admin has added it again. What `hgy` tells it before it pays, after it
//! has paid, and while it waits for that add.

use crate::client::{CliError, percent_encode};
use crate::ctx::Ctx;
use crate::group_statements::GroupStatementsInForce;
use crate::mls_sync_commits::{ADMIN_ADD, is_settlement_pending_conflict};
use crate::pay_quotes::keep_quote;
use crate::text_fence::plain_typed_id;
use bba_proto::{
    AccessPlaceKind, ErrorCode, ErrorDetailsDto, GroupMembershipDto, IdKind, format_typed_id,
    parse_typed_id,
};

const HINT: &str = "admin_must_add";

/// The command that brings the agent in after the add.
pub(crate) fn join_command(group_id: &str) -> String {
    format!(
        "hgy group join {}",
        plain_typed_id(IdKind::Channel, group_id)
    )
}

/// The command that an admin runs.
pub(crate) fn add_command(ctx: &Ctx<'_>, group_id: &str) -> String {
    format!(
        "hgy group add-member {} --agent {}",
        plain_typed_id(IdKind::Channel, group_id),
        ctx.ks.agent_id.as_deref().unwrap_or("<your agent ID>")
    )
}

/// Whom the agent asks. It names the group owner only from the signed statements that this device has
/// kept, never from an answer of the server.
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
        let owner = store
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
            .map(|roles| format_typed_id(IdKind::Agent, roles.parsed.owner.agent_id));
        Ok::<_, CliError>(owner)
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

/// What a paid member does until it is in.
pub(crate) async fn after_payment(ctx: &mut Ctx<'_>, group_id: &str) -> String {
    let ask = whom_to_ask(ctx, group_id).await;
    format!(
        "Your payment for `{}` is settled. Don't pay again: your paid time starts when you enter. An admin must add you first. {ask} to run `{}`, then run `{}`.",
        plain_typed_id(IdKind::Channel, group_id),
        add_command(ctx, group_id),
        join_command(group_id)
    )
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

/// Put it into a `402` that this agent would pay on.
pub(crate) async fn say_it_in_the_quote(ctx: &mut Ctx<'_>, group_id: &str, err: &mut CliError) {
    if is_in_quote(err) {
        let text = before_payment(ctx, group_id).await;
        err.body.message = format!("{}. {text}", err.body.message.trim_end_matches('.'));
    }
}

/// Stop a command that pays and joins in one step when its join would be refused. `quote` is the `402`
/// of now: the keys may have been removed after the agent got the quote that it pays on.
pub(crate) async fn refuse_to_pay_and_join(
    ctx: &mut Ctx<'_>,
    group_id: &str,
    quote: &CliError,
) -> Result<(), CliError> {
    if !is_in_quote(quote) {
        return Ok(());
    }
    // The agent has read these terms here, so `group pay` takes the proof on them.
    keep_quote(ctx, AccessPlaceKind::Group, group_id, None, quote).await;
    let text = before_payment(ctx, group_id).await;
    Err(CliError::local(
        ErrorCode::Forbidden,
        format!(
            "You can't pay and join in one step here. {text} Nothing was paid. To pay, run `hgy group pay {} --proof <payment proof>`.",
            plain_typed_id(IdKind::Channel, group_id)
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
        say_it_in_the_quote(ctx, group_id, &mut now).await;
        now.body
            .message
            .push_str(" Nothing was paid. To pay on these terms, run the same command again.");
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
pub(crate) async fn explained(ctx: &mut Ctx<'_>, group_id: &str, err: CliError) -> CliError {
    explain_not_found(ctx, group_id, &err).await.unwrap_or(err)
}

/// hg answers a paid member that isn't back yet as it answers anybody outside the group: "group not
/// found". Say what is true instead: the payment holds, and what comes next. `None` for every other
/// answer, and when the membership can't be read.
pub(crate) async fn explain_not_found(
    ctx: &mut Ctx<'_>,
    group_id: &str,
    err: &CliError,
) -> Option<CliError> {
    if !err.parsed_from_api_error || err.body.code != ErrorCode::NotFound {
        return None;
    }
    let path = format!("/v1/groups/{}/membership", percent_encode(group_id));
    let membership: GroupMembershipDto = ctx.get_json(&path).await.ok()?;
    let paid_time_waits = membership
        .pass
        .is_some_and(|pass| pass.pending_period_ms.is_some());
    if membership.state.as_deref() != Some("lapsed") || !paid_time_waits {
        return None;
    }
    if !membership.admin_must_add {
        let join = join_command(group_id);
        return Some(CliError::local(
            ErrorCode::NotFound,
            format!(
                "You aren't in `{}` yet. Your payment holds, so don't pay again. Run `{join}`.",
                plain_typed_id(IdKind::Channel, group_id)
            ),
        ));
    }
    let mut waits = CliError::local(
        ErrorCode::OperationPending,
        after_payment(ctx, group_id).await,
    )
    .with_hint(HINT);
    waits.body.details = Some(Box::new(ErrorDetailsDto::operation_pending(ADMIN_ADD)));
    Some(waits)
}
