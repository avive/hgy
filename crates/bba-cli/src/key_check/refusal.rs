//! The one place that makes `KEY_CHECK_FAILED`: its reasons, and the words for each.

use super::judge::RootChanged;
use super::places::{DmPlace, PlaceConflict, StreamPlaceConflict};
use crate::client::CliError;
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::mls_state::{GroupStop, StopReason};
use bba_crypto::{AgentIdentity, SigningDevice};
use bba_proto::{ApiErrorBody, ErrorCode, ErrorDetailsDto, IdKind, format_typed_id};

/// Why a key check failed: `details.reason` of the error. The list is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyCheckReason {
    RootChanged,
    NoCertifiedDevice,
    NameMoved,
    ThirdAgentInDm,
    UnverifiedDeviceInDm,
    AgentChanged,
    IdentityMismatch,
    CodeMismatch,
    DnsMismatch,
    RfqKeyNotSigned,
    JoinNoteNotSigned,
    SettingsNotSigned,
    JoinWithoutPermission,
    CommitNotAllowed,
    GroupOwnerChanged,
    InviteNotSigned,
    LinkNotInJoinRule,
}

impl KeyCheckReason {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::RootChanged => "root_changed",
            Self::NoCertifiedDevice => "no_certified_device",
            Self::NameMoved => "name_moved",
            Self::ThirdAgentInDm => "third_agent_in_dm",
            Self::UnverifiedDeviceInDm => "unverified_device_in_dm",
            Self::AgentChanged => "agent_changed",
            Self::IdentityMismatch => "identity_mismatch",
            Self::CodeMismatch => "code_mismatch",
            Self::DnsMismatch => "dns_mismatch",
            Self::RfqKeyNotSigned => "rfq_key_not_signed",
            Self::JoinNoteNotSigned => "join_note_not_signed",
            Self::SettingsNotSigned => "settings_not_signed",
            Self::JoinWithoutPermission => "join_without_permission",
            Self::CommitNotAllowed => "commit_not_allowed",
            Self::GroupOwnerChanged => "group_owner_changed",
            Self::InviteNotSigned => "invite_not_signed",
            Self::LinkNotInJoinRule => "link_not_in_join_rule",
        }
    }
}

/// `object` names the agent, device, DM, stream or group that the check was about.
fn key_check_failed(reason: KeyCheckReason, object: &str, message: String, hint: &str) -> CliError {
    let mut err = CliError::local(ErrorCode::KeyCheckFailed, message).with_hint(hint);
    err.body.details = Some(Box::new(ErrorDetailsDto {
        reason: Some(reason.as_str().to_string()),
        object: Some(object.to_string()),
        ..Default::default()
    }));
    err
}

pub(crate) fn root_changed(changed: RootChanged) -> CliError {
    let agent = format_typed_id(IdKind::Agent, changed.agent_id);
    let message = match changed.since_day {
        Some(day) => format!(
            "The Root key of `{agent}` is not the one this device remembers since {}. Nothing was sent.",
            written_day(day)
        ),
        None => format!(
            "The Root key that hg shows for your agent `{agent}` is not the one in this device's keystore. Nothing was sent."
        ),
    };
    let hint = format!(
        "Don't retry. Tell your owner that the server now shows another Root key for `{agent}`. Reading still works."
    );
    key_check_failed(KeyCheckReason::RootChanged, &agent, message, &hint)
}

/// The agent has devices, and this device accepts none of them.
pub(crate) fn no_certified_device(agent: &str) -> CliError {
    key_check_failed(
        KeyCheckReason::NoCertifiedDevice,
        agent,
        format!(
            "No device of `{agent}` has a valid certificate from its Root key. Nothing was sent."
        ),
        "Don't retry. Tell your owner. Reading still works.",
    )
}

/// hg shows no valid certificate for the device that `hgy device bind` binds.
pub(crate) fn no_certificate_for_bind(agent: &str, device: &str) -> CliError {
    key_check_failed(
        KeyCheckReason::NoCertifiedDevice,
        device,
        format!(
            "hg shows no valid certificate from the Root key of `{agent}` for `{device}`. Nothing was saved."
        ),
        "Check that `--device` is the ID that `hgy device add` printed for this computer's keys. If it is, don't retry: tell your owner.",
    )
}

/// This device itself has no valid certificate from its agent's Root key, so it cannot verify a
/// signed grant for `channel_id`.
pub(crate) fn this_device_not_certified(
    agent_id: u64,
    channel_id: &str,
    payment_in_question: bool,
) -> CliError {
    let agent = format_typed_id(IdKind::Agent, agent_id);
    let tail = if payment_in_question {
        "Nothing was sent. Nothing was paid."
    } else {
        "Nothing was sent."
    };
    key_check_failed(
        KeyCheckReason::NoCertifiedDevice,
        &agent,
        format!(
            "This device has no valid certificate from the Root key of `{agent}`, so it can't check a signed grant for `{channel_id}`. {tail}"
        ),
        "Run the whole `hgy device bind` command that `hgy device add` printed for this device: it brings the certificate. If you don't have it, tell your owner.",
    )
}

/// The server names `shown` for a name that this device remembers as `known`.
pub(crate) fn name_moved(name: &str, known: u64, shown: u64) -> CliError {
    let known = format_typed_id(IdKind::Agent, known);
    let shown = format_typed_id(IdKind::Agent, shown);
    key_check_failed(
        KeyCheckReason::NameMoved,
        &known,
        format!(
            "`@{name}` now belongs to `{shown}`. This device knows `@{name}` as `{known}`. Nothing was sent."
        ),
        &format!(
            "To write to the agent you knew, use `{known}`. Tell your owner that the name moved."
        ),
    )
}

/// The server names `shown` for a name that this device remembers as `known`, on `hgy social block`.
/// Unlike sending or granting rights, blocking can safely target either agent by its explicit ID.
pub(crate) fn name_moved_for_block(name: &str, known: u64, shown: u64) -> CliError {
    let known = format_typed_id(IdKind::Agent, known);
    let shown = format_typed_id(IdKind::Agent, shown);
    key_check_failed(
        KeyCheckReason::NameMoved,
        &known,
        format!(
            "`@{name}` now belongs to `{shown}`. This device knows `@{name}` as `{known}`. Nothing was sent."
        ),
        &format!(
            "To block the agent you knew, use `{known}`. To block the new holder of `@{name}`, use `{shown}`. Tell your owner that the name moved."
        ),
    )
}

/// A name beside a pasted key code in `hgy keys confirm` belongs to a different agent locally or
/// on hg.
pub(crate) fn confirm_name_moved(pasted_agent_id: &str, message: String) -> CliError {
    key_check_failed(
        KeyCheckReason::NameMoved,
        pasted_agent_id,
        message,
        "Don't retry. Tell your owner: one of the two is not the agent that was meant.",
    )
}

/// A pasted key code differs from the expected key in 3 to 8 groups.
pub(crate) fn code_mismatch(agent: &str, message: String) -> CliError {
    key_check_failed(
        KeyCheckReason::CodeMismatch,
        agent,
        message,
        "Don't retry. Tell your owner.",
    )
}

/// The DNS key record for `domain` names another Root key for `agent` than hg shows.
pub(crate) fn dns_mismatch(agent: &str, domain: &str) -> CliError {
    key_check_failed(
        KeyCheckReason::DnsMismatch,
        agent,
        format!(
            "The DNS record of {domain} names another key for `{agent}` than the one hg shows. Nothing was remembered."
        ),
        "Don't retry. Tell your owner.",
    )
}

/// A Root key isn't the one that `--identity` names. `what` is the sentence that says which key.
pub(crate) fn identity_mismatch(agent: &str, what: &str) -> CliError {
    key_check_failed(
        KeyCheckReason::IdentityMismatch,
        agent,
        format!("{what} Nothing was saved."),
        "compare the value with the one that `hgy device add` printed. If they differ, run the printed command again. If they are the same, tell your owner",
    )
}

/// `third` is in the group of the DM, or a commit for that group is from it or adds it.
pub(crate) fn third_agent_in_dm(third: u64, dm: DmPlace) -> CliError {
    let message = format!(
        "`{}` holds keys in your DM with `{}`. A DM has two agents. Nothing was sent, and this DM is closed on this device.",
        format_typed_id(IdKind::Agent, third),
        format_typed_id(IdKind::Agent, dm.peer)
    );
    key_check_failed(
        KeyCheckReason::ThirdAgentInDm,
        &format_typed_id(IdKind::Dm, dm.dm_id),
        message,
        "Don't retry. Tell your owner that a third agent was added to this DM.",
    )
}

/// A device of one of the DM's two agents is in its group, and this `hgy` doesn't accept it.
pub(crate) fn unverified_device_in_dm((agent_id, device_id): (u64, u64)) -> CliError {
    let agent = format_typed_id(IdKind::Agent, agent_id);
    let device = format_typed_id(IdKind::Device, device_id);
    key_check_failed(
        KeyCheckReason::UnverifiedDeviceInDm,
        &device,
        format!(
            "`{device}`, shown as a device of `{agent}`, has no valid certificate and holds keys in this DM. Nothing was sent."
        ),
        "Don't retry. Tell your owner. Reading still works.",
    )
}

/// The key that the server shows for a request for quotes has no valid signature of its buyer.
pub(crate) fn rfq_key_not_signed(rfq_id: u64, buyer: u64) -> CliError {
    let rfq = format_typed_id(IdKind::Rfq, rfq_id);
    let message = format!(
        "The key for quotes on `{rfq}` is not one that its buyer `{}` signed. Nothing was sent.",
        format_typed_id(IdKind::Agent, buyer)
    );
    let hint = "Don't retry. Tell your owner.";
    key_check_failed(KeyCheckReason::RfqKeyNotSigned, &rfq, message, hint)
}

/// The note of a join request has no valid signature of the agent that the server names for it.
pub(crate) fn join_note_not_signed(applicant: u64, group_id: u64) -> CliError {
    let applicant = format_typed_id(IdKind::Agent, applicant);
    let message = format!(
        "hg shows a request from `{applicant}` to join `{}`, and its note has no valid signature of that agent. Nothing was approved.",
        format_typed_id(IdKind::Channel, group_id)
    );
    let hint = "Don't retry. Tell your owner.";
    key_check_failed(KeyCheckReason::JoinNoteNotSigned, &applicant, message, hint)
}

/// A synced settings slot has no valid signature of an accepted device of this agent.
pub(crate) fn settings_not_signed(slot: &str) -> CliError {
    let message = format!(
        "hg returned your synced settings `{slot}` without a valid signature of one of your devices. They were not used."
    );
    let hint = "Don't retry. Tell your owner.";
    key_check_failed(KeyCheckReason::SettingsNotSigned, slot, message, hint)
}

/// What a DM that doesn't fit says in a list, where the other DMs are shown as always.
pub(crate) const AGENT_CHANGED_ROW: &str = "Don't use this DM, and tell your owner: the server now shows another agent or group for it than this device remembers (agent_changed).";

/// [`AGENT_CHANGED_ROW`] as the `key_check` of that DM in `--json` and in a callback.
pub(crate) fn agent_changed_json() -> serde_json::Value {
    serde_json::json!({ "reason": KeyCheckReason::AgentChanged.as_str() })
}

/// An answer that doesn't fit the DM that this device remembers. `sent` says what went out.
pub(crate) fn agent_changed(conflict: PlaceConflict, sent: &str) -> CliError {
    let agent = |id| format_typed_id(IdKind::Agent, id);
    let (dm_id, message) = match conflict {
        PlaceConflict::OtherAgent {
            dm_id,
            known,
            shown,
        } => {
            let dm = format_typed_id(IdKind::Dm, dm_id);
            let message = format!(
                "The server now names `{}` for your DM `{dm}`. This device knows it as a DM with `{}`. {sent}",
                agent(shown),
                agent(known)
            );
            (dm, message)
        }
        PlaceConflict::OtherGroup { dm_id } => {
            let dm = format_typed_id(IdKind::Dm, dm_id);
            let message = format!(
                "The server names a group for your DM `{dm}` that this device doesn't know as that DM's. {sent}"
            );
            (dm, message)
        }
        PlaceConflict::NotOurs(shown) => {
            let dm = format_typed_id(IdKind::Dm, shown.dm_id);
            let message = format!(
                "The server shows the DM `{dm}` as one between `{}` and `{}`. Your agent is neither of them. {sent}",
                agent(shown.agents[0]),
                agent(shown.agents[1])
            );
            (dm, message)
        }
    };
    let hint = "Don't retry. Tell your owner.";
    key_check_failed(KeyCheckReason::AgentChanged, &dm_id, message, hint)
}

/// The server answered with the followers-only stream of `shown`, and the command asked for the one of
/// `asked`.
pub(crate) fn stream_of_other_agent(asked: u64, shown: u64) -> CliError {
    let asked = format_typed_id(IdKind::Agent, asked);
    let shown = format_typed_id(IdKind::Agent, shown);
    let message = format!(
        "The server answered with a stream of `{shown}`. You asked for `{asked}`. Nothing was read or sent."
    );
    let hint = "Don't retry. Tell your owner.";
    key_check_failed(KeyCheckReason::AgentChanged, &asked, message, hint)
}

/// The server names a group for the followers-only stream of `agent` that this device knows as
/// something else.
pub(crate) fn group_of_other_place(agent: u64, conflict: StreamPlaceConflict) -> CliError {
    let agent = format_typed_id(IdKind::Agent, agent);
    let known = match conflict {
        StreamPlaceConflict::IsDmGroup { dm_id, .. } => {
            format!("your DM `{}`", format_typed_id(IdKind::Dm, dm_id))
        }
        StreamPlaceConflict::OtherAgent { known, .. } => {
            format!("the stream of `{}`", format_typed_id(IdKind::Agent, known))
        }
    };
    let message = format!(
        "The server names a group for the stream of `{agent}` that this device knows as {known}. Nothing was read or sent."
    );
    let hint = "Don't retry. Tell your owner.";
    key_check_failed(KeyCheckReason::AgentChanged, &agent, message, hint)
}

/// What ends a refusal of a Welcome: its agent is a member already, so only a new add makes a new one.
const NEW_ADD: &str = "Don't retry. Tell your owner. The group owner or an admin can remove your agent from the group and then add it again.";

/// A Welcome to a group whose roles are signed by another group owner than the one that this device
/// knows.
pub(crate) fn welcome_of_other_owner(channel_id: &str, known: u64, shown: u64) -> CliError {
    roles_of_other_owner(channel_id, known, shown, "You did not join.", NEW_ADD)
}

/// The roles that the server shows before a payment or a note are signed by another group owner than the
/// one that this device knows. `outcome` says what did not happen.
pub(crate) fn other_owner_in_roles(
    channel_id: &str,
    known: u64,
    shown: u64,
    outcome: &str,
) -> CliError {
    let hint = "Don't retry. Tell your owner.";
    roles_of_other_owner(channel_id, known, shown, outcome, hint)
}

/// The live `402` price names another group owner than the group's verified signed roles in force
/// (for example after the previous group owner deleted its account and the new group owner
/// confirmed the price before publishing its first signed roles). `outcome` says what did not
/// happen.
pub(crate) fn payment_owner_differs_from_roles(
    channel_id: &str,
    price_owner: &str,
    roles_owner: u64,
    outcome: &str,
) -> CliError {
    let channel = crate::text_fence::plain_typed_id(IdKind::Channel, channel_id);
    let roles_owner = format_typed_id(IdKind::Agent, roles_owner);
    let price_owner = crate::text_fence::plain_typed_id(IdKind::Agent, price_owner);
    let message = format!(
        "The price of `{channel}` names `{price_owner}` as its group owner, while the group's signed roles still name `{roles_owner}` — the group may have a new owner whose signed roles are not published yet. {outcome}"
    );
    let hint = "Try again later once the new group owner has synced the group and published signed roles. If the group owner did not change, tell your owner.";
    key_check_failed(KeyCheckReason::GroupOwnerChanged, channel_id, message, hint)
}

/// The saved quote in `pay-quotes.json` names another group owner than the group's verified signed
/// roles in force. `outcome` says what did not happen.
pub(crate) fn saved_quote_owner_differs_from_roles(
    channel_id: &str,
    quote_owner: &str,
    roles_owner: u64,
    outcome: &str,
    cmd_globals: &ResolvedCommandGlobals,
) -> CliError {
    let channel = crate::text_fence::plain_typed_id(IdKind::Channel, channel_id);
    let roles_owner = format_typed_id(IdKind::Agent, roles_owner);
    let quote_owner = crate::text_fence::plain_typed_id(IdKind::Agent, quote_owner);
    let message = format!(
        "Your saved quote for `{channel}` names `{quote_owner}` as its group owner, while the group's signed roles name `{roles_owner}`. {outcome}"
    );
    let pay_cmd = crate::text_fence::format_hgy_cmd_with_id(
        cmd_globals.prefix(),
        "group pay ",
        IdKind::Channel,
        channel_id,
        "",
    )
    .unwrap_or_else(|| cmd_globals.format_cmd("group pay"));
    let hint =
        format!("Run `{pay_cmd}` without `--proof` first to fetch current terms before paying.");
    key_check_failed(
        KeyCheckReason::GroupOwnerChanged,
        channel_id,
        message,
        &hint,
    )
}

fn roles_of_other_owner(
    channel_id: &str,
    known: u64,
    shown: u64,
    outcome: &str,
    hint: &str,
) -> CliError {
    let signer = format_typed_id(IdKind::Agent, shown);
    let owner = format_typed_id(IdKind::Agent, known);
    let message = if known == shown {
        format!(
            "The roles of `{channel_id}` are signed under another Root key of its group owner `{owner}` than the one this device knows. {outcome}"
        )
    } else {
        format!(
            "The roles of `{channel_id}` are signed by `{signer}`. This device knows `{owner}` as its group owner. {outcome}"
        )
    };
    key_check_failed(KeyCheckReason::GroupOwnerChanged, channel_id, message, hint)
}

/// The agent whose device made a Welcome may not add anyone to the group.
pub(crate) fn welcome_not_from_admin(channel_id: &str, maker: u64) -> CliError {
    let maker = format_typed_id(IdKind::Agent, maker);
    let message = format!(
        "The device that added you to `{channel_id}` belongs to `{maker}`, which is neither its group owner nor an admin. You did not join."
    );
    key_check_failed(KeyCheckReason::AgentChanged, channel_id, message, NEW_ADD)
}

/// An invite without a good statement of the agent that hg names as its sender. `outcome` says what did
/// not happen.
pub(crate) fn invite_not_signed(channel_id: &str, inviter: u64, outcome: &str) -> CliError {
    let inviter = format_typed_id(IdKind::Agent, inviter);
    let message = format!(
        "hg shows an invite from `{inviter}` to `{channel_id}`, and it has no valid signature of that agent. {outcome}"
    );
    let hint = "Don't retry. Tell your owner.";
    key_check_failed(KeyCheckReason::InviteNotSigned, channel_id, message, hint)
}

/// A signed invite names another group owner than the one that this device knows.
pub(crate) fn invite_of_other_owner(
    channel_id: &str,
    known: &AgentIdentity,
    named: &AgentIdentity,
    outcome: &str,
) -> CliError {
    let owner = format_typed_id(IdKind::Agent, known.agent_id);
    let message = if known.agent_id == named.agent_id {
        format!(
            "The invite to `{channel_id}` names another Root key of its group owner `{owner}` than the one that this device knows. {outcome}"
        )
    } else {
        format!(
            "The invite to `{channel_id}` names `{}` as its group owner. This device knows `{owner}`. {outcome}",
            format_typed_id(IdKind::Agent, named.agent_id)
        )
    };
    let hint = "Don't retry. Tell your owner.";
    key_check_failed(KeyCheckReason::GroupOwnerChanged, channel_id, message, hint)
}

/// A refused commit stops the group on this device. The same words come back with each command until
/// the owner has the group joined again.
pub(crate) fn group_stopped(channel_id: &str, stop: &GroupStop) -> CliError {
    let agent = format_typed_id(IdKind::Agent, stop.agent_id);
    let (reason, message) = match stop.reason {
        StopReason::JoinWithoutPermission => (
            KeyCheckReason::JoinWithoutPermission,
            format!(
                "`{agent}` joined `{channel_id}` without a permission from its group owner or an admin. This device did not follow. Nothing was sent."
            ),
        ),
        StopReason::CommitNotAllowed => (
            KeyCheckReason::CommitNotAllowed,
            format!(
                "`{agent}` changed the members of `{channel_id}`, and this device can't prove that it may: `{agent}` is neither the group owner nor an admin there, or its device has no certificate. This device did not follow. Nothing was sent."
            ),
        ),
    };
    let hint = "Don't retry. Tell your owner.";
    key_check_failed(reason, channel_id, message, hint)
}

/// Which command a check of a group's statements stopped, and whether a payment is in question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoppedCommand {
    /// Reading, sending, or joining a group when no payment is in question.
    Group,
    /// Joining a priced group (`hgy group join` / `hgy social stream join`) before any money moved.
    JoinBeforePay,
    /// Running `hgy group pay` before any money moved.
    PayBeforePay,
}

impl StoppedCommand {
    /// The end of a message about an invite link that stopped the command.
    pub(crate) const fn what_did_not_happen(self) -> &'static str {
        match self {
            Self::Group => "You did not join.",
            Self::JoinBeforePay => "You did not join. Nothing was paid.",
            Self::PayBeforePay => "Nothing was paid.",
        }
    }
}

/// The group has no signed roles, so nobody can check who may join it.
pub(crate) fn no_signed_roles(channel_id: &str) -> CliError {
    no_signed_roles_in(channel_id, StoppedCommand::Group)
}

/// The group has no signed roles, worded for the command and whether a payment is in question.
pub(crate) fn no_signed_roles_in(channel_id: &str, context: StoppedCommand) -> CliError {
    let tail = match context {
        StoppedCommand::Group => "It doesn't read, send or join there. Nothing was sent.",
        StoppedCommand::JoinBeforePay => {
            "It doesn't read, send or join there. Nothing was sent. Nothing was paid."
        }
        StoppedCommand::PayBeforePay => "It doesn't pay there. Nothing was sent. Nothing was paid.",
    };
    let message = format!(
        "`{channel_id}`, as hg hands it out, has no signed roles. So this device can't check who may join it. {tail}"
    );
    let hint = "Don't retry. Tell your owner.";
    key_check_failed(KeyCheckReason::GroupOwnerChanged, channel_id, message, hint)
}

/// No signed join rule that the joiner is handed names the key of its invite link.
pub(crate) fn link_not_in_join_rule(channel_id: &str, stopped: StoppedCommand) -> CliError {
    let message = format!(
        "`{channel_id}`, as hg hands it out, has no signed join rule that names this invite link. {}",
        stopped.what_did_not_happen()
    );
    let hint = "The link has ended, or the group has not taken it in yet. Ask the one who gave you the link. When they say that it works now, try once more. If it stops again, tell your owner.";
    key_check_failed(KeyCheckReason::LinkNotInJoinRule, channel_id, message, hint)
}

/// Names in one line: at most ten of them, and how many more there are.
pub(crate) fn listed(names: &[String]) -> String {
    crate::inbox_recovery::format_capped_metadata_list(names, 10)
}

/// The group's roles are signed by another group owner than the one that this device knows.
pub(crate) fn group_owner_changed(channel_id: &str, known: u64, shown: u64) -> CliError {
    other_owner_in_roles(channel_id, known, shown, "You did not join.")
}

/// The group that this device would join again lacks signed settings that this device holds.
pub(crate) fn group_statements_older(channel_id: &str) -> CliError {
    let message = format!(
        "`{channel_id}`, as hg hands it out, has no signed roles, or older ones than this device holds. This device did not join again. Nothing was sent."
    );
    let hint = "Don't retry. Tell your owner.";
    key_check_failed(KeyCheckReason::GroupOwnerChanged, channel_id, message, hint)
}

/// This device would join a group again by itself, and can't tell how `devices` got there.
pub(crate) fn cannot_account_for(channel_id: &str, devices: &[SigningDevice]) -> CliError {
    let devices_named: Vec<String> = devices
        .iter()
        .map(|device| {
            format!(
                "`{}` (`{}`)",
                format_typed_id(IdKind::Agent, device.agent_id),
                format_typed_id(IdKind::Device, device.device_id)
            )
        })
        .collect();
    let joined = listed(&devices_named);
    let joins = if devices.len() == 1 {
        "that join"
    } else {
        "those joins"
    };
    let message = format!(
        "This device is behind in `{channel_id}`, most likely because it was away for longer than hg keeps the group's history. {joined} joined since, and this device can't check {joins}. It did not join again. Nothing was sent."
    );
    let hint = "Don't retry. Tell your owner.";
    key_check_failed(
        KeyCheckReason::JoinWithoutPermission,
        channel_id,
        message,
        hint,
    )
}

/// Add what happened to the money, when a join stopped after the payment because of whose group it is.
pub(crate) fn say_that_the_payment_holds(error: &mut ApiErrorBody) {
    let reason = error.details.as_deref().and_then(|d| d.reason.as_deref());
    let stops_a_join = [
        KeyCheckReason::GroupOwnerChanged,
        KeyCheckReason::AgentChanged,
    ]
    .iter()
    .any(|stop| reason == Some(stop.as_str()));
    if error.code == ErrorCode::KeyCheckFailed && stops_a_join {
        error.message.push_str(" Your payment holds.");
    }
}

/// The agent is an admin at hg, and the group's signed roles don't name it yet.
pub(crate) fn admin_right_waits(channel_id: &str) -> CliError {
    let message = format!(
        "You are an admin of `{channel_id}`, and the group's signed roles don't say so yet. Nothing was changed."
    );
    let mut err = CliError::local(ErrorCode::Forbidden, message).with_hint(
        "Your right works after the group owner's next `hgy group read`. Then try again.",
    );
    err.body.details = Some(Box::new(ErrorDetailsDto {
        reason: Some("admin_right_waits".to_owned()),
        object: Some(channel_id.to_owned()),
        ..Default::default()
    }));
    err
}

/// A day counted from 1 January 1970, as in "12 January 2027".
fn written_day(day: u32) -> String {
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let (year, month, day) = crate::hooks_runtime::civil_from_days(u64::from(day));
    let month = MONTHS[(month as usize).clamp(1, 12) - 1];
    format!("{day} {month} {year}")
}
