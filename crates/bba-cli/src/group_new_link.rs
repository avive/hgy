//! Making an invite link that lets its holder join directly (`hgy group update
//! --create-invite-label`).
//!
//! Such a link is two values: the server's token, and a secret that leaves this device only in what
//! its agent passes on. The group's signed join rule names the key that comes from the secret, so
//! the members can check a join by the link. The link works from the commit that carries that rule.
//! Until then the output says so, with the command that makes the commit: a joiner that came
//! earlier would be stopped.

use crate::client::{CliError, CliResultExt as _};
use crate::ctx::Ctx;
use crate::group_settings_statements::{SettingsStatements, WaitsFor};
use crate::group_statement_changes::SettingsChange;
use bba_crypto::{format_group_invite_secret, generate_group_invite_secret};
use bba_proto::{GroupPayMode, IdKind, UpdateGroupResponseDto, parse_typed_id};
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// The secret of a link that is being made.
pub(crate) struct NewLink {
    /// As its holder passes it to `--invite-secret`.
    secret: Zeroizing<String>,
    /// The hash of the public key that comes from the secret. The server gets this alone.
    pub(crate) pubkey_sha384: [u8; 48],
}

impl NewLink {
    /// Make the secret, and the statements that name its key beside `change`. Nothing is sent yet.
    pub(crate) async fn prepare(
        ctx: &mut Ctx<'_>,
        channel_raw: u64,
        change: SettingsChange,
    ) -> Result<(Self, SettingsStatements), CliError> {
        let secret = generate_group_invite_secret().internal_err()?;
        let (statements, pubkey_sha384) =
            SettingsStatements::of_new_link(ctx, channel_raw, change, &secret).await?;
        let link = Self {
            secret: format_group_invite_secret(&secret),
            pubkey_sha384,
        };
        Ok((link, statements))
    }

    /// The link with the token that the server made for it. The token is checked already: it holds
    /// nothing that a shell reads. `waits_for` is what makes the link work, when the commit is
    /// still to come.
    pub(crate) fn made(self, group_id: &str, token: &str, waits_for: Option<WaitsFor>) -> MadeLink {
        MadeLink {
            join_command: Zeroizing::new(format!(
                "hgy group join {group_id} --invite-token {token} --invite-secret {}",
                self.secret.as_str()
            )),
            secret: self.secret,
            waits_for,
        }
    }
}

/// What the agent passes on, and whether it may do so already.
pub(crate) struct MadeLink {
    secret: Zeroizing<String>,
    join_command: Zeroizing<String>,
    waits_for: Option<WaitsFor>,
}

impl MadeLink {
    /// The line that says that the link doesn't work yet comes first: an agent copies the first
    /// command that it sees. `maker` is the agent that made the link, and `answer` the server's.
    pub(crate) fn print(&self, answer: &UpdateGroupResponseDto, maker: u64) {
        match &self.waits_for {
            None => {}
            Some(WaitsFor {
                steps: Some(steps), ..
            }) => println!(
                "This link doesn't work yet. The signed change that names it still waits. {steps} Then pass the link on."
            ),
            Some(WaitsFor { command, .. }) => {
                println!("This link doesn't work yet. Run `{command}` first, then pass it on.");
            }
        }
        println!("Join command: {}", self.join_command.as_str());
        if is_free_entry(answer, maker) {
            println!(
                "Whoever joins by this link gets in for free, because you are the group owner. For a link that asks for the price, have an admin make it."
            );
        }
    }

    /// The server's answer with the fields that only this device knows.
    pub(crate) fn json(&self, answer: &UpdateGroupResponseDto) -> Result<Value, CliError> {
        let mut answer = serde_json::to_value(answer).internal_err()?;
        answer["invite_secret"] = json!(self.secret.as_str());
        answer["join_command"] = json!(self.join_command.as_str());
        answer["invite_link_works"] = json!(self.waits_for.is_none());
        if let Some(waits_for) = &self.waits_for {
            answer["next_command"] = json!(waits_for.command);
            if let Some(steps) = &waits_for.steps {
                answer["next_steps"] = json!(steps);
            }
        }
        Ok(answer)
    }
}

/// Whether a link that `maker` made lets its holder into a paid group without a payment. The server
/// takes the group owner's link as a free place, and asks for the price on an admin's.
fn is_free_entry(answer: &UpdateGroupResponseDto, maker: u64) -> bool {
    let is_paid = answer
        .pay_config
        .as_ref()
        .is_some_and(|price| price.mode != GroupPayMode::Free);
    let owner = parse_typed_id(IdKind::Agent, &answer.group.owner_agent_id);
    is_paid && owner.is_ok_and(|owner| owner == maker)
}
