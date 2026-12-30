//! The invite link that a joiner or a buyer holds: the two flags that give it, the check that the
//! group's signed join rule names it, and the proof that this device holds its secret.
//!
//! The key of a link comes from its secret and from the group owner that the signed roles name. So a
//! join rule that names the key also proves whose group it is.

use crate::blocking_io::run_blocking;
use crate::client::{CliError, CliResultExt as _, percent_encode};
use crate::cmd_channel_join::{
    link_not_found, validate_channel_invite_secret, validate_channel_invite_token,
};
use crate::community_grant_join::{JoinCheckSurface, verify_card_statements};
use crate::ctx::Ctx;
use crate::group_invite_check::{
    PaymentOwnerClaims, challenge_owner_agent_id, check_payment_roles_owner, has_known_group_owner,
};
use crate::group_link::{derive_link_key, join_rule_names_link, joining_device, sign_link_join};
use crate::group_statements::{GroupStatementsInForce, local_device_proof_in_worker};
use crate::key_check::judge::day_of;
use crate::key_check::refusal;
use crate::keystore::LocalKeystoreState;
use crate::mls_state::{GroupOwnerSource, KeyHash, RememberedKeysStore, StoredKeys};
use crate::{bad_input, keystore_err};
use bba_crypto::{
    AgentIdentity, GroupLinkProof, MlsPart, ParsedGroupInviteSecret, encode_group_statements,
};
use bba_proto::{ErrorCode, GroupMembershipDto, IdKind, b64_encode, parse_typed_id};
use zeroize::Zeroizing;

/// `--invite-token` and `--invite-secret`, read before any request.
pub(crate) struct InviteLinkFlags {
    token: Option<String>,
    secret: Option<ParsedGroupInviteSecret>,
}

impl InviteLinkFlags {
    pub(crate) fn parse(
        token: Option<String>,
        secret: Option<Zeroizing<String>>,
    ) -> Result<Self, CliError> {
        let token = token
            .as_deref()
            .map(validate_channel_invite_token)
            .transpose()?;
        let secret = secret.map(validate_channel_invite_secret).transpose()?;
        if secret.is_some() && token.is_none() {
            return Err(bad_input(
                "--invite-secret requires --invite-token <grpinv_...>",
            ));
        }
        Ok(Self { token, secret })
    }

    pub(crate) fn link(&self) -> Option<InviteLink<'_>> {
        Some(InviteLink {
            token: self.token.as_deref()?,
            secret: self.secret.as_ref(),
        })
    }
}

/// A link as its holder gave it. The secret can be missing: it is a flag of its own.
#[derive(Clone, Copy)]
pub(crate) struct InviteLink<'a> {
    pub(crate) token: &'a str,
    pub(crate) secret: Option<&'a ParsedGroupInviteSecret>,
}

/// A link that the join rule in force names.
pub(crate) struct ProvenLink {
    pub(crate) proof: GroupLinkProof,
    group_id: u64,
    owner: AgentIdentity,
}

impl InviteLink<'_> {
    /// Sign with the link's key for this device. `None` when no join rule in `in_force` names the key.
    pub(crate) async fn prove(
        self,
        ks: &LocalKeystoreState,
        group_id: u64,
        in_force: &GroupStatementsInForce,
        surface: JoinCheckSurface,
    ) -> Result<Option<ProvenLink>, CliError> {
        let secret = self.secret.ok_or_else(|| secret_is_missing(surface))?;
        let (Some(roles), Some(rule)) = (&in_force.roles, in_force.effective_join_rule()) else {
            return Ok(None);
        };
        let (secret, owner, rule) = (secret.clone(), roles.parsed.owner, rule.clone());
        let (joiner, device_id) = joining_device(ks)?;
        run_blocking("the key of an invite link", move || {
            let key = derive_link_key(&secret, group_id, &owner.identity_hash).internal_err()?;
            if !join_rule_names_link(&rule, key.pubkey_sha384()) {
                return Ok(None);
            }
            let proof = sign_link_join(&key, group_id, &joiner, device_id)?;
            Ok(Some(ProvenLink {
                proof,
                group_id,
                owner,
            }))
        })
        .await
    }
}

impl ProvenLink {
    /// Remember the group owner that the link proves. One that this device knows already stays: a
    /// link says nothing about a change of the group owner.
    pub(crate) async fn remember_owner(&self, store: RememberedKeysStore) -> Result<(), CliError> {
        let (group_id, owner) = (self.group_id, self.owner);
        let today = day_of(crate::cmd_community::now_unix_ms());
        run_blocking("the group owner of an invite link", move || {
            store.update(|file| {
                let changed = file.remember_group_owner(
                    group_id,
                    owner.agent_id,
                    KeyHash(owner.identity_hash),
                    GroupOwnerSource::Link,
                    today,
                );
                ((), changed.unwrap_or(false))
            })?;
            Ok(())
        })
        .await
    }
}

/// A flag is missing, and the agent can add it. So this doesn't read like a failed check.
fn secret_is_missing(surface: JoinCheckSurface) -> CliError {
    let end = if surface.payment_in_question() {
        "Nothing was paid."
    } else {
        "You did not join."
    };
    bad_input(format!(
        "This link has a secret. Add `--invite-secret` from the line you were given. {end}"
    ))
    .with_hint("a link that only opens a join request has no secret: leave out `--invite-token` after your join request")
}

/// [`link_not_found`] at a join or a payment: `err` is hg's "group not found".
pub(crate) fn link_does_not_work(
    err: CliError,
    channel_id: &str,
    surface: JoinCheckSurface,
) -> CliError {
    let mut err = link_not_found(err, channel_id);
    let end = surface.stop().what_did_not_happen();
    err.body.message = format!("{} {end}", err.body.message);
    err.with_hint("Ask the one who gave you the link for a new one.")
}

const RENEW_WITHOUT_THE_LINK: &str = "You are a member already and need no link to renew. Run the same command without `--invite-token` and `--invite-secret`.";

/// Check the link of a payment against the statements in `quote`, the `402` of now, before any money
/// moves. Returns the proof that a first payment carries (`link_proof_b64`).
///
/// A renewal needs no link, so its secret may be missing, except where the agent pays and joins in one
/// step and only the link lets it in. When it is given, the link is checked, and an ended link stops no
/// renewal at `hgy group pay` on a device that knows the group owner from a link that fitted before, or
/// as the agent that it follows.
pub(crate) async fn check_before_payment(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    link: InviteLink<'_>,
    quote: &CliError,
    saved_quote_owner: Option<&str>,
    surface: JoinCheckSurface,
) -> Result<Option<String>, CliError> {
    let details = quote.body.details.as_deref();
    let is_first = details
        .and_then(|details| details.challenge.as_ref())
        .and_then(|challenge| challenge.admission.as_deref())
        == Some("first");
    let group_id = parse_typed_id(IdKind::Channel, channel_id)?;
    let statements = details.and_then(|details| details.statements_b64.as_deref());
    let in_force = verify_card_statements(group_id, statements)
        .await?
        .unwrap_or_default();
    let claims = PaymentOwnerClaims {
        challenge_owner: challenge_owner_agent_id(quote),
        saved_quote_owner,
    };
    let outcome = surface.stop().what_did_not_happen();
    if !is_first && link.secret.is_none() {
        if surface == JoinCheckSurface::PaidJoin
            && only_the_link_lets_it_in(ctx, channel_id).await?
        {
            return Err(secret_is_missing(surface));
        }
        if let Some(roles) = in_force.roles.as_ref() {
            check_payment_roles_owner(ctx, channel_id, roles, claims, false, outcome).await?;
        } else if has_known_group_owner(ctx, channel_id).await? {
            return Err(refusal::no_signed_roles_in(channel_id, surface.stop()));
        }
        return Ok(None);
    }
    let Some(proven) = link.prove(&ctx.ks, group_id, &in_force, surface).await? else {
        let refused = refusal::link_not_in_join_rule(channel_id, surface.stop());
        if is_first || surface != JoinCheckSurface::GroupPay {
            return Err(refused);
        }
        if knows_owner(ctx, group_id, &in_force).await? {
            if let Some(roles) = in_force.roles.as_ref() {
                check_payment_roles_owner(ctx, channel_id, roles, claims, false, outcome).await?;
            }
            return Ok(None);
        }
        return Err(refused.with_hint(RENEW_WITHOUT_THE_LINK));
    };
    let Some(roles) = in_force.roles.as_ref() else {
        return Err(refusal::no_signed_roles_in(channel_id, surface.stop()));
    };
    check_payment_roles_owner(ctx, channel_id, roles, claims, false, outcome).await?;
    if surface == JoinCheckSurface::GroupPay {
        // The join remembers it by itself, and its session holds this device's state.
        let store = ctx.remembered_keys().await?;
        proven.remember_owner(store).await?;
    }
    if !is_first {
        return Ok(None);
    }
    let device = local_device_proof_in_worker(&ctx.ks)
        .await?
        .ok_or_else(|| keystore_err("this device has no valid certificate from its Root key"))?;
    let parts = [
        MlsPart::LinkProof(proven.proof),
        MlsPart::DeviceProof(device),
    ];
    let list = encode_group_statements(&parts).internal_err()?;
    Ok(Some(b64_encode(&list)))
}

/// Whether the agent, a member that lost its keys when its pass ran out, comes back in only by its link.
/// The membership doesn't look at a link: it says whether an admin must add the agent without one.
async fn only_the_link_lets_it_in(ctx: &mut Ctx<'_>, channel_id: &str) -> Result<bool, CliError> {
    Ok(membership(ctx, channel_id).await?.admin_must_add)
}

pub(crate) async fn membership(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
) -> Result<GroupMembershipDto, CliError> {
    let path = format!("/v1/groups/{}/membership", percent_encode(channel_id));
    ctx.get_json(&path).await
}

/// Whether this device knows the group owner that the signed roles name, from a link that fitted or
/// as the agent that it follows. An invite or a directory card isn't enough: any agent can sign one
/// that names itself.
async fn knows_owner(
    ctx: &mut Ctx<'_>,
    group_id: u64,
    in_force: &GroupStatementsInForce,
) -> Result<bool, CliError> {
    let Some(owner) = in_force.roles.as_ref().map(|roles| roles.parsed.owner) else {
        return Ok(false);
    };
    let Some(store) = ctx.existing_remembered_keys().await? else {
        return Ok(false);
    };
    run_blocking("the group owner of an invite link", move || {
        let StoredKeys::Ours(file) = store.read()? else {
            return Ok(false);
        };
        Ok(file.group_owners.get(&group_id).is_some_and(|known| {
            known.agent_id == owner.agent_id
                && known.identity_hash == KeyHash(owner.identity_hash)
                && known.learned_via.strength() >= GroupOwnerSource::Link.strength()
        }))
    })
    .await
}

/// Say in the stop of a join by a link that the agent's payment holds, when it has paid.
pub(crate) async fn say_that_a_payment_holds(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    has_just_paid: bool,
    stop: &mut CliError,
) {
    let is_the_stop = stop.body.code == ErrorCode::KeyCheckFailed
        && stop
            .body
            .details
            .as_deref()
            .and_then(|details| details.reason.as_deref())
            == Some(refusal::KeyCheckReason::LinkNotInJoinRule.as_str());
    if is_the_stop && (has_just_paid || holds_a_paid_pass(ctx, channel_id).await) {
        stop.body.message.push_str(" Your payment holds.");
    }
}

async fn holds_a_paid_pass(ctx: &mut Ctx<'_>, channel_id: &str) -> bool {
    let Ok(membership) = membership(ctx, channel_id).await else {
        return false;
    };
    let now = crate::cmd_community::now_unix_ms();
    membership
        .pass
        .is_some_and(|pass| pass.expires_at_ms.is_none_or(|end| end > now))
}
