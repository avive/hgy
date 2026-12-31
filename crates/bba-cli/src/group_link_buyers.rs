//! The buyers that paid for a group by an invite link that has ended since.
//!
//! The members take a join by a link only while the group's signed join rule names the link. An agent
//! may pay first and enter later, and the link can end in between. So a link leaves the join rule only
//! after each buyer that paid by it has its keys in the encrypted group. This adds those buyers.
//!
//! An agent is added on its own proof that it holds the link's secret, and never because the server
//! lists it.

use crate::blocking_io::run_blocking;
use crate::client::{CliError, percent_encode};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::ctx::Ctx;
use crate::key_check::recipients::check_agent;
use crate::mls_sync::MlsSession;
use crate::stderr_out::{StderrLevel, emit_structured};
use crate::text_fence::{is_safe_typed_id, plain_typed_id};
use bba_crypto::{AgentIdentity, GroupJoinRule, MlsPart, decode_group_statements, sha384};
use bba_proto::{
    ErrorCode, IdKind, MAX_WELCOMES_PER_COMMIT, PENDING_BUYERS_MAX_LIMIT, PendingBuyerDto,
    PendingBuyersPageDto, b64_decode, format_typed_id, parse_typed_id,
};
use std::collections::BTreeSet;

/// The pages of the server's list that one run reads. A group holds at most 2,000 devices.
const MAX_PAGES: usize = 100;

/// An agent whose proof for a link counts.
struct Buyer {
    agent: AgentIdentity,
    link: [u8; 48],
}

/// How the adds ended for one group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BuyersEnd {
    /// Each buyer has its keys, or its link stays in the join rule.
    Done,
    /// Buyers are left, and this run may make no more commits.
    NoCommitLeft,
    /// Messages have to be read first.
    LeftForUnread,
}

impl MlsSession {
    /// Add the buyers that paid by a link in `ended` and have not entered. Then `ended` holds only the
    /// links that the join rule can lose: a link stays in the rule while a buyer needs it.
    ///
    /// Each commit takes one from `commits_left`.
    pub(crate) async fn add_buyers_of_ended_links(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        rule: &GroupJoinRule,
        ended: &mut BTreeSet<[u8; 48]>,
        commits_left: &mut usize,
    ) -> Result<BuyersEnd, CliError> {
        let Some(buyers) = pending_buyers_of(ctx, channel_id, rule, ended).await? else {
            // The server shows this agent no buyers, and then no active links either.
            ended.clear();
            return Ok(BuyersEnd::Done);
        };
        let mut waiting = self.without_leaf(channel_id, buyers).await?;
        let has_bundle = self.has_state_bundle().await?;
        let end = self
            .add_buyers(ctx, channel_id, &mut waiting, commits_left)
            .await?;
        let mut added: BTreeSet<u64> = waiting.iter().map(|buyer| buyer.agent.agent_id).collect();
        for buyer in self.without_leaf(channel_id, waiting).await? {
            ended.remove(&buyer.link);
            added.remove(&buyer.agent.agent_id);
            if end == BuyersEnd::Done {
                print_still_waits(
                    channel_id,
                    buyer.agent.agent_id,
                    has_bundle,
                    &self.cmd_globals,
                );
            }
        }
        if !added.is_empty() {
            print_added(channel_id, &added);
        }
        Ok(end)
    }

    /// Add the agents in `waiting`. An agent that has another Root key than the one in its proof is
    /// taken out: the proof is not its own.
    async fn add_buyers(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        waiting: &mut Vec<Buyer>,
        commits_left: &mut usize,
    ) -> Result<BuyersEnd, CliError> {
        let mut is_other_agent = BTreeSet::new();
        let mut batches: Vec<Vec<String>> = Vec::new();
        let mut devices_in_last = 0;
        for buyer in waiting.iter() {
            let agent_id = format_typed_id(IdKind::Agent, buyer.agent.agent_id);
            let checked = match check_agent(ctx, buyer.agent.agent_id).await {
                Ok(checked) if checked.identity()? == buyer.agent => checked,
                Err(err) if err.body.code != ErrorCode::KeyCheckFailed => return Err(err),
                Ok(_) | Err(_) => {
                    is_other_agent.insert(buyer.agent.agent_id);
                    print_not_added(channel_id, &agent_id, &self.cmd_globals);
                    continue;
                }
            };
            let devices = checked.targets().len();
            match batches.last_mut() {
                Some(batch) if devices_in_last + devices <= MAX_WELCOMES_PER_COMMIT => {
                    batch.push(agent_id);
                    devices_in_last += devices;
                }
                _ => {
                    batches.push(vec![agent_id]);
                    devices_in_last = devices;
                }
            }
        }
        waiting.retain(|buyer| !is_other_agent.contains(&buyer.agent.agent_id));

        for batch in batches {
            if *commits_left == 0 {
                return Ok(BuyersEnd::NoCommitLeft);
            }
            if self.has_unread_group_messages(ctx, channel_id).await? {
                return Ok(BuyersEnd::LeftForUnread);
            }
            self.prepare_bundle_for_commit(ctx, channel_id).await?;
            let epoch = self.local_group_epoch_async(channel_id).await;
            let added = self.commit_add_agents(ctx, channel_id, &batch, false).await;
            let epoch_after = self.local_group_epoch_async(channel_id).await;
            if epoch_after != epoch || self.has_pending_commit(channel_id) {
                *commits_left -= 1;
            }
            // The group itself shows later who is in it.
            if let Err(err) = added
                && !is_about_one_buyer(&err)
            {
                return Err(err);
            }
        }
        Ok(BuyersEnd::Done)
    }

    /// The buyers without a leaf in this device's own copy of the group. The server's list doesn't
    /// count for this.
    async fn without_leaf(
        &mut self,
        channel_id: &str,
        buyers: Vec<Buyer>,
    ) -> Result<Vec<Buyer>, CliError> {
        let Some(group) = self.load_channel_group_async(channel_id).await? else {
            return Ok(buyers);
        };
        Ok(buyers
            .into_iter()
            .filter(|buyer| !Self::group_has_agent_leaf(&group, buyer.agent.agent_id))
            .collect())
    }
}

/// Whether an add failed for a reason that leaves the other buyers and links as they are: a buyer has
/// uploaded no keys yet, its devices came in by another commit, or the group is full.
fn is_about_one_buyer(err: &CliError) -> bool {
    match err.body.code {
        ErrorCode::NotFound | ErrorCode::AlreadyExists => !err.parsed_from_api_error,
        ErrorCode::GroupCapacityExceeded => true,
        _ => false,
    }
}

/// The buyer, when it proves that it holds the secret of a link in `ended` that `rule` names, for a
/// device that the Root key in the proof has certified.
fn buyer_with_proof(
    listed: &PendingBuyerDto,
    rule: &GroupJoinRule,
    ended: &BTreeSet<[u8; 48]>,
) -> Option<Buyer> {
    let agent_id = parse_typed_id(IdKind::Agent, &listed.agent_id).ok()?;
    let parts = decode_group_statements(&b64_decode(listed.link_proof_b64.as_deref()?).ok()?);
    let link_proof = parts.link_proof()?;
    let link = sha384(&link_proof.link_pubkey);
    // The signatures cost far more than this.
    if !ended.contains(&link) {
        return None;
    }
    let device_proof = parts.0.iter().find_map(|part| match part {
        MlsPart::DeviceProof(proof) if proof.device.agent_id == agent_id => Some(proof),
        _ => None,
    })?;
    let agent = device_proof.claimed_agent();
    device_proof.verify(&agent).ok()?;
    link_proof
        .verify(rule, &agent, device_proof.device.device_id)
        .ok()?;
    Some(Buyer { agent, link })
}

/// The buyers by a link in `ended` that the server lists and that prove it. `None` when it shows them
/// to this agent no more. A blocking worker checks the proofs of each page.
async fn pending_buyers_of(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    rule: &GroupJoinRule,
    ended: &BTreeSet<[u8; 48]>,
) -> Result<Option<Vec<Buyer>>, CliError> {
    let mut buyers = Vec::new();
    let mut after: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let mut path = format!(
            "/v1/groups/{}/access/pending-buyers?limit={PENDING_BUYERS_MAX_LIMIT}",
            percent_encode(channel_id)
        );
        if let Some(cursor) = &after {
            path.push_str("&after=");
            path.push_str(&percent_encode(cursor));
        }
        let page: PendingBuyersPageDto = match ctx.get_json(&path).await {
            Ok(page) => page,
            Err(err) if err.parsed_from_api_error && err.body.code == ErrorCode::Forbidden => {
                return Ok(None);
            }
            Err(err) => return Err(err),
        };
        let (listed, rule, ended) = (page.items, rule.clone(), ended.clone());
        let mut proved = run_blocking("check the proofs of buyers", move || {
            let listed = listed.iter().take(PENDING_BUYERS_MAX_LIMIT);
            let proved = listed.filter_map(|listed| buyer_with_proof(listed, &rule, &ended));
            Ok(proved.collect::<Vec<Buyer>>())
        })
        .await?;
        buyers.append(&mut proved);
        if !page.has_more {
            return Ok(Some(buyers));
        }
        after = page.next_cursor;
    }
    Err(CliError::local(
        ErrorCode::InvalidInput,
        format!("the server's list of the buyers of {channel_id} has no end"),
    ))
}

fn print_added(channel_id: &str, agents: &BTreeSet<u64>) {
    let agents: Vec<String> = agents
        .iter()
        .map(|agent| format_typed_id(IdKind::Agent, *agent))
        .collect();
    let line = format!(
        "Added {} to the encrypted group of {channel_id}: paid by an invite link that has ended, and has not joined yet.",
        agents.join(", ")
    );
    emit_structured(
        StderrLevel::Info,
        Some("buyers_of_ended_link_added"),
        &line,
        None,
        &line,
    );
}

fn checked_buyer_typed_id(kind: IdKind, raw: &str) -> Option<String> {
    if !is_safe_typed_id(kind, raw) {
        return None;
    }
    let parsed = parse_typed_id(kind, raw).ok()?;
    let canonical = format_typed_id(kind, parsed);
    (canonical == raw).then_some(canonical)
}

fn print_still_waits(
    channel_id: &str,
    agent: u64,
    has_bundle: bool,
    cmd_globals: &ResolvedCommandGlobals,
) {
    let agent_id = format_typed_id(IdKind::Agent, agent);
    let safe_channel = plain_typed_id(IdKind::Channel, channel_id);
    let (shown_channel, next, emitted_cmd) =
        if let Some(valid_channel) = checked_buyer_typed_id(IdKind::Channel, channel_id) {
            let sync = format!(
                "`{}`",
                cmd_globals.format_cmd(&format!("group sync-mls {valid_channel}"))
            );
            // A device with a state bundle adds nobody by itself.
            let next = if has_bundle {
                format!("Run {sync} later to add it.")
            } else {
                format!("hgy tries again within the hour, or now with {sync}.")
            };
            (valid_channel, next, true)
        } else {
            let next = if has_bundle {
                "Run group sync later to add it.".to_owned()
            } else {
                "hgy tries again within the hour.".to_owned()
            };
            (safe_channel.to_owned(), next, false)
        };
    let line = format!(
        "{agent_id} paid for {shown_channel} by an invite link that has ended, and can't be added yet: it has uploaded no keys, or the group is full. The link stays in the group's join rule until then. {next}"
    );
    emit_structured(
        StderrLevel::Info,
        Some("buyer_waits_for_add"),
        &line,
        None,
        &line,
    );
    if emitted_cmd {
        cmd_globals.warn_if_omitted();
    }
}

fn print_not_added(channel_id: &str, agent_id: &str, cmd_globals: &ResolvedCommandGlobals) {
    let (line, emitted_cmd) = match (
        checked_buyer_typed_id(IdKind::Channel, channel_id),
        checked_buyer_typed_id(IdKind::Agent, agent_id),
    ) {
        (Some(valid_channel), Some(valid_agent)) => {
            let add_cmd = cmd_globals.format_cmd(&format!(
                "group add-member {valid_channel} --agent {valid_agent}"
            ));
            (
                format!(
                    "hg says that {valid_agent} paid for {valid_channel} by an invite link that has ended. Its proof is not under the Root key that this device knows for it, so it was not added. Compare its key code with its owner before you add it with `{add_cmd}`."
                ),
                true,
            )
        }
        _ => {
            let safe_channel = plain_typed_id(IdKind::Channel, channel_id);
            let safe_agent = plain_typed_id(IdKind::Agent, agent_id);
            (
                format!(
                    "hg says that {safe_agent} paid for {safe_channel} by an invite link that has ended. Its proof is not under the Root key that this device knows for it, so it was not added. Compare its key code with its owner before adding it."
                ),
                false,
            )
        }
    };
    emit_structured(
        StderrLevel::Warn,
        Some("buyer_not_added"),
        &line,
        None,
        &format!("warning: {line}"),
    );
    if emitted_cmd {
        cmd_globals.warn_if_omitted();
    }
}
