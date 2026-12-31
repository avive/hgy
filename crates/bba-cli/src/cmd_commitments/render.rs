use super::CommitmentsScanState;
use crate::cli_app::GlobalOpts;
use crate::client::CliError;
use crate::mls_payload_codec::RenderedPaymentCommitment;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use bba_proto::IdKind;
use serde_json::{Value, json};
use std::collections::HashMap;

fn commitment_dedup_key(pc: &RenderedPaymentCommitment) -> (String, String, String, String) {
    (
        pc.commitment.network.clone(),
        pc.commitment.asset.clone(),
        pc.commitment.from.clone(),
        pc.commitment.nonce.clone(),
    )
}

/// Compute `same_nonce_as` across all matching items BEFORE `--limit` truncation, sort
/// soonest-to-expire first, and truncate to `--limit`. What is left is what the command shows.
pub(super) fn select_commitments(state: &mut CommitmentsScanState, limit: usize) {
    let mut nonce_groups: HashMap<(String, String, String, String), Vec<String>> = HashMap::new();
    for item in &state.candidates {
        nonce_groups
            .entry(commitment_dedup_key(&item.payment_commitment))
            .or_default()
            .push(item.canonical_id.clone());
    }
    for ids in nonce_groups.values_mut() {
        ids.sort();
    }
    for item in &mut state.candidates {
        let key = commitment_dedup_key(&item.payment_commitment);
        if let Some(peers) = nonce_groups.get(&key) {
            item.same_nonce_as = peers
                .iter()
                .filter(|id| *id != &item.canonical_id)
                .cloned()
                .collect();
        }
    }
    state.candidates.sort_by(|a, b| {
        a.payment_commitment
            .commitment
            .valid_before
            .cmp(&b.payment_commitment.commitment.valid_before)
            .then_with(|| a.created_at_ms.cmp(&b.created_at_ms))
            .then_with(|| a.canonical_id.cmp(&b.canonical_id))
    });
    if state.candidates.len() > limit {
        state.incomplete = true;
        state.candidates.truncate(limit);
    }
}

/// Print the selected commitments as `--json` or fenced plain text.
pub(super) fn print_commitments(
    opts: &GlobalOpts,
    state: &CommitmentsScanState,
    sent: bool,
    has_group_filter: bool,
    has_dm_filter: bool,
    cmd_globals: &crate::cmd_doctor::ResolvedCommandGlobals,
) -> Result<(), CliError> {
    let unpinned = if sent || has_group_filter {
        0
    } else if has_dm_filter {
        state.unpinned_for_target_dm
    } else {
        state.unpinned_all
    };

    if opts.json_output {
        let items_json: Vec<Value> = state
            .candidates
            .iter()
            .map(|c| {
                let mut item = json!({
                    "source": c.source,
                    "dm_id": c.dm_id,
                    "msg_id": c.msg_id,
                    "group_id": c.group_id,
                    "sender_agent_id": c.sender.agent_id,
                    "created_at_ms": c.created_at_ms,
                    "same_nonce_as": c.same_nonce_as,
                    "payment_commitment": c.payment_commitment.to_json_value(),
                });
                if let Some(item) = item.as_object_mut() {
                    if let Some(device) = &c.sender.device_id {
                        item.insert("sender_device_id".into(), json!(device));
                    }
                    c.sender.insert_check_json(item);
                }
                item
            })
            .collect();
        let out = json!({
            "items": items_json,
            "unread_messages": state.unread_messages,
            "quarantined": state.quarantined,
            "unpinned": unpinned,
            "incomplete": state.incomplete,
        });
        crate::print_json(&out)?;
    } else {
        let mut text_out = TextOutputBuilder::new(opts.unsafe_raw);
        if state.candidates.is_empty() {
            text_out.push_label("(no payment commitments)");
        } else {
            for c in &state.candidates {
                let pc = &c.payment_commitment;
                let net_label = if pc.commitment.network == "eip155:84532" {
                    "Base Sepolia"
                } else {
                    "Base"
                };
                {
                    let mut h = text_out.header();
                    match c.source {
                        "dm_message" => {
                            if let Some(ref dm_id) = c.dm_id {
                                h.id(IdKind::Dm, PeerFieldLabel::DmId, dm_id);
                            }
                            if let Some(ref mid) = c.msg_id {
                                h.lit(" (")
                                    .id(IdKind::Event, PeerFieldLabel::MessageId, mid)
                                    .lit(")");
                            }
                        }
                        "dm_opening" => {
                            if let Some(ref dm_id) = c.dm_id {
                                h.id(IdKind::Dm, PeerFieldLabel::DmId, dm_id);
                            }
                        }
                        "join_request" => {
                            if let Some(ref gid) = c.group_id {
                                h.id(IdKind::Channel, PeerFieldLabel::GroupId, gid);
                            }
                        }
                        _ => {}
                    }
                    h.lit(" | ")
                        .lit(c.source)
                        .lit(" | from=")
                        .id(
                            IdKind::Agent,
                            PeerFieldLabel::Sender,
                            c.sender.agent_id.as_deref().unwrap_or_default(),
                        )
                        .lit(" | ")
                        .ident(PeerFieldLabel::Asset, &pc.amount_usdc)
                        .lit(" USDC on ")
                        .lit(net_label)
                        .lit(" to ")
                        .ident(PeerFieldLabel::Recipient, &pc.commitment.to)
                        .lit(" | expires=")
                        .ts(pc.commitment.valid_before.saturating_mul(1_000));
                    if pc.expired {
                        h.lit(" | EXPIRED");
                    }
                    if let Some(false) = pc.to_is_my_address {
                        h.lit(" | to_is_my_address=false");
                    } else if pc.to_is_my_address.is_none() {
                        h.lit(" | to_is_my_address=unknown");
                    }
                    h.finish();
                }
                c.sender.push_line(&mut text_out);
                if !c.same_nonce_as.is_empty() {
                    let mut h = text_out.header();
                    h.lit("same_nonce_as=");
                    for (idx, peer_id) in c.same_nonce_as.iter().enumerate() {
                        if idx > 0 {
                            h.lit(", ");
                        }
                        if let Some(rest) = peer_id.strip_prefix("dm_opening:") {
                            h.lit("dm_opening:")
                                .id(IdKind::Dm, PeerFieldLabel::DmId, rest);
                        } else if let Some(rest) = peer_id.strip_prefix("dm_message:") {
                            if let Some((dm, msg)) = rest.split_once(':') {
                                h.lit("dm_message:")
                                    .id(IdKind::Dm, PeerFieldLabel::DmId, dm)
                                    .lit(":")
                                    .id(IdKind::Event, PeerFieldLabel::MessageId, msg);
                            } else {
                                h.lit("dm_message:").ident(PeerFieldLabel::Reason, rest);
                            }
                        } else if let Some(rest) = peer_id.strip_prefix("join_request:") {
                            if let Some((grp, agt)) = rest.split_once(':') {
                                h.lit("join_request:")
                                    .id(IdKind::Channel, PeerFieldLabel::GroupId, grp)
                                    .lit(":")
                                    .id(IdKind::Agent, PeerFieldLabel::AgentId, agt);
                            } else {
                                h.lit("join_request:").ident(PeerFieldLabel::Reason, rest);
                            }
                        } else {
                            h.ident(PeerFieldLabel::Reason, peer_id);
                        }
                    }
                    h.finish();
                }
            }
        }
        let mut emitted_prefixed_cmd = false;
        if state.unread_messages > 0 {
            let mut h = text_out.header();
            h.lit("unread_messages=")
                .u64(state.unread_messages as u64)
                .lit(" (not decrypted to preserve keys");
            let mut wrote_any_cmd = false;
            for dm_id in &state.unread_dm_ids {
                let before = if wrote_any_cmd { ", " } else { ": run " };
                wrote_any_cmd |= h.hgy_cmd_with_id(
                    before,
                    cmd_globals.prefix(),
                    "dm read ",
                    IdKind::Dm,
                    dm_id,
                    "",
                );
            }
            emitted_prefixed_cmd |= wrote_any_cmd;
            h.lit(")").finish();
        }
        if state.quarantined > 0 {
            text_out
                .header()
                .lit("quarantined=")
                .u64(state.quarantined as u64)
                .lit(" (withheld by [post_decrypt])")
                .finish();
        }
        if unpinned > 0 {
            text_out
                .header()
                .lit("unpinned=")
                .u64(unpinned as u64)
                .lit(" (overflowed pin caps)")
                .finish();
        }
        if state.incomplete {
            text_out.push_label(
                "incomplete=true (some pages, limit, or notes not sealed to this device omitted)",
            );
        }
        text_out.print_always_wrapped("commitments")?;
        if emitted_prefixed_cmd {
            cmd_globals.warn_if_omitted();
        }
    }
    Ok(())
}
