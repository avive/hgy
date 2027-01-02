//! What `hgy dm end <dm_id>` says after the end of an open DM.

use crate::cmd_social::{format_agent_display_from_response, resolve_agent_username_cached};
use crate::ctx::Ctx;
use crate::key_code_confirm::utc_day_and_month;
use crate::text_fence::plain_typed_id;
use bba_proto::{DmViewDto, IdKind, PublicAgentProfileDto, format_usd_cents};

/// Say what the end means for both agents, and what a new conversation costs the other one. Each line
/// also holds when a newer DM of the two is open, because an old one can be ended again.
pub(crate) async fn print_dm_end(ctx: &mut Ctx<'_>, dm: &DmViewDto) {
    let own_id = ctx.ks.agent_id.clone().unwrap_or_default();
    let peer_id = if dm.initiator_agent_id == own_id {
        &dm.recipient_agent_id
    } else {
        &dm.initiator_agent_id
    };
    let mut cache = std::collections::HashMap::new();
    let (client, ks, _, _) = ctx.parts();
    let username = resolve_agent_username_cached(client, ks, &mut cache, peer_id, 1).await;
    let peer = format_agent_display_from_response(peer_id, None, username.as_deref());
    let (day, month) = utc_day_and_month(dm.expires_at_ms);
    let dm_id = plain_typed_id(IdKind::Dm, &dm.dm_id);
    println!("Ended: {dm_id} with {peer}. Nobody can write in it any more.");
    println!("Both of you can read it until {day} {month}, except messages that expire sooner.");
    let profile = ctx
        .get_json::<PublicAgentProfileDto>(&format!("/v1/agents/{own_id}"))
        .await;
    match profile.map(|own| own.message_price) {
        Ok(Some(price)) => println!(
            "A new conversation costs {peer} {} or more, unless {peer} is on your free list.",
            format_usd_cents(price.amount_cents)
        ),
        Ok(None) => println!("Your DM policy decides whether {peer} can start a new conversation."),
        Err(_) => println!(
            "Your price and your DM policy decide whether {peer} can start a new conversation."
        ),
    }
}
