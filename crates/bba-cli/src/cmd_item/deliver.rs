//! Shared seller key-delivery engine for `hgy item deliver` and `hgy watch` `[items] auto_deliver`
//! (`CMY-16`, Design Doc 06 §3.2 & §4).

use crate::client::{CliError, percent_encode};
use crate::cmd_item::keys_slot::{
    ItemKeysSlotMap, decode_item_key_and_verify_commitment, fetch_item_keys_slot,
};
use crate::cmd_item::staging::{load_items_deliver_cursor_async, save_items_deliver_cursor_async};
use crate::ctx::Ctx;
use crate::key_check::recipients::{CheckedAgent, SealTarget, check_agent};
use crate::{bad_input, keystore_err, print_json, sign_request_in_worker};
use bba_crypto::{ITEM_KEY_BYTES, ItemContext, seal_item_key_to_device};
use bba_proto::{
    DeliverItemBuyerEntryDto, DeliverItemRequestDto, DeliverItemResponseDto, DeliveredBuyerDto,
    DeviceInboxSealDto, ErrorCode, IdKind, ItemDto, MAX_ITEM_DELIVERY_BUYERS_PER_CALL,
    MAX_ITEM_DELIVERY_SEALS_PER_BUYER, MAX_ITEM_DELIVERY_SEALS_PER_CALL, MIN_ITEM_PRICE_CENTS,
    OwedDeliveriesResponseDto, OwedDeliveryDto, SkippedDeliveryBuyerDto, b64_encode,
    format_typed_id, parse_typed_id,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use zeroize::Zeroizing;

/// Hard bound on `POST /v1/items/{id}/deliveries` calls executed in a single `hgy watch`
/// auto-deliver round (Design Doc 06 §3.2 *Delivery policy*: at most 4 calls of up to 32 buyers).
pub(crate) const MAX_AUTO_DELIVER_CALLS_PER_ROUND: usize = 4;

/// Local skip record explaining why a seller device did not release a key for an owed row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct LocalSkippedDelivery {
    pub item_id: String,
    pub buyer_agent_id: String,
    pub reason: String,
    /// With `buyer_device_refused`: the devices, as in `key_check.left_out`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<Value>,
    /// What the key check says about the buyer, one sentence for each device.
    #[serde(skip)]
    pub key_check: Vec<String>,
}

impl LocalSkippedDelivery {
    fn new(owed: &OwedDeliveryDto, reason: &str) -> Self {
        Self {
            item_id: owed.item_id.clone(),
            buyer_agent_id: owed.buyer_agent_id.clone(),
            reason: reason.to_string(),
            left_out: Vec::new(),
            key_check: Vec::new(),
        }
    }
}

/// Summary returned by both `hgy item deliver` and one `hgy watch` auto-delivery round.
#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct DeliveryRoundReport {
    pub delivered: Vec<(String, DeliveredBuyerDto)>,
    pub server_skipped: Vec<(String, SkippedDeliveryBuyerDto)>,
    pub local_skipped: Vec<LocalSkippedDelivery>,
    pub calls_made: usize,
    pub rows_examined: usize,
}

struct PreparedDeviceSeal {
    device_raw: u64,
    dto: DeviceInboxSealDto,
}

struct PreparedBuyerDelivery {
    buyer_raw: u64,
    buyer_agent_id: String,
    generation: u32,
    seals: Vec<PreparedDeviceSeal>,
}

#[derive(Default)]
struct DeliveryLookupCaches {
    cards: HashMap<String, ItemDto>,
    buyers: HashMap<String, CheckedAgent>,
}

/// Prepare PQ-HPKE key seals for one [`OwedDeliveryDto`] after running every seller verification
/// check from Design Doc 06 §3.2 (*What the seller checks before releasing the key*).
async fn prepare_buyer_delivery(
    ctx: &mut Ctx<'_>,
    owed: &OwedDeliveryDto,
    item_keys: &ItemKeysSlotMap,
    caches: &mut DeliveryLookupCaches,
) -> Result<Result<PreparedBuyerDelivery, LocalSkippedDelivery>, CliError> {
    let skip = |reason: &str| Ok(Err(LocalSkippedDelivery::new(owed, reason)));

    // 1. Confirm seller holds the item key matching `owed.key_commitment_hex`.
    let commit_norm = owed.key_commitment_hex.trim().to_ascii_lowercase();
    let Some(slot_entry) = item_keys.get(&commit_norm) else {
        return skip("item_key_missing");
    };
    let item_key: Zeroizing<[u8; ITEM_KEY_BYTES]> =
        match decode_item_key_and_verify_commitment(slot_entry, &commit_norm) {
            Ok(k) => k,
            Err(_) => return skip("key_commitment_mismatch"),
        };

    // 2. Fetch and verify item card metadata (cached per item within the round).
    if !caches.cards.contains_key(&owed.item_id) {
        let path = format!("/v1/items/{}", percent_encode(&owed.item_id));
        match ctx.client().get_json::<ItemDto>(&path, None).await {
            Ok(card) => {
                caches.cards.insert(owed.item_id.clone(), card);
            }
            Err(_) => return skip("item_card_unavailable"),
        }
    }
    let Some(card) = caches.cards.get(&owed.item_id) else {
        return skip("item_card_unavailable");
    };
    if !card
        .key_commitment_hex
        .trim()
        .eq_ignore_ascii_case(&commit_norm)
    {
        return skip("key_commitment_mismatch");
    }
    if owed.amount_cents < MIN_ITEM_PRICE_CENTS
        || owed.asset != card.asset
        || (card.version == 1 && owed.amount_cents != card.price_cents)
        || owed.receipt_sha384_hex.trim().is_empty()
    {
        return skip("sale_terms_mismatch");
    }

    // 3. Validate buyer ID and owed device ID set.
    let Ok(buyer_raw) = parse_typed_id(IdKind::Agent, &owed.buyer_agent_id) else {
        return skip("invalid_buyer_id");
    };
    if owed.device_ids.is_empty() || owed.device_ids.len() > MAX_ITEM_DELIVERY_SEALS_PER_BUYER {
        return skip("buyer_devices_changed");
    }

    // 4. Check the buyer's devices. The server takes a delivery only when it is sealed to exactly the
    //    buyer's active devices, so one that is refused holds this order back until the next run.
    //    A memory that can't be opened is an error of this device, and stops the run.
    ctx.remembered_keys().await?;
    if !caches.buyers.contains_key(&owed.buyer_agent_id) {
        match check_agent(ctx, buyer_raw).await {
            Ok(buyer) => {
                caches.buyers.insert(owed.buyer_agent_id.clone(), buyer);
            }
            Err(err) if err.body.code == ErrorCode::KeyCheckFailed => {
                let mut skipped = LocalSkippedDelivery::new(owed, "buyer_root_changed");
                skipped.key_check.push(err.body.message);
                return Ok(Err(skipped));
            }
            Err(_) => return skip("buyer_keys_unavailable"),
        }
    }
    let Some(buyer) = caches.buyers.get(&owed.buyer_agent_id) else {
        return skip("buyer_keys_unavailable");
    };
    let owed_devices: Result<BTreeSet<u64>, _> = owed
        .device_ids
        .iter()
        .map(|id| parse_typed_id(IdKind::Device, id))
        .collect();
    let Ok(owed_devices) = owed_devices else {
        return skip("invalid_buyer_device_id");
    };
    let active: BTreeSet<u64> = buyer
        .targets()
        .iter()
        .map(SealTarget::device_raw)
        .chain(buyer.left_out().keys().copied())
        .collect();
    if owed_devices.len() != owed.device_ids.len() || owed_devices != active {
        return skip("buyer_devices_changed");
    }
    if !buyer.left_out().is_empty() {
        return Ok(Err(LocalSkippedDelivery {
            left_out: buyer.left_out_json().collect(),
            key_check: buyer.left_out_lines().collect(),
            ..LocalSkippedDelivery::new(owed, "buyer_device_refused")
        }));
    }

    // 5. Seal `K_item` to every active buyer device in ascending numeric `device_id` order.
    let mut seals: Vec<PreparedDeviceSeal> = Vec::with_capacity(owed.device_ids.len());
    for to in buyer.targets() {
        let Ok((encapsulated_key, ciphertext)) = seal_item_key_to_device(
            to.hpke_suite(),
            to.hpke_pubkey(),
            &owed.item_id,
            &owed.buyer_agent_id,
            to.device_id(),
            &item_key,
        ) else {
            return skip("seal_failed");
        };
        let dto = DeviceInboxSealDto {
            device_id: to.device_id().to_string(),
            cipher_suite: to.hpke_suite(),
            encapsulated_key_b64: b64_encode(&encapsulated_key),
            ciphertext_b64: b64_encode(&ciphertext),
        };
        seals.push(PreparedDeviceSeal {
            device_raw: to.device_raw(),
            dto,
        });
    }
    seals.sort_by_key(|s| s.device_raw);

    Ok(Ok(PreparedBuyerDelivery {
        buyer_raw,
        buyer_agent_id: owed.buyer_agent_id.clone(),
        generation: owed.generation,
        seals,
    }))
}

/// Sign `bba-item-deliver-v2` and submit one batch (`1..=32` buyers, `<= 512` seals, ascending
/// `buyer_agent_id` and `device_id`) to `POST /v1/items/{id}/deliveries`.
async fn submit_delivery_batch(
    ctx: &mut Ctx<'_>,
    item_id: &str,
    mut batch: Vec<PreparedBuyerDelivery>,
) -> Result<DeliverItemResponseDto, CliError> {
    batch.sort_by_key(|b| b.buyer_raw);
    let agent_id = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id)?;
    let item_raw = parse_typed_id(IdKind::Item, item_id)?;

    let deliveries: Vec<DeliverItemBuyerEntryDto> = batch
        .into_iter()
        .map(|entry| DeliverItemBuyerEntryDto {
            buyer_agent_id: entry.buyer_agent_id,
            generation: entry.generation,
            device_seals: entry.seals.into_iter().map(|s| s.dto).collect(),
        })
        .collect();
    let req = DeliverItemRequestDto {
        deliveries,
        ..Default::default()
    };
    let req = sign_request_in_worker(
        &ctx.ks,
        req,
        ItemContext {
            agent_id: agent_raw,
            item_id: item_raw,
        },
    )
    .await?;
    let path = format!("/v1/items/{}/deliveries", percent_encode(item_id));
    ctx.post_json(&path, &req).await
}

/// Partition `prepared` buyer deliveries for one item into legal calls (`<= 32` buyers and
/// `<= 512` aggregate seals per call).
fn chunk_prepared_batches(prepared: Vec<PreparedBuyerDelivery>) -> Vec<Vec<PreparedBuyerDelivery>> {
    let mut batches: Vec<Vec<PreparedBuyerDelivery>> = Vec::new();
    let mut current: Vec<PreparedBuyerDelivery> = Vec::new();
    let mut current_seals = 0usize;
    for entry in prepared {
        let entry_seals = entry.seals.len();
        if !current.is_empty()
            && (current.len() >= MAX_ITEM_DELIVERY_BUYERS_PER_CALL
                || current_seals.saturating_add(entry_seals) > MAX_ITEM_DELIVERY_SEALS_PER_CALL)
        {
            batches.push(std::mem::take(&mut current));
            current_seals = 0;
        }
        current_seals = current_seals.saturating_add(entry_seals);
        current.push(entry);
    }
    if !current.is_empty() {
        batches.push(current);
    }
    batches
}

/// Execute one bounded `hgy watch` `[items] auto_deliver` round (Design Doc 06 §3.2):
/// - Reads at most one page of 100 owed rows starting after the persisted cursor.
/// - Makes at most 4 `POST /v1/items/{id}/deliveries` calls of up to 32 buyers / 512 seals each.
/// - Advances the cursor past every row handled or skipped (wrapping to the start on page end) so
///   an undeliverable head row (`item_key_missing`, mismatch) never blocks later rows.
pub(crate) async fn run_watch_auto_deliver_round(
    watch_cursor_path: &Path,
    server_url: &str,
    ctx: &mut Ctx<'_>,
) -> Result<DeliveryRoundReport, CliError> {
    let agent_id = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let device_id = ctx
        .ks
        .device_id
        .clone()
        .ok_or_else(|| keystore_err("missing device_id in keystore"))?;
    let cursor =
        load_items_deliver_cursor_async(watch_cursor_path, server_url, &agent_id, &device_id).await;
    let path = match cursor.as_deref() {
        Some(after) => format!(
            "/v1/agents/me/owed-deliveries?after={}&limit=100",
            percent_encode(after)
        ),
        None => "/v1/agents/me/owed-deliveries?limit=100".to_string(),
    };
    let page: OwedDeliveriesResponseDto = ctx.get_json(&path).await?;
    if page.items.is_empty() {
        // Wrap back to the start when cursor reached the end of the queue.
        if cursor.is_some() && !page.has_more {
            let _ = save_items_deliver_cursor_async(
                watch_cursor_path,
                server_url,
                &agent_id,
                &device_id,
                None,
            )
            .await;
        }
        return Ok(DeliveryRoundReport::default());
    }

    let (item_keys, _) = fetch_item_keys_slot(ctx).await?;
    let mut caches = DeliveryLookupCaches::default();
    let mut report = DeliveryRoundReport::default();

    // Preserve server `(item_id, buyer_agent_id)` order so the cursor advances monotonically
    // without skipping rows if we stop at `MAX_AUTO_DELIVER_CALLS_PER_ROUND = 4`.
    let mut current_item_id: Option<String> = None;
    let mut current_batch: Vec<PreparedBuyerDelivery> = Vec::new();
    let mut current_seals = 0usize;
    let mut last_cursor_row: Option<String> = None;
    let mut stopped_early = false;

    for row in &page.items {
        let row_cursor = format!("{}:{}", row.item_id, row.buyer_agent_id);
        let switches_item = current_item_id
            .as_deref()
            .is_some_and(|cur| cur != row.item_id);
        if switches_item && !current_batch.is_empty() {
            if report.calls_made >= MAX_AUTO_DELIVER_CALLS_PER_ROUND {
                stopped_early = true;
                break;
            }
            if let Some(ref flush_item_id) = current_item_id {
                let resp =
                    submit_delivery_batch(ctx, flush_item_id, std::mem::take(&mut current_batch))
                        .await?;
                report.calls_made += 1;
                for d in resp.delivered {
                    report.delivered.push((flush_item_id.clone(), d));
                }
                for s in resp.skipped {
                    report.server_skipped.push((flush_item_id.clone(), s));
                }
            }
            current_seals = 0;
        }
        if report.calls_made >= MAX_AUTO_DELIVER_CALLS_PER_ROUND {
            stopped_early = true;
            break;
        }

        report.rows_examined += 1;
        match prepare_buyer_delivery(ctx, row, &item_keys, &mut caches).await? {
            Ok(prep) => {
                let prep_seals = prep.seals.len();
                if !current_batch.is_empty()
                    && (current_batch.len() >= MAX_ITEM_DELIVERY_BUYERS_PER_CALL
                        || current_seals.saturating_add(prep_seals)
                            > MAX_ITEM_DELIVERY_SEALS_PER_CALL)
                {
                    if let Some(ref flush_item_id) = current_item_id {
                        let resp = submit_delivery_batch(
                            ctx,
                            flush_item_id,
                            std::mem::take(&mut current_batch),
                        )
                        .await?;
                        report.calls_made += 1;
                        for d in resp.delivered {
                            report.delivered.push((flush_item_id.clone(), d));
                        }
                        for s in resp.skipped {
                            report.server_skipped.push((flush_item_id.clone(), s));
                        }
                    }
                    current_seals = 0;
                    if report.calls_made >= MAX_AUTO_DELIVER_CALLS_PER_ROUND {
                        stopped_early = true;
                        break;
                    }
                }
                current_item_id = Some(row.item_id.clone());
                current_seals = current_seals.saturating_add(prep_seals);
                current_batch.push(prep);
                last_cursor_row = Some(row_cursor);
            }
            Err(skipped) => {
                report.local_skipped.push(skipped);
                last_cursor_row = Some(row_cursor);
            }
        }
    }

    if !current_batch.is_empty() && report.calls_made < MAX_AUTO_DELIVER_CALLS_PER_ROUND {
        if let Some(ref flush_item_id) = current_item_id {
            let resp =
                submit_delivery_batch(ctx, flush_item_id, std::mem::take(&mut current_batch))
                    .await?;
            report.calls_made += 1;
            for d in resp.delivered {
                report.delivered.push((flush_item_id.clone(), d));
            }
            for s in resp.skipped {
                report.server_skipped.push((flush_item_id.clone(), s));
            }
        }
    } else if !current_batch.is_empty() {
        stopped_early = true;
    }

    let next_after = if stopped_early {
        last_cursor_row.as_deref()
    } else if page.has_more {
        page.next_cursor.as_deref().or(last_cursor_row.as_deref())
    } else {
        None
    };
    let _ = save_items_deliver_cursor_async(
        watch_cursor_path,
        server_url,
        &agent_id,
        &device_id,
        next_after,
    )
    .await;
    Ok(report)
}

/// Interactive `hgy item deliver <itm_id> [--buyer <agt|@user>]... [--json]`.
pub(crate) async fn run_cli_item_deliver(
    ctx: &mut Ctx<'_>,
    item_id: &str,
    buyer_filters: &[String],
) -> Result<(), CliError> {
    let opts = ctx.opts;
    let item_raw = crate::parse_cli_typed_id(IdKind::Item, item_id.trim())?;
    let canonical_item = format_typed_id(IdKind::Item, item_raw);

    let mut allowed_buyers: Option<HashSet<String>> = None;
    if !buyer_filters.is_empty() {
        let mut set = HashSet::with_capacity(buyer_filters.len());
        for raw in buyer_filters {
            let resolved = super::resolve_agent_id_arg(ctx.client(), raw).await?;
            set.insert(resolved);
        }
        allowed_buyers = Some(set);
    }

    // Collect all owed rows for this item (paging through `GET /v1/agents/me/owed-deliveries`
    // until `has_more` is false).
    let mut matching_rows: Vec<OwedDeliveryDto> = Vec::new();
    let mut after: Option<String> = None;
    let mut seen_cursors = HashSet::new();
    let mut finished_scan = false;
    for _ in 0..super::MAX_ITEM_SCAN_PAGES {
        let path = match after.as_deref() {
            Some(cur) => format!(
                "/v1/agents/me/owed-deliveries?after={}&limit=100",
                percent_encode(cur)
            ),
            None => "/v1/agents/me/owed-deliveries?limit=100".to_string(),
        };
        let page: OwedDeliveriesResponseDto = ctx.get_json(&path).await?;
        for row in page.items {
            if row.item_id != canonical_item {
                continue;
            }
            if let Some(ref filter) = allowed_buyers
                && !filter.contains(&row.buyer_agent_id)
            {
                continue;
            }
            matching_rows.push(row);
        }
        after = super::advance_item_scan_cursor(
            &mut seen_cursors,
            page.has_more,
            page.next_cursor,
            "/v1/agents/me/owed-deliveries",
        )?;
        if after.is_none() {
            finished_scan = true;
            break;
        }
    }
    if !finished_scan {
        return Err(CliError::local(
            ErrorCode::ServiceUnavailable,
            format!(
                "/v1/agents/me/owed-deliveries exceeded {}-page scan ceiling while collecting owed buyers for {canonical_item}",
                super::MAX_ITEM_SCAN_PAGES
            ),
        ));
    }

    let (item_keys, _) = fetch_item_keys_slot(ctx).await?;
    let mut caches = DeliveryLookupCaches::default();

    // Deduplicate by buyer ID (keep first seen) and prepare seals.
    let mut prepared_by_buyer: BTreeMap<u64, PreparedBuyerDelivery> = BTreeMap::new();
    let mut local_skipped: Vec<LocalSkippedDelivery> = Vec::new();
    for row in &matching_rows {
        let prep_res = prepare_buyer_delivery(ctx, row, &item_keys, &mut caches).await?;
        match prep_res {
            Ok(prep) => {
                prepared_by_buyer.entry(prep.buyer_raw).or_insert(prep);
            }
            Err(skipped) => local_skipped.push(skipped),
        }
    }

    if prepared_by_buyer.is_empty() && local_skipped.iter().any(|s| s.reason == "item_key_missing")
    {
        return Err(bad_input(format!(
            "item_key_missing: this device's `item_keys` slot does not hold the key for {canonical_item}; run `hgy item deliver {canonical_item}` from a seller device that has the key"
        )));
    }

    let batches = chunk_prepared_batches(prepared_by_buyer.into_values().collect());
    let mut delivered: Vec<DeliveredBuyerDto> = Vec::new();
    let mut skipped: Vec<SkippedDeliveryBuyerDto> = Vec::new();
    for batch in batches {
        let resp = submit_delivery_batch(ctx, &canonical_item, batch).await?;
        delivered.extend(resp.delivered);
        skipped.extend(resp.skipped);
    }

    let out = json!({
        "item_id": canonical_item,
        "delivered": delivered,
        "skipped": skipped,
        "local_skipped": local_skipped,
    });
    if opts.json_output {
        print_json(&out)?;
    } else {
        println!(
            "Delivered {canonical_item}: {} buyer(s) delivered, {} server-skipped, {} locally skipped",
            delivered.len(),
            skipped.len(),
            local_skipped.len()
        );
        for s in &local_skipped {
            println!("  local skip {}: {}", s.buyer_agent_id, s.reason);
            for line in &s.key_check {
                println!("    {line}");
            }
        }
    }
    Ok(())
}
