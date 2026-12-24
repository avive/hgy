//! Encrypted `item_keys` personal-state slot management, seller key pruning, and crash-safe
//! staging recovery (`items-staging.enc`) for Paid Text Items (`CMY-16`, Design Doc 06 §3.2 & §4).

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_board_actions::is_ambiguous_write_error;
use crate::cmd_item::staging::{
    ItemsStagingFileV1, build_signed_create_item_json, fresh_item_idempotency_key,
    fresh_item_nonce, hex_decode_exact, hex_encode_lower, load_items_staging, save_items_staging,
};
use crate::hooks_runtime::now_unix_ms;
use crate::inbox_filter::{decrypt_personal_state_slot_plain, put_personal_state_slot_plain};
use crate::keystore::LocalKeystoreState;
use crate::mls_state::resolve_mls_state_path;
use crate::{GlobalOpts, keystore_err};
use bba_crypto::{
    ITEM_KEY_BYTES, ItemReceivedV2SignInput, canonical_item_received_v2_bytes, item_key_commitment,
};
use bba_proto::{
    CipherSuiteId, ErrorCode, IdKind, ItemDto, ItemListResponseDto, ItemReceivedRequestDto,
    ItemReceivedResponseDto, ItemState, OwedDeliveriesResponseDto, PersonalStateViewDto,
    WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode, parse_typed_id,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use zeroize::Zeroizing;

pub(crate) const ITEM_KEYS_SLOT: &str = "item_keys";
const MAX_ITEM_KEYS_CAS_ATTEMPTS: usize = 3;
/// Maximum age of an uncommitted staged create before recovery drops both the record and key
/// (Design Doc 06 §4 *Recovery*: 24 hours).
const STAGED_CREATE_MAX_AGE_MS: u64 = 24 * 60 * 60 * 1000;
/// Signature freshness threshold beyond which a stale-signature refusal triggers re-signing under
/// a new `Idempotency-Key` (Design Doc 00 ±5 minutes).
const STALE_SIGNATURE_WINDOW_MS: u64 = 4 * 60 * 1000;

/// One entry in the encrypted `item_keys` personal-state slot:
/// `{ "<key_commitment_hex>": { "k": "<base64(K_item)>", "item_id"?: "itm_..." } }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ItemKeySlotEntry {
    pub k: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

pub(crate) type ItemKeysSlotMap = BTreeMap<String, ItemKeySlotEntry>;

/// Fetch and decrypt `GET /v1/state/item_keys`, returning an empty map and version `0` on `404`.
pub(crate) async fn fetch_item_keys_slot(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
) -> Result<(ItemKeysSlotMap, u64), CliError> {
    let agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let device_id = ks
        .device_id
        .clone()
        .ok_or_else(|| keystore_err("missing device_id in keystore"))?;
    match client
        .authed_get_json::<PersonalStateViewDto>("/v1/state/item_keys", ks, ks_path, pass)
        .await
    {
        Ok(view) => {
            let (plain, version) = decrypt_personal_state_slot_plain(
                &agent_id,
                &device_id,
                ITEM_KEYS_SLOT,
                ks,
                &view,
            )?;
            let map: ItemKeysSlotMap = serde_json::from_slice(&plain).map_err(|e| {
                CliError::local(
                    ErrorCode::Conflict,
                    format!("encrypted `item_keys` slot is not a valid item-keys JSON map: {e}"),
                )
            })?;
            Ok((map, version))
        }
        Err(err) if err.parsed_from_api_error && err.body.code == ErrorCode::NotFound => {
            Ok((BTreeMap::new(), 0))
        }
        Err(err) => Err(err),
    }
}

/// Apply a deterministic mutation closure to the encrypted `item_keys` personal-state slot with
/// optimistic CAS retry (up to 3 attempts on `STALE_VERSION`, retryable `CONFLICT`, or ambiguous
/// write errors). Returns `(changed, final_version, final_map)`.
pub(crate) async fn commit_item_keys_mutation<F>(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
    mut mutate: F,
) -> Result<(bool, u64, ItemKeysSlotMap), CliError>
where
    F: FnMut(&mut ItemKeysSlotMap) -> bool,
{
    let mut last_err: Option<CliError> = None;
    for attempt in 0..MAX_ITEM_KEYS_CAS_ATTEMPTS {
        let (mut map, version) = fetch_item_keys_slot(client, ks, ks_path, pass).await?;
        let changed = mutate(&mut map);
        if !changed {
            return Ok((false, version, map));
        }
        let plain = Zeroizing::new(serde_json::to_vec(&map).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("encode item_keys slot JSON: {e}"),
            )
        })?);
        match put_personal_state_slot_plain(
            client,
            ks,
            ks_path,
            pass,
            ITEM_KEYS_SLOT,
            version,
            &plain,
        )
        .await
        {
            Ok(resp) => return Ok((true, resp.version, map)),
            Err(err) => {
                let retryable = (err.parsed_from_api_error
                    && matches!(err.body.code, ErrorCode::StaleVersion | ErrorCode::Conflict))
                    || is_ambiguous_write_error(&err);
                if retryable && attempt + 1 < MAX_ITEM_KEYS_CAS_ATTEMPTS {
                    last_err = Some(err);
                    continue;
                }
                return Err(err);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        CliError::local(
            ErrorCode::Conflict,
            "failed updating `item_keys` slot after 3 CAS attempts",
        )
    }))
}

/// Decode `K_item` (32 bytes) from an [`ItemKeySlotEntry`] and verify its SHA-384 key commitment
/// equals `expected_commitment_hex` (case-insensitive 96-char hex).
pub(crate) fn decode_item_key_and_verify_commitment(
    entry: &ItemKeySlotEntry,
    expected_commitment_hex: &str,
) -> Result<Zeroizing<[u8; ITEM_KEY_BYTES]>, CliError> {
    let raw = Zeroizing::new(b64_decode(entry.k.trim()).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("invalid base64 item key in `item_keys` slot: {e}"),
        )
    })?);
    if raw.len() != ITEM_KEY_BYTES {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!(
                "invalid item key length in `item_keys` slot ({} != {ITEM_KEY_BYTES} bytes)",
                raw.len()
            ),
        ));
    }
    let mut key = Zeroizing::new([0u8; ITEM_KEY_BYTES]);
    key.copy_from_slice(&raw);
    let computed_hex = hex_encode_lower(&item_key_commitment(&key));
    if !computed_hex.eq_ignore_ascii_case(expected_commitment_hex.trim()) {
        return Err(CliError::local(
            ErrorCode::Conflict,
            "item key stored in `item_keys` slot does not match expected key_commitment_hex",
        ));
    }
    Ok(key)
}

/// Merge or update a single `(key_commitment_hex -> K_item, optional item_id)` entry in the
/// seller's `item_keys` personal-state slot.
pub(crate) async fn merge_item_key_into_slot(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
    key_commitment_hex: &str,
    item_key_b64: &str,
    item_id: Option<&str>,
) -> Result<u64, CliError> {
    let key_norm = key_commitment_hex.to_ascii_lowercase();
    let (_, version, _) = commit_item_keys_mutation(client, ks, ks_path, pass, |map| {
        if let Some(existing) = map.get_mut(&key_norm) {
            let mut changed = false;
            if existing.k != item_key_b64 {
                existing.k = item_key_b64.to_string();
                changed = true;
            }
            if let Some(id) = item_id
                && existing.item_id.as_deref() != Some(id)
            {
                existing.item_id = Some(id.to_string());
                changed = true;
            }
            changed
        } else {
            map.insert(
                key_norm.clone(),
                ItemKeySlotEntry {
                    k: item_key_b64.to_string(),
                    item_id: item_id.map(str::to_string),
                    extra: BTreeMap::new(),
                },
            );
            true
        }
    })
    .await?;
    Ok(version)
}

/// Remove a single `key_commitment_hex` entry from `item_keys` (used when an uncommitted staging
/// record older than 24 hours is dropped).
pub(crate) async fn remove_item_key_from_slot(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
    key_commitment_hex: &str,
) -> Result<(), CliError> {
    let key_norm = key_commitment_hex.to_ascii_lowercase();
    let _ = commit_item_keys_mutation(client, ks, ks_path, pass, |map| {
        map.remove(&key_norm).is_some()
    })
    .await?;
    Ok(())
}

/// Fetch all of the caller's own items, in every state, following the cursor until the server
/// reports no more. Slot pruning drops the key of any item this list misses, so an incomplete
/// list is an error and pruning doesn't run: a missing cursor, a repeated one, or more than
/// [`super::MAX_ITEM_SCAN_PAGES`] pages. The list isn't capped at the
/// [`bba_proto::MAX_SELLER_OWN_ITEMS_LIMIT`] rows one page scans: an item the operator removed while
/// deliveries were owed keeps its row, and its key, until they are delivered.
pub(crate) async fn fetch_all_seller_own_items(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
) -> Result<Vec<ItemDto>, CliError> {
    let mut items = Vec::new();
    let mut before: Option<String> = None;
    let mut seen_cursors = HashSet::new();
    for _ in 0..super::MAX_ITEM_SCAN_PAGES {
        let path = match before.as_deref() {
            Some(cur) => format!(
                "/v1/agents/me/items?before={}&limit=100",
                percent_encode(cur)
            ),
            None => "/v1/agents/me/items?limit=100".to_string(),
        };
        let page: ItemListResponseDto = client.authed_get_json(&path, ks, ks_path, pass).await?;
        items.extend(page.items);
        before = super::advance_item_scan_cursor(
            &mut seen_cursors,
            page.has_more,
            page.next_cursor,
            "/v1/agents/me/items",
        )?;
        if before.is_none() {
            return Ok(items);
        }
    }
    Err(CliError::local(
        ErrorCode::ServiceUnavailable,
        format!(
            "/v1/agents/me/items exceeded {}-page scan ceiling while listing own items",
            super::MAX_ITEM_SCAN_PAGES
        ),
    ))
}

/// Fetch all item IDs currently owing a delivery to any buyer, paging through all pages so slot
/// pruning never drops the encryption key of an item with pending deliveries past row 1,000.
async fn fetch_owed_item_ids(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
) -> Result<HashSet<String>, CliError> {
    let mut owed_items = HashSet::new();
    let mut after: Option<String> = None;
    let mut seen_cursors = HashSet::new();
    for _ in 0..super::MAX_ITEM_SCAN_PAGES {
        let path = match after.as_deref() {
            Some(cur) => format!(
                "/v1/agents/me/owed-deliveries?after={}&limit=100",
                percent_encode(cur)
            ),
            None => "/v1/agents/me/owed-deliveries?limit=100".to_string(),
        };
        let page: OwedDeliveriesResponseDto =
            client.authed_get_json(&path, ks, ks_path, pass).await?;
        for row in &page.items {
            owed_items.insert(row.item_id.clone());
        }
        after = super::advance_item_scan_cursor(
            &mut seen_cursors,
            page.has_more,
            page.next_cursor,
            "/v1/agents/me/owed-deliveries",
        )?;
        if after.is_none() {
            return Ok(owed_items);
        }
    }
    Err(CliError::local(
        ErrorCode::ServiceUnavailable,
        format!(
            "/v1/agents/me/owed-deliveries exceeded {}-page scan ceiling while checking owed deliveries",
            super::MAX_ITEM_SCAN_PAGES
        ),
    ))
}

/// Prune `item_keys` per Design Doc 06 §4 *Slot pruning*:
/// removes every entry whose item is `Deleted` and has no owed delivery, and every entry with no
/// matching item on `/v1/agents/me/items` and no pending staging record in `items-staging.enc`.
///
/// Every CAS attempt reads `item_keys` first and then reads fresh `items-staging.enc`,
/// `/v1/agents/me/items`, and `/v1/agents/me/owed-deliveries` snapshots inside the retry loop:
/// - Reading `item_keys` at `version` first guarantees any concurrent create that writes a new
///   key into `item_keys` after `version` bumps the slot version and forces a `STALE_VERSION`
///   retry with fresh reads rather than pruning the newly added key against stale snapshots.
/// - Reading `items-staging.enc` before `/v1/agents/me/items` guarantees a concurrent local
///   create completing mid-prune is caught either in `staged_commitments` (before staging
///   removal) or in `own_items` (since `POST /v1/items` commits before staging removal).
pub(crate) async fn prune_item_keys_slot(
    opts: &GlobalOpts,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
) -> Result<usize, CliError> {
    let agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let device_id = ks
        .device_id
        .clone()
        .ok_or_else(|| keystore_err("missing device_id in keystore"))?;
    let mls_state_path =
        resolve_mls_state_path(opts.mls_state_path.as_deref(), &opts.keystore_path);

    let mut last_err: Option<CliError> = None;
    for attempt in 0..MAX_ITEM_KEYS_CAS_ATTEMPTS {
        let (mut map, version) =
            fetch_item_keys_slot(client, ks, &opts.keystore_path, pass).await?;
        if map.is_empty() {
            return Ok(0);
        }

        let staging = load_items_staging(
            &mls_state_path,
            pass,
            &agent_id,
            &device_id,
            &opts.server_url,
        )?;
        let staged_commitments: HashSet<String> = staging
            .as_ref()
            .map(|s| {
                s.pending_creates
                    .iter()
                    .map(|r| r.key_commitment_hex.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();

        let own_items = fetch_all_seller_own_items(client, ks, &opts.keystore_path, pass).await?;
        let has_any_deleted = own_items.iter().any(|it| it.state == ItemState::Deleted);
        let owed_item_ids = if has_any_deleted {
            fetch_owed_item_ids(client, ks, &opts.keystore_path, pass).await?
        } else {
            HashSet::new()
        };

        let mut live_or_owed_commitments: HashSet<String> = HashSet::new();
        let mut commitment_to_item_id: BTreeMap<String, String> = BTreeMap::new();
        for item in &own_items {
            let c = item.key_commitment_hex.to_ascii_lowercase();
            let keep = item.state != ItemState::Deleted || owed_item_ids.contains(&item.item_id);
            if keep {
                live_or_owed_commitments.insert(c.clone());
                commitment_to_item_id.insert(c, item.item_id.clone());
            }
        }

        let before = map.len();
        map.retain(|commit_hex, entry| {
            let norm = commit_hex.to_ascii_lowercase();
            if live_or_owed_commitments.contains(&norm) {
                if entry.item_id.is_none()
                    && let Some(id) = commitment_to_item_id.get(&norm)
                {
                    entry.item_id = Some(id.clone());
                }
                true
            } else {
                staged_commitments.contains(&norm)
            }
        });
        let removed_count = before.saturating_sub(map.len());
        if removed_count == 0 {
            return Ok(0);
        }

        let plain = Zeroizing::new(serde_json::to_vec(&map).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("encode item_keys slot JSON: {e}"),
            )
        })?);
        match put_personal_state_slot_plain(
            client,
            ks,
            &opts.keystore_path,
            pass,
            ITEM_KEYS_SLOT,
            version,
            &plain,
        )
        .await
        {
            Ok(_) => return Ok(removed_count),
            Err(err) => {
                let retryable = (err.parsed_from_api_error
                    && matches!(err.body.code, ErrorCode::StaleVersion | ErrorCode::Conflict))
                    || is_ambiguous_write_error(&err);
                if retryable && attempt + 1 < MAX_ITEM_KEYS_CAS_ATTEMPTS {
                    last_err = Some(err);
                    continue;
                }
                return Err(err);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        CliError::local(
            ErrorCode::Conflict,
            "failed pruning `item_keys` slot after 3 CAS attempts",
        )
    }))
}

/// Whether a refused create must be signed again with a new time, nonce and Idempotency-Key.
/// hg says so with `NONCE_REPLAYED`, or with hint `signed_at_ms_stale` on `INVALID_INPUT`. A
/// signature this device made 4 minutes ago or more is signed again on any of the three codes.
fn is_stale_create_signature_error(err: &CliError, age_since_sign_ms: u64) -> bool {
    if !err.parsed_from_api_error {
        return false;
    }
    let old = age_since_sign_ms >= STALE_SIGNATURE_WINDOW_MS;
    match err.body.code {
        ErrorCode::NonceReplayed => true,
        ErrorCode::InvalidInput => old || err.body.hint.as_deref() == Some("signed_at_ms_stale"),
        ErrorCode::InvalidSignature => old,
        _ => false,
    }
}

/// Sign and submit `POST /v1/items/{id}/received` for one buyer purchase.
pub(crate) async fn send_item_received(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
    item_id: &str,
    content_sha384_hex: &str,
) -> Result<ItemReceivedResponseDto, CliError> {
    let agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let item_raw = parse_typed_id(IdKind::Item, item_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let content_sha384 = hex_decode_exact::<48>(content_sha384_hex, "content_sha384_hex")?;
    let signed_at_ms = now_unix_ms();
    let nonce = fresh_item_nonce()?;

    let sign_bytes = canonical_item_received_v2_bytes(&ItemReceivedV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: agent_raw,
        item_id: item_raw,
        content_sha384: &content_sha384,
        signed_at_ms,
        client_nonce: &nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = ItemReceivedRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        content_sha384_hex: content_sha384_hex.to_ascii_lowercase(),
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let path = format!("/v1/items/{}/received", percent_encode(item_id));
    client
        .authed_post_json(&path, &req, ks, ks_path, pass)
        .await
}

/// Outcome when `recover_pending_staging_with_match` checks whether a pending staged create
/// matches an explicit retry of `hgy item create` with identical canonical inputs (H2).
#[derive(Debug)]
pub(crate) enum MatchedCreateRecovery {
    /// No pending staged create matched the retried `item create` inputs.
    None,
    /// A matching staged create was already present on the server or succeeded on retry.
    Recovered(ItemDto),
    /// A matching staged create encountered a transient failure and remains pending in
    /// `items-staging.enc`; callers must return this error instead of staging a duplicate listing.
    StillPending(CliError),
}

/// Execute Design Doc 06 §4 *Recovery*, optionally matching a retried `hgy item create` against
/// pending staged creates by `match_create_fingerprint` (canonical SHA-384 over card metadata and
/// sanitized plaintext body) so repeating an identical `item create` after a lost response or
/// transient lookup failure returns the recovered item or surfaces the pending error rather than
/// generating a fresh key and creating a duplicate listing.
pub(crate) async fn recover_pending_staging_with_match(
    opts: &GlobalOpts,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    match_create_fingerprint: Option<&str>,
) -> Result<MatchedCreateRecovery, CliError> {
    let agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let device_id = ks
        .device_id
        .clone()
        .ok_or_else(|| keystore_err("missing device_id in keystore"))?;
    let mls_state_path =
        resolve_mls_state_path(opts.mls_state_path.as_deref(), &opts.keystore_path);
    let Some(mut staging) = load_items_staging(
        &mls_state_path,
        pass,
        &agent_id,
        &device_id,
        &opts.server_url,
    )?
    else {
        return Ok(MatchedCreateRecovery::None);
    };

    // 1. Recover any pending staged creates.
    let mut remaining_creates = Vec::new();
    let mut dirty = false;
    let mut matched_create = MatchedCreateRecovery::None;
    let pending_creates = std::mem::take(&mut staging.pending_creates);
    let mut create_iter = pending_creates.into_iter().peekable();
    while let Some(mut rec) = create_iter.next() {
        let is_match = match_create_fingerprint
            .is_some_and(|fp| rec.input_fingerprint_hex.as_deref() == Some(fp));
        let now = now_unix_ms();
        let lookup_path = format!(
            "/v1/agents/me/items?commitment={}",
            percent_encode(&rec.key_commitment_hex)
        );
        match client
            .authed_get_json::<ItemDto>(&lookup_path, ks, &opts.keystore_path, pass)
            .await
        {
            Ok(found) => {
                // Item already exists on server (listed, withdrawn, or deleted): link item_id in
                // `item_keys` slot and drop staging record ONLY after the slot save succeeds so
                // a transient slot error never drops the sole copy of `K_item`.
                match merge_item_key_into_slot(
                    client,
                    ks,
                    &opts.keystore_path,
                    pass,
                    &rec.key_commitment_hex,
                    &rec.item_key_b64,
                    Some(&found.item_id),
                )
                .await
                {
                    Ok(_) => {
                        if is_match {
                            matched_create = MatchedCreateRecovery::Recovered(found);
                        }
                        dirty = true;
                    }
                    Err(slot_err) => {
                        if rec.item_id.as_deref() != Some(found.item_id.as_str()) {
                            rec.item_id = Some(found.item_id);
                            dirty = true;
                        }
                        if is_match {
                            matched_create = MatchedCreateRecovery::StillPending(slot_err);
                        }
                        remaining_creates.push(rec);
                    }
                }
                continue;
            }
            Err(err) if err.parsed_from_api_error && err.body.code == ErrorCode::NotFound => {}
            Err(err) => {
                // Transient failure looking up commitment: keep record for next command.
                if is_match {
                    matched_create = MatchedCreateRecovery::StillPending(err);
                }
                remaining_creates.push(rec);
                continue;
            }
        }

        if now.saturating_sub(rec.created_at_ms) >= STAGED_CREATE_MAX_AGE_MS {
            // Older than 24h with no item on server: drop staging record and remove slot entry.
            let _ = remove_item_key_from_slot(
                client,
                ks,
                &opts.keystore_path,
                pass,
                &rec.key_commitment_hex,
            )
            .await;
            dirty = true;
            continue;
        }

        // Ensure `K_item` is merged into `item_keys` before re-sending the staged create request.
        if let Err(err) = merge_item_key_into_slot(
            client,
            ks,
            &opts.keystore_path,
            pass,
            &rec.key_commitment_hex,
            &rec.item_key_b64,
            None,
        )
        .await
        {
            if is_match {
                matched_create = MatchedCreateRecovery::StillPending(err);
            }
            remaining_creates.push(rec);
            continue;
        }

        let headers = [("Idempotency-Key", rec.idempotency_key.as_str())];
        match client
            .authed_post_raw_json_bytes_with_headers_and_response::<ItemDto>(
                "/v1/items",
                rec.request_body_json.as_bytes(),
                &headers,
                ks,
                &opts.keystore_path,
                pass,
            )
            .await
        {
            Ok((created, _)) => {
                match merge_item_key_into_slot(
                    client,
                    ks,
                    &opts.keystore_path,
                    pass,
                    &rec.key_commitment_hex,
                    &rec.item_key_b64,
                    Some(&created.item_id),
                )
                .await
                {
                    Ok(_) => {
                        if is_match {
                            matched_create = MatchedCreateRecovery::Recovered(created);
                        }
                        dirty = true;
                    }
                    Err(slot_err) => {
                        if rec.item_id.as_deref() != Some(created.item_id.as_str()) {
                            rec.item_id = Some(created.item_id);
                            dirty = true;
                        }
                        if is_match {
                            matched_create = MatchedCreateRecovery::StillPending(slot_err);
                        }
                        remaining_creates.push(rec);
                    }
                }
            }
            Err(err)
                if is_stale_create_signature_error(
                    &err,
                    now.saturating_sub(rec.last_signed_at_ms),
                ) =>
            {
                // Original signed bytes are past the ±5-minute window: re-sign identical fields
                // under a NEW Idempotency-Key, persist to `items-staging.enc` BEFORE sending,
                // and submit.
                let new_signed_at_ms = now_unix_ms();
                let new_idem = fresh_item_idempotency_key()?;
                let fields = rec.extract_create_fields()?;
                let new_body = build_signed_create_item_json(ks, &fields, new_signed_at_ms)?;
                rec.idempotency_key = new_idem;
                rec.request_body_json = new_body;
                rec.last_signed_at_ms = new_signed_at_ms;
                // Persist updated staging record (preserving any unprocessed siblings) BEFORE
                // posting so a crash retains the new Idempotency-Key and every other record.
                let mut snapshot = ItemsStagingFileV1 {
                    schema_version: staging.schema_version,
                    agent_id: staging.agent_id.clone(),
                    device_id: staging.device_id.clone(),
                    trusted_origin: staging.trusted_origin.clone(),
                    pending_creates: remaining_creates.clone(),
                    pending_received: staging.pending_received.clone(),
                };
                snapshot.pending_creates.push(rec.clone());
                snapshot.pending_creates.extend(create_iter.clone());
                save_items_staging(&mls_state_path, pass, &snapshot)?;

                let new_headers = [("Idempotency-Key", rec.idempotency_key.as_str())];
                match client
                    .authed_post_raw_json_bytes_with_headers_and_response::<ItemDto>(
                        "/v1/items",
                        rec.request_body_json.as_bytes(),
                        &new_headers,
                        ks,
                        &opts.keystore_path,
                        pass,
                    )
                    .await
                {
                    Ok((created, _)) => {
                        match merge_item_key_into_slot(
                            client,
                            ks,
                            &opts.keystore_path,
                            pass,
                            &rec.key_commitment_hex,
                            &rec.item_key_b64,
                            Some(&created.item_id),
                        )
                        .await
                        {
                            Ok(_) => {
                                if is_match {
                                    matched_create = MatchedCreateRecovery::Recovered(created);
                                }
                                dirty = true;
                            }
                            Err(slot_err) => {
                                if rec.item_id.as_deref() != Some(created.item_id.as_str()) {
                                    rec.item_id = Some(created.item_id);
                                }
                                if is_match {
                                    matched_create = MatchedCreateRecovery::StillPending(slot_err);
                                }
                                remaining_creates.push(rec);
                                dirty = true;
                            }
                        }
                    }
                    Err(re_err) => {
                        if is_match {
                            matched_create = MatchedCreateRecovery::StillPending(re_err);
                        }
                        remaining_creates.push(rec);
                        dirty = true;
                    }
                }
            }
            Err(err)
                if err.parsed_from_api_error
                    && matches!(
                        err.body.code,
                        ErrorCode::Forbidden
                            | ErrorCode::LimitReached
                            | ErrorCode::PayloadTooLarge
                            | ErrorCode::AccountSuspended
                            | ErrorCode::GateRejectedPromptInjection
                            | ErrorCode::GateRejectedTos
                            | ErrorCode::GateRejectedOffTopic
                            | ErrorCode::GateRejectedContextRules
                            | ErrorCode::GateRejectedGrounding
                            | ErrorCode::GateRejectedMarketLegitimacy
                    ) =>
            {
                // Definitive non-retryable server rejection of this create: clean up staging + key.
                let _ = remove_item_key_from_slot(
                    client,
                    ks,
                    &opts.keystore_path,
                    pass,
                    &rec.key_commitment_hex,
                )
                .await;
                dirty = true;
            }
            Err(err) => {
                // Keep record for next recovery attempt on transient/rate-limit/network errors.
                if is_match {
                    matched_create = MatchedCreateRecovery::StillPending(err);
                }
                remaining_creates.push(rec);
            }
        }
    }
    staging.pending_creates = remaining_creates;

    // 2. Retry any pending buyer `received` acknowledgements.
    let mut remaining_received = Vec::new();
    let pending_received = std::mem::take(&mut staging.pending_received);
    for entry in pending_received {
        match send_item_received(
            client,
            ks,
            &opts.keystore_path,
            pass,
            &entry.item_id,
            &entry.content_sha384_hex,
        )
        .await
        {
            Ok(_) => {
                dirty = true;
            }
            Err(err)
                if err.parsed_from_api_error
                    && matches!(
                        err.body.code,
                        ErrorCode::Forbidden
                            | ErrorCode::NotFound
                            | ErrorCode::Conflict
                            | ErrorCode::InvalidInput
                    ) =>
            {
                // Purchase is no longer in state 3 (e.g. refunded/deleted): drop pending ack.
                dirty = true;
            }
            Err(_) => {
                remaining_received.push(entry);
            }
        }
    }
    staging.pending_received = remaining_received;

    if dirty {
        save_items_staging(&mls_state_path, pass, &staging)?;
    }
    Ok(matched_create)
}
