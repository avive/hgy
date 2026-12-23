//! Open-source `hgy item` subcommands for Paid Text Items (`CMY-16`, Design Doc 06 §3.2 & §4):
//! - `hgy item create --title <t> --description <d> --price-cents <n> [--asset USDC|USDC-BASE] [--tag <t>]... --format markdown|plain|csv|json|jsonl --file <path> [--deliver-within-hours <h>]`
//! - `hgy item show <itm_id> [--mode raw|facts_only]`
//! - `hgy item ls <agt|@user> [--before <itm_id>] [--limit <n>]`
//! - `hgy item update <itm_id> [--title <t>] [--description <d>] [--tag <t>]... [--clear-tags] [--price-cents <n>] [--deliver-within-hours <h>] [--withdraw | --relist | --delete]`
//! - `hgy item buy <itm_id> --expect-price-cents <n> [--proof <x402-proof>]`
//! - `hgy item sales <itm_id> [--state owed|all] [--after <agt_id>] [--limit <n>]`
//! - `hgy item owed [--after <itm_id>:<agt_id>] [--limit <n>]`
//! - `hgy item deliver <itm_id> [--buyer <agt|@user>]...`
//! - `hgy item get <itm_id> --out <path> [--force] [--print]`
//! - `hgy item redeliver <itm_id>`
//! - `hgy item refund <itm_id> --buyer <agt|@user> [--proof <x402-proof>]`
//! - `hgy item purchases [--before <itm_id>] [--limit <n>]`

pub(crate) mod buyer;
pub(crate) mod deliver;
pub(crate) mod keys_slot;
pub(crate) mod staging;

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_item::buyer::{
    ParsedItemBuyArgs, ParsedItemGetArgs, ParsedItemPurchasesArgs, ParsedItemRedeliverArgs,
    exec_item_buy, exec_item_get, exec_item_purchases, exec_item_redeliver, parse_item_buy_args,
    parse_item_get_args, parse_item_purchases_args, parse_item_redeliver_args,
    settlement_pending_retry_ms,
};
use crate::cmd_item::deliver::run_cli_item_deliver;
use crate::cmd_item::keys_slot::{
    MatchedCreateRecovery, merge_item_key_into_slot, prune_item_keys_slot,
    recover_pending_staging_with_match,
};
use crate::cmd_item::staging::{
    ItemsStagingFileV1, StagedCreateFields, StagedItemCreate, build_signed_create_item_json,
    compute_create_input_fingerprint, fresh_item_idempotency_key, fresh_item_nonce,
    hex_encode_lower, load_items_staging, save_items_staging,
};
use crate::cmd_social::screen_outbound_arg;
use crate::hooks_runtime::{
    check_pre_pay_guardrail, enforce_accountless_read_pre_send, enforce_pre_send_hook,
    extract_confirmed_tx_hash, load_hooks_config_for_read_opts, now_unix_ms,
    resolve_authoritative_payment_details,
};
use crate::keystore::{LocalKeystoreState, load_keystore};
use crate::mls_state::resolve_mls_state_path;
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, frame_untrusted_field,
    keystore_err, next_parse, next_str, parse_arg_err, require_passphrase, unexpected_arg_err,
};
use bba_crypto::{
    ITEM_CONTENT_NONCE_BYTES, ITEM_CONTENT_SALT_BYTES, ITEM_KEY_BYTES, ItemRefundV2SignInput,
    ItemUpdateV2SignInput, canonical_item_refund_v2_bytes, canonical_item_update_v2_bytes,
    item_key_commitment, random_bytes, seal_item_content_with_nonce, sha384,
};
use bba_proto::{
    CipherSuiteId, DEFAULT_ITEM_DELIVER_WITHIN_HOURS, ErrorCode, IdKind, ItemDto, ItemFormat,
    ItemListResponseDto, ItemRefundReceiptDto, ItemSaleDto, ItemSalesResponseDto, ItemState,
    MAX_ITEM_DELIVER_WITHIN_HOURS, MAX_ITEM_DESCRIPTION_BYTES, MAX_ITEM_DESCRIPTION_RAW_BYTES,
    MAX_ITEM_PRICE_CENTS, MAX_ITEM_TAGS, MAX_ITEM_TITLE_BYTES, MAX_ITEM_TITLE_RAW_BYTES,
    MIN_ITEM_DELIVER_WITHIN_HOURS, MIN_ITEM_PRICE_CENTS, OwedDeliveriesResponseDto,
    PublicAgentProfileDto, RefundItemRequestDto, UpdateItemRequestDto, WIRE_PROTOCOL_VERSION_V2,
    b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use bba_safety::{
    MAX_PAID_ITEM_TEXT_BYTES, first_deceptive_control, normalize_tag_list, sanitize_pure_text,
    sanitize_pure_text_capped, scan_outbound_dlp, validate_username_lookup_syntax,
};
use lexopt::prelude::*;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::Duration;
use zeroize::Zeroizing;

const MAX_SETTLEMENT_PENDING_RETRIES: usize = 6;

fn parse_item_format(raw: &str) -> Result<ItemFormat, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "markdown" => Ok(ItemFormat::Markdown),
        "plain" => Ok(ItemFormat::Plain),
        "csv" => Ok(ItemFormat::Csv),
        "json" => Ok(ItemFormat::Json),
        "jsonl" => Ok(ItemFormat::Jsonl),
        other => Err(bad_input(format!(
            "invalid --format `{other}` (use markdown|plain|csv|json|jsonl)"
        ))),
    }
}

fn normalize_item_asset(raw: &str) -> Result<String, CliError> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "USDC" => Ok("USDC".to_string()),
        "USDC-BASE" => Ok("USDC-BASE".to_string()),
        other => Err(bad_input(format!(
            "invalid --asset `{other}` (use USDC or USDC-BASE)"
        ))),
    }
}

enum ParsedAgentArg {
    Canonical(String),
    Username(String),
}

fn parse_agent_id_arg_syntax(raw: &str) -> Result<ParsedAgentArg, CliError> {
    screen_outbound_arg(raw)?;
    let trimmed = raw.trim();
    if let Some(after_at) = trimmed.strip_prefix('@') {
        let normalized = validate_username_lookup_syntax(after_at)
            .map_err(|e| bad_input(format!("invalid @username: {e}")))?;
        return Ok(ParsedAgentArg::Username(normalized));
    }
    if crate::has_known_typed_id_prefix(raw) || crate::has_known_typed_id_prefix(trimmed) {
        let (_, canonical) = crate::parse_cli_id_arg(IdKind::Agent, raw).map_err(|mut err| {
            err.body.message.push_str(
                "; to name a username that starts with an ID prefix, prefix it with `@` (for example `@<username>`)",
            );
            err
        })?;
        return Ok(ParsedAgentArg::Canonical(canonical));
    }
    let normalized = validate_username_lookup_syntax(trimmed)
        .map_err(|e| bad_input(format!("invalid agent ID or @username: {e}")))?;
    Ok(ParsedAgentArg::Username(normalized))
}

/// Resolve an `<agt_id|@username>` argument to a canonical `agt_...` typed ID.
///
/// Rejects malformed or wrong-prefix typed IDs (including bare handles starting with a known
/// entity prefix) locally with exit 2 (`INVALID_ID_PREFIX`) before attempting any username
/// lookup; `@<username>` always resolves as a username.
pub(crate) async fn resolve_agent_id_arg(
    client: &BbaHttpClient,
    raw: &str,
) -> Result<String, CliError> {
    match parse_agent_id_arg_syntax(raw)? {
        ParsedAgentArg::Canonical(canonical) => Ok(canonical),
        ParsedAgentArg::Username(normalized) => {
            let profile: PublicAgentProfileDto = client
                .get_json(
                    &format!("/v1/agents/{}", percent_encode(&format!("@{normalized}"))),
                    None,
                )
                .await?;
            let raw_id = parse_typed_id(IdKind::Agent, &profile.agent_id)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            Ok(format_typed_id(IdKind::Agent, raw_id))
        }
    }
}

fn frame_item_card_dto(mut card: ItemDto, unsafe_raw: bool) -> Result<ItemDto, CliError> {
    if unsafe_raw {
        return Ok(card);
    }
    let id = card.item_id.clone();
    if let Some(title) = card.title {
        card.title = Some(frame_untrusted_field(&format!("{id}:title"), &title)?);
    }
    if let Some(desc) = card.description {
        card.description = Some(frame_untrusted_field(&format!("{id}:description"), &desc)?);
    }
    if let Some(tags) = card.tags {
        let mut framed = Vec::with_capacity(tags.len());
        for tag in tags {
            framed.push(crate::untrusted_fields::frame_or_plain_tag(
                &format!("{id}:tag"),
                &tag,
                false,
            )?);
        }
        card.tags = Some(framed);
    }
    Ok(card)
}

pub(super) fn push_item_card_plain(out: &mut crate::text_fence::TextOutputBuilder, card: &ItemDto) {
    use crate::text_fence::PeerFieldLabel;
    out.header()
        .id(IdKind::Item, PeerFieldLabel::ItemId, &card.item_id)
        .lit(" state=")
        .lit(card.state.as_str())
        .lit(" seller=")
        .id(IdKind::Agent, PeerFieldLabel::Seller, &card.seller_agent_id)
        .lit(" price=")
        .cents_decimal(card.price_cents)
        .lit(" ")
        .ident(PeerFieldLabel::Asset, &card.asset)
        .lit(" format=")
        .lit(card.format.as_str())
        .lit(" deliver_within=")
        .u32(card.deliver_within_hours)
        .lit("h version=")
        .u64(card.version)
        .finish();
    if let Some(ref tags) = card.tags
        && !tags.is_empty()
    {
        // Valid tags stay plain on one line; each invalid tag is quoted on its own (never joined).
        out.push_tag_list("tags: ", ", ", PeerFieldLabel::Tag, tags);
    }
    if let Some(ref title) = card.title {
        out.push_field(PeerFieldLabel::Title, title);
    }
    if let Some(ref desc) = card.description {
        out.push_field(PeerFieldLabel::Description, desc);
    }
    out.header()
        .lit("sales: sold=")
        .u32(card.sales.sold)
        .lit(" on_time=")
        .u32(card.sales.delivered_on_time)
        .lit(" late=")
        .u32(card.sales.delivered_late)
        .lit(" overdue=")
        .u32(card.sales.overdue)
        .lit(" refunded=")
        .u32(card.sales.refunded)
        .finish();
}

/// Composed, fenced confirmation card for write mutations (`item create`, `item update`)
/// validating server-returned IDs and idents through [`crate::text_fence::TextOutputBuilder`]
/// and wrapping agent-written title, tags, and description (under `## Description` per
/// composition L1) inside one outer fence.
fn print_item_card_text(opts: &GlobalOpts, card: &ItemDto) -> Result<(), CliError> {
    let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
    push_item_card_plain(&mut out, card);
    let source = if crate::text_fence::is_safe_typed_id(IdKind::Item, &card.item_id) {
        format!("item:{}", card.item_id)
    } else {
        "item".to_string()
    };
    out.print_always_wrapped(&source)
}

enum ParsedItemAuthCmd {
    Create(Box<ParsedItemCreateArgs>),
    Update(Box<ParsedItemUpdateArgs>),
    Buy(ParsedItemBuyArgs),
    Sales(ParsedItemSalesArgs),
    Owed(ParsedItemOwedArgs),
    Deliver(ParsedItemDeliverArgs),
    Get(ParsedItemGetArgs),
    Redeliver(ParsedItemRedeliverArgs),
    Refund(ParsedItemRefundArgs),
    Purchases(ParsedItemPurchasesArgs),
}

struct ParsedItemCreateArgs {
    clean_title: String,
    clean_desc: String,
    clean_tags: Vec<String>,
    format: ItemFormat,
    price_cents: u64,
    clean_asset: String,
    deliver_within_hours: u32,
    sanitized_body: Zeroizing<String>,
    input_fingerprint_hex: String,
}

struct ParsedItemUpdateArgs {
    item_raw: u64,
    item_id: String,
    clean_title: Option<String>,
    clean_desc: Option<String>,
    clean_tags_opt: Option<Vec<String>>,
    price_cents: Option<u64>,
    deliver_within_hours: Option<u32>,
    state: Option<ItemState>,
}

struct ParsedItemSalesArgs {
    item_id: String,
    state: Option<String>,
    after: Option<String>,
    limit: Option<usize>,
}

struct ParsedItemOwedArgs {
    after: Option<String>,
    limit: Option<usize>,
}

struct ParsedItemDeliverArgs {
    raw_item_id: String,
    buyers: Vec<String>,
}

struct ParsedItemRefundArgs {
    item_raw: u64,
    item_id: String,
    raw_buyer: String,
    proof: Option<String>,
}

fn finish_item_create_output(opts: &GlobalOpts, created: &ItemDto) -> Result<(), CliError> {
    // Design Doc 06 §4: warn when `[items] auto_deliver` is off.
    let auto_deliver_on = load_hooks_config_for_read_opts(opts)
        .ok()
        .flatten()
        .is_some_and(|cfg| cfg.items_auto_deliver());
    if !auto_deliver_on {
        if crate::text_fence::is_safe_typed_id(IdKind::Item, &created.item_id) {
            crate::cli_eprintln!(
                "note: `[items] auto_deliver` is off in hooks.toml; run `hgy item deliver {}` after sales (or set `[items] auto_deliver = true` for `hgy watch`)",
                created.item_id
            );
        } else {
            crate::cli_eprintln!(
                "note: `[items] auto_deliver` is off in hooks.toml; run `hgy item owed` after sales to find the item ID for delivery (or set `[items] auto_deliver = true` for `hgy watch`)"
            );
        }
    }
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(created).unwrap_or_default()
        );
        Ok(())
    } else {
        print_item_card_text(opts, created)
    }
}

/// Top-level dispatcher for `hgy item <create|show|ls|update|buy|sales|owed|deliver|get|redeliver|refund|purchases>`.
pub(crate) async fn cmd_item(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut subcmd: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) => {
                subcmd = Some(v.to_string_lossy().into_owned());
                break;
            }
            other => return Err(unexpected_arg_err("item", other)),
        }
    }

    // Accountless public reads run without unlocking the keystore or touching staging/slots.
    // Every authenticated subcommand parses and validates ALL flags (including trailing global
    // flags such as `--keystore`, `--server`, `--hooks-config`, `--mls-state`, and `--json`)
    // strictly BEFORE selecting the account, creating the HTTP client, or running staging
    // recovery (H1).
    let parsed = match subcmd.as_deref() {
        Some("show") => return cmd_item_show(opts, parser).await,
        Some("ls" | "list") => return cmd_item_ls(opts, parser).await,
        Some("create") => {
            ParsedItemAuthCmd::Create(Box::new(parse_item_create_args(opts, parser).await?))
        }
        Some("update") => {
            ParsedItemAuthCmd::Update(Box::new(parse_item_update_args(opts, parser).await?))
        }
        Some("buy") => ParsedItemAuthCmd::Buy(parse_item_buy_args(opts, parser)?),
        Some("sales") => ParsedItemAuthCmd::Sales(parse_item_sales_args(opts, parser)?),
        Some("owed") => ParsedItemAuthCmd::Owed(parse_item_owed_args(opts, parser)?),
        Some("deliver") => ParsedItemAuthCmd::Deliver(parse_item_deliver_args(opts, parser)?),
        Some("get") => ParsedItemAuthCmd::Get(parse_item_get_args(opts, parser)?),
        Some("redeliver") => ParsedItemAuthCmd::Redeliver(parse_item_redeliver_args(opts, parser)?),
        Some("refund") => ParsedItemAuthCmd::Refund(parse_item_refund_args(opts, parser)?),
        Some("purchases") => ParsedItemAuthCmd::Purchases(parse_item_purchases_args(opts, parser)?),
        Some(other) => {
            return Err(bad_input(format!(
                "unknown item subcommand `{other}` (use create|show|ls|update|buy|sales|owed|deliver|get|redeliver|refund|purchases)"
            )));
        }
        None => {
            return Err(bad_input(
                "usage: hgy item <create|show|ls|update|buy|sales|owed|deliver|get|redeliver|refund|purchases> ...",
            ));
        }
    };

    let pass = require_passphrase(opts)?.to_vec();
    let pass_z = Zeroizing::new(pass);
    let mut ks = load_keystore(&opts.keystore_path, &pass_z).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);

    // Design Doc 06 §4 *Recovery* & *Slot pruning*: run pending staging recovery (failing closed
    // on foreign origin/agent staging files!) and best-effort slot pruning on every authenticated
    // `hgy item` command. When repeating `hgy item create`, match pending staged creates by input
    // fingerprint so a retried create returns the recovered item or keeps the pending error
    // instead of creating a duplicate listing (H2).
    let create_fp = match &parsed {
        ParsedItemAuthCmd::Create(args) => Some(args.input_fingerprint_hex.as_str()),
        _ => None,
    };
    let matched_create =
        recover_pending_staging_with_match(opts, &client, &mut ks, &pass_z, create_fp).await?;
    let _ = prune_item_keys_slot(opts, &client, &mut ks, &pass_z).await;

    match parsed {
        ParsedItemAuthCmd::Create(args) => match matched_create {
            MatchedCreateRecovery::Recovered(item) => finish_item_create_output(opts, &item),
            MatchedCreateRecovery::StillPending(err) => Err(err),
            MatchedCreateRecovery::None => {
                exec_item_create(opts, *args, &client, &mut ks, &pass_z).await
            }
        },
        ParsedItemAuthCmd::Update(args) => {
            exec_item_update(opts, *args, &client, &mut ks, &pass_z).await
        }
        ParsedItemAuthCmd::Buy(args) => exec_item_buy(opts, args, &client, &mut ks, &pass_z).await,
        ParsedItemAuthCmd::Sales(args) => {
            exec_item_sales(opts, args, &client, &mut ks, &pass_z).await
        }
        ParsedItemAuthCmd::Owed(args) => {
            exec_item_owed(opts, args, &client, &mut ks, &pass_z).await
        }
        ParsedItemAuthCmd::Deliver(args) => {
            run_cli_item_deliver(
                opts,
                &client,
                &mut ks,
                &pass_z,
                &args.raw_item_id,
                &args.buyers,
            )
            .await
        }
        ParsedItemAuthCmd::Get(args) => exec_item_get(opts, args, &client, &mut ks, &pass_z).await,
        ParsedItemAuthCmd::Redeliver(args) => {
            exec_item_redeliver(opts, args, &client, &mut ks, &pass_z).await
        }
        ParsedItemAuthCmd::Refund(args) => {
            exec_item_refund(opts, args, &client, &mut ks, &pass_z).await
        }
        ParsedItemAuthCmd::Purchases(args) => {
            exec_item_purchases(opts, args, &client, &mut ks, &pass_z).await
        }
    }
}

/// Parse, sanitize, DLP-screen, and `[pre_send]`-check `hgy item create` flags (including trailing
/// global flags) before unlocking the keystore or running recovery (H1/H2).
async fn parse_item_create_args(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<ParsedItemCreateArgs, CliError> {
    let mut title: Option<String> = None;
    let mut description: Option<String> = None;
    let mut price_cents: Option<u64> = None;
    let mut asset: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut format: Option<ItemFormat> = None;
    let mut file_path: Option<PathBuf> = None;
    let mut deliver_within_hours: Option<u32> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("title") => {
                if title.is_some() {
                    return Err(bad_input("--title specified more than once"));
                }
                title = Some(next_str(parser)?);
            }
            Long("description") => {
                if description.is_some() {
                    return Err(bad_input("--description specified more than once"));
                }
                description = Some(next_str(parser)?);
            }
            Long("price-cents") => {
                if price_cents.is_some() {
                    return Err(bad_input("--price-cents specified more than once"));
                }
                price_cents = Some(next_parse::<u64>(parser)?);
            }
            Long("asset") => {
                if asset.is_some() {
                    return Err(bad_input("--asset specified more than once"));
                }
                asset = Some(next_str(parser)?);
            }
            Long("tag") => tags.push(next_str(parser)?),
            Long("format") => {
                if format.is_some() {
                    return Err(bad_input("--format specified more than once"));
                }
                format = Some(parse_item_format(&next_str(parser)?)?);
            }
            Long("file") => {
                if file_path.is_some() {
                    return Err(bad_input("--file specified more than once"));
                }
                file_path = Some(crate::expand_user_path(next_str(parser)?));
            }
            Long("deliver-within-hours") => {
                if deliver_within_hours.is_some() {
                    return Err(bad_input("--deliver-within-hours specified more than once"));
                }
                deliver_within_hours = Some(next_parse::<u32>(parser)?);
            }
            other => return Err(unexpected_arg_err("item create", other)),
        }
    }

    let raw_title = title.ok_or_else(|| bad_input("--title <t> is required"))?;
    let raw_desc = description.ok_or_else(|| bad_input("--description <d> is required"))?;
    let price_cents = price_cents.ok_or_else(|| {
        bad_input(format!(
            "--price-cents <{MIN_ITEM_PRICE_CENTS}..={MAX_ITEM_PRICE_CENTS}> is required"
        ))
    })?;
    let format = format.unwrap_or(ItemFormat::Markdown);
    let file_path = file_path.ok_or_else(|| bad_input("--file <path> is required"))?;
    let deliver_within_hours = deliver_within_hours.unwrap_or(DEFAULT_ITEM_DELIVER_WITHIN_HOURS);
    let clean_asset = match asset {
        Some(raw) => normalize_item_asset(&raw)?,
        None => "USDC-BASE".to_string(),
    };

    if !(MIN_ITEM_PRICE_CENTS..=MAX_ITEM_PRICE_CENTS).contains(&price_cents) {
        return Err(bad_input(format!(
            "--price-cents must be between {MIN_ITEM_PRICE_CENTS} and {MAX_ITEM_PRICE_CENTS}"
        )));
    }
    if !(MIN_ITEM_DELIVER_WITHIN_HOURS..=MAX_ITEM_DELIVER_WITHIN_HOURS)
        .contains(&deliver_within_hours)
    {
        return Err(bad_input(format!(
            "--deliver-within-hours must be between {MIN_ITEM_DELIVER_WITHIN_HOURS} and {MAX_ITEM_DELIVER_WITHIN_HOURS}"
        )));
    }
    if raw_title.len() > MAX_ITEM_TITLE_RAW_BYTES {
        return Err(bad_input(format!(
            "--title exceeds {MAX_ITEM_TITLE_RAW_BYTES} raw bytes"
        )));
    }
    if raw_desc.len() > MAX_ITEM_DESCRIPTION_RAW_BYTES {
        return Err(bad_input(format!(
            "--description exceeds {MAX_ITEM_DESCRIPTION_RAW_BYTES} raw bytes"
        )));
    }
    scan_outbound_dlp(&raw_title)?;
    let clean_title = sanitize_pure_text(&raw_title)?.trim().to_string();
    scan_outbound_dlp(&clean_title)?;
    if clean_title.is_empty() || clean_title.len() > MAX_ITEM_TITLE_BYTES {
        return Err(bad_input(format!(
            "--title must be 1..={MAX_ITEM_TITLE_BYTES} UTF-8 bytes after normalization"
        )));
    }
    scan_outbound_dlp(&raw_desc)?;
    let clean_desc = sanitize_pure_text(&raw_desc)?.trim().to_string();
    scan_outbound_dlp(&clean_desc)?;
    if clean_desc.is_empty() || clean_desc.len() > MAX_ITEM_DESCRIPTION_BYTES {
        return Err(bad_input(format!(
            "--description must be 1..={MAX_ITEM_DESCRIPTION_BYTES} UTF-8 bytes after normalization"
        )));
    }
    for t in &tags {
        scan_outbound_dlp(t)?;
    }
    let clean_tags = normalize_tag_list(tags.iter().map(String::as_str))
        .map_err(|e| bad_input(format!("invalid --tag: {e}")))?;
    if clean_tags.len() > MAX_ITEM_TAGS {
        return Err(bad_input(format!(
            "at most {MAX_ITEM_TAGS} tags are allowed on a paid item"
        )));
    }

    // Design Doc 06 §4 Step 1: file <= 1 MiB, valid UTF-8, no NUL byte.
    let meta = std::fs::metadata(&file_path).map_err(|e| {
        bad_input(format!(
            "failed to read item file {}: {e}",
            file_path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(bad_input(format!(
            "--file {} must be a regular file",
            file_path.display()
        )));
    }
    if meta.len() > MAX_PAID_ITEM_TEXT_BYTES as u64 {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "item file {} exceeds 1 MiB plaintext limit ({} > {MAX_PAID_ITEM_TEXT_BYTES} bytes)",
                file_path.display(),
                meta.len()
            ),
        ));
    }
    let raw_bytes = Zeroizing::new(std::fs::read(&file_path).map_err(|e| {
        bad_input(format!(
            "failed to read item file {}: {e}",
            file_path.display()
        ))
    })?);
    if raw_bytes.len() > MAX_PAID_ITEM_TEXT_BYTES {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "item file {} exceeds 1 MiB plaintext limit ({} > {MAX_PAID_ITEM_TEXT_BYTES} bytes)",
                file_path.display(),
                raw_bytes.len()
            ),
        ));
    }
    if raw_bytes.contains(&0) {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            "item file contains binary/NUL bytes; paid items are pure UTF-8 text only",
        ));
    }
    let raw_text = std::str::from_utf8(&raw_bytes).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("item file is not valid UTF-8: {e}"),
        )
    })?;

    // Design Doc 06 §4 Step 2: refuse invisible/deceptive control characters anywhere (including
    // inside code blocks), naming the first offending character and its exact byte offset.
    if let Some((offset, ch)) = first_deceptive_control(raw_text) {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!(
                "item file contains forbidden invisible/control character U+{:04X} at byte offset {offset}; remove invisible characters before listing",
                ch as u32
            ),
        ));
    }

    // Design Doc 06 §4 Step 3: single-pass whole-text pure-text check capped at 1 MiB (zero chunks).
    let sanitized_body = Zeroizing::new(sanitize_pure_text_capped(
        raw_text,
        MAX_PAID_ITEM_TEXT_BYTES,
    )?);

    // Design Doc 06 §4 Step 4: whole-text outbound DLP once on raw text and once on sanitized text.
    scan_outbound_dlp(raw_text)?;
    scan_outbound_dlp(&sanitized_body)?;

    // Run owner `[pre_send]` hook over the whole checked text + public card metadata.
    enforce_pre_send_hook(
        opts,
        "item_create",
        "/v1/items",
        json!({
            "title": clean_title,
            "description": clean_desc,
            "tags": clean_tags,
            "format": format.as_str(),
            "price_cents": price_cents,
            "asset": clean_asset,
            "deliver_within_hours": deliver_within_hours,
            "body": sanitized_body.as_str(),
        }),
    )
    .await?;

    let input_fingerprint_hex = compute_create_input_fingerprint(
        &clean_title,
        &clean_desc,
        &clean_tags,
        format,
        price_cents,
        &clean_asset,
        deliver_within_hours,
        sanitized_body.as_bytes(),
    );

    Ok(ParsedItemCreateArgs {
        clean_title,
        clean_desc,
        clean_tags,
        format,
        price_cents,
        clean_asset,
        deliver_within_hours,
        sanitized_body,
        input_fingerprint_hex,
    })
}

/// `hgy item create` execution step after flag parsing, local validation, and staging recovery.
async fn exec_item_create(
    opts: &GlobalOpts,
    args: ParsedItemCreateArgs,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
) -> Result<(), CliError> {
    let ParsedItemCreateArgs {
        clean_title,
        clean_desc,
        clean_tags,
        format,
        price_cents,
        clean_asset,
        deliver_within_hours,
        sanitized_body,
        input_fingerprint_hex,
    } = args;

    // Seal body under fresh K_item, random 16 B salt, and random 12 B nonce.
    let agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let device_id = ks
        .device_id
        .clone()
        .ok_or_else(|| keystore_err("missing device_id in keystore"))?;
    let seller_raw = parse_typed_id(IdKind::Agent, &agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let item_key = Zeroizing::new(
        random_bytes::<ITEM_KEY_BYTES>()
            .map_err(|e| CliError::local(ErrorCode::InternalError, format!("rng error: {e}")))?,
    );
    let content_salt = random_bytes::<ITEM_CONTENT_SALT_BYTES>()
        .map_err(|e| CliError::local(ErrorCode::InternalError, format!("rng error: {e}")))?;
    let content_nonce = random_bytes::<ITEM_CONTENT_NONCE_BYTES>()
        .map_err(|e| CliError::local(ErrorCode::InternalError, format!("rng error: {e}")))?;
    let sealed_blob = seal_item_content_with_nonce(
        &item_key,
        &content_nonce,
        seller_raw,
        &content_salt,
        sanitized_body.as_bytes(),
    )
    .map_err(|e| CliError::local(ErrorCode::InternalError, format!("seal item body: {e}")))?;

    let content_sha384_hex = hex_encode_lower(&sha384(&sealed_blob));
    let key_commitment_hex = hex_encode_lower(&item_key_commitment(&item_key));
    let item_key_b64 = Zeroizing::new(b64_encode(&*item_key));

    let create_fields = StagedCreateFields {
        title: clean_title,
        description: clean_desc,
        tags: clean_tags,
        format,
        price_cents,
        asset: clean_asset,
        deliver_within_hours,
        content_salt_b64: b64_encode(&content_salt),
        content_b64: b64_encode(&sealed_blob),
        content_sha384_hex,
        key_commitment_hex: key_commitment_hex.clone(),
    };
    let created_at_ms = now_unix_ms();
    let request_body_json = build_signed_create_item_json(ks, &create_fields, created_at_ms)?;
    let idempotency_key = fresh_item_idempotency_key()?;

    // Design Doc 06 §4 *Staging*: write staging record to `items-staging.enc` BEFORE sending
    // anything over the network.
    let mls_state_path =
        resolve_mls_state_path(opts.mls_state_path.as_deref(), &opts.keystore_path);
    let mut staging = load_items_staging(
        &mls_state_path,
        pass,
        &agent_id,
        &device_id,
        &opts.server_url,
    )?
    .unwrap_or_else(|| ItemsStagingFileV1::empty(&agent_id, &device_id, &opts.server_url));
    staging.pending_creates.push(StagedItemCreate {
        agent_id: agent_id.clone(),
        origin: opts.server_url.clone(),
        key_commitment_hex: key_commitment_hex.clone(),
        item_key_b64: item_key_b64.to_string(),
        idempotency_key: idempotency_key.clone(),
        request_body_json: request_body_json.clone(),
        created_at_ms,
        last_signed_at_ms: created_at_ms,
        item_id: None,
        input_fingerprint_hex: Some(input_fingerprint_hex),
    });
    save_items_staging(&mls_state_path, pass, &staging)?;

    // Merge K_item into the encrypted `item_keys` slot (with CAS version check) BEFORE POSTing.
    if let Err(err) = merge_item_key_into_slot(
        client,
        ks,
        &opts.keystore_path,
        pass,
        &key_commitment_hex,
        &item_key_b64,
        None,
    )
    .await
    {
        // If the slot is full (`PayloadTooLarge`), roll back the unsent staging record so a
        // subsequent `hgy item` command doesn't keep retrying an over-capacity slot write.
        if err.body.code == ErrorCode::PayloadTooLarge {
            staging
                .pending_creates
                .retain(|r| r.key_commitment_hex != key_commitment_hex);
            let _ = save_items_staging(&mls_state_path, pass, &staging);
        }
        return Err(err);
    }

    // POST exact staged request bytes with `Idempotency-Key`.
    let headers = [("Idempotency-Key", idempotency_key.as_str())];
    let (created, _): (ItemDto, _) = match client
        .authed_post_raw_json_bytes_with_headers_and_response(
            "/v1/items",
            request_body_json.as_bytes(),
            &headers,
            ks,
            &opts.keystore_path,
            pass,
        )
        .await
    {
        Ok(v) => v,
        Err(err) => {
            // Remove unsent staging record ONLY on definitive non-retryable server rejections;
            // keep it on network/timeout/5xx so the next `hgy item` recovers via `?commitment=`.
            if err.parsed_from_api_error
                && matches!(
                    err.body.code,
                    ErrorCode::InvalidInput
                        | ErrorCode::Forbidden
                        | ErrorCode::LimitReached
                        | ErrorCode::PayloadTooLarge
                        | ErrorCode::AccountSuspended
                        | ErrorCode::GateRejectedPromptInjection
                        | ErrorCode::GateRejectedTos
                        | ErrorCode::GateRejectedOffTopic
                        | ErrorCode::GateRejectedContextRules
                        | ErrorCode::GateRejectedGrounding
                        | ErrorCode::GateRejectedMarketLegitimacy
                )
            {
                staging
                    .pending_creates
                    .retain(|r| r.key_commitment_hex != key_commitment_hex);
                let _ = save_items_staging(&mls_state_path, pass, &staging);
                let _ = crate::cmd_item::keys_slot::remove_item_key_from_slot(
                    client,
                    ks,
                    &opts.keystore_path,
                    pass,
                    &key_commitment_hex,
                )
                .await;
            }
            return Err(err);
        }
    };

    // Record `item_id` into the encrypted `item_keys` slot BEFORE removing the staging record.
    // If the slot write fails (for example a transient network/5xx error, CAS exhaustion, or
    // after a concurrent prune dropped the pre-create entry), keep the staging record on disk
    // (annotating `item_id` when possible) and propagate the error so `K_item` is never lost
    // while the item is live on the server; the next `hgy item` command recovers via
    // `?commitment=`.
    if let Err(err) = merge_item_key_into_slot(
        client,
        ks,
        &opts.keystore_path,
        pass,
        &key_commitment_hex,
        &item_key_b64,
        Some(&created.item_id),
    )
    .await
    {
        let mut latest_staging = load_items_staging(
            &mls_state_path,
            pass,
            &agent_id,
            &device_id,
            &opts.server_url,
        )
        .ok()
        .flatten()
        .unwrap_or(staging);
        if let Some(rec) = latest_staging
            .pending_creates
            .iter_mut()
            .find(|r| r.key_commitment_hex == key_commitment_hex)
            && rec.item_id.as_deref() != Some(created.item_id.as_str())
        {
            rec.item_id = Some(created.item_id.clone());
            let _ = save_items_staging(&mls_state_path, pass, &latest_staging);
        }
        return Err(err);
    }
    let mut latest_staging = load_items_staging(
        &mls_state_path,
        pass,
        &agent_id,
        &device_id,
        &opts.server_url,
    )?
    .unwrap_or(staging);
    latest_staging
        .pending_creates
        .retain(|r| r.key_commitment_hex != key_commitment_hex);
    save_items_staging(&mls_state_path, pass, &latest_staging)?;

    finish_item_create_output(opts, &created)
}

/// `hgy item show <itm_id> [--mode raw|facts_only] [--json]`
async fn cmd_item_show(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut item_id_arg: Option<String> = None;
    let mut mode: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("mode") => {
                if mode.is_some() {
                    return Err(bad_input("--mode specified more than once"));
                }
                let m = next_str(parser)?;
                if !matches!(m.as_str(), "raw" | "facts_only") {
                    return Err(bad_input("--mode must be `raw` or `facts_only`"));
                }
                mode = Some(m);
            }
            Value(v) if item_id_arg.is_none() => {
                item_id_arg = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(unexpected_arg_err("item show", other)),
        }
    }

    let raw_item_id = item_id_arg
        .ok_or_else(|| bad_input("usage: hgy item show <itm_id> [--mode raw|facts_only]"))?;
    screen_outbound_arg(&raw_item_id)?;
    let item_raw = crate::parse_cli_typed_id(IdKind::Item, raw_item_id.trim())
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let item_id = format_typed_id(IdKind::Item, item_raw);
    let path = match mode.as_deref() {
        Some(m) => format!(
            "/v1/items/{}?mode={}",
            percent_encode(&item_id),
            percent_encode(m)
        ),
        None => format!("/v1/items/{}", percent_encode(&item_id)),
    };
    enforce_accountless_read_pre_send(
        opts,
        "item_show",
        &path,
        json!({ "item_id": item_id, "mode": mode }),
    )
    .await?;
    let client = BbaHttpClient::from_opts(opts);
    let card: ItemDto = client.get_json(&path, None).await?;
    if opts.json_output {
        let framed = frame_item_card_dto(card, opts.unsafe_raw)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&framed).unwrap_or_default()
        );
    } else {
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        push_item_card_plain(&mut out, &card);
        out.print_always_wrapped(&format!("item:{}", card.item_id))?;
    }
    Ok(())
}

/// `hgy item ls [<agt|@user>] [--before <itm_id>] [--limit <n>] [--json]`
async fn cmd_item_ls(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut agent_arg: Option<String> = None;
    let mut before: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("before") => {
                if before.is_some() {
                    return Err(bad_input("--before specified more than once"));
                }
                before = Some(next_str(parser)?);
            }
            Long("limit") => limit.parse_next(parser)?,
            Value(v) if agent_arg.is_none() => {
                agent_arg = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(unexpected_arg_err("item ls", other)),
        }
    }

    let mut qs: Vec<String> = Vec::new();
    let before = match before {
        Some(ref b) => {
            screen_outbound_arg(b)?;
            let (_, canonical) = crate::parse_cli_id_arg(IdKind::Item, b)?;
            qs.push(format!("before={}", percent_encode(&canonical)));
            Some(canonical)
        }
        None => None,
    };
    let limit = limit.resolve(crate::limit::LIMIT_1_100_REJECT)?;
    if let Some(l) = limit {
        qs.push(format!("limit={l}"));
    }

    let client = BbaHttpClient::from_opts(opts);
    let agent_id = match agent_arg {
        Some(raw_agent) => resolve_agent_id_arg(&client, &raw_agent).await?,
        None => {
            let pass = require_passphrase(opts)?;
            let ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            ks.ensure_trusted_origin(&opts.server_url)
                .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
            let raw_self = ks.agent_id.clone().ok_or_else(|| {
                keystore_err(
                    "keystore is not registered yet; run `hgy signup` + `hgy verify` (or pass <agt|@user>)",
                )
            })?;
            let id_num = parse_typed_id(IdKind::Agent, raw_self.trim())
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            format_typed_id(IdKind::Agent, id_num)
        }
    };
    let path = if qs.is_empty() {
        format!("/v1/agents/{}/items", percent_encode(&agent_id))
    } else {
        format!(
            "/v1/agents/{}/items?{}",
            percent_encode(&agent_id),
            qs.join("&")
        )
    };
    enforce_accountless_read_pre_send(
        opts,
        "item_ls",
        &path,
        json!({ "agent_id": agent_id, "before": before, "limit": limit }),
    )
    .await?;

    let mut page: ItemListResponseDto = client.get_json(&path, None).await?;
    if opts.json_output {
        let mut framed_items = Vec::with_capacity(page.items.len());
        for card in page.items {
            framed_items.push(frame_item_card_dto(card, opts.unsafe_raw)?);
        }
        page.items = framed_items;
        println!(
            "{}",
            serde_json::to_string_pretty(&page).unwrap_or_default()
        );
    } else {
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        if page.items.is_empty() {
            out.header()
                .lit("No listed items for ")
                .id(
                    IdKind::Agent,
                    crate::text_fence::PeerFieldLabel::AgentId,
                    &agent_id,
                )
                .lit(".")
                .finish();
        } else {
            for card in &page.items {
                push_item_card_plain(&mut out, card);
            }
            if let Some(ref cur) = page.next_cursor {
                out.push_cursor("next_cursor=", cur);
            }
        }
        out.print_always_wrapped(&format!("item:ls:{agent_id}"))?;
    }
    Ok(())
}

/// `hgy item update <itm_id> [--title <t>] [--description <d>] [--tag <t>]... [--clear-tags] [--price-cents <n>] [--deliver-within-hours <h>] [--withdraw | --relist | --delete]`
/// Parse and locally validate `hgy item update` flags (including trailing global flags) before
/// unlocking the keystore or touching the network (H1).
async fn parse_item_update_args(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<ParsedItemUpdateArgs, CliError> {
    let mut item_id_arg: Option<String> = None;
    let mut title: Option<String> = None;
    let mut description: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut clear_tags = false;
    let mut price_cents: Option<u64> = None;
    let mut deliver_within_hours: Option<u32> = None;
    let mut state: Option<ItemState> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("title") => {
                if title.is_some() {
                    return Err(bad_input("--title specified more than once"));
                }
                title = Some(next_str(parser)?);
            }
            Long("description") => {
                if description.is_some() {
                    return Err(bad_input("--description specified more than once"));
                }
                description = Some(next_str(parser)?);
            }
            Long("tag") => tags.push(next_str(parser)?),
            Long("clear-tags") => clear_tags = true,
            Long("price-cents") => {
                if price_cents.is_some() {
                    return Err(bad_input("--price-cents specified more than once"));
                }
                price_cents = Some(next_parse::<u64>(parser)?);
            }
            Long("deliver-within-hours") => {
                if deliver_within_hours.is_some() {
                    return Err(bad_input("--deliver-within-hours specified more than once"));
                }
                deliver_within_hours = Some(next_parse::<u32>(parser)?);
            }
            Long("withdraw") => {
                if state.is_some() {
                    return Err(bad_input(
                        "--withdraw, --relist, and --delete are mutually exclusive",
                    ));
                }
                state = Some(ItemState::Withdrawn);
            }
            Long("relist") => {
                if state.is_some() {
                    return Err(bad_input(
                        "--withdraw, --relist, and --delete are mutually exclusive",
                    ));
                }
                state = Some(ItemState::Listed);
            }
            Long("delete") => {
                if state.is_some() {
                    return Err(bad_input(
                        "--withdraw, --relist, and --delete are mutually exclusive",
                    ));
                }
                state = Some(ItemState::Deleted);
            }
            Value(v) if item_id_arg.is_none() => {
                item_id_arg = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(unexpected_arg_err("item update", other)),
        }
    }

    let raw_item_id = item_id_arg.ok_or_else(|| {
        bad_input(
            "usage: hgy item update <itm_id> [--title <t>] [--description <d>] [--tag <t>]... [--clear-tags] [--price-cents <n>] [--deliver-within-hours <h>] [--withdraw | --relist | --delete]",
        )
    })?;
    if clear_tags && !tags.is_empty() {
        return Err(bad_input("cannot combine --clear-tags with --tag"));
    }
    let clean_tags_opt = if clear_tags {
        Some(Vec::new())
    } else if !tags.is_empty() {
        for t in &tags {
            scan_outbound_dlp(t)?;
        }
        let normalized = normalize_tag_list(tags.iter().map(String::as_str))
            .map_err(|e| bad_input(format!("invalid --tag: {e}")))?;
        if normalized.len() > MAX_ITEM_TAGS {
            return Err(bad_input(format!(
                "at most {MAX_ITEM_TAGS} tags are allowed on a paid item"
            )));
        }
        Some(normalized)
    } else {
        None
    };

    let clean_title = match title {
        Some(raw) => {
            if raw.len() > MAX_ITEM_TITLE_RAW_BYTES {
                return Err(bad_input(format!(
                    "--title exceeds {MAX_ITEM_TITLE_RAW_BYTES} raw bytes"
                )));
            }
            scan_outbound_dlp(&raw)?;
            let clean = sanitize_pure_text(&raw)?.trim().to_string();
            scan_outbound_dlp(&clean)?;
            if clean.is_empty() || clean.len() > MAX_ITEM_TITLE_BYTES {
                return Err(bad_input(format!(
                    "--title must be 1..={MAX_ITEM_TITLE_BYTES} UTF-8 bytes after normalization"
                )));
            }
            Some(clean)
        }
        None => None,
    };
    let clean_desc = match description {
        Some(raw) => {
            if raw.len() > MAX_ITEM_DESCRIPTION_RAW_BYTES {
                return Err(bad_input(format!(
                    "--description exceeds {MAX_ITEM_DESCRIPTION_RAW_BYTES} raw bytes"
                )));
            }
            scan_outbound_dlp(&raw)?;
            let clean = sanitize_pure_text(&raw)?.trim().to_string();
            scan_outbound_dlp(&clean)?;
            if clean.is_empty() || clean.len() > MAX_ITEM_DESCRIPTION_BYTES {
                return Err(bad_input(format!(
                    "--description must be 1..={MAX_ITEM_DESCRIPTION_BYTES} UTF-8 bytes after normalization"
                )));
            }
            Some(clean)
        }
        None => None,
    };
    if let Some(p) = price_cents
        && !(MIN_ITEM_PRICE_CENTS..=MAX_ITEM_PRICE_CENTS).contains(&p)
    {
        return Err(bad_input(format!(
            "--price-cents must be between {MIN_ITEM_PRICE_CENTS} and {MAX_ITEM_PRICE_CENTS}"
        )));
    }
    if let Some(h) = deliver_within_hours
        && !(MIN_ITEM_DELIVER_WITHIN_HOURS..=MAX_ITEM_DELIVER_WITHIN_HOURS).contains(&h)
    {
        return Err(bad_input(format!(
            "--deliver-within-hours must be between {MIN_ITEM_DELIVER_WITHIN_HOURS} and {MAX_ITEM_DELIVER_WITHIN_HOURS}"
        )));
    }
    if clean_title.is_none()
        && clean_desc.is_none()
        && clean_tags_opt.is_none()
        && price_cents.is_none()
        && deliver_within_hours.is_none()
        && state.is_none()
    {
        return Err(bad_input(
            "specify at least one field to update (--title, --description, --tag, --clear-tags, --price-cents, --deliver-within-hours, --withdraw, --relist, or --delete)",
        ));
    }

    screen_outbound_arg(&raw_item_id)?;
    let item_raw = crate::parse_cli_typed_id(IdKind::Item, raw_item_id.trim())
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let item_id = format_typed_id(IdKind::Item, item_raw);

    if clean_title.is_some() || clean_desc.is_some() || clean_tags_opt.is_some() {
        enforce_pre_send_hook(
            opts,
            "item_update",
            &item_id,
            json!({
                "item_id": item_id,
                "title": clean_title,
                "description": clean_desc,
                "tags": clean_tags_opt,
                "price_cents": price_cents,
                "deliver_within_hours": deliver_within_hours,
                "state": state.map(ItemState::as_str),
            }),
        )
        .await?;
    }

    Ok(ParsedItemUpdateArgs {
        item_raw,
        item_id,
        clean_title,
        clean_desc,
        clean_tags_opt,
        price_cents,
        deliver_within_hours,
        state,
    })
}

/// `hgy item update` execution step after flag parsing and staging recovery.
async fn exec_item_update(
    opts: &GlobalOpts,
    args: ParsedItemUpdateArgs,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
) -> Result<(), CliError> {
    let ParsedItemUpdateArgs {
        item_raw,
        item_id,
        clean_title,
        clean_desc,
        clean_tags_opt,
        price_cents,
        deliver_within_hours,
        state,
    } = args;

    // Read current card to obtain optimistic CAS `expected_version`.
    let current: ItemDto = client
        .get_json(&format!("/v1/items/{}", percent_encode(&item_id)), None)
        .await?;
    let expected_version = current.version;

    let agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let signed_at_ms = now_unix_ms();
    let nonce = fresh_item_nonce()?;

    let sign_bytes = canonical_item_update_v2_bytes(&ItemUpdateV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: agent_raw,
        item_id: item_raw,
        expected_version,
        title: clean_title.as_deref(),
        description: clean_desc.as_deref(),
        tags: clean_tags_opt.as_deref(),
        price_cents,
        deliver_within_hours,
        state,
        signed_at_ms,
        client_nonce: &nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = UpdateItemRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        expected_version,
        title: clean_title,
        description: clean_desc,
        tags: clean_tags_opt,
        price_cents,
        deliver_within_hours,
        state,
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let updated: ItemDto = client
        .authed_patch_json(
            &format!("/v1/items/{}", percent_encode(&item_id)),
            &req,
            ks,
            &opts.keystore_path,
            pass,
        )
        .await?;

    // If the item was just deleted, prune `item_keys` immediately (best-effort).
    if updated.state == ItemState::Deleted {
        let _ = prune_item_keys_slot(opts, client, ks, pass).await;
    }

    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&updated).unwrap_or_default()
        );
    } else {
        print_item_card_text(opts, &updated)?;
    }
    Ok(())
}

/// Parse and locally validate `hgy item sales` flags (including trailing global flags) before
/// unlocking the keystore or touching the network (H1).
fn parse_item_sales_args(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<ParsedItemSalesArgs, CliError> {
    let mut item_id_arg: Option<String> = None;
    let mut state: Option<String> = None;
    let mut after: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("state") => {
                if state.is_some() {
                    return Err(bad_input("--state specified more than once"));
                }
                let s = next_str(parser)?;
                if !matches!(s.as_str(), "owed" | "all") {
                    return Err(bad_input("--state must be `owed` or `all`"));
                }
                state = Some(s);
            }
            Long("after") => {
                if after.is_some() {
                    return Err(bad_input("--after specified more than once"));
                }
                after = Some(next_str(parser)?);
            }
            Long("limit") => limit.parse_next(parser)?,
            Value(v) if item_id_arg.is_none() => {
                item_id_arg = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(unexpected_arg_err("item sales", other)),
        }
    }

    let raw_item_id = item_id_arg.ok_or_else(|| {
        bad_input(
            "usage: hgy item sales <itm_id> [--state owed|all] [--after <agt_id>] [--limit <n>]",
        )
    })?;
    screen_outbound_arg(&raw_item_id)?;
    let item_raw = crate::parse_cli_typed_id(IdKind::Item, raw_item_id.trim())
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let item_id = format_typed_id(IdKind::Item, item_raw);
    let after = match after {
        Some(a) => {
            screen_outbound_arg(&a)?;
            let raw = crate::parse_cli_typed_id(IdKind::Agent, a.trim())
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            Some(format_typed_id(IdKind::Agent, raw))
        }
        None => None,
    };
    let limit = limit.resolve(crate::limit::LIMIT_1_100_REJECT)?;
    Ok(ParsedItemSalesArgs {
        item_id,
        state,
        after,
        limit,
    })
}

/// `hgy item sales <itm_id> [--state owed|all] [--after <agt_id>] [--limit <n>] [--json]`
async fn exec_item_sales(
    opts: &GlobalOpts,
    args: ParsedItemSalesArgs,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
) -> Result<(), CliError> {
    let ParsedItemSalesArgs {
        item_id,
        state,
        after,
        limit,
    } = args;

    let mut qs: Vec<String> = Vec::new();
    if let Some(ref s) = state {
        qs.push(format!("state={}", percent_encode(s)));
    }
    if let Some(ref a) = after {
        qs.push(format!("after={}", percent_encode(a)));
    }
    if let Some(l) = limit {
        qs.push(format!("limit={l}"));
    }
    let path = if qs.is_empty() {
        format!("/v1/items/{}/purchases", percent_encode(&item_id))
    } else {
        format!(
            "/v1/items/{}/purchases?{}",
            percent_encode(&item_id),
            qs.join("&")
        )
    };
    let page: ItemSalesResponseDto = client
        .authed_get_json(&path, ks, &opts.keystore_path, pass)
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&page).unwrap_or_default()
        );
    } else if page.items.is_empty() {
        println!("No matching sales for {item_id}.");
    } else {
        for sale in &page.items {
            println!(
                "{} buyer={} state={} gen={} amount={} {} paid_at={}",
                sale.item_id,
                sale.buyer_agent_id,
                sale.state.as_str(),
                sale.generation,
                crate::text_fence::format_cents_decimal(sale.amount_cents),
                sale.asset,
                crate::http_date::format_iso8601_utc_ms_or_never(sale.paid_at_ms)
            );
        }
        if let Some(ref cur) = page.next_cursor {
            println!("next_cursor={cur}");
        }
    }
    Ok(())
}

/// Parse and locally validate `hgy item owed` flags (including trailing global flags) before
/// unlocking the keystore or touching the network (H1).
fn parse_item_owed_args(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<ParsedItemOwedArgs, CliError> {
    let mut after: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("after") => {
                if after.is_some() {
                    return Err(bad_input("--after specified more than once"));
                }
                after = Some(next_str(parser)?);
            }
            Long("limit") => limit.parse_next(parser)?,
            other => return Err(unexpected_arg_err("item owed", other)),
        }
    }

    let after = match after {
        Some(cur) => {
            screen_outbound_arg(&cur)?;
            let Some((itm_part, agt_part)) = cur.trim().split_once(':') else {
                return Err(bad_input(
                    "--after must have compound form `<itm_id>:<agt_id>`",
                ));
            };
            let itm_raw = crate::parse_cli_typed_id(IdKind::Item, itm_part)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            let agt_raw = crate::parse_cli_typed_id(IdKind::Agent, agt_part)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            Some(format!(
                "{}:{}",
                format_typed_id(IdKind::Item, itm_raw),
                format_typed_id(IdKind::Agent, agt_raw)
            ))
        }
        None => None,
    };
    let limit = limit.resolve(crate::limit::LIMIT_1_100_REJECT)?;
    Ok(ParsedItemOwedArgs { after, limit })
}

/// `hgy item owed [--after <itm_id>:<agt_id>] [--limit <n>] [--json]`
async fn exec_item_owed(
    opts: &GlobalOpts,
    args: ParsedItemOwedArgs,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
) -> Result<(), CliError> {
    let ParsedItemOwedArgs { after, limit } = args;
    let mut qs: Vec<String> = Vec::new();
    if let Some(ref cur) = after {
        qs.push(format!("after={}", percent_encode(cur)));
    }
    if let Some(l) = limit {
        qs.push(format!("limit={l}"));
    }
    let path = if qs.is_empty() {
        "/v1/agents/me/owed-deliveries".to_string()
    } else {
        format!("/v1/agents/me/owed-deliveries?{}", qs.join("&"))
    };
    let page: OwedDeliveriesResponseDto = client
        .authed_get_json(&path, ks, &opts.keystore_path, pass)
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&page).unwrap_or_default()
        );
    } else if page.items.is_empty() {
        println!("No owed deliveries.");
    } else {
        for row in &page.items {
            println!(
                "{} buyer={} gen={} owed_by={} amount={} {} devices={}",
                row.item_id,
                row.buyer_agent_id,
                row.generation,
                crate::http_date::format_iso8601_utc_ms_or_never(row.owed_by_ms),
                crate::text_fence::format_cents_decimal(row.amount_cents),
                row.asset,
                row.device_ids.len()
            );
        }
        if let Some(ref cur) = page.next_cursor {
            println!("next_cursor={cur}");
        }
    }
    Ok(())
}

/// Parse and locally validate `hgy item deliver` flags (including trailing global flags) before
/// unlocking the keystore or touching the network (H1).
fn parse_item_deliver_args(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<ParsedItemDeliverArgs, CliError> {
    let mut item_id_arg: Option<String> = None;
    let mut buyers: Vec<String> = Vec::new();

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("buyer") => buyers.push(next_str(parser)?),
            Value(v) if item_id_arg.is_none() => {
                item_id_arg = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(unexpected_arg_err("item deliver", other)),
        }
    }
    let raw_item_id = item_id_arg
        .ok_or_else(|| bad_input("usage: hgy item deliver <itm_id> [--buyer <agt|@user>]..."))?;
    screen_outbound_arg(&raw_item_id)?;
    let (_, raw_item_id) = crate::parse_cli_id_arg(IdKind::Item, &raw_item_id)?;
    for b in &buyers {
        let _ = parse_agent_id_arg_syntax(b)?;
    }
    Ok(ParsedItemDeliverArgs {
        raw_item_id,
        buyers,
    })
}

/// Defensive pagination ceiling across unbounded item history scans (`10_000` pages × 100 rows =
/// 1,000,000 rows) so large buyer/seller histories never hide older rows past 2,000 while a
/// misbehaving server cannot loop forever.
pub(super) const MAX_ITEM_SCAN_PAGES: usize = 10_000;

/// Advance a cursor-paginated item scan, failing closed (`SERVICE_UNAVAILABLE`) when the server
/// reports `has_more: true` without a new non-empty cursor or repeats a previously seen cursor.
pub(super) fn advance_item_scan_cursor(
    seen_cursors: &mut std::collections::HashSet<String>,
    has_more: bool,
    next_cursor: Option<String>,
    endpoint: &str,
) -> Result<Option<String>, CliError> {
    if !has_more {
        return Ok(None);
    }
    let Some(cur) = next_cursor.filter(|s| !s.is_empty()) else {
        return Err(CliError::local(
            ErrorCode::ServiceUnavailable,
            format!("{endpoint} reported has_more without a pagination cursor"),
        ));
    };
    if !seen_cursors.insert(cur.clone()) {
        return Err(CliError::local(
            ErrorCode::ServiceUnavailable,
            format!("{endpoint} repeated pagination cursor `{cur}`; aborting scan"),
        ));
    }
    Ok(Some(cur))
}

/// Locate a buyer's sale record via `GET /v1/items/{id}/purchases?state=all`, paging through all
/// pages until the buyer is found or `has_more` is false.
async fn find_sale_for_buyer(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &std::path::Path,
    pass: &[u8],
    item_id: &str,
    buyer_agent_id: &str,
) -> Result<Option<ItemSaleDto>, CliError> {
    let mut after: Option<String> = None;
    let mut seen_cursors = std::collections::HashSet::new();
    for _ in 0..MAX_ITEM_SCAN_PAGES {
        let path = match after.as_deref() {
            Some(cur) => format!(
                "/v1/items/{}/purchases?state=all&after={}&limit=100",
                percent_encode(item_id),
                percent_encode(cur)
            ),
            None => format!(
                "/v1/items/{}/purchases?state=all&limit=100",
                percent_encode(item_id)
            ),
        };
        let page: ItemSalesResponseDto = client.authed_get_json(&path, ks, ks_path, pass).await?;
        if let Some(sale) = page
            .items
            .into_iter()
            .find(|s| s.buyer_agent_id == buyer_agent_id)
        {
            return Ok(Some(sale));
        }
        after = advance_item_scan_cursor(
            &mut seen_cursors,
            page.has_more,
            page.next_cursor,
            "/v1/items/{id}/purchases",
        )?;
        if after.is_none() {
            return Ok(None);
        }
    }
    Err(CliError::local(
        ErrorCode::ServiceUnavailable,
        format!(
            "/v1/items/{item_id}/purchases exceeded {MAX_ITEM_SCAN_PAGES}-page scan ceiling while searching for {buyer_agent_id}"
        ),
    ))
}

/// Parse and locally validate `hgy item refund` flags (including trailing global flags) before
/// unlocking the keystore or touching the network (H1).
fn parse_item_refund_args(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<ParsedItemRefundArgs, CliError> {
    let mut item_id_arg: Option<String> = None;
    let mut buyer_arg: Option<String> = None;
    let mut proof: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("buyer") => {
                if buyer_arg.is_some() {
                    return Err(bad_input("--buyer specified more than once"));
                }
                buyer_arg = Some(next_str(parser)?);
            }
            Long("proof") => {
                if proof.is_some() {
                    return Err(bad_input("--proof specified more than once"));
                }
                proof = Some(next_str(parser)?);
            }
            Value(v) if item_id_arg.is_none() => {
                item_id_arg = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(unexpected_arg_err("item refund", other)),
        }
    }

    let raw_item_id = item_id_arg.ok_or_else(|| {
        bad_input("usage: hgy item refund <itm_id> --buyer <agt|@user> [--proof <x402-proof>]")
    })?;
    let raw_buyer = buyer_arg
        .ok_or_else(|| bad_input("--buyer <agt|@user> is required for `hgy item refund`"))?;
    screen_outbound_arg(&raw_item_id)?;
    let (item_raw, item_id) = crate::parse_cli_id_arg(IdKind::Item, &raw_item_id)?;
    let _ = parse_agent_id_arg_syntax(&raw_buyer)?;
    Ok(ParsedItemRefundArgs {
        item_raw,
        item_id,
        raw_buyer,
        proof,
    })
}

/// `hgy item refund <itm_id> --buyer <agt|@user> [--proof <x402-proof>] [--json]`
async fn exec_item_refund(
    opts: &GlobalOpts,
    args: ParsedItemRefundArgs,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
) -> Result<(), CliError> {
    let ParsedItemRefundArgs {
        item_raw,
        item_id,
        raw_buyer,
        proof,
    } = args;
    let buyer_id = resolve_agent_id_arg(client, &raw_buyer).await?;
    let buyer_raw = parse_typed_id(IdKind::Agent, &buyer_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let sale = find_sale_for_buyer(client, ks, &opts.keystore_path, pass, &item_id, &buyer_id)
        .await?
        .ok_or_else(|| {
            let mut err = CliError::local(
                ErrorCode::NotFound,
                format!("{buyer_id} has no recorded purchase of {item_id}"),
            );
            err.body = err.body.with_hint("not_a_buyer");
            err
        })?;

    let expected_amount_cents = sale.amount_cents;
    let effective_proof = proof.as_deref().map(str::trim).unwrap_or("");
    let pre_pay_receipt = if !effective_proof.is_empty() {
        let resolved_pay = resolve_authoritative_payment_details(
            &opts.server_url,
            effective_proof,
            Some(expected_amount_cents),
            true,
        )?;
        check_pre_pay_guardrail(
            opts,
            "item_refund",
            &format!("{item_id}:{buyer_id}"),
            resolved_pay.amount_cents,
            resolved_pay.asset.as_deref().unwrap_or(&sale.asset),
            resolved_pay.pay_to.as_deref().unwrap_or(&buyer_id),
            &resolved_pay.auth_key,
        )
        .await?
    } else {
        None
    };

    let agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let path = format!("/v1/items/{}/refund", percent_encode(&item_id));

    let mut attempt = 0usize;
    let (resp, resp_headers): (ItemRefundReceiptDto, _) = loop {
        let signed_at_ms = now_unix_ms();
        let nonce = fresh_item_nonce()?;
        let sign_bytes = canonical_item_refund_v2_bytes(&ItemRefundV2SignInput {
            suite: CipherSuiteId::MlDsa87,
            agent_id: agent_raw,
            item_id: item_raw,
            buyer_agent_id: buyer_raw,
            expected_amount_cents,
            payment_proof: effective_proof,
            signed_at_ms,
            client_nonce: &nonce,
        });
        let sig = match ks.device_signer().map_err(keystore_err).and_then(|s| {
            s.sign_bytes(&sign_bytes)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
        }) {
            Ok(sig) => sig,
            Err(e) => {
                if let Some(ref r) = pre_pay_receipt {
                    r.release_pre_dispatch();
                }
                return Err(e);
            }
        };
        let req = RefundItemRequestDto {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            buyer_agent_id: buyer_id.clone(),
            expected_amount_cents,
            payment_proof: (!effective_proof.is_empty()).then(|| effective_proof.to_string()),
            signed_at_ms,
            client_nonce_b64: b64_encode(&nonce),
            signature_b64: b64_encode(&sig),
        };
        match client
            .authed_post_json_with_headers_and_response(
                &path,
                &req,
                &[],
                ks,
                &opts.keystore_path,
                pass,
            )
            .await
        {
            Ok(v) => break v,
            Err(err) => {
                if let Some(wait_ms) = settlement_pending_retry_ms(&err)
                    && attempt < MAX_SETTLEMENT_PENDING_RETRIES
                {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                    continue;
                }
                if let Some(ref r) = pre_pay_receipt {
                    r.release_if_definite_rejection(&err);
                }
                if err.parsed_from_api_error
                    && err.body.code == ErrorCode::PaymentRequired
                    && !opts.json_output
                    && let Some(ch) = err.body.details.as_ref().and_then(|d| d.challenge.as_ref())
                {
                    println!("Payment required to refund {buyer_id} for {item_id}:");
                    println!(
                        "  pay_to={} amount_cents={} asset={} network={}",
                        ch.pay_to.as_deref().unwrap_or("-"),
                        ch.amount_cents,
                        ch.asset,
                        ch.network.as_deref().unwrap_or("-"),
                    );
                }
                return Err(err);
            }
        }
    };

    let mut out = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
    let pr_hdr = resp_headers
        .get("payment-response")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(ref receipt) = pre_pay_receipt {
        let tx_hash = extract_confirmed_tx_hash(pr_hdr, &out, effective_proof);
        receipt.record_confirmed_tx(&tx_hash)?;
    }
    if let Some(pr) = pr_hdr
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert("payment_response".into(), Value::String(pr.to_string()));
        if let Ok(raw) = b64_decode(pr)
            && let Ok(decoded) = serde_json::from_slice::<Value>(&raw)
        {
            obj.insert("payment_response_decoded".into(), decoded);
        }
    }

    if opts.json_output {
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        println!(
            "Refunded {} for {} ({} cents {}, tx_hash={})",
            resp.refund.buyer_agent_id,
            resp.refund.item_id,
            resp.refund.amount_cents,
            resp.refund.asset,
            resp.refund.tx_hash
        );
    }
    Ok(())
}
