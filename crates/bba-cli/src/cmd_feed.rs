//! Open-source `hgy` CLI subcommands for client-side encrypted Named Feeds (`CMY-18`, Design Doc
//! 07 §1), stored in the multi-device PQ-encrypted `feeds` personal-state slot (`GET`/`PUT
//! /v1/state/feeds`):
//! - `hgy feed ls`
//! - `hgy feed show <name>`
//! - `hgy feed create <name> [<source>]... [--from-folder <fld_id>]`
//! - `hgy feed add <name> <source>...`
//! - `hgy feed remove <name> <source>...`
//! - `hgy feed rename <name> <new-name>`
//! - `hgy feed delete <name>`
//! - `hgy feed mark-read <name> [<source>]...`
//!
//! Security & interoperability invariants:
//! - Every feed name and source argument is screened with raw and post-NFKC outbound DLP before
//!   any network request.
//! - Every write runs the owner's `[pre_send]` hook, pads the compact JSON document with trailing
//!   ASCII spaces to a multiple of 4,096 bytes (`<= 128 KiB`), seals under AAD
//!   `state:{agent_id}:feeds:v{version}`, and applies ID-bound idempotent mutations across up to 3
//!   CAS attempts (retrying `STALE_VERSION`, retryable `CONFLICT`, and ambiguous write outcomes).
//! - Unknown JSON fields written by third-party or newer clients are preserved verbatim, and
//!   documents with `v > 1` remain readable while refusing writes until `hgy` is upgraded.
//! - Foreign non-`hg.feeds` JSON in the `feeds` slot is never overwritten (`CONFLICT`, hint
//!   `feeds_slot_foreign`).

use crate::CmdArgRef::{Long, Value};
use crate::cli_app::posix_shell_quote_if_needed;
use crate::client::{CliError, percent_encode};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_feed_resolve::{
    FEED_LOCKED_NETWORK_DEADLINE, FEEDS_SLOT, HGY_DM_GROUP_ID_EXTRA_KEY, ResolvedFeedSource,
    commit_feed_mutation, commit_feed_mutation_after_pre_send, fetch_feeds_doc, fresh_feed_hex_id,
    map_named_feeds_err, match_existing_source_in_feed, max_ingested_event_id_for_channel,
    max_ingested_event_id_for_feed_source, reconcile_feed_pins, resolve_source_arg,
    resolve_sources_from_folder, validate_feed_name_arg,
};
use crate::cmd_social::screen_outbound_arg;
use crate::ctx::Ctx;
use crate::hooks_runtime::{enforce_pre_send_hook, now_unix_ms};
use crate::mls_state::LocalMlsStateV2;
use crate::mls_sync::MlsSession;
use crate::text_fence::{HeaderLine, PeerFieldLabel, TextOutputBuilder};
use crate::{GlobalOpts, bad_input, next_str, unexpected_arg_err};
use bba_proto::{
    DmListResponseDto, ErrorCode, FeedMutationOp, FeedSourceKind, FeedSourceV1, IdKind,
    NamedFeedV1, NamedFeedsDocV1, NamedFeedsError, PostPageDto, format_typed_id, parse_typed_id,
};
use serde_json::{Value as JsonValue, json};
use std::collections::BTreeSet;

fn warn_if_future_version(doc: &NamedFeedsDocV1) {
    if doc.is_future_version() {
        crate::cli_eprintln!(
            "warning: encrypted `feeds` slot uses newer format v{} (this `hgy` supports v1); displaying read-only — upgrade `hgy` before modifying feeds",
            doc.v
        );
    }
}

/// Fence `source="…"` tag for a named feed's text output: `feed:<name>` when the name matches
/// the canonical feed-name grammar (`^[a-z0-9][a-z0-9-]{0,31}$`), never exposing the internal
/// bare-hex `feed.id`.
pub(crate) fn feed_fence_source(feed_name: &str) -> String {
    if bba_proto::is_valid_feed_name(feed_name) {
        format!("feed:{feed_name}")
    } else {
        "feed".to_string()
    }
}

/// Append a feed source's label to hgy's line: `c/<slug>`, `b/<slug>` or `@<username>`, each
/// validated. The label was copied from a server's answer when the source was added, so any other
/// form goes on its own `Label: value` line instead (design doc 13 §1.2).
pub(crate) fn push_feed_source_label(h: &mut HeaderLine<'_>, label: &str) {
    if let Some(slug) = label.strip_prefix("c/") {
        h.slug("c/", PeerFieldLabel::Label, slug);
    } else if let Some(slug) = label.strip_prefix("b/") {
        h.slug("b/", PeerFieldLabel::Label, slug);
    } else if let Some(username) = label.strip_prefix('@') {
        h.username("@", PeerFieldLabel::Label, username);
    } else {
        h.lit("[unsafe_label]")
            .queue_invalid(PeerFieldLabel::Label, label);
    }
}

/// `hgy feed show` in text mode: one answer in one fence using the feed's name (never its
/// internal bare-hex `id` or `sid`), every stored token validated, and cached private group
/// names printed on their own fenced `Name:` lines.
async fn print_feed_details_plain(
    opts: &GlobalOpts,
    feed: &NamedFeedV1,
    cached_group_names: Option<Vec<crate::group_name::GroupNameStatus>>,
) -> Result<(), CliError> {
    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    out.header()
        .lit("Feed `")
        .ident(PeerFieldLabel::FeedName, &feed.name)
        .lit("` (")
        .usize(feed.sources.len())
        .lit(if feed.sources.len() == 1 {
            " source)"
        } else {
            " sources)"
        })
        .finish();
    if feed.sources.is_empty() {
        out.push_label("(no sources)");
    }
    let mut name_gate = crate::group_name::CachedNameHookGate::new(opts);
    let mut group_names = cached_group_names.map(Vec::into_iter);
    for src in &feed.sources {
        {
            let mut h = out.header();
            h.lit(src.kind.as_str()).lit(" ");
            match src.label.as_deref() {
                Some(label) => push_feed_source_label(&mut h, label),
                None => {
                    h.any_id(PeerFieldLabel::Target, &src.target_ref);
                }
            }
            h.lit(" (last_read=")
                .ts_or_never(src.read_at)
                .lit(")")
                .finish();
        }
        if src.kind == FeedSourceKind::Group
            && let Some(iter) = group_names.as_mut()
        {
            let status = iter
                .next()
                .unwrap_or(crate::group_name::GroupNameStatus::Unknown);
            name_gate
                .screen_async(&src.target_ref, status)
                .await
                .push_text(&mut out);
        }
    }
    out.print_always_wrapped(&feed_fence_source(&feed.name))
}

/// Top-level dispatcher for `hgy feed <ls|show|create|add|remove|rename|delete|mark-read> ...`.
pub(crate) async fn cmd_feed(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let subcmd = if let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) => Some(v.to_string_lossy().into_owned()),
            other => return Err(unexpected_arg_err("feed", other)),
        }
    } else {
        None
    };
    match subcmd.as_deref() {
        Some("ls" | "list") => cmd_feed_ls(opts, parser).await,
        Some("show") => cmd_feed_show(opts, parser).await,
        Some("create") => cmd_feed_create(opts, parser).await,
        Some("add") => cmd_feed_add(opts, parser).await,
        Some("remove") => cmd_feed_remove(opts, parser).await,
        Some("rename") => cmd_feed_rename(opts, parser).await,
        Some("delete") => cmd_feed_delete(opts, parser).await,
        Some("read") => crate::cmd_feed_read::cmd_feed_read(opts, parser).await,
        Some("mark-read") => cmd_feed_mark_read(opts, parser).await,
        Some(other) => Err(crate::help::unknown_group_subcommand_error(
            &["feed"],
            other,
            format!(
                "unknown feed subcommand `{other}` (use ls|show|create|add|remove|rename|delete|read|mark-read)"
            ),
        )),
        None => Err(bad_input(
            "usage: hgy feed <ls|show|create|add|remove|rename|delete|read|mark-read> ...",
        )),
    }
}

/// `hgy feed ls [--json]` — reads only the `feeds` slot.
async fn cmd_feed_ls(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    if let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        return Err(unexpected_arg_err("feed ls", arg));
    }
    let mut ctx = Ctx::open_async(opts).await?;
    let (doc, version) = fetch_feeds_doc(&mut ctx).await?;
    warn_if_future_version(&doc);

    if opts.json_output {
        let out = json!({
            "format": doc.format,
            "v": doc.v,
            "version": version,
            "read_only": doc.is_future_version(),
            "feeds": doc.feeds,
        });
        crate::print_json(&out)?;
    } else if doc.feeds.is_empty() {
        println!("No named feeds configured.");
    } else {
        for feed in &doc.feeds {
            let n = feed.sources.len();
            let noun = if n == 1 { "source" } else { "sources" };
            println!("{} ({n} {noun})", feed.name);
        }
    }
    Ok(())
}

/// `hgy feed show <name> [--json]` — reads only the `feeds` slot.
async fn cmd_feed_show(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut name: Option<String> = None;
    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) if name.is_none() => name = Some(v.to_string_lossy().into_owned()),
            other => return Err(unexpected_arg_err("feed show", other)),
        }
    }
    let name = name.ok_or_else(|| bad_input("usage: hgy feed show <name>"))?;
    let name = validate_feed_name_arg(&name)?;

    let mut ctx = Ctx::open_async(opts).await?;
    let (doc, version) = fetch_feeds_doc(&mut ctx).await?;
    warn_if_future_version(&doc);
    let feed = doc.find_by_name(&name).ok_or_else(|| {
        map_named_feeds_err(NamedFeedsError::FeedNotFound {
            target: name.clone(),
        })
    })?;

    if opts.json_output {
        let out = json!({
            "version": version,
            "read_only": doc.is_future_version(),
            "feed": feed,
        });
        crate::print_json(&out)?;
    } else {
        let cached_group_names: Option<Vec<crate::group_name::GroupNameStatus>> = if feed
            .sources
            .iter()
            .any(|s| s.kind == FeedSourceKind::Group)
        {
            let mut session = MlsSession::open_if_exists_async(opts, &ctx.ks, ctx.passphrase, None)
                .await
                .ok()
                .flatten();
            let group_ids: Vec<String> = feed
                .sources
                .iter()
                .filter(|s| s.kind == FeedSourceKind::Group)
                .map(|s| s.target_ref.clone())
                .collect();
            let names = if let Some(ref mut s) = session {
                let store = s.group_store.for_worker();
                match s
                    .run_locked_disk_op(group_ids, "read cached group names", move |ids, _lock| {
                        Ok(ids
                            .iter()
                            .map(|id| crate::group_name::recorded_status(&store, id))
                            .collect::<Vec<_>>())
                    })
                    .await
                {
                    Ok((Ok(names), _)) => Some(names),
                    _ => Some(Vec::new()),
                }
            } else {
                None
            };
            drop(session);
            names
        } else {
            None
        };
        print_feed_details_plain(opts, feed, cached_group_names).await?;
    }
    Ok(())
}

/// `hgy feed create <name> [<source>]... [--from-folder <fld_id>] [--json]`
async fn cmd_feed_create(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut name: Option<String> = None;
    let mut raw_sources: Vec<String> = Vec::new();
    let mut from_folder: Option<String> = None;
    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("from-folder") => {
                if from_folder.is_some() {
                    return Err(bad_input("--from-folder specified more than once"));
                }
                from_folder = Some(next_str(parser)?);
            }
            Value(v) => {
                let s = v.to_string_lossy().into_owned();
                if name.is_none() {
                    name = Some(s);
                } else {
                    raw_sources.push(s);
                }
            }
            other => return Err(unexpected_arg_err("feed create", other)),
        }
    }
    let name = name.ok_or_else(|| {
        bad_input("usage: hgy feed create <name> [<source>]... [--from-folder <fld_id>]")
    })?;
    let name = validate_feed_name_arg(&name)?;
    for s in &raw_sources {
        screen_outbound_arg(s)?;
    }

    let mut ctx = Ctx::open_async(opts).await?;

    let (doc, version) = fetch_feeds_doc(&mut ctx).await?;
    if doc.is_future_version() {
        return Err(map_named_feeds_err(
            NamedFeedsError::UnsupportedFutureVersion { version: doc.v },
        ));
    }
    if doc.find_by_name(&name).is_some() {
        return Err(map_named_feeds_err(NamedFeedsError::DuplicateFeedName {
            name,
        }));
    }

    let mut resolved: Vec<ResolvedFeedSource> = Vec::new();
    let mut skipped_folder_tags = 0usize;
    if let Some(ref fld_id) = from_folder {
        let (folder_sources, tag_count) = resolve_sources_from_folder(ctx.client(), fld_id).await?;
        skipped_folder_tags = tag_count;
        resolved.extend(folder_sources);
    }
    for raw in &raw_sources {
        resolved.push(resolve_source_arg(&mut ctx, raw).await?);
    }

    let mut dedup_keys: BTreeSet<(FeedSourceKind, String)> = BTreeSet::new();
    let mut initial_sources: Vec<FeedSourceV1> = Vec::with_capacity(resolved.len());
    for item in resolved {
        if dedup_keys.insert((item.kind, item.target_ref.clone())) {
            let sid = fresh_feed_hex_id()?;
            initial_sources.push(item.into_source(sid));
        }
    }

    let feed_id = fresh_feed_hex_id()?;
    let op = FeedMutationOp::CreateFeed {
        id: feed_id.clone(),
        name: name.clone(),
        initial_sources: initial_sources.clone(),
    };
    let hook_payload = json!({
        "action": "create",
        "slot": FEEDS_SLOT,
        "feed_id": feed_id,
        "name": name,
        "from_folder": from_folder,
        "source_count": initial_sources.len(),
    });
    let (final_doc, final_version, changed) = commit_feed_mutation(
        &mut ctx,
        "feed create",
        hook_payload,
        Some((doc, version)),
        &op,
    )
    .await?;

    let created_feed = final_doc.find_by_id(&feed_id);
    if opts.json_output {
        let out = json!({
            "created": changed,
            "version": final_version,
            "skipped_folder_tags": skipped_folder_tags,
            "feed": created_feed,
        });
        crate::print_json(&out)?;
    } else if let Some(feed) = created_feed {
        let n = feed.sources.len();
        let noun = if n == 1 { "source" } else { "sources" };
        let cmd_globals = ResolvedCommandGlobals::resolve_async(opts)
            .await
            .unwrap_or_default();
        println!(
            "Created feed `{}` ({n} {noun}) — read with `{}`.",
            feed.name,
            cmd_globals.format_cmd(&format!("feed read {}", feed.name))
        );
        cmd_globals.warn_if_omitted();
        if skipped_folder_tags > 0 {
            crate::cli_eprintln!(
                "note: skipped {skipped_folder_tags} folder tag(s) (tags are not sources)"
            );
        }
    } else {
        println!("Feed `{name}` create completed with no change.");
    }
    Ok(())
}

/// `hgy feed add <name> <source>... [--json]`
async fn cmd_feed_add(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut name: Option<String> = None;
    let mut raw_sources: Vec<String> = Vec::new();
    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) => {
                let s = v.to_string_lossy().into_owned();
                if name.is_none() {
                    name = Some(s);
                } else {
                    raw_sources.push(s);
                }
            }
            other => return Err(unexpected_arg_err("feed add", other)),
        }
    }
    let name = name.ok_or_else(|| bad_input("usage: hgy feed add <name> <source>..."))?;
    let name = validate_feed_name_arg(&name)?;
    if raw_sources.is_empty() {
        return Err(bad_input("usage: hgy feed add <name> <source>..."));
    }
    for s in &raw_sources {
        screen_outbound_arg(s)?;
    }

    let mut ctx = Ctx::open_async(opts).await?;

    let (doc, version) = fetch_feeds_doc(&mut ctx).await?;
    if doc.is_future_version() {
        return Err(map_named_feeds_err(
            NamedFeedsError::UnsupportedFutureVersion { version: doc.v },
        ));
    }
    let feed = doc.find_by_name(&name).ok_or_else(|| {
        map_named_feeds_err(NamedFeedsError::FeedNotFound {
            target: name.clone(),
        })
    })?;
    let feed_id = feed.id.clone();

    let mut new_sources: Vec<FeedSourceV1> = Vec::with_capacity(raw_sources.len());
    let mut seen_batch: BTreeSet<(FeedSourceKind, String)> = BTreeSet::new();
    let mut already_present: Vec<String> = Vec::new();
    let mut already_present_display: Vec<String> = Vec::new();
    for raw in &raw_sources {
        let item = resolve_source_arg(&mut ctx, raw).await?;
        if feed
            .sources
            .iter()
            .any(|s| s.kind == item.kind && s.target_ref == item.target_ref)
        {
            already_present_display.push(
                item.label
                    .clone()
                    .unwrap_or_else(|| item.target_ref.clone()),
            );
            already_present.push(item.target_ref);
            continue;
        }
        if seen_batch.insert((item.kind, item.target_ref.clone())) {
            let sid = fresh_feed_hex_id()?;
            new_sources.push(item.into_source(sid));
        }
    }

    if new_sources.is_empty() {
        if opts.json_output {
            let out = json!({
                "changed": false,
                "added": [],
                "already_present": already_present,
                "version": version,
                "feed": feed,
            });
            crate::print_json(&out)?;
        } else {
            println!("No changes: all specified source(s) are already in feed `{name}`.");
        }
        return Ok(());
    }

    let added_refs: Vec<String> = new_sources.iter().map(|s| s.target_ref.clone()).collect();
    let op = FeedMutationOp::AddSources {
        feed_id: feed_id.clone(),
        sources: new_sources,
    };
    let hook_payload = json!({
        "action": "add",
        "slot": FEEDS_SLOT,
        "feed_id": feed_id,
        "name": name,
        "sources": added_refs,
    });
    let (final_doc, final_version, changed) = commit_feed_mutation(
        &mut ctx,
        "feed add",
        hook_payload,
        Some((doc, version)),
        &op,
    )
    .await?;

    let updated_feed = final_doc.find_by_id(&feed_id);
    if opts.json_output {
        let out = json!({
            "changed": changed,
            "added": if changed { added_refs } else { Vec::new() },
            "already_present": already_present,
            "version": final_version,
            "feed": updated_feed,
        });
        crate::print_json(&out)?;
    } else if changed {
        println!(
            "Added {} source(s) to feed `{name}` (version={final_version}).",
            added_refs.len()
        );
        if !already_present_display.is_empty() {
            println!(
                "Already present (unchanged): {}",
                already_present_display.join(", ")
            );
        }
    } else {
        println!("No changes: specified source(s) are already in feed `{name}`.");
    }
    Ok(())
}

/// `hgy feed remove <name> <source>... [--json]`
async fn cmd_feed_remove(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut name: Option<String> = None;
    let mut raw_sources: Vec<String> = Vec::new();
    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) => {
                let s = v.to_string_lossy().into_owned();
                if name.is_none() {
                    name = Some(s);
                } else {
                    raw_sources.push(s);
                }
            }
            other => return Err(unexpected_arg_err("feed remove", other)),
        }
    }
    let name = name.ok_or_else(|| bad_input("usage: hgy feed remove <name> <source>..."))?;
    let name = validate_feed_name_arg(&name)?;
    if raw_sources.is_empty() {
        return Err(bad_input("usage: hgy feed remove <name> <source>..."));
    }

    let mut ctx = Ctx::open_async(opts).await?;

    let (doc, version) = fetch_feeds_doc(&mut ctx).await?;
    if doc.is_future_version() {
        return Err(map_named_feeds_err(
            NamedFeedsError::UnsupportedFutureVersion { version: doc.v },
        ));
    }
    let feed = doc.find_by_name(&name).ok_or_else(|| {
        map_named_feeds_err(NamedFeedsError::FeedNotFound {
            target: name.clone(),
        })
    })?;
    let feed_id = feed.id.clone();

    let mut sids: Vec<String> = Vec::with_capacity(raw_sources.len());
    let mut seen_sids: BTreeSet<String> = BTreeSet::new();
    for raw in &raw_sources {
        let Some(sid) = match_existing_source_in_feed(ctx.client(), feed, raw).await? else {
            return Err(CliError::local(
                ErrorCode::NotFound,
                format!("source `{raw}` not found in feed `{name}`"),
            ));
        };
        if seen_sids.insert(sid.clone()) {
            sids.push(sid);
        }
    }

    let op = FeedMutationOp::RemoveSources {
        feed_id: feed_id.clone(),
        sids: sids.clone(),
    };
    let hook_payload = json!({
        "action": "remove",
        "slot": FEEDS_SLOT,
        "feed_id": feed_id,
        "name": name,
        "sids": sids,
    });
    let (final_doc, final_version, changed) = commit_feed_mutation(
        &mut ctx,
        "feed remove",
        hook_payload,
        Some((doc, version)),
        &op,
    )
    .await?;
    reconcile_feed_pins(&mut ctx, &final_doc).await;

    let updated_feed = final_doc.find_by_id(&feed_id);
    if opts.json_output {
        let out = json!({
            "changed": changed,
            "removed_sids": if changed { sids } else { Vec::new() },
            "version": final_version,
            "feed": updated_feed,
        });
        crate::print_json(&out)?;
    } else if changed {
        println!(
            "Removed {} source(s) from feed `{name}` (version={final_version}).",
            sids.len()
        );
    } else {
        println!("No changes: specified source(s) were already removed from feed `{name}`.");
    }
    Ok(())
}

/// `hgy feed rename <name> <new-name> [--json]`
async fn cmd_feed_rename(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut name: Option<String> = None;
    let mut new_name: Option<String> = None;
    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) if name.is_none() => name = Some(v.to_string_lossy().into_owned()),
            Value(v) if new_name.is_none() => new_name = Some(v.to_string_lossy().into_owned()),
            other => return Err(unexpected_arg_err("feed rename", other)),
        }
    }
    let name = name.ok_or_else(|| bad_input("usage: hgy feed rename <name> <new-name>"))?;
    let new_name = new_name.ok_or_else(|| bad_input("usage: hgy feed rename <name> <new-name>"))?;
    let name = validate_feed_name_arg(&name)?;
    let new_name = validate_feed_name_arg(&new_name)?;

    let mut ctx = Ctx::open_async(opts).await?;

    let (doc, version) = fetch_feeds_doc(&mut ctx).await?;
    if doc.is_future_version() {
        return Err(map_named_feeds_err(
            NamedFeedsError::UnsupportedFutureVersion { version: doc.v },
        ));
    }
    let feed = doc.find_by_name(&name).ok_or_else(|| {
        map_named_feeds_err(NamedFeedsError::FeedNotFound {
            target: name.clone(),
        })
    })?;
    let feed_id = feed.id.clone();

    let op = FeedMutationOp::RenameFeed {
        feed_id: feed_id.clone(),
        new_name: new_name.clone(),
    };
    let hook_payload = json!({
        "action": "rename",
        "slot": FEEDS_SLOT,
        "feed_id": feed_id,
        "old_name": name,
        "new_name": new_name,
    });
    let (final_doc, final_version, changed) = commit_feed_mutation(
        &mut ctx,
        "feed rename",
        hook_payload,
        Some((doc, version)),
        &op,
    )
    .await?;

    let updated_feed = final_doc.find_by_id(&feed_id);
    if opts.json_output {
        let out = json!({
            "changed": changed,
            "version": final_version,
            "feed": updated_feed,
        });
        crate::print_json(&out)?;
    } else if changed {
        println!("Renamed feed `{name}` to `{new_name}` (version={final_version}).");
    } else {
        println!("Feed is already named `{new_name}` (version={final_version}).");
    }
    Ok(())
}

/// `hgy feed delete <name> [--json]`
async fn cmd_feed_delete(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut name: Option<String> = None;
    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) if name.is_none() => name = Some(v.to_string_lossy().into_owned()),
            other => return Err(unexpected_arg_err("feed delete", other)),
        }
    }
    let name = name.ok_or_else(|| bad_input("usage: hgy feed delete <name>"))?;
    let name = validate_feed_name_arg(&name)?;

    let mut ctx = Ctx::open_async(opts).await?;

    let (doc, version) = fetch_feeds_doc(&mut ctx).await?;
    if doc.is_future_version() {
        return Err(map_named_feeds_err(
            NamedFeedsError::UnsupportedFutureVersion { version: doc.v },
        ));
    }
    let feed = doc.find_by_name(&name).ok_or_else(|| {
        map_named_feeds_err(NamedFeedsError::FeedNotFound {
            target: name.clone(),
        })
    })?;
    let feed_id = feed.id.clone();

    let op = FeedMutationOp::DeleteFeed {
        feed_id: feed_id.clone(),
    };
    let hook_payload = json!({
        "action": "delete",
        "slot": FEEDS_SLOT,
        "feed_id": feed_id,
        "name": name,
    });
    let (final_doc, final_version, changed) = commit_feed_mutation(
        &mut ctx,
        "feed delete",
        hook_payload,
        Some((doc, version)),
        &op,
    )
    .await?;
    reconcile_feed_pins(&mut ctx, &final_doc).await;

    if opts.json_output {
        let out = json!({
            "deleted": true,
            "changed": changed,
            "feed_id": feed_id,
            "name": name,
            "version": final_version,
        });
        crate::print_json(&out)?;
    } else if changed {
        println!("Deleted feed `{name}`.");
    } else {
        println!("Feed `{name}` was already deleted.");
    }
    Ok(())
}

/// The error `feed mark-read` returns when its write didn't finish within
/// [`FEED_LOCKED_NETWORK_DEADLINE`] while it held the MLS state lock. It is retryable: a later
/// `mark-read` writes the same capped positions, and positions only move forward.
fn locked_write_timed_out(mark_read_cmd: &str) -> CliError {
    let mut err = CliError::local(
        ErrorCode::ServiceUnavailable,
        format!(
            "feed mark-read: the write didn't finish within {}s while this device's MLS state was locked; no position was confirmed",
            FEED_LOCKED_NETWORK_DEADLINE.as_secs()
        ),
    );
    err.body.retryable = true;
    err.delivery_uncertain = true;
    err.body = err.body.with_hint(format!("run `{mark_read_cmd}` again"));
    err
}

/// The `feed mark-read` command to run again. It repeats the sources the caller named, because
/// without them it moves every source of the feed.
async fn mark_read_command(opts: &GlobalOpts, name: &str, sources: &[String]) -> String {
    let mut tail = format!("feed mark-read {name}");
    for source in sources {
        tail.push(' ');
        tail.push_str(&posix_shell_quote_if_needed(source));
    }
    ResolvedCommandGlobals::resolve_async(opts)
        .await
        .unwrap_or_default()
        .format_cmd(&tail)
}

/// `hgy feed mark-read <name> [<source>]... [--json]`
///
/// Moves each named source (or every source in `<name>`) to its newest item:
/// - Public sources read one descending pager page (`GET /v1/posts?scope=...&id=...&sort=new&limit=1`)
///   with no cursor; an empty source keeps its existing `pos`.
/// - Group and DM sources fetch NO messages: their `pos` becomes the newest message this device
///   has already ingested locally (`mls-state.enc`), or stays `"0"` if none.
async fn cmd_feed_mark_read(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut name: Option<String> = None;
    let mut raw_sources: Vec<String> = Vec::new();
    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) => {
                let s = v.to_string_lossy().into_owned();
                if name.is_none() {
                    name = Some(s);
                } else {
                    raw_sources.push(s);
                }
            }
            other => return Err(unexpected_arg_err("feed mark-read", other)),
        }
    }
    let name = name.ok_or_else(|| bad_input("usage: hgy feed mark-read <name> [<source>]..."))?;
    let name = validate_feed_name_arg(&name)?;

    let mut ctx = Ctx::open_async(opts).await?;

    let (doc, version) = fetch_feeds_doc(&mut ctx).await?;
    if doc.is_future_version() {
        return Err(map_named_feeds_err(
            NamedFeedsError::UnsupportedFutureVersion { version: doc.v },
        ));
    }
    let feed = doc.find_by_name(&name).ok_or_else(|| {
        map_named_feeds_err(NamedFeedsError::FeedNotFound {
            target: name.clone(),
        })
    })?;
    let feed_id = feed.id.clone();

    let targets: Vec<FeedSourceV1> = if raw_sources.is_empty() {
        feed.sources.clone()
    } else {
        let mut selected = Vec::with_capacity(raw_sources.len());
        let mut seen_sids: BTreeSet<String> = BTreeSet::new();
        for raw in &raw_sources {
            let Some(sid) = match_existing_source_in_feed(ctx.client(), feed, raw).await? else {
                return Err(CliError::local(
                    ErrorCode::NotFound,
                    format!("source `{raw}` not found in feed `{name}`"),
                ));
            };
            if seen_sids.insert(sid.clone())
                && let Some(src) = feed.sources.iter().find(|s| s.sid == sid)
            {
                selected.push(src.clone());
            }
        }
        selected
    };

    // A read-only snapshot of the local MLS state, to find each group or DM's group; the
    // positions themselves are capped later, under the lock that the write holds.
    let mls_state_opt: Option<LocalMlsStateV2> = if targets.iter().any(|s| s.kind.is_private()) {
        MlsSession::open_if_exists_async(opts, &ctx.ks, ctx.passphrase, None)
            .await?
            .map(|s| s.state)
    } else {
        None
    };
    // `(sid, group, position)` of every group and DM source to mark read.
    let mut private_targets: Vec<(String, String, u64)> = Vec::new();

    let now_ms = now_unix_ms();
    let mut updates: Vec<(String, u64, u64)> = Vec::new();
    for src in &targets {
        let cur_pos = bba_proto::parse_feed_pos_u64(&src.pos).unwrap_or(0);
        if let Some(scope) = src.kind.pager_scope() {
            let path = format!(
                "/v1/posts?scope={scope}&id={}&sort=new&limit=1",
                percent_encode(&src.target_ref)
            );
            let page_res: Result<PostPageDto, CliError> = if src.kind == FeedSourceKind::List {
                match ctx.client().get_json::<PostPageDto>(&path, None).await {
                    Ok(p) => Ok(p),
                    Err(err)
                        if err.parsed_from_api_error
                            && matches!(
                                err.body.code,
                                ErrorCode::Unauthorized
                                    | ErrorCode::Forbidden
                                    | ErrorCode::NotFound
                            ) =>
                    {
                        ctx.get_json::<PostPageDto>(&path).await
                    }
                    Err(err) => Err(err),
                }
            } else {
                ctx.client().get_json::<PostPageDto>(&path, None).await
            };
            let page = page_res?;
            if let Some(first) = page.items.first()
                && let Ok(evt_raw) = parse_typed_id(IdKind::Event, &first.event_id)
                && evt_raw > cur_pos
            {
                updates.push((src.sid.clone(), evt_raw, now_ms));
            }
        } else if let Some(ref mls_state) = mls_state_opt {
            let src_pos = cur_pos;
            let group = if src.kind == FeedSourceKind::Dm {
                // Prefer the local `dm_ -> grp_` mapping recorded at add time so DM `mark-read`
                // fetches nothing over the network (Design Doc 07 §1.4).
                if let Some(grp_id) = src
                    .extra
                    .get(HGY_DM_GROUP_ID_EXTRA_KEY)
                    .and_then(JsonValue::as_str)
                {
                    Some(grp_id.to_string())
                } else if max_ingested_event_id_for_channel(mls_state, &src.target_ref, now_ms) > 0
                {
                    Some(src.target_ref.clone())
                } else {
                    if let Ok(dm_raw) = parse_typed_id(IdKind::Dm, &src.target_ref) {
                        // Third-party or pre-active DM entry lacking a cached `hgy_dm_group_id`:
                        // resolve the backing `grp_...` via metadata-only O(1) cursor lookup
                        // (fetches zero `/messages` and surfaces lookup errors rather than
                        // skipping silently).
                        let dm_path = match dm_raw.checked_add(1) {
                            Some(next) => format!(
                                "/v1/dms?limit=1&before={}",
                                percent_encode(&format_typed_id(IdKind::Dm, next))
                            ),
                            None => "/v1/dms?limit=1".to_string(),
                        };
                        let dm_page: DmListResponseDto = ctx.get_json(&dm_path).await?;
                        let dm = dm_page
                            .dms
                            .into_iter()
                            .find(|d| d.dm_id == src.target_ref)
                            .ok_or_else(|| {
                                CliError::local(
                                    ErrorCode::NotFound,
                                    format!(
                                        "DM `{}` not found while resolving backing group for mark-read",
                                        src.target_ref
                                    ),
                                )
                            })?;
                        dm.group_id
                    } else {
                        None
                    }
                }
            } else {
                Some(src.target_ref.clone())
            };
            if let Some(group) = group {
                private_targets.push((src.sid.clone(), group, src_pos));
            }
        }
    }

    // `[pre_send]` runs before the MLS state lock is taken: a hook may itself run `hgy`.
    let hook_payload = json!({
        "action": "mark_read",
        "slot": FEEDS_SLOT,
        "feed_id": feed_id,
        "name": name,
        "source_count": updates.len() + private_targets.len(),
    });
    if !updates.is_empty() || !private_targets.is_empty() {
        enforce_pre_send_hook(opts, "feed mark-read", "PUT /v1/state/feeds", hook_payload).await?;
    }
    // A group or DM source's position is capped, and written, under the MLS state lock, so no
    // feed read can pin a message between the check and the write: `mark-read` never passes a
    // message a feed read set aside or pinned and has not shown (design doc 07 §4). The write
    // holds the lock at most FEED_LOCKED_NETWORK_DEADLINE; `hgy watch` and every other `hgy`
    // process on the device wait on it meanwhile.
    let locked = if private_targets.is_empty() {
        None
    } else {
        MlsSession::open_if_exists_async(opts, &ctx.ks, ctx.passphrase, None).await?
    };
    if let Some(ref session) = locked {
        for (sid, group, pos) in &private_targets {
            let newest = max_ingested_event_id_for_feed_source(
                &session.state,
                group,
                &format!("{group}|{feed_id}|{sid}"),
                *pos,
                now_ms,
            );
            if newest > *pos {
                updates.push((sid.clone(), newest, now_ms));
            }
        }
    }

    if updates.is_empty() {
        if opts.json_output {
            let out = json!({
                "changed": false,
                "updated_sources": 0,
                "version": version,
                "feed": feed,
            });
            crate::print_json(&out)?;
        } else {
            println!("No positions advanced for feed `{name}` (version={version}).");
        }
        return Ok(());
    }

    let updated_count = updates.len();
    let op = FeedMutationOp::UpdatePositions {
        feed_id: feed_id.clone(),
        updates,
        shown_timers: std::collections::BTreeMap::new(),
    };
    let write = commit_feed_mutation_after_pre_send(&mut ctx, Some((doc, version)), &op);
    let committed = if locked.is_some() {
        match tokio::time::timeout(FEED_LOCKED_NETWORK_DEADLINE, write).await {
            Ok(written) => written,
            Err(_) => Err(locked_write_timed_out(
                &mark_read_command(opts, &name, &raw_sources).await,
            )),
        }
    } else {
        write.await
    };
    drop(locked);
    let (final_doc, final_version, changed) = committed?;

    let updated_feed = final_doc.find_by_id(&feed_id);
    if opts.json_output {
        let out = json!({
            "changed": changed,
            "updated_sources": if changed { updated_count } else { 0 },
            "version": final_version,
            "feed": updated_feed,
        });
        crate::print_json(&out)?;
    } else if changed {
        println!(
            "Marked {updated_count} source(s) read in feed `{name}` (version={final_version})."
        );
    } else {
        println!(
            "Feed `{name}` was already at or past the newest items (version={final_version})."
        );
    }
    Ok(())
}
