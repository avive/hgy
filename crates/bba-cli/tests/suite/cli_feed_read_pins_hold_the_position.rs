//! `hgy feed read` never passes a cached message it pinned and did not show (design doc 07 §4,
//! Codex's HOLD on 8d351e23). A source's cached rows are selected and pinned in one hold of the
//! MLS state lock; a row that can't be pinned holds the source below it, and the read fetches
//! nothing past it (H1). A full pin set still shows, and so frees, the rows its own source pinned
//! (M7). A row an earlier read pinned and never showed holds the source even when this read
//! selects nothing new (H5). `feed mark-read` never passes a pinned row, and `feed remove` drops
//! the removed source's pins (M9). From Codex's re-review (75fb797b): a pinned row muted later is
//! consumed and its pin released; a source no feed has loses its pins after a read; and
//! `mark-read`, which writes under the MLS state lock, gives that write at most 5 s. A group read
//! that skips messages with `--since` leaves the device's frontier where it was, so the next feed
//! read still fetches and shows them (Codex's review of c7de8874). The fixture is the held-hook
//! one: alice's group, bob's cache, and a mock server.

use crate::cli_feed_read_failed_hook_keeps_message_for_retry::{
    FRESH_RAW, Fixture, HELD_RAW, ORPHAN_SID, Seed, item_message,
};
use bba_proto::{IdKind, format_typed_id};
use serde_json::json;
use std::collections::BTreeSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// H1: `pos` 500, cached 501, every feed pin taken by another source, 502 fresh on the server and
/// a working hook. 501 can't be pinned, so it isn't shown, and the read asks the server for no
/// page at all: a fresh page past a held row would move the source past it. The source stays at
/// 500, `behind`, and 501 is still cached for a later read.
#[tokio::test]
async fn a_cached_row_the_pins_refuse_holds_the_source_and_no_fresh_page_passes_it() -> TestResult {
    let mut fx = Fixture::start(
        "refused-fresh",
        Seed::cached_held().with_full_pins().with_fresh(),
    )
    .await?;

    let (out, val) = fx.read(&fx.passing_hooks.clone(), "4").await?;
    assert!(
        item_message(&val, HELD_RAW).is_none(),
        "501 can't be pinned: {val}"
    );
    assert!(
        item_message(&val, FRESH_RAW).is_none(),
        "no fresh page is shown past the held 501: {val}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("feed pins are full"), "{stderr}");
    let source = &val["sources"][0];
    assert_eq!(source["status"], json!("behind"), "{val}");
    assert_eq!(source["pos_after"], json!("500"), "{val}");
    let state = fx.held_state()?;
    assert!(state.cached && !state.pinned, "{state:?}");
    assert_eq!(
        fx.requested_since(),
        Vec::<String>::new(),
        "the read asked for no messages past the held 501"
    );

    fx.stop().await;
    Ok(())
}

/// M7: the source itself holds all 64 pins (502..=565, left by a read that never flushed), and
/// 501, older, is cached but unpinned. 501 is refused, but the source's own pinned rows still
/// show and free their pins; the source stays below 501. The next read pins and shows 501.
#[tokio::test]
async fn a_full_pin_set_drains_its_own_rows_and_frees_room_for_the_refused_one() -> TestResult {
    let own: Vec<u64> = (502..=565).collect();
    let fx = Fixture::start(
        "own-pins-full",
        Seed {
            extra_cached: own.iter().map(|raw| (*raw, "OWN-PINNED")).collect(),
            pinned_for_source: own.clone(),
            ..Seed::cached_held()
        },
    )
    .await?;

    let (_, first) = fx.read(&fx.passing_hooks.clone(), "200").await?;
    let sources = &first["sources"];
    assert!(
        item_message(&first, HELD_RAW).is_none(),
        "501 is refused: {sources}"
    );
    assert!(
        item_message(&first, 502).is_some() && item_message(&first, 565).is_some(),
        "the source's own pinned rows still show: {sources}"
    );
    assert_eq!(sources[0]["status"], json!("behind"), "{sources}");
    assert_eq!(sources[0]["pos_after"], json!("500"), "{sources}");
    assert_eq!(
        fx.source_pins()?,
        BTreeSet::new(),
        "the rows shown with a passing screen are released"
    );

    // The 64-pin cap takes 501 and 502..=564 this time; 565 waits for the next read.
    let (_, second) = fx.read(&fx.passing_hooks.clone(), "200").await?;
    let sources = &second["sources"];
    assert!(
        item_message(&second, HELD_RAW).is_some(),
        "501 shows now: {sources}"
    );
    assert_eq!(sources[0]["pos_after"], json!("564"), "{sources}");
    assert_eq!(sources[0]["status"], json!("behind"), "{sources}");

    fx.stop().await;
    Ok(())
}

/// H5 (and Codex's LOW on 75fb797b): a first read (`pos` 0) whose start set is 20 timed messages
/// (502..=521), printed at once, so the read has no cached message to pick; 501, older, is one an
/// earlier read pinned for the source and never showed. The read pins nothing new, yet the source
/// stays below 501, and the next read shows it.
#[tokio::test]
async fn a_pin_an_earlier_read_left_holds_the_source_when_nothing_new_is_selected() -> TestResult {
    let fx = Fixture::start(
        "start-leftover-pin",
        Seed {
            serve_timers: (502..=521).collect(),
            pinned_for_source: vec![HELD_RAW],
            pos: Some("0"),
            ..Seed::cached_held()
        },
    )
    .await?;

    let (_, first) = fx.read(&fx.passing_hooks.clone(), "50").await?;
    let sources = &first["sources"];
    assert!(
        item_message(&first, 502).is_some() && item_message(&first, 521).is_some(),
        "the timed messages print: {sources}"
    );
    assert!(item_message(&first, HELD_RAW).is_none(), "{sources}");
    assert_eq!(sources[0]["pos_after"], json!("500"), "{sources}");
    assert_eq!(sources[0]["status"], json!("behind"), "{sources}");

    let (_, second) = fx.read(&fx.passing_hooks.clone(), "50").await?;
    let sources = &second["sources"];
    assert!(
        item_message(&second, HELD_RAW).is_some(),
        "501 shows next: {sources}"
    );

    fx.stop().await;
    Ok(())
}

/// M9: `feed mark-read` stops below a row the source pinned and has not shown (as it stops below a
/// set-aside message), and `feed remove` drops the removed source's pins.
#[tokio::test]
async fn mark_read_stops_below_a_pinned_row_and_remove_drops_the_sources_pins() -> TestResult {
    let fx = Fixture::start(
        "mark-read-remove",
        Seed {
            extra_cached: vec![(502, "PINNED-502"), (503, "AFTER-503")],
            pinned_for_source: vec![502],
            ..Seed::cached_held()
        },
    )
    .await?;

    let marked = fx.run(&["feed", "mark-read", "held"]).await?;
    assert_eq!(
        marked["feed"]["sources"][0]["pos"],
        json!("501"),
        "mark-read stops below the pinned 502: {marked}"
    );
    assert_eq!(fx.source_pins()?, BTreeSet::from([502]));

    let _ = fx
        .run(&["feed", "remove", "held", "d000000000000009"])
        .await?;
    assert_eq!(
        fx.source_pins()?,
        BTreeSet::new(),
        "the removed source's pins are dropped"
    );

    fx.stop().await;
    Ok(())
}

/// Codex's MEDIUM on 75fb797b: 501 was pinned for the source (an earlier read's screen failed on
/// it), then bob muted its sender. The mute consumes it as it consumes any muted message: the read
/// releases its pin, and the source moves past it instead of waiting below it at every read.
#[tokio::test]
async fn a_pinned_row_muted_later_is_consumed_and_its_pin_released() -> TestResult {
    let fx = Fixture::start(
        "muted-pinned",
        Seed {
            extra_cached: vec![(502, "MUTED-502"), (503, "MUTED-503")],
            pinned_for_source: vec![HELD_RAW],
            mute_alice: true,
            ..Seed::cached_held()
        },
    )
    .await?;

    let (_, val) = fx.read(&fx.passing_hooks.clone(), "2").await?;
    let sources = &val["sources"];
    assert!(item_message(&val, HELD_RAW).is_none(), "{sources}");
    assert_eq!(sources[0]["pos_after"], json!("503"), "{sources}");
    assert_eq!(
        fx.source_pins()?,
        BTreeSet::new(),
        "the muted row's pin is released"
    );

    fx.stop().await;
    Ok(())
}

/// Codex's MEDIUM on 75fb797b: pins remain for a source that was removed on another device and
/// whose tombstone has since left the feeds slot's `gone` list. Once a read has written its
/// positions, the pins of a source no feed has are dropped, after the slot is fetched again under
/// the MLS state lock.
#[tokio::test]
async fn pins_of_a_source_no_feed_has_are_dropped_after_a_read() -> TestResult {
    let fx = Fixture::start(
        "orphan-pins",
        Seed {
            orphan_source_pins: vec![HELD_RAW],
            ..Seed::cached_held()
        },
    )
    .await?;
    assert_eq!(fx.pins_of(ORPHAN_SID)?, BTreeSet::from([HELD_RAW]));

    let _ = fx.read(&fx.passing_hooks.clone(), "4").await?;
    assert_eq!(
        fx.pins_of(ORPHAN_SID)?,
        BTreeSet::new(),
        "the orphan source's pins are dropped"
    );

    fx.stop().await;
    Ok(())
}

/// mc's note on the 75fb797b fix: `feed mark-read` writes a group's position while it holds the
/// MLS state lock, so it gives that write 5 s. Against a server that never answers it fails,
/// retryable, within that bound (plus start-up), instead of holding the lock, and with it
/// `hgy watch`, for the HTTP timeout.
#[tokio::test]
async fn mark_read_gives_up_its_locked_write_after_the_deadline() -> TestResult {
    let fx = Fixture::start(
        "mark-read-stall",
        Seed {
            stall_feeds_put: true,
            ..Seed::cached_held()
        },
    )
    .await?;

    let group = fx.group_id();
    let started = std::time::Instant::now();
    let out = fx.run_raw(&["feed", "mark-read", "held", &group]).await?;
    let elapsed = started.elapsed();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "a stalled write fails: {stderr}");
    let err: serde_json::Value = stderr
        .lines()
        .rev()
        .find_map(|line| serde_json::from_str(line).ok())
        .ok_or("an error line on stderr")?;
    assert_eq!(err["code"], json!("SERVICE_UNAVAILABLE"), "{err}");
    assert_eq!(err["retryable"], json!(true), "{err}");
    // The retry names the source as well: without it, `mark-read` moves every source of the feed.
    let hint = err["hint"].as_str().unwrap_or_default();
    assert!(
        hint.starts_with("run `hgy --server ")
            && hint.contains(" --keystore ")
            && hint.ends_with(&format!(" feed mark-read held {group}` again")),
        "{err}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(8),
        "the write gave up after about 5 s, not the HTTP timeout: {elapsed:?}"
    );

    fx.stop().await;
    Ok(())
}

/// Codex's HIGH 1 on c7de8874, the part an agent reaches in common use: `hgy group read --since
/// evt_501` on a device whose frontier is 500 shows 502 but leaves the frontier at 500, since 501
/// was never fetched. 502, decrypted once, then leaves the cache. The next feed read fetches from
/// 500: it shows 501 once, takes 502 as already decrypted on this device (never set aside), and
/// moves the position past both.
#[tokio::test]
async fn a_group_read_that_skips_messages_leaves_the_frontier_so_the_feed_shows_them() -> TestResult
{
    let fx = Fixture::start(
        "since-gap",
        Seed {
            serve_fresh: true,
            ..Seed::default()
        },
    )
    .await?;

    let skipped = format_typed_id(IdKind::Event, HELD_RAW);
    let _ = fx
        .run(&["group", "read", &fx.group_id(), "--since", &skipped])
        .await?;
    assert_eq!(
        fx.frontier_and_set_aside(HELD_RAW)?,
        (HELD_RAW - 1, false),
        "a page past the frontier leaves it where it was"
    );
    fx.evict(FRESH_RAW)?;

    let (_, val) = fx.read(&fx.passing_hooks.clone(), "4").await?;
    let sources = &val["sources"];
    assert!(
        item_message(&val, HELD_RAW).is_some(),
        "the skipped 501 shows: {val}"
    );
    assert!(
        item_message(&val, FRESH_RAW).is_none(),
        "502, shown by the group read, isn't shown again: {val}"
    );
    assert_eq!(
        fx.frontier_and_set_aside(FRESH_RAW)?,
        (FRESH_RAW, false),
        "502, already decrypted here, isn't set aside"
    );
    assert_eq!(sources[0]["pos_after"], json!("502"), "{sources}");
    assert_eq!(fx.saved_pos().await?, "502");

    let (_, again) = fx.read(&fx.passing_hooks.clone(), "4").await?;
    assert!(
        item_message(&again, HELD_RAW).is_none(),
        "501 shows once: {again}"
    );

    fx.stop().await;
    Ok(())
}
