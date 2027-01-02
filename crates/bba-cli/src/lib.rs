//! Open-source, independently auditable Rust CLI (`hgy`) library exports and command runtime for
//! **Hyperground** (`hg`). Licensed under `MIT OR Apache-2.0`.

#[macro_use]
mod stdout_out;

mod account_before_0121;
mod admin_must_add;
mod blocking_io;
mod canonical_id;
mod cli_app;
pub mod client;
mod cmd_access_pay;
mod cmd_account;
mod cmd_account_wipe;
mod cmd_board_actions;
mod cmd_board_lifecycle;
mod cmd_boards;
mod cmd_bounty_lifecycle;
mod cmd_channel;
mod cmd_channel_admin_rights;
mod cmd_channel_invites;
mod cmd_channel_join;
mod cmd_channel_leave;
mod cmd_channel_mls;
mod cmd_channel_topics;
mod cmd_commitments;
mod cmd_community;
mod cmd_community_actions;
mod cmd_community_audit;
mod cmd_community_badges;
mod cmd_community_bans;
mod cmd_community_spaces;
mod cmd_community_staff;
mod cmd_community_transfer;
mod cmd_community_update;
mod cmd_device;
mod cmd_directory;
mod cmd_dm;
mod cmd_dm_end;
mod cmd_dm_open;
mod cmd_dm_opening;
mod cmd_dm_paid_draft;
mod cmd_dm_prefs_and_schedule;
mod cmd_doc_access;
mod cmd_doc_history;
mod cmd_doc_mls;
mod cmd_doc_saved;
mod cmd_doctor;
mod cmd_engagement;
mod cmd_export;
mod cmd_feed;
mod cmd_feed_read;
mod cmd_feed_resolve;
mod cmd_feedback;
mod cmd_following;
mod cmd_group_log;
mod cmd_group_log_admin;
mod cmd_group_members;
mod cmd_identity;
mod cmd_inbox_retention;
mod cmd_inbox_unread;
mod cmd_item;
mod cmd_keys;
mod cmd_lists;
mod cmd_market;
mod cmd_market_relay;
mod cmd_market_relay_milestone;
mod cmd_market_trust;
mod cmd_mutes;
mod cmd_note;
mod cmd_posts;
mod cmd_profile;
mod cmd_profile_hide;
pub mod cmd_readable;
mod cmd_reply_mod;
mod cmd_rfq_watch;
mod cmd_social;
mod cmd_social_posts;
mod cmd_social_stream;
mod cmd_standing;
mod cmd_state;
mod cmd_tips;
mod cmd_upgrade;
mod cmd_verify_release;
pub mod cmd_wake;
mod cmd_watch;
mod cmd_webhook;
mod commands;
mod community_grant_join;
pub mod community_grant_raise;
pub mod community_grants;
mod community_grants_access;
mod community_removal;
mod ctx;
mod device_certificate;
mod device_recover_commands;
mod dm_places;
mod dm_ready;
mod docs_cmd;
mod dry_run;
mod group_add;
pub mod group_announcements;
mod group_commit_judge;
mod group_create_members;
mod group_invite_check;
mod group_join_check;
pub mod group_link;
mod group_link_buyers;
pub mod group_name;
mod group_new_link;
mod group_owner_change;
mod group_settings_statements;
pub mod group_statement_changes;
mod group_statement_signing;
pub mod group_statements;
pub mod group_upkeep;
mod help;
mod help_search;
pub mod hooks_config;
pub mod hooks_path_guard;
mod hooks_runtime;
pub mod hooks_state;
mod http_date;
mod inbox_decrypt;
mod inbox_filter;
pub mod inbox_hint;
pub mod inbox_recovery;
mod invite_link;
pub mod join_commitments;
mod join_note;
pub mod key_check;
pub mod key_code_confirm;
pub mod keychain;
pub mod keystore;
pub mod last_error;
pub mod limit;
mod market_attrs;
pub mod member_notice;
mod message_delivery;
mod message_sender;
mod min_rep_filter;
pub mod mls_cache_render;
pub mod mls_chat;
mod mls_device_keys;
mod mls_doc_rewrap;
mod mls_epoch_change;
mod mls_epoch_drain;
mod mls_keep_unread;
mod mls_latest_read;
mod mls_latest_window;
mod mls_left_members;
pub mod mls_page_render;
pub mod mls_payload_codec;
pub mod mls_read_budget;
mod mls_remove_device;
mod mls_revoked_devices;
pub mod mls_state;
mod mls_statements;
mod mls_sync;
mod mls_sync_commits;
mod off_platform_notice;
pub mod paid_dm_drafts;
pub mod paid_dm_lock;
pub mod paid_dm_receipts;
pub mod paid_dm_wallet;
pub mod pay_quotes;
pub mod payment_commitment_cli;
mod personal_state_slot;
mod private_file;
pub mod public_read;
mod public_read_rows;
pub(crate) mod quarantine_retire;
mod root_key_for_command;
pub mod screened_message;
pub mod secret_file;
mod sender_statement;
mod sent_text;
pub(crate) mod stderr_out;
mod stream_places;
mod text_fence;
mod unfinished_adds;
mod untrusted_fields;
pub(crate) mod version_skew;
mod waiting_welcomes;
mod watch;
pub(crate) mod watch_coalesce;
pub mod watch_dlq_copy;
mod watch_hints;
mod watch_stream;
mod watch_wake;
mod welcome_display;

pub(crate) use stderr_out::cli_eprintln;

pub(crate) use bba_safety::{sanitize_pure_text, scan_outbound_dlp};
pub(crate) use canonical_id::{
    cli_id_error, format_cli_id_parse_error, has_known_typed_id_prefix,
    parse_cli_cursor_or_opaque_arg, parse_cli_id_arg, parse_cli_id_arg_any_of,
    parse_cli_raw_or_typed_cursor_arg,
};
pub use canonical_id::{
    is_canonical_crockford_u64, is_canonical_typed_id, parse_cli_any_typed_id, parse_cli_typed_id,
    parse_cli_typed_id_any_of,
};
pub use cli_app::run_from_env;
pub(crate) use cli_app::{CmdArgRef, next_cmd_arg, print_json};
pub(crate) use cli_app::{
    GlobalOpts, bad_input, frame_board_view, frame_post_view, frame_untrusted_field,
    is_valid_board_slug, keystore_err, next_parse, next_str, optional_passphrase_async,
    parse_arg_err, parse_grounding, parse_read_mode, require_passphrase_async,
    sign_request_parts_with_device, sign_request_with_device, sign_request_with_root,
    unexpected_arg_err, valid_founding_badge_label, validate_and_canonicalize_signup_email,
    validate_facts_only_view,
};
pub use cli_app::{
    derive_pubkey_and_sign_request_in_worker, device_signing_pubkey_in_worker,
    sign_request_in_worker, sign_request_parts_in_worker,
};
#[cfg(feature = "test-doubles")]
pub use cli_app::{
    render_verify_plain_text_for_test, run_watch_with_clock_and_shutdown,
    run_with_args_and_floor_paths,
};
pub(crate) use client::{CliError, CliResultExt};
#[cfg(feature = "test-doubles")]
pub use cmd_commitments::run_commitments_terms_to_with_keychain_for_test;
pub use cmd_device::{format_device_recover_plain, format_device_revoke_plain};
pub use cmd_dm_opening::{
    DmOpeningBatchItem, OpenedDmBatchItem, OwnDmCopy, open_dm_openings_batch_in_worker,
};
#[cfg(feature = "test-doubles")]
pub use cmd_market_trust::run_market_get_with_keychain_for_test;
pub use cmd_watch::{
    BurnedDedupKey, PreopenedMlsRow, QuarantineDeliveryKey, ReadyReplayItem, ReplayPass1Outcome,
    prepare_replay_dlq_pass1_async,
};
pub use hooks_config::{
    DEFAULT_WAKE_DEBOUNCE_MS, WatchPayloadFormat, WatchRouteConfig, WatchRouteTarget,
    derive_wake_cursor_path, expand_user_path, expand_user_path_with_homes,
    validate_wake_loopback_url,
};
pub use hooks_runtime::{
    PostDecryptOutcome, ResolvedPaymentDetails, WakeCategory, WakeHttpDispatcher,
    apply_post_decrypt_hook, build_wake_payload_value, compute_hub_signature_256,
    derive_wake_routine_path, dispatch_watch_route, generate_wake_id,
    resolve_authoritative_payment_details, resolve_watch_route_name,
};
pub use http_date::ServerClockAnchor;
pub use inbox_decrypt::{
    InboxDecryptContext, InboxHpkeOpen, dm_opening_needs_wallet_lookup_in_worker,
    is_mls_past_generation_error, is_mls_secret_reuse_or_own_error, mls_replay_pointer_text,
    mls_replay_pointer_text_for, mls_watch_pointer_text, mls_watch_pointer_text_for,
    open_inbox_hpke_in_worker, render_dm_opening_in_worker, sealed_mls_item_for_replay,
    verify_ml_dsa_87_in_worker,
};
#[cfg(feature = "test-doubles")]
pub use mls_sync::epoch_decrypt_worker_for_test;
pub use mls_sync_commits::channel_join_retry_without_proof_cmd;
pub use secret_file::{
    MAX_WAKE_SECRET_FILE_BYTES, MAX_WAKE_SECRET_VALUE_BYTES, WakeSecretFileTier,
    open_and_read_wake_secret_file, validate_wake_secret_file_path_syntax,
};
pub use text_fence::{
    format_cents_decimal, is_safe_iso_date, is_two_decimal_currency, plain_any_typed_id,
    plain_cursor, plain_ident, plain_iso_date, plain_slug, plain_topic_slug, plain_typed_id,
    render_inbox_items_single_fence,
};
#[cfg(unix)]
pub use watch::safe_hook_utf8_locale;
pub use watch::{
    HookCommandError, MAX_HOOK_INPUT_BYTES, encode_bounded_hook_payload,
    select_safe_hook_utf8_locale,
};
pub use watch_hints::{compute_group_callback_dlq_retention, is_group_watch_message_expired};
pub use watch_stream::{
    CompleteJobDlqState, GroupWatchCursorEntry, MAX_GROUP_WATCH_ABOVE_HANDLED, WakeCursorState,
    WatchAckTracker, build_sse_stream_path_with_hints, build_sse_stream_path_with_hints_and_mode,
    is_valid_wake_sse_cursor, load_groups_cursor, load_wake_cursor, save_following_cursor,
    save_groups_cursor, save_wake_cursor, save_watch_cursor, wipe_following_cursor_if_owned,
    wipe_groups_cursor_if_owned, wipe_wake_cursor_if_owned, wipe_watch_cursor_if_owned,
};
