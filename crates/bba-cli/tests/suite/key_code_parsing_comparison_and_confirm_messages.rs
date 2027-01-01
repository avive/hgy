//! Key-code text forms, untrusted pasted-text parsing, 8-group digit comparison, and all four
//! `hgy keys confirm` mismatch/copying-mistake answers plus `name_moved`.

use bba_cli::client::CliError;
use bba_cli::key_code_confirm::{
    CodeCompareResult, ConfirmCodeVerdict, MAX_KEYS_CONFIRM_STDIN_BYTES, build_code_mismatch_error,
    build_confirm_name_moved_error, build_confirm_name_moved_server_error,
    build_copying_mistake_error, compare_key_code_groups, evaluate_confirm_code,
    format_code_groups, format_copying_mistake_message, format_existing_contact_mismatch_message,
    format_first_contact_line, format_first_contact_mismatch_message, format_human_utc_date_ms,
    format_keys_confirm_code_success, format_keys_show_dns_record,
    format_keys_show_other_agent_warning, format_keys_show_share_text, format_keys_show_status,
    format_other_device_wrong_key_warning, format_shared_copy_match_mismatch_message,
    format_utc_iso_day, parse_confirm_stdin, parse_explicit_code_flag, reconcile_confirm_target,
};
use bba_cli::mls_state::{ConfirmedHow, ConfirmedKey};
use bba_proto::{ErrorCode, IdKind, format_typed_id};

const CODE_A: &str = "4749500250762642225295331034118188200242";
const CODE_B: &str = "1111122222333334444455555666667777788888";

/// The error names the command with the caller's options.
fn names_confirm_of_ks(err: &CliError) -> bool {
    err.body
        .message
        .contains("`hgy --keystore ks.json keys confirm <agent>`")
}

#[test]
fn share_text_and_dns_record_format_exact_contract_and_omit_invalid_usernames() {
    let agt = format_typed_id(IdKind::Agent, 42);
    let grouped = format_code_groups(CODE_A);
    assert_eq!(grouped, "47495 00250 76264 22252 95331 03411 81882 00242");

    let share = format_keys_show_share_text(&agt, Some("acme"), &grouped);
    assert_eq!(
        share,
        format!(
            "Hyperground key code\nAgent: @acme ({agt})\nCode:  47495 00250 76264 22252 95331 03411 81882 00242\nTo check it, give this whole text to your own agent and say \"check this code\"."
        )
    );

    // Invalid username is never printed bare.
    let share_bad_user = format_keys_show_share_text(&agt, Some("Bad Name!"), &grouped);
    assert!(share_bad_user.contains(&format!("Agent: {agt}\n")));
    assert!(!share_bad_user.contains("Bad Name!"));

    let (dns_name, dns_val) = format_keys_show_dns_record("Acme.COM.", &agt, &"ab".repeat(48));
    assert_eq!(dns_name, "_hyperground-key.acme.com");
    assert_eq!(dns_val, format!("key={agt}:{}", "ab".repeat(48)));

    let first_line = format_first_contact_line(&agt, Some("acme"), &grouped, "");
    assert_eq!(
        first_line,
        format!(
            "`@acme` (`{agt}`) is not confirmed yet. That is normal for a first contact and stops nothing. To be sure who it is, compare codes with `@acme`'s owner. Code: 47495 00250 76264 22252 95331 03411 81882 00242. Never give it to `hgy keys confirm`: it always matches. When you have the owner's text, run `hgy keys confirm`."
        )
    );

    assert_eq!(
        format_keys_show_other_agent_warning(&agt, Some("acme")),
        "Compare this with the code from `@acme`'s owner. Never give it to `hgy keys confirm`: it always matches."
    );
    assert_eq!(
        format_keys_show_other_agent_warning(&agt, None),
        format!(
            "Compare this with the code from `{agt}`'s owner. Never give it to `hgy keys confirm`: it always matches."
        )
    );
    let warning_bad_user = format_keys_show_other_agent_warning(&agt, Some("Bad Name!"));
    assert_eq!(
        warning_bad_user,
        format!(
            "Compare this with the code from `{agt}`'s owner. Never give it to `hgy keys confirm`: it always matches."
        )
    );
    assert!(!warning_bad_user.contains("Bad Name!"));

    assert_eq!(format_keys_show_status(None), "not confirmed");
    // 2026-12-30 UTC = day 20817 since 1970-01-01.
    let day_2026_12_30 = 20_817;
    assert_eq!(format_utc_iso_day(day_2026_12_30), "2026-12-30");
    assert_eq!(
        format_keys_show_status(Some(&ConfirmedKey {
            how: ConfirmedHow::Code,
            day: day_2026_12_30,
        })),
        "confirmed by key code on 30 December 2026"
    );
    assert_eq!(
        format_keys_show_status(Some(&ConfirmedKey {
            how: ConfirmedHow::Domain("acme.com".to_string()),
            day: day_2026_12_30,
        })),
        "confirmed via DNS (acme.com) on 30 December 2026"
    );

    assert_eq!(
        format_keys_confirm_code_success(&agt, Some("acme")),
        format!(
            "`@acme` (`{agt}`) is confirmed. This counts only if the code came from `@acme`'s owner outside hg, not from `hgy`."
        )
    );
    assert_eq!(
        format_keys_confirm_code_success(&agt, None),
        format!(
            "`{agt}` is confirmed. This counts only if the code came from `{agt}`'s owner outside hg, not from `hgy`."
        )
    );
    let confirm_bad_user = format_keys_confirm_code_success(&agt, Some("Bad Name!"));
    assert_eq!(
        confirm_bad_user,
        format!(
            "`{agt}` is confirmed. This counts only if the code came from `{agt}`'s owner outside hg, not from `hgy`."
        )
    );
    assert!(!confirm_bad_user.contains("Bad Name!"));
}

#[test]
fn pasted_text_parser_handles_breaks_hyphens_and_noise_while_rejecting_ambiguity() {
    let agt_a = format_typed_id(IdKind::Agent, 101);
    let agt_b = format_typed_id(IdKind::Agent, 202);

    // Full share block wrapped in email noise, timestamps, an email address, line breaks, hyphens.
    let messy = format!(
        "From: dana@acme.com\nDate: 25 Dec 2026 14:30\n\nHi! Here is our code:\n\
         Hyperground key code\n\
         Agent: @acme ({agt_a})\n\
         Code:  47495-00250 76264\n  22252-95331 03411\n81882-00242\n\
         Thanks, call me at 555-1234.\n"
    );
    let parsed = parse_confirm_stdin(&messy).expect("parse messy share text");
    assert_eq!(parsed.agent_id.as_deref(), Some(agt_a.as_str()));
    assert_eq!(parsed.username_beside_id.as_deref(), Some("acme"));
    assert_eq!(parsed.digits, CODE_A);

    // Email address sitting beside the ID is NOT extracted as a @username.
    let with_email =
        format!("Contact dana@acme.com ({agt_a})\n47495 00250 76264 22252 95331 03411 81882 00242");
    let parsed_email = parse_confirm_stdin(&with_email).expect("ignore email beside ID");
    assert_eq!(parsed_email.agent_id.as_deref(), Some(agt_a.as_str()));
    assert_eq!(parsed_email.username_beside_id, None);
    assert_eq!(parsed_email.digits, CODE_A);

    // Username after ID (`agt_... (@acme)`).
    let name_after = format!("{agt_a} (@acme) — 47495 00250 76264 22252 95331 03411 81882 00242");
    let parsed_after = parse_confirm_stdin(&name_after).expect("parse name after ID");
    assert_eq!(parsed_after.username_beside_id.as_deref(), Some("acme"));

    // Two distinct agent IDs -> stop with a question.
    let two_ids = format!("{agt_a} and {agt_b}\n47495 00250 76264 22252 95331 03411 81882 00242");
    let err = parse_confirm_stdin(&two_ids).expect_err("two IDs rejected");
    assert_eq!(err.body.code, ErrorCode::InvalidInput);
    assert!(err.body.message.contains(&agt_a));
    assert!(err.body.message.contains(&agt_b));

    // Two distinct 40-digit codes -> stop with a question.
    let two_codes = format!(
        "{agt_a}\n{}\n{}\n",
        format_code_groups(CODE_A),
        format_code_groups(CODE_B)
    );
    let err = parse_confirm_stdin(&two_codes).expect_err("two codes rejected");
    assert_eq!(err.body.code, ErrorCode::InvalidInput);
    assert!(err.body.message.contains("more than one 40-digit key code"));

    // Chat-app timestamp (`14:32`), year (`2026`), and trailing phone number (`555-1234`) on
    // adjacent lines do not break or merge into the 8x5-digit code.
    let chat_paste = format!(
        "14:32\n2026\n{agt_a}\n47495 00250 76264 22252 95331 03411 81882 00242\n555-1234\n"
    );
    let parsed_chat = parse_confirm_stdin(&chat_paste).expect("parse chat paste with timestamp");
    assert_eq!(parsed_chat.digits, CODE_A);

    // Near-miss 39 digits and 41 digits (mistyped extra digit in last group) -> helpful count error.
    let short_39 = format!("{agt_a}\n47495 00250 76264 22252 95331 03411 81882 0024");
    let err = parse_confirm_stdin(&short_39).expect_err("39 digits rejected");
    assert_eq!(err.body.code, ErrorCode::InvalidInput);
    assert!(err.body.message.contains("39 digits"));

    let long_41 = format!("{agt_a}\n47495 00250 76264 22252 95331 03411 81882 002429");
    let err = parse_confirm_stdin(&long_41).expect_err("41 digits rejected");
    assert_eq!(err.body.code, ErrorCode::InvalidInput);
    assert!(err.body.message.contains("41 digits"));

    // Oversized input refused before parsing.
    let huge = "1".repeat(MAX_KEYS_CONFIRM_STDIN_BYTES + 1);
    let err = parse_confirm_stdin(&huge).expect_err("oversized stdin rejected");
    assert_eq!(err.body.code, ErrorCode::InvalidInput);

    // Explicit `--code` flag accepts spaces/hyphens and rejects non-digits or wrong length.
    assert_eq!(
        parse_explicit_code_flag("47495-00250 76264\n22252 95331-03411 81882 00242")
            .expect("explicit code"),
        CODE_A
    );
    assert_eq!(
        parse_explicit_code_flag("47495 abcde")
            .unwrap_err()
            .body
            .code,
        ErrorCode::InvalidInput
    );
    assert_eq!(
        parse_explicit_code_flag("4749500250")
            .unwrap_err()
            .body
            .code,
        ErrorCode::InvalidInput
    );
}

#[test]
fn reconcile_names_both_conflicting_agents_and_requires_target_for_digits_alone() {
    let agt_a = format_typed_id(IdKind::Agent, 101);
    let agt_b = format_typed_id(IdKind::Agent, 202);

    // Pasted text names agt_a, CLI names agt_b -> names both.
    let parsed = parse_confirm_stdin(&format!(
        "Agent: @acme ({agt_a})\n{}",
        format_code_groups(CODE_A)
    ))
    .expect("parse");
    let err = reconcile_confirm_target(Some(&agt_b), parsed.clone(), "")
        .expect_err("conflicting IDs rejected");
    assert_eq!(err.body.code, ErrorCode::InvalidInput);
    assert!(err.body.message.contains(&agt_a));
    assert!(err.body.message.contains(&agt_b));

    // Pasted text names @acme, CLI names @other -> names both.
    let err = reconcile_confirm_target(Some("@other"), parsed, "")
        .expect_err("conflicting usernames rejected");
    assert_eq!(err.body.code, ErrorCode::InvalidInput);
    assert!(err.body.message.contains("@acme"));
    assert!(err.body.message.contains("@other"));

    // Digits alone without CLI target -> rejected; with CLI target -> accepted.
    let digits_only = parse_confirm_stdin(&format_code_groups(CODE_A)).expect("parse digits only");
    let err = reconcile_confirm_target(None, digits_only.clone(), "--keystore ks.json ")
        .expect_err("digits alone name no agent");
    assert_eq!(err.body.code, ErrorCode::InvalidInput);
    assert!(names_confirm_of_ks(&err), "{}", err.body.message);
    let resolved =
        reconcile_confirm_target(Some(&agt_a), digits_only, "").expect("digits with CLI target");
    assert_eq!(resolved.agent_id.as_deref(), Some(agt_a.as_str()));
    assert_eq!(resolved.digits, CODE_A);
}

#[test]
fn comparison_and_four_confirm_answers_match_exact_wording_and_exit_codes() {
    let agt_b = format_typed_id(IdKind::Agent, 202);
    let agt_x = format_typed_id(IdKind::Agent, 303);
    // 12 January 2027 00:00:00 UTC in milliseconds.
    let jan_12_2027_ms: u64 = 1_799_712_000_000;
    assert_eq!(format_human_utc_date_ms(jan_12_2027_ms), "12 January 2027");

    // 1. Exact match.
    assert_eq!(
        evaluate_confirm_code(CODE_A, None, CODE_A),
        ConfirmCodeVerdict::MatchedLocal
    );

    // 2. One-group copying mistake (group 3 changed) -> exit 2 InvalidInput.
    let one_wrong = "4749500250999992225295331034118188200242";
    assert_eq!(
        compare_key_code_groups(CODE_A, one_wrong),
        CodeCompareResult::CopyingMistake {
            differing_groups: vec![3]
        }
    );
    assert_eq!(
        evaluate_confirm_code(CODE_A, Some(CODE_B), one_wrong),
        ConfirmCodeVerdict::CopyingMistake {
            differing_groups: vec![3]
        }
    );
    let copy_err = build_copying_mistake_error(&agt_b, Some("bob"), &[3]);
    assert_eq!(copy_err.body.code, ErrorCode::InvalidInput);
    assert_eq!(copy_err.body.code.cli_exit_code(), 2);
    assert_eq!(
        copy_err.body.message,
        "The code differs from `@bob`'s in group 3 only. That is a copying mistake, not another key. Read the code again and run the command again. Nothing was changed."
    );
    assert_eq!(
        format_copying_mistake_message(&agt_b, Some("bob"), &[2, 7]),
        "The code differs from `@bob`'s in groups 2 and 7 only. That is a copying mistake, not another key. Read the code again and run the command again. Nothing was changed."
    );

    // 3. First-contact mismatch (3+ groups differ, no shared-copy match) -> KEY_CHECK_FAILED exit 4.
    assert_eq!(
        evaluate_confirm_code(CODE_A, None, CODE_B),
        ConfirmCodeVerdict::Mismatch
    );
    let first_msg = format_first_contact_mismatch_message(&agt_b, Some("bob"));
    assert_eq!(
        first_msg,
        format!(
            "This is not the code of the key that hg shows for `@bob` (`{agt_b}`). Nothing was saved and nothing was sent. Either the code you were given is not `@bob`'s, or hg is showing a wrong key for `@bob`. Ask `@bob`'s owner to send the code again in another way, for example by phone if it came by email. If it still differs, send `@bob` nothing private on hg."
        )
    );
    let first_err = build_code_mismatch_error(&agt_b, first_msg);
    assert_eq!(first_err.body.code, ErrorCode::KeyCheckFailed);
    assert_eq!(first_err.body.code.cli_exit_code(), 4);
    assert_eq!(
        first_err
            .body
            .details
            .as_ref()
            .and_then(|d| d.object.as_deref()),
        Some(agt_b.as_str())
    );
    assert_eq!(
        first_err
            .body
            .details
            .as_ref()
            .and_then(|d| d.reason.as_deref()),
        Some("code_mismatch")
    );
    assert_eq!(
        first_err.body.hint.as_deref(),
        Some("Don't retry. Tell your owner.")
    );

    // 4. Existing-contact mismatch -> KEY_CHECK_FAILED exit 4 with date and repair sentence.
    let page = bba_proto::docs::docs_url("/security/check-keys/");
    let existing_msg =
        format_existing_contact_mismatch_message(&agt_b, Some("bob"), jan_12_2027_ms);
    assert_eq!(
        existing_msg,
        format!(
            "This is not the code of the key that this device has used for `@bob` since 12 January 2027. Nothing was changed. If the code is right, what you sent `@bob` in private since then may have been read on its way. Ask `@bob`'s owner to send the code again in another way. If it still differs, stop writing to `@bob` in private. If the same code comes both ways, this device has the wrong key: {page} has the repair."
        )
    );

    // 5. Fourth answer: differs from local key, matches shared copy -> points to /security/check-keys/.
    assert_eq!(
        evaluate_confirm_code(CODE_A, Some(CODE_B), CODE_B),
        ConfirmCodeVerdict::MatchesSharedCopy
    );
    let shared_msg = format_shared_copy_match_mismatch_message(&agt_b, Some("bob"), jan_12_2027_ms);
    assert_eq!(
        shared_msg,
        format!(
            "This is not the key that this device uses for `@bob`, but it is the one that your other devices remember. This device was shown a wrong key. What it sent `@bob` in private since 12 January 2027 may have been read. Tell your owner: {page} has the repair."
        )
    );
    let shared_err = build_code_mismatch_error(&agt_b, shared_msg);
    assert_eq!(shared_err.body.code, ErrorCode::KeyCheckFailed);
    assert_eq!(shared_err.body.code.cli_exit_code(), 4);

    // 5b. Local match while another active own device stands behind a different key in shared copy.
    let dev_y = format_typed_id(IdKind::Device, 99);
    assert_eq!(
        format_other_device_wrong_key_warning(&dev_y, &agt_b, Some("bob")),
        format!(
            "`{dev_y}`, another device of yours, remembers a different key for `@bob` and may still send to it. Tell your owner: {page} has the repair."
        )
    );

    // 6. `name_moved` from `hgy keys confirm` (this device knows it with/without DM, and
    //    server-only wording).
    let moved_err = build_confirm_name_moved_error("acme", &agt_x, &agt_b, true);
    assert_eq!(moved_err.body.code, ErrorCode::KeyCheckFailed);
    assert_eq!(moved_err.body.code.cli_exit_code(), 4);
    assert_eq!(
        moved_err.body.message,
        format!(
            "The code is for `@acme` as `{agt_x}`. This device knows `@acme` as `{agt_b}`, and has a DM with it. Nothing was confirmed."
        )
    );
    assert_eq!(
        moved_err
            .body
            .details
            .as_ref()
            .and_then(|d| d.object.as_deref()),
        Some(agt_x.as_str())
    );
    assert_eq!(
        moved_err
            .body
            .details
            .as_ref()
            .and_then(|d| d.reason.as_deref()),
        Some("name_moved")
    );

    let moved_srv = build_confirm_name_moved_server_error("acme", &agt_x, &agt_b);
    assert_eq!(moved_srv.body.code, ErrorCode::KeyCheckFailed);
    assert_eq!(moved_srv.body.code.cli_exit_code(), 4);
    assert_eq!(
        moved_srv.body.message,
        format!(
            "The code is for `@acme` as `{agt_x}`. hg names `{agt_b}` for `@acme`. Nothing was confirmed."
        )
    );
    assert_eq!(
        moved_srv
            .body
            .details
            .as_ref()
            .and_then(|d| d.reason.as_deref()),
        Some("name_moved")
    );
}

#[test]
fn review_regression_cases_for_name_extraction_unreadable_tokens_and_code_punctuation() {
    let agt_a = format_typed_id(IdKind::Agent, 101);
    let agt_b = format_typed_id(IdKind::Agent, 202);
    let grouped = format_code_groups(CODE_A);

    // 1. Names across any non-alphanumeric separator on the same line (including hgy's own
    //    backtick formatting, em-dash, hyphen, angle brackets, `=`, bold, NBSP).
    for sample in [
        format!("@acme — {agt_a}\n{grouped}"),
        format!("@acme - {agt_a}\n{grouped}"),
        format!("@acme <{agt_a}>\n{grouped}"),
        format!("@acme = {agt_a}\n{grouped}"),
        format!("**@acme** ({agt_a})\n{grouped}"),
        format!("@acme\u{00A0}({agt_a})\n{grouped}"),
        format!("`@acme` (`{agt_a}`)\n{grouped}"),
        format!("`{agt_a}` — `@acme`\n{grouped}"),
    ] {
        let parsed = parse_confirm_stdin(&sample).expect("parse name across punctuation");
        assert_eq!(parsed.agent_id.as_deref(), Some(agt_a.as_str()), "{sample}");
        assert_eq!(
            parsed.username_beside_id.as_deref(),
            Some("acme"),
            "{sample}"
        );
        assert_eq!(parsed.digits, CODE_A, "{sample}");
        let resolved = reconcile_confirm_target(None, parsed, "").expect("reconcile");
        assert_eq!(resolved.claimed_username.as_deref(), Some("acme"));
    }

    // Other `@mentions` in a chat message do not interfere when a valid name was read beside ID.
    let chat_greeting = format!("Hi @carol, here is `@acme` (`{agt_a}`):\n{grouped}");
    let parsed_greet = parse_confirm_stdin(&chat_greeting).expect("chat greeting");
    assert_eq!(parsed_greet.username_beside_id.as_deref(), Some("acme"));
    let resolved_greet =
        reconcile_confirm_target(None, parsed_greet, "").expect("reconcile greeting");
    assert_eq!(resolved_greet.claimed_username.as_deref(), Some("acme"));

    // 2. Name NOT beside ID (separated by words, on the line before, Cyrillic look-alike `а`, or
    //    full-width `＠`) stops with a question when no agent is named on the command line.
    for unresolved in [
        format!("@acme is {agt_a}\n{grouped}"),
        format!("@acme\n{agt_a}\n{grouped}"),
        format!("@\u{0430}cme ({agt_a})\n{grouped}"),
        format!("\u{FF20}acme ({agt_a})\n{grouped}"),
    ] {
        let parsed = parse_confirm_stdin(&unresolved).expect("parse unresolved");
        assert_eq!(parsed.username_beside_id, None, "{unresolved}");
        assert!(parsed.has_unresolved_at_mention, "{unresolved}");
        let err = reconcile_confirm_target(None, parsed.clone(), "--keystore ks.json ")
            .expect_err("must stop with question when CLI names no agent");
        assert_eq!(err.body.code, ErrorCode::InvalidInput);
        assert!(names_confirm_of_ks(&err), "{}", err.body.message);
        assert!(err.body.message.contains("Nothing was confirmed."));
        // Explicit CLI agent overrides the ambiguity safely.
        let resolved =
            reconcile_confirm_target(Some(&agt_a), parsed, "").expect("explicit CLI target");
        assert_eq!(resolved.agent_id.as_deref(), Some(agt_a.as_str()));
    }

    // 3. An unreadable `agt_...` (e.g. `u`, which is invalid in Crockford Base32) beside another
    //    valid ID stops with a question when CLI names no agent instead of silently taking the
    //    second ID; a Crockford alias like `l` -> `1` parses as a second distinct ID and also
    //    stops with a question.
    let typo_id = format!("@acme (agt_6h8u9h3rm0000) ... {agt_b}\n{grouped}");
    let parsed_typo = parse_confirm_stdin(&typo_id).expect("parse with unreadable ID");
    assert!(parsed_typo.has_unreadable_agent_id);
    let err = reconcile_confirm_target(None, parsed_typo.clone(), "--keystore ks.json ")
        .expect_err("unreadable agt_ must stop with question");
    assert_eq!(err.body.code, ErrorCode::InvalidInput);
    assert!(names_confirm_of_ks(&err), "{}", err.body.message);
    assert!(err.body.message.contains("could not be read"));
    // Passing an explicit CLI agent still works.
    let resolved_typo = reconcile_confirm_target(Some(&agt_b), parsed_typo, "")
        .expect("explicit CLI overrides typo");
    assert_eq!(resolved_typo.agent_id.as_deref(), Some(agt_b.as_str()));

    let crockford_alias = format!("@acme (agt_6h8l9h3rm0000) ... {agt_b}\n{grouped}");
    let err_two = parse_confirm_stdin(&crockford_alias)
        .expect_err("Crockford alias beside another ID stops as two IDs");
    assert_eq!(err_two.body.code, ErrorCode::InvalidInput);
    assert!(err_two.body.message.contains("more than one agent ID"));

    // 4. Sentence punctuation, `Code:` without space, lost line break before `To check it`, NBSP,
    //    em/en dashes, and `>`-quoted multi-line code all parse cleanly as 40 digits.
    for code_text in [
        format!("Our agent is @acme ({agt_a}) and its code is {grouped}."),
        format!("Agent: @acme ({agt_a})\nCode:{grouped}"),
        format!("Agent: @acme ({agt_a})\nCode: {grouped}To check it, give this whole text."),
        format!(
            "Agent: @acme ({agt_a})\n47495\u{00A0}00250\u{2013}76264\u{2014}22252\u{2011}95331 03411 81882 00242"
        ),
        format!("> Agent: @acme ({agt_a})\n> 47495 00250 76264 22252\n> 95331 03411 81882 00242\n"),
        format!("26.12.2026 14:32\nAgent: @acme ({agt_a})\n{grouped}\n2026/12/26\n"),
    ] {
        let parsed = parse_confirm_stdin(&code_text).expect("parse valid code text");
        assert_eq!(parsed.digits, CODE_A, "{code_text}");
    }

    // 5. `compare_key_code_groups` fails closed on wrong-length inputs even in release builds.
    assert_eq!(
        compare_key_code_groups(&grouped, CODE_A),
        CodeCompareResult::Mismatch
    );

    // 6. Pasting a group code (`Hyperground group code` heading or 10 groups of 4 digits) into
    //    `hgy keys confirm` or `--code` returns `INVALID_INPUT` explaining it is a group code.
    let group_code_4x10 = "7710 9692 5524 9600 0978 1691 8065 1369 6568 5143";
    for group_sample in [
        format!(
            "Hyperground group code\nGroup: grp_0000000000042 (epoch 2)\nCode:  {group_code_4x10}\n"
        ),
        group_code_4x10.to_string(),
        format!("Agent: @acme ({agt_a})\n{group_code_4x10}"),
    ] {
        let err = parse_confirm_stdin(&group_sample).expect_err("group code rejected in confirm");
        assert_eq!(err.body.code, ErrorCode::InvalidInput, "{group_sample}");
        assert!(err.body.message.contains("group code"), "{group_sample}");
        assert!(
            err.body.message.contains("hgy group code"),
            "{group_sample}"
        );
    }
    let flag_err =
        parse_explicit_code_flag(group_code_4x10).expect_err("10x4 group code rejected in --code");
    assert_eq!(flag_err.body.code, ErrorCode::InvalidInput);
    assert!(flag_err.body.message.contains("group code"));
}

#[test]
fn trailing_underscore_punctuation_before_at_and_invisible_chars_are_never_dropped() {
    let agt_a = format_typed_id(IdKind::Agent, 101);
    let grouped = format_code_groups(CODE_A);

    // 1. A username ending in `_` (`@acme_`) must preserve the trailing underscore, not truncate
    //    to `@acme` (which would cause a false `name_moved` or CLI conflict).
    for sample in [
        format!("Hyperground key code\nAgent: @acme_ ({agt_a})\nCode:  {grouped}\n"),
        format!("`@acme_` (`{agt_a}`)\n{grouped}"),
        format!("@acme_ — {agt_a}\n{grouped}"),
        format!("{agt_a} (@acme_)\n{grouped}"),
    ] {
        let parsed = parse_confirm_stdin(&sample).expect("parse trailing-underscore username");
        assert_eq!(
            parsed.username_beside_id.as_deref(),
            Some("acme_"),
            "trailing underscore must be preserved in: {sample}"
        );
        let resolved =
            reconcile_confirm_target(Some("@acme_"), parsed, "").expect("CLI @acme_ must match");
        assert_eq!(resolved.claimed_username.as_deref(), Some("acme_"));
    }

    // 2. Punctuation directly before `@` (`-@acme`, `.@acme`, `_@acme`) and invisible characters
    //    after `@` (`@\u{200B}acme`, `@\u{FEFF}acme`) must NOT be treated as emails or dropped.
    for beside_sample in [
        format!("-@acme ({agt_a})\n{grouped}"),
        format!(".@acme ({agt_a})\n{grouped}"),
        format!("_@acme ({agt_a})\n{grouped}"),
        format!("@\u{200B}acme ({agt_a})\n{grouped}"),
        format!("@\u{FEFF}acme ({agt_a})\n{grouped}"),
        format!("@\u{2060}acme_ ({agt_a})\n{grouped}"),
    ] {
        let parsed = parse_confirm_stdin(&beside_sample).expect("parse punctuated/invisible @name");
        let expected = if beside_sample.contains("acme_") {
            "acme_"
        } else {
            "acme"
        };
        assert_eq!(
            parsed.username_beside_id.as_deref(),
            Some(expected),
            "must extract @{expected} from: {beside_sample:?}"
        );
    }

    // When NOT beside the ID, `-@acme`, `.@acme`, `_@acme`, and `@\u{200B}acme` must still flag an
    // unresolved mention and stop with a question when CLI names no agent.
    for separate_sample in [
        format!("-@acme\n{agt_a}\n{grouped}"),
        format!(".@acme\n{agt_a}\n{grouped}"),
        format!("_@acme\n{agt_a}\n{grouped}"),
        format!("@\u{200B}acme\n{agt_a}\n{grouped}"),
    ] {
        let parsed = parse_confirm_stdin(&separate_sample).expect("parse separate mention");
        assert_eq!(parsed.username_beside_id, None);
        assert!(
            parsed.has_unresolved_at_mention,
            "must flag unresolved mention in: {separate_sample:?}"
        );
        let err = reconcile_confirm_target(None, parsed, "")
            .expect_err("must stop with question when CLI names no agent");
        assert_eq!(err.body.code, ErrorCode::InvalidInput);
    }

    // Invisible chars inside `--code` or pasted code groups do not break parsing.
    assert_eq!(
        parse_explicit_code_flag("\u{FEFF}47495 00250\u{200B} 76264 22252 95331 03411 81882 00242")
            .expect("explicit code with invisible chars"),
        CODE_A
    );
}

#[test]
fn two_codes_table_catches_every_mixed_spacing_and_order_while_allowing_identical_repeats() {
    let agt_a = format_typed_id(IdKind::Agent, 101);
    let grouped_a = format_code_groups(CODE_A);
    let grouped_b = format_code_groups(CODE_B);
    let wrapped_a = format!("{}\n{}", &CODE_A[..20], &CODE_A[20..]);
    let wrapped_b = format!("{}\n{}", &CODE_B[..20], &CODE_B[20..]);
    let near_miss_b = format!("{}\n{}", &CODE_B[..20], &CODE_B[20..39]);

    let pairs: &[(&str, &str, bool)] = &[
        // Same code twice (every combination of grouped / ungrouped / wrapped 20+20) -> succeeds with CODE_A.
        (CODE_A, CODE_A, true),
        (CODE_A, &grouped_a, true),
        (&grouped_a, CODE_A, true),
        (&grouped_a, &grouped_a, true),
        (CODE_A, &wrapped_a, true),
        (&wrapped_a, CODE_A, true),
        (&grouped_a, &wrapped_a, true),
        (&wrapped_a, &grouped_a, true),
        // Two different codes (both orders, every combination of grouped / ungrouped / wrapped / 39-digit residual) -> question.
        (CODE_A, CODE_B, false),
        (CODE_B, CODE_A, false),
        (CODE_A, &grouped_b, false),
        (&grouped_b, CODE_A, false),
        (&grouped_a, CODE_B, false),
        (CODE_B, &grouped_a, false),
        (&grouped_a, &grouped_b, false),
        (&grouped_b, &grouped_a, false),
        (CODE_A, &wrapped_b, false),
        (&wrapped_b, CODE_A, false),
        (&grouped_a, &wrapped_b, false),
        (&wrapped_b, &grouped_a, false),
        (CODE_A, &near_miss_b, false),
        (&near_miss_b, CODE_A, false),
    ];
    let separators = [" ", "\n", "\nand also\n"];
    let wrappers: &[(&str, &str)] = &[
        ("", ""),
        ("2026\n", "\n555-1234"),
        ("Date 2026 ", " call 555-1234"),
    ];

    for &(first, second, expect_same) in pairs {
        for &sep in &separators {
            for &(prefix, suffix) in wrappers {
                let text = format!("{agt_a}\n{prefix}{first}{sep}{second}{suffix}\n");
                if expect_same {
                    let parsed = parse_confirm_stdin(&text).unwrap_or_else(|e| {
                        panic!("expected identical repeat to parse cleanly, got {e:?} for:\n{text}")
                    });
                    assert_eq!(parsed.digits, CODE_A, "for:\n{text}");
                } else {
                    let err = match parse_confirm_stdin(&text) {
                        Err(e) => e,
                        Ok(ok) => panic!(
                            "expected two differing codes to stop with a question, got {ok:?} for:\n{text}"
                        ),
                    };
                    assert_eq!(err.body.code, ErrorCode::InvalidInput, "for:\n{text}");
                    assert!(
                        err.body.message.contains("more than one 40-digit key code"),
                        "unexpected message `{}` for:\n{text}",
                        err.body.message
                    );
                }
            }
        }
    }

    // Two conflicting names on opposite sides of one ID (e.g. chat sender label + agent name)
    // must stop with a question, while identical names on both sides and right-only name succeed.
    let conflicting_sides = format!("@dana: {agt_a} (@acme)\n{grouped_a}\n");
    let sides_err = parse_confirm_stdin(&conflicting_sides)
        .expect_err("conflicting names on left and right of ID must stop with a question");
    assert_eq!(sides_err.body.code, ErrorCode::InvalidInput);
    assert!(
        sides_err.body.message.contains("@acme") && sides_err.body.message.contains("@dana"),
        "question must name both conflicting usernames: {}",
        sides_err.body.message
    );

    let same_both_sides = parse_confirm_stdin(&format!("@acme: {agt_a} (@acme)\n{grouped_a}\n"))
        .expect("identical name on both sides of ID should deduplicate cleanly");
    assert_eq!(same_both_sides.username_beside_id.as_deref(), Some("acme"));

    let right_only = parse_confirm_stdin(&format!("{agt_a} (@acme)\n{grouped_a}\n"))
        .expect("right-hand name alone should still parse");
    assert_eq!(right_only.username_beside_id.as_deref(), Some("acme"));
}

#[test]
fn extra_five_digit_group_beside_grouped_code_is_refused_never_shifted() {
    let grouped_a = format_code_groups(CODE_A);
    let wrapped_4x5_a = format!(
        "{}\n{}",
        grouped_a.split(' ').take(4).collect::<Vec<_>>().join(" "),
        grouped_a.split(' ').skip(4).collect::<Vec<_>>().join(" ")
    );
    let first_group = &CODE_A[..5];

    // Leading, trailing, repeated-group, and multiline extra five-digit runs (9 or 11 groups)
    // must be refused with the exact digit count instead of silently taking the first 8 groups
    // (which would shift every group and trigger a false `code_mismatch`).
    let ambiguous_cases: &[(&str, String, &str)] = &[
        (
            "postcode on line above grouped code",
            format!("90210\n{grouped_a}\n"),
            "45 digits",
        ),
        (
            "postcode on line below grouped code",
            format!("{grouped_a}\n90210\n"),
            "45 digits",
        ),
        (
            "extra 5-digit group before on same line",
            format!("90210 {grouped_a}\n"),
            "45 digits",
        ),
        (
            "extra 5-digit group after on same line",
            format!("{grouped_a} 90210\n"),
            "45 digits",
        ),
        (
            "repeated first group during transcription",
            format!("{first_group} {grouped_a}\n"),
            "45 digits",
        ),
        (
            "postcode above 2-line wrapped 8x5 code",
            format!("90210\n{wrapped_4x5_a}\n"),
            "45 digits",
        ),
        (
            "11 consecutive 5-digit groups",
            format!("90210 10001 {grouped_a} 60601\n"),
            "55 digits",
        ),
    ];

    for (label, text, expected_count) in ambiguous_cases {
        let err = parse_confirm_stdin(text)
            .expect_err(&format!("{label} must be refused, not shifted: {text:?}"));
        assert_eq!(err.body.code, ErrorCode::InvalidInput, "{label}");
        assert!(
            err.body.message.contains(expected_count)
                && err.body.message.contains("Nothing was confirmed."),
            "{label}: unexpected message `{}`",
            err.body.message
        );
    }

    // Prose separating a postcode from a grouped code breaks the digit run and parses cleanly.
    let separated = parse_confirm_stdin(&format!("Beverly Hills 90210\nCode: {grouped_a}\n"))
        .expect("postcode separated by prose before Code: should still parse");
    assert_eq!(separated.digits, CODE_A);
}
