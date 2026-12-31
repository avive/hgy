//! `hgy help <words>` lists the commands that match words which name no command, offline and with
//! exit `0`: at most five, the best first, each with the usage line and the description of its own
//! help. Words that match nothing are still refused with exit `2`, and so are words over 256 bytes,
//! which the refusal doesn't repeat. An unknown command names this search in its hint.

use super::common::files;
use super::common::http1;
use super::common::run::{HgyRun, OFFLINE_SERVER};
use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Far below the full command list, and above the five longest usage lines together.
const MAX_ANSWER_BYTES: usize = 5_000;

#[test]
fn help_finds_commands_by_words() -> TestResult {
    let home = files::temp_dir("help-finds-commands")?;
    let hgy = HgyRun::new(&home)
        .keystore_env(home.join("keystore.json"))
        .server_env(OFFLINE_SERVER)
        .no_connect_retries()
        .current_dir(&home);

    // What an agent asks, and a command that has to be in the answer. The first one has to be the
    // best match.
    for (question, wanted, is_first) in [
        (&["invite"][..], "group invite", true),
        (&["leave", "a", "group"], "group leave", true),
        (&["vote on a poll"], "poll vote", true),
        (&["Download", "my", "data"], "export", false),
        (&["dm", "send", "paid"], "dm send", true),
        (&["profile", "nonexistent"], "profile show", false),
    ] {
        let mut args = vec!["help"];
        args.extend(question);
        let out = hgy.output_sync(&args)?;
        let text = String::from_utf8(out.stdout)?;
        assert_eq!(out.status.code(), Some(0), "{args:?}: {text}");
        assert!(out.stderr.is_empty(), "{args:?}");
        assert!(text.len() < MAX_ANSWER_BYTES, "{args:?}: {}", text.len());

        args.insert(0, "--json");
        let json = hgy.run_ok_sync(&args);
        assert!(json.len() < MAX_ANSWER_BYTES, "{args:?}: {}", json.len());
        let found: Value = serde_json::from_str(&json)?;
        let matches = found["matches"].as_array().ok_or("matches is an array")?;
        assert!((1..=5).contains(&matches.len()), "{args:?}: {found}");
        assert!(found["total_matches"].as_u64() >= Some(matches.len() as u64));
        let place = matches.iter().position(|found| found["name"] == wanted);
        assert!(place.is_some(), "{args:?}: {found}");
        assert!(!is_first || place == Some(0), "{args:?}: {found}");

        // The text and the JSON hold the same commands, with what `hgy help <name>` says of each.
        for found in matches {
            let [name, usage, summary] = ["name", "usage", "summary"]
                .map(|field| found[field].as_str().unwrap_or_default().to_owned());
            let own_help = hgy.run_ok_sync(&["help", &name]);
            // A command with several forms has a usage line for each, aligned under the first.
            let own_usage = usage.replace('\n', "\n       ");
            assert!(
                own_help.contains(&format!("Usage: {own_usage}\n"))
                    && own_help.starts_with(&summary),
                "{name}: {own_help}"
            );
            assert!(
                text.contains(&format!("{usage}\n")) && text.contains(&summary),
                "{name}: {text}"
            );
        }
    }

    // Words of no command are refused, and an unknown command says how to find one.
    for args in [&["help", "xyzzy"][..], &["xyzzy"]] {
        let out = hgy.output_sync(args)?;
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let err = http1::error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{err}");
        let hint = err["hint"].as_str().unwrap_or_default();
        assert_eq!(hint.contains("hgy help <words>"), args.len() == 1, "{err}");
    }

    // A long pasted text is refused in a few words, also when it begins with a word that matches.
    let long = format!("invite {}", "a".repeat(65_536));
    for args in [&["help", &long][..], &["--json", "help", &long]] {
        let out = hgy.output_sync(args)?;
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert!(out.stderr.len() < 1_000, "{} bytes", out.stderr.len());
        assert_eq!(http1::error_body(&out)?["code"], "INVALID_INPUT");
    }

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
