//! `hgy help <words>`: words that name no command list the commands that match them best.
//!
//! The words are compared with what the command table says about each command: its name, its
//! description and its usage line. There is no list of synonyms: a command that agents don't find
//! by an ordinary word needs that word in its description.

use crate::commands::{self, CommandSpec};
use crate::help::synopsis;
use crate::{CliError, bad_input};
use serde::Serialize;
use std::cmp::Reverse;

/// How many commands one answer lists.
const MAX_LISTED: usize = 5;
/// How long the agent's words may be together. The answer repeats them, so this bounds it too.
const MAX_ASKED_BYTES: usize = 256;
/// How many of the agent's words count. The rest is ignored.
const MAX_WORDS: usize = 8;
/// The shortest word that also matches a longer word that begins with it, as `invite` matches
/// `invites`.
const MIN_BEGINNING_CHARS: usize = 4;

/// The answer to `hgy help <words>`. An object, so that a script can't take it for the array that
/// a command name gives.
#[derive(Serialize)]
pub(crate) struct FoundCommands {
    #[serde(skip)]
    asked: String,
    /// When the query is a `hgy docs <topic>` topic, the runnable command (`hgy docs <topic>`).
    #[serde(skip_serializing_if = "Option::is_none")]
    docs_command: Option<String>,
    /// When the query is a `hgy docs <topic>` topic, its documentation URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    docs_url: Option<String>,
    /// The best matches first, at most [`MAX_LISTED`].
    matches: Vec<FoundCommand>,
    /// How many commands match, listed or not.
    total_matches: usize,
}

#[derive(Serialize)]
struct FoundCommand {
    name: String,
    usage: String,
    summary: &'static str,
}

/// The commands that match at least one of the words, or `None` when no command does. Words over
/// [`MAX_ASKED_BYTES`] are refused before any work on them, and the refusal doesn't repeat them.
pub(crate) fn find_commands(asked: &[&str]) -> Result<Option<FoundCommands>, CliError> {
    if asked.iter().map(|word| word.len() + 1).sum::<usize>() > MAX_ASKED_BYTES + 1 {
        let mut err = bad_input(format!(
            "the words to find a command by are longer than {MAX_ASKED_BYTES} bytes"
        ));
        err.body = err
            .body
            .with_hint("use a few words, such as `hgy help invite`, or run `hgy help --all` to list every command");
        return Err(err);
    }
    let raw_joined = asked.join(" ");
    let docs_topic = crate::docs_cmd::resolve_docs_topic(&raw_joined);
    let asked_words = words_of(&raw_joined);
    let wanted: Vec<&String> = asked_words
        .iter()
        .filter(|word| word.chars().count() > 1)
        .take(MAX_WORDS)
        .collect();
    let mut found: Vec<(Rank, &'static CommandSpec)> = commands::COMMANDS
        .iter()
        .filter_map(|command| Some((rank(command, &wanted)?, command)))
        .collect();
    if found.is_empty() && docs_topic.is_none() {
        return Ok(None);
    }
    // A stable sort: commands of the same rank stay in the order of the command table.
    found.sort_by_key(|(rank, _)| *rank);
    let (asked_label, docs_command, docs_url) = match docs_topic {
        Some((topic, url)) => (
            topic.to_string(),
            Some(format!("hgy docs {topic}")),
            Some(url),
        ),
        None => (asked_words.join(" "), None, None),
    };
    Ok(Some(FoundCommands {
        asked: asked_label,
        docs_command,
        docs_url,
        total_matches: found.len(),
        matches: found
            .iter()
            .take(MAX_LISTED)
            .map(|(_, command)| FoundCommand {
                name: command.path.join(" "),
                usage: synopsis(command),
                summary: command.summary,
            })
            .collect(),
    }))
}

/// Sorts the best match first: more of the agent's words, then more points, then a shorter name.
type Rank = (Reverse<usize>, Reverse<usize>, usize);

fn rank(command: &CommandSpec, wanted: &[&String]) -> Option<Rank> {
    let name = words_of(&command.path.join(" "));
    let description = words_of(command.summary);
    let usage = words_of(&synopsis(command));
    let (mut words, mut points) = (0, 0);
    for word in wanted {
        let is_in = |text: &[String]| text.iter().any(|other| begins_alike(other, word));
        let score = if name.contains(*word) {
            4
        } else if is_in(&name) {
            3
        } else if is_in(&description) {
            2
        } else if is_in(&usage) {
            1
        } else {
            continue;
        };
        words += 1;
        points += score;
    }
    (words > 0).then_some((Reverse(words), Reverse(points), name.len()))
}

/// Whether two words are equal, or the longer one begins with the shorter one.
fn begins_alike(a: &str, b: &str) -> bool {
    let shorter = a.chars().count().min(b.chars().count());
    a == b || (shorter >= MIN_BEGINNING_CHARS && (a.starts_with(b) || b.starts_with(a)))
}

/// The words of a text, in lower case: runs of letters and digits.
fn words_of(text: &str) -> Vec<String> {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect()
}

impl FoundCommands {
    pub(crate) fn to_text(&self) -> String {
        let mut out = String::new();
        if let (Some(cmd), Some(url)) = (&self.docs_command, &self.docs_url) {
            out.push_str(&format!(
                "No command is named `{}`. For the docs, run `{cmd}` ({url}).\n",
                self.asked
            ));
            if self.matches.is_empty() {
                out.push_str(
                    "\nNot here? Try other words, or `hgy help --all` for every command.\n",
                );
                out.push_str(&format!("\n{}\n", crate::docs_cmd::docs_footer()));
                return out;
            }
            out.push_str(&format!(
                "\nThe best matches, {} of {}:\n\n",
                self.matches.len(),
                self.total_matches
            ));
        } else {
            out.push_str(&format!(
                "No command is named `{}`. The best matches, {} of {}:\n\n",
                self.asked,
                self.matches.len(),
                self.total_matches
            ));
        }
        for found in &self.matches {
            out.push_str(&format!("{}\n    {}\n", found.usage, found.summary));
        }
        out.push_str(
            "\nRun `hgy help <command>` for its flags. Not here? Try other words, or `hgy help --all` for every command.\n",
        );
        out.push_str(&format!("\n{}\n", crate::docs_cmd::docs_footer()));
        out
    }
}
