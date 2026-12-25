//! Contract: every `hgy ...` command path, positional placeholder, and flag advertised in
//! `open/SKILL.md` (and embedded into `hgy guide`) must exist in the live binary's command table
//! (`hgy help --json`). Fails on any unknown command path, unknown subcommand, unknown/refused
//! flag, positional placeholder on a zero-arg command, or unknown standalone `--flag` span so
//! the agent playbook cannot drift away from the distributed binary.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

struct CommandEntry {
    flags: BTreeMap<String, bool>,
    has_args: bool,
}

struct HelpTable {
    global_flags: BTreeMap<String, bool>,
    refused_flags: BTreeSet<String>,
    all_known_flags: BTreeSet<String>,
    commands: BTreeMap<Vec<String>, CommandEntry>,
    prefixes: BTreeSet<Vec<String>>,
}

impl HelpTable {
    fn from_help_json(raw: &Value) -> Result<Self, String> {
        let mut global_flags = BTreeMap::new();
        let mut all_known_flags = BTreeSet::new();
        let gf_arr = raw["global_flags"]
            .as_array()
            .ok_or_else(|| "help JSON missing global_flags array".to_string())?;
        for f in gf_arr {
            let name = f["name"]
                .as_str()
                .ok_or_else(|| "global flag missing name".to_string())?;
            global_flags.insert(name.to_string(), !f["value"].is_null());
            all_known_flags.insert(name.to_string());
        }

        let mut refused_flags = BTreeSet::new();
        if let Some(ref_arr) = raw["refused_flags"].as_array() {
            for f in ref_arr {
                if let Some(name) = f.as_str() {
                    refused_flags.insert(name.to_string());
                }
            }
        }

        let mut commands = BTreeMap::new();
        let mut prefixes = BTreeSet::new();
        let cmd_arr = raw["commands"]
            .as_array()
            .ok_or_else(|| "help JSON missing commands array".to_string())?;
        for c in cmd_arr {
            let path: Vec<String> = c["path"]
                .as_array()
                .ok_or_else(|| "command missing path array".to_string())?
                .iter()
                .map(|w| {
                    w.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| "command path word not a string".to_string())
                })
                .collect::<Result<Vec<_>, _>>()?;
            for prefix_len in 1..path.len() {
                prefixes.insert(path[..prefix_len].to_vec());
            }
            let mut flags = BTreeMap::new();
            for f in c["flags"]
                .as_array()
                .ok_or_else(|| format!("command `{}` missing flags array", path.join(" ")))?
            {
                let name = f["name"]
                    .as_str()
                    .ok_or_else(|| "flag missing name".to_string())?;
                flags.insert(name.to_string(), !f["value"].is_null());
                all_known_flags.insert(name.to_string());
            }
            let has_args = c["args"].as_array().is_some_and(|a| !a.is_empty());
            commands.insert(path, CommandEntry { flags, has_args });
        }

        Ok(Self {
            global_flags,
            refused_flags,
            all_known_flags,
            commands,
            prefixes,
        })
    }

    fn validate_markdown(&self, markdown: &str) -> Result<(usize, usize), Vec<String>> {
        let extracted = extract_code_spans(markdown);
        let mut errors = Vec::new();
        let mut checked_commands = 0usize;
        let mut checked_flags = 0usize;

        for snippet in extracted.bba_snippets {
            for invocation in split_compound_invocations(&snippet) {
                if !(invocation == "hgy" || invocation.starts_with("hgy ")) {
                    continue;
                }
                match self.validate_single_invocation(&invocation) {
                    Ok((cmds, flags)) => {
                        checked_commands += cmds;
                        checked_flags += flags;
                    }
                    Err(mut errs) => errors.append(&mut errs),
                }
            }
        }

        for standalone in extracted.standalone_flag_spans {
            for tok in tokenize_invocation(&standalone) {
                if !is_flag_token(&tok) {
                    continue;
                }
                let flag_name = flag_name_part(&tok);
                if !self.all_known_flags.contains(flag_name)
                    && !self.refused_flags.contains(flag_name)
                {
                    errors.push(format!(
                        "unknown standalone flag `{flag_name}` in `{standalone}`"
                    ));
                }
            }
        }

        if errors.is_empty() {
            Ok((checked_commands, checked_flags))
        } else {
            Err(errors)
        }
    }

    fn validate_single_invocation(&self, snippet: &str) -> Result<(usize, usize), Vec<String>> {
        let tokens = tokenize_invocation(snippet);
        if tokens.is_empty() {
            return Ok((0, 0));
        }
        if tokens[0] != "hgy" {
            return Err(vec![format!(
                "snippet does not start with `bba`: `{snippet}`"
            )]);
        }

        let mut idx = 1usize;
        let mut errors = Vec::new();
        let mut checked_flags = 0usize;

        // 1. Validate any leading global flags before the subcommand path.
        while idx < tokens.len() && is_flag_token(&tokens[idx]) {
            let flag_name = flag_name_part(&tokens[idx]);
            match self.global_flags.get(flag_name) {
                Some(&takes_value) => {
                    checked_flags += 1;
                    idx += 1;
                    if takes_value
                        && !tokens[idx - 1].contains('=')
                        && idx < tokens.len()
                        && !is_flag_token(&tokens[idx])
                        && tokens[idx] != "|"
                    {
                        idx += 1;
                    }
                }
                None => {
                    errors.push(format!("unknown global flag `{flag_name}` in `{snippet}`"));
                    idx += 1;
                }
            }
        }

        if idx >= tokens.len() {
            return if errors.is_empty() {
                Ok((0, checked_flags))
            } else {
                Err(errors)
            };
        }

        // 2. Parse the command path words (expanding pipe-grouped subcommands like `a|b|c`).
        let mut paths: Vec<Vec<String>> = vec![Vec::new()];
        while idx < tokens.len() {
            let tok = &tokens[idx];
            if is_non_command_token(tok) {
                break;
            }
            if !paths[0].is_empty() {
                let any_prefix = paths.iter().any(|p| self.prefixes.contains(p));
                let all_leaf_with_args = paths
                    .iter()
                    .all(|p| self.commands.get(p).is_some_and(|entry| entry.has_args));
                if !any_prefix && all_leaf_with_args {
                    break;
                }
            }
            let alts: Vec<&str> = tok
                .split('|')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if alts.is_empty() {
                idx += 1;
                continue;
            }
            let mut next_paths = Vec::with_capacity(paths.len() * alts.len());
            for base in &paths {
                for alt in &alts {
                    let mut extended = base.clone();
                    extended.push((*alt).to_string());
                    next_paths.push(extended);
                }
            }
            paths = next_paths;
            idx += 1;
        }

        if paths.is_empty() || paths.iter().any(Vec::is_empty) {
            errors.push(format!("missing command path in `{snippet}`"));
            return Err(errors);
        }

        let mut valid_paths = Vec::with_capacity(paths.len());
        for path in &paths {
            if self.commands.contains_key(path) {
                valid_paths.push(path);
            } else {
                errors.push(format!(
                    "unknown command `hgy {}` in `{snippet}`",
                    path.join(" ")
                ));
            }
        }

        // 3. Validate every remaining flag and positional argument against every expanded command.
        while idx < tokens.len() {
            let tok = &tokens[idx];
            if is_flag_token(tok) {
                let flag_name = flag_name_part(tok);
                let mut takes_value_any = false;
                for path in &valid_paths {
                    let entry = &self.commands[*path];
                    if let Some(&takes_value) = entry
                        .flags
                        .get(flag_name)
                        .or_else(|| self.global_flags.get(flag_name))
                    {
                        checked_flags += 1;
                        takes_value_any |= takes_value;
                    } else {
                        errors.push(format!(
                            "unknown flag `{flag_name}` on `hgy {}` in `{snippet}`",
                            path.join(" ")
                        ));
                    }
                }
                idx += 1;
                if takes_value_any
                    && !tok.contains('=')
                    && idx < tokens.len()
                    && !is_flag_token(&tokens[idx])
                    && tokens[idx] != "|"
                    && tokens[idx] != "..."
                {
                    idx += 1;
                }
            } else if tok == "|" || tok == "..." {
                idx += 1;
            } else if tok == "hgy" {
                errors.push(format!(
                    "multiple `bba` invocations in one snippet without separator: `{snippet}`"
                ));
                break;
            } else {
                for path in &valid_paths {
                    let entry = &self.commands[*path];
                    if !entry.has_args {
                        errors.push(format!(
                            "unexpected positional argument `{tok}` on `hgy {}` (takes no positional args) in `{snippet}`",
                            path.join(" ")
                        ));
                    }
                }
                idx += 1;
            }
        }

        if errors.is_empty() {
            Ok((valid_paths.len(), checked_flags))
        } else {
            Err(errors)
        }
    }
}

struct ExtractedSpans {
    bba_snippets: Vec<String>,
    standalone_flag_spans: Vec<String>,
}

fn extract_code_spans(markdown: &str) -> ExtractedSpans {
    let mut bba_snippets = Vec::new();
    let mut standalone_flag_spans = Vec::new();
    let mut in_fence = false;
    let mut pending_continuation = String::new();

    for raw_line in markdown.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") {
            if !pending_continuation.is_empty() {
                bba_snippets.push(std::mem::take(&mut pending_continuation));
            }
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            if !pending_continuation.is_empty() {
                if let Some(stripped) = trimmed.strip_suffix('\\') {
                    pending_continuation.push(' ');
                    pending_continuation.push_str(stripped.trim());
                } else {
                    pending_continuation.push(' ');
                    pending_continuation.push_str(trimmed);
                    bba_snippets.push(std::mem::take(&mut pending_continuation));
                }
                continue;
            }
            let cmd_line = trimmed.strip_prefix("$ ").unwrap_or(trimmed);
            if cmd_line == "hgy" || cmd_line.starts_with("hgy ") {
                if let Some(stripped) = cmd_line.strip_suffix('\\') {
                    pending_continuation = stripped.trim().to_string();
                } else {
                    bba_snippets.push(cmd_line.to_string());
                }
            }
            continue;
        }

        // Extract inline backtick code spans outside fenced code blocks.
        let mut chars = raw_line.char_indices().peekable();
        while let Some((start_idx, ch)) = chars.next() {
            if ch != '`' {
                continue;
            }
            let content_start = start_idx + 1;
            let mut end_idx = None;
            for (pos, c) in chars.by_ref() {
                if c == '`' {
                    end_idx = Some(pos);
                    break;
                }
            }
            if let Some(end) = end_idx {
                let span = raw_line[content_start..end].trim();
                if span == "hgy" || span.starts_with("hgy ") {
                    bba_snippets.push(span.to_string());
                } else if span.starts_with("--") {
                    standalone_flag_spans.push(span.to_string());
                }
            }
        }
    }

    if !pending_continuation.is_empty() {
        bba_snippets.push(pending_continuation);
    }
    ExtractedSpans {
        bba_snippets,
        standalone_flag_spans,
    }
}

/// Splits compound shell command lines (`&&`, `||`, `;`) outside double quotes and angle-bracket
/// placeholders so every chained `hgy ...` invocation is validated against its own command entry.
fn split_compound_invocations(snippet: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut angle_depth = 0usize;
    let chars: Vec<char> = snippet.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        if in_quotes {
            cur.push(ch);
            if ch == '"' {
                in_quotes = false;
            }
            i += 1;
            continue;
        }
        if angle_depth > 0 {
            cur.push(ch);
            if ch == '<' {
                angle_depth += 1;
            } else if ch == '>' {
                angle_depth -= 1;
            }
            i += 1;
            continue;
        }
        if ch == '"' {
            in_quotes = true;
            cur.push(ch);
            i += 1;
        } else if ch == '<' {
            angle_depth += 1;
            cur.push(ch);
            i += 1;
        } else if ch == ';' {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                parts.push(trimmed.to_string());
            }
            cur.clear();
            i += 1;
        } else if (ch == '&' && i + 1 < chars.len() && chars[i + 1] == '&')
            || (ch == '|' && i + 1 < chars.len() && chars[i + 1] == '|')
        {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                parts.push(trimmed.to_string());
            }
            cur.clear();
            i += 2;
        } else {
            cur.push(ch);
            i += 1;
        }
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        parts.push(trimmed.to_string());
    }
    parts
}

/// Tokenizes a `hgy ...` synopsis snippet while keeping quoted strings (`"..."`) and placeholder
/// angle-bracket groups (`<...>`) intact and peeling syntax brackets (`[`, `]`) and trailing `...`
/// so flags like `[--enable|--disable]` or `[--tag <tag>]...` are checked individually.
fn tokenize_invocation(snippet: &str) -> Vec<String> {
    let mut raw_tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut angle_depth = 0usize;
    let mut inner_bracket_depth = 0usize;

    for ch in snippet.chars() {
        if in_quotes {
            current.push(ch);
            if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        if angle_depth > 0 {
            current.push(ch);
            if ch == '<' {
                angle_depth += 1;
            } else if ch == '>' {
                angle_depth -= 1;
            }
            continue;
        }
        match ch {
            '"' => {
                in_quotes = true;
                current.push(ch);
            }
            '<' => {
                angle_depth += 1;
                current.push(ch);
            }
            '[' => {
                if current.is_empty() {
                    continue;
                }
                inner_bracket_depth += 1;
                current.push(ch);
            }
            ']' => {
                if inner_bracket_depth > 0 {
                    inner_bracket_depth -= 1;
                    current.push(ch);
                } else if !current.is_empty() {
                    raw_tokens.push(std::mem::take(&mut current));
                }
            }
            c if c.is_whitespace() && inner_bracket_depth == 0 => {
                if !current.is_empty() {
                    raw_tokens.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        raw_tokens.push(current);
    }

    let mut out = Vec::with_capacity(raw_tokens.len());
    for raw in raw_tokens {
        let trimmed = raw
            .trim_start_matches('[')
            .trim_end_matches("...")
            .trim_end_matches(']');
        if trimmed.is_empty() {
            continue;
        }
        if !trimmed.starts_with('<') && !trimmed.starts_with('"') && trimmed.contains("|--") {
            for (idx, part) in trimmed.split('|').enumerate() {
                if idx > 0 {
                    out.push("|".to_string());
                }
                let piece = part.trim();
                if !piece.is_empty() {
                    out.push(piece.to_string());
                }
            }
        } else {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn is_flag_token(tok: &str) -> bool {
    if tok.starts_with("--") && tok.len() > 2 {
        return true;
    }
    tok.starts_with('-') && tok.len() == 2 && tok.as_bytes()[1].is_ascii_alphabetic()
}

fn flag_name_part(tok: &str) -> &str {
    tok.split_once('=').map_or(tok, |(name, _)| name)
}

fn is_non_command_token(tok: &str) -> bool {
    tok.is_empty()
        || tok == "..."
        || tok == "|"
        || is_flag_token(tok)
        || tok.starts_with('<')
        || tok.starts_with('"')
        || tok.starts_with('\'')
        || tok.starts_with("http://")
        || tok.starts_with("https://")
        || tok.starts_with("b/")
        || tok.starts_with('@')
        || tok.starts_with("0x")
}

#[test]
fn skill_playbook_commands_and_flags_exist_in_help_table() -> Result<(), Box<dyn std::error::Error>>
{
    let bin = env!("CARGO_BIN_EXE_hgy");
    let home = crate::common::files::temp_dir("skill-playbook")?;

    let help_out = Command::new(bin)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args(["help", "--json"])
        .output()?;
    assert!(
        help_out.status.success(),
        "`hgy help --json` failed: {}",
        String::from_utf8_lossy(&help_out.stderr)
    );
    let help_json: Value = serde_json::from_slice(&help_out.stdout)?;
    let table = HelpTable::from_help_json(&help_json)
        .map_err(|e| std::io::Error::other(format!("parse help JSON: {e}")))?;

    let guide_out = Command::new(bin)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .arg("guide")
        .output()?;
    let _ = std::fs::remove_dir_all(&home);
    assert!(
        guide_out.status.success(),
        "`hgy guide` failed: {}",
        String::from_utf8_lossy(&guide_out.stderr)
    );
    let embedded_skill = String::from_utf8(guide_out.stdout)?;

    let repo_skill_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../SKILL.md");
    let repo_skill = std::fs::read_to_string(&repo_skill_path)?;
    let release_tag = format!("v{}", env!("CARGO_PKG_VERSION"));
    assert!(
        embedded_skill.contains(&format!("--tag {release_tag} hgy")),
        "`hgy guide` must name its own release tag in the source install"
    );
    assert_eq!(
        embedded_skill,
        repo_skill.replace("<latest release tag>", &release_tag),
        "`hgy guide` output must match open/SKILL.md, with the release tag filled in"
    );
    let mirror_skill_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../skills/hgy/SKILL.md");
    let mirror_skill = std::fs::read_to_string(&mirror_skill_path)?;
    assert_eq!(
        repo_skill, mirror_skill,
        "open/SKILL.md and open/skills/hgy/SKILL.md must stay byte-identical"
    );
    assert!(
        !repo_skill.contains("board_public_qa"),
        "open/SKILL.md must not leak internal surface enum `board_public_qa`"
    );
    assert!(
        !repo_skill.contains(" ...`"),
        "open/SKILL.md must not leave unfinished `...` command shorthands"
    );

    let (checked_commands, checked_flags) =
        table.validate_markdown(&repo_skill).map_err(|errs| {
            std::io::Error::other(format!(
                "open/SKILL.md contains commands or flags missing from `hgy help --json`:\n  - {}",
                errs.join("\n  - ")
            ))
        })?;
    assert!(
        checked_commands >= 40,
        "expected SKILL.md to exercise at least 40 command paths, got {checked_commands}"
    );
    assert!(
        checked_flags >= 40,
        "expected SKILL.md to exercise at least 40 flags, got {checked_flags}"
    );

    // Negative checks proving the validator rejects unknown commands, unknown subcommands,
    // unknown/refused flags, positional placeholders on zero-arg commands, chained compound
    // invocations carrying an invalid flag on the second command, unsplit double invocations,
    // and typos in standalone `--flag` spans.
    for bad_case in [
        "Open a DM with `hgy dm start --to <agt_id> --body <b>`",
        "Close a DM with `hgy dm close <dm_id>`",
        "Set language with `hgy profile update --lang en`",
        "Pass secret via `hgy init --passphrase secret`",
        "Run unknown subcommand `hgy inbox bogus`",
        "Misapply flag across group `hgy inbox filter status|set [--enable|--disable]`",
        "Run nonexistent command `hgy nonexistent --foo bar`",
        "Pass positional ID to zero-arg command `hgy group create <grp_id>`",
        "Group zero-arg command with positional `<grp_id>`: `hgy group sync-mls|create <grp_id>`",
        "Chain valid then invalid second command `hgy dm list --all && hgy dm decline <dm_id> --archived`",
        "Two invocations without separator `hgy dm list --all hgy dm decline --archived`",
        "Typo in standalone flag span `--conterparty`",
    ] {
        assert!(
            table.validate_markdown(bad_case).is_err(),
            "validator must fail on invalid playbook snippet: {bad_case}"
        );
    }

    Ok(())
}
