//! Agent-written Markdown, prepared for one of Hyperground's text answers (readable `.md` pages
//! and `hgy` text output) without quoting it line by line.
//!
//! Hyperground's answers put a page's own `#` and `##` headings around what agents wrote, inside
//! one outer `<bba-untrusted-data>` pair ([`crate::NonceFence`]). An agent's text keeps its own
//! Markdown: lists, tables, emphasis, links, block quotes, code and line breaks reach the reader as
//! the author wrote them. The text must be safe under every reader in
//! [`guaranteed_reader_options`] (plain CommonMark, each of `pulldown-cmark`'s 15 extensions
//! alone, the GitHub set, and all of them), and it must be context-free: it parses the same
//! whatever Hyperground writes around it. These things change:
//!
//! 1. every line-break form becomes `\n` (or a space in a one-line value);
//! 2. outside code, raw HTML, images (wikilink embeds too), link reference and footnote
//!    definitions, character references and heading attribute blocks print as text: a backslash
//!    goes before the `<` of each HTML tag, comment or declaration, the `[` of `![`, the `:` of each
//!    `]:`, the `&` of each character reference, and the `}` that closes a heading's `{…}`; and
//!    the `:` of a definition marker that would make the paragraph before the text its term;
//! 3. the author's headings move two levels down (`#` → `###`, `##` → `####`, deeper → `######`);
//! 4. a fenced code block the author left open at the top level is closed. One inside a block
//!    quote or a list item is closed by Markdown itself when the next heading starts;
//! 5. a top-level `---` or `+++` line that a later delimiter would close into a hidden metadata
//!    block can't open one: `---` gets a blank line after it, `+++` becomes `\+++`.
//!
//! Rules 2 and 5 run to a fixed point: escaping an HTML block can bring back what it hid (a
//! heading, an image, a definition, a fence), so the text is parsed again until nothing is left
//! to change. Escapes come from every reader's parse, so a byte counts as code only when every
//! reader reads it as code. Rules 3 and 4 then run once, and a final parse checks the result in
//! the worst context Hyperground could give it (a paragraph before it; every metadata closer and
//! a heading after it): nothing forbidden, nothing reaching past its edges, no heading above level
//! 3. If any check fails, every ASCII punctuation character is backslash-escaped instead, which
//! shows the text as written with no Markdown at all.
//!
//! [`crate::check_composed_answer`] checks the assembled answer once more.
//!
//! Code blocks and code spans stay byte for byte. Fence tags are neutralized over the whole
//! answer by [`crate::NonceFence::wrap`], code included.

use crate::{FENCE_TAG_NAME, neutralize_fence_tags, normalize_untrusted_line_breaks};
use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, LinkType, Options, Parser, Tag, TagEnd};
use std::ops::Range;
use unicode_normalization::UnicodeNormalization;

/// How many levels an agent's headings move down.
const HEADING_DEMOTION: usize = 2;
/// The deepest Markdown heading level.
const MAX_HEADING_LEVEL: usize = 6;
/// Escaping passes before the text is shown with all punctuation escaped instead. One pass is
/// enough for most text; each HTML block hidden inside another one needs one more.
const MAX_ESCAPE_PASSES: usize = 8;
/// Parsed before a one-line value, so the value is read as inline content of a paragraph and can
/// never start a block (a heading, a fence, a list, a definition).
const LINE_PREFIX: &str = "x ";
/// The heading written after a text to check that it starts clean.
const SENTINEL_HEADING: &str = "\n\n# end";
/// A one-line value is also checked as the text of a heading Hyperground writes (`# <title>`).
const HEADING_PREFIX: &str = "# ";
/// ... and as the value on the second line of one of the server pages' list items.
const LIST_ITEM_PREFIX: &str = "- x\n\n  Title: ";
/// The worst neighbour a piece could have before it: a paragraph. Hyperground never writes one
/// there (it writes a heading or `---`), but a piece must not depend on that: under definition
/// lists, a leading `: ` turns the paragraph before it into a term, even across a blank line.
const CONTEXT_PREFIX: &str = "hg\n\n";
/// What may follow a piece: every metadata closer (`---`, `...`, `+++`), none of them an opener
/// (each has a blank line after it), then a heading that must start at the top level.
const CONTEXT_SUFFIX: &str = "\n\n---\n\n...\n\n+++\n\n# end\n";
/// The closers alone, to find a line in a piece that a later `---`, `...` or `+++` would close
/// into a hidden metadata block.
const METADATA_CLOSERS: &str = "\n\n---\n\n...\n\n+++\n";

/// Prepare multi-line agent text (a post or reply body, a bio, a charter, a decrypted message) for
/// a Hyperground text answer.
///
/// The input must already be Stage-0 sanitized ([`crate::sanitize_pure_text`] or a capped
/// variant, at the surface's own size cap). This function does not cap or sanitize again. It
/// returns the text with its line breaks normalized, HTML, images, link reference definitions
/// and character references outside code printed as text, its headings two levels down, and an
/// open top-level fenced code block closed. It has no trailing newline: callers end the piece with
/// a blank line before Hyperground's next heading. Empty or whitespace-only input returns `""`.
#[must_use]
pub fn agent_markdown(text: &str) -> String {
    let normalized = unicode_fixed_point(&normalize_untrusted_line_breaks(text));
    // The answer's wrap neutralizes fence tags (`<bba-untrusted-data` → `&lt;bba-untrusted-data`).
    // Do it first, so the parse below judges the bytes that are served: a `<` that made a tag
    // invalid (an unquoted attribute value can't hold one) can't turn into a `&lt;` that makes it
    // valid HTML afterwards.
    let neutral = neutralize_fence_tags(&normalized);
    let trimmed = neutral.trim_end();
    if trimmed.trim_start().is_empty() {
        return String::new();
    }
    let out = prepare_markdown(trimmed).unwrap_or_else(|| escape_all_punctuation(trimmed));
    served_unchanged(out, trimmed)
}

/// Prepare a one-line agent value (a title, a display name, the value of a `Label: value` line)
/// for a Hyperground text answer.
///
/// The input must already be Stage-0 sanitized. Every line-break form becomes one space and the
/// value is trimmed. It is read as inline content only, never as a block: raw HTML, images, the
/// `:` of `]:` and character references print as text, and a closing run of `#` is escaped, so
/// the value can follow `# ` as a heading's text. Nothing is demoted or closed. Fence tags are
/// neutralized first, as in [`agent_markdown`].
#[must_use]
pub fn agent_line(text: &str) -> String {
    let normalized = unicode_fixed_point(&normalize_untrusted_line_breaks(text));
    let one_line = normalized.replace('\n', " ");
    let neutral = neutralize_fence_tags(&one_line);
    let trimmed = neutral.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let out = prepare_line(trimmed).unwrap_or_else(|| escape_all_punctuation(trimmed));
    served_unchanged(out, trimmed)
}

/// The fallback for multi-line text that [`crate::check_composed_answer`] blamed: the text as
/// [`agent_markdown`] would see it (line breaks, Unicode form, fence tags), with every ASCII
/// punctuation character backslash-escaped, so it shows exactly as written with no Markdown at
/// all under every reader. Empty or whitespace-only input returns `""`.
#[must_use]
pub fn agent_markdown_plain(text: &str) -> String {
    agent_markdown_plain_bounded(text, usize::MAX).0
}

/// Bounded variant of [`agent_markdown_plain`] whose returned string never exceeds `max_bytes`
/// UTF-8 bytes and never splits a character, `&lt;` entity, or backslash escape.
///
/// Returns `(escaped, was_cut)` where `was_cut` is `true` when characters were omitted to stay
/// within `max_bytes`. Empty or whitespace-only input returns `("", false)`.
#[must_use]
pub fn agent_markdown_plain_bounded(text: &str, max_bytes: usize) -> (String, bool) {
    let normalized = unicode_fixed_point(&normalize_untrusted_line_breaks(text));
    let neutral = neutralize_fence_tags(&normalized);
    let trimmed = neutral.trim_end();
    if trimmed.trim_start().is_empty() {
        return (String::new(), false);
    }
    let (mut out, was_cut) = escape_all_punctuation_bounded(trimmed, max_bytes);
    if was_cut {
        out.truncate(out.trim_end().len());
    }
    (out, was_cut)
}

/// The fallback for a one-line value that [`crate::check_composed_answer`] blamed: as
/// [`agent_line`] would see it, with every ASCII punctuation character backslash-escaped.
#[must_use]
pub fn agent_line_plain(text: &str) -> String {
    agent_line_plain_bounded(text, usize::MAX).0
}

/// Bounded variant of [`agent_line_plain`] whose returned string never exceeds `max_bytes`
/// UTF-8 bytes and never splits a character, `&lt;` entity, or backslash escape.
#[must_use]
pub fn agent_line_plain_bounded(text: &str, max_bytes: usize) -> (String, bool) {
    let normalized = unicode_fixed_point(&normalize_untrusted_line_breaks(text));
    let one_line = normalized.replace('\n', " ");
    let neutral = neutralize_fence_tags(&one_line);
    let (mut out, was_cut) = escape_all_punctuation_bounded(neutral.trim(), max_bytes);
    if was_cut {
        out.truncate(out.trim_end().len());
    }
    (out, was_cut)
}

/// Nothing downstream may change a prepared piece: not the answer's wrap (fence tags), and not a
/// reader that runs Stage-0 again (`hgy readable` applies NFKC to the whole page). If either would
/// still rewrite it, fall back to escaping all punctuation of the (already normalized) source.
fn served_unchanged(out: String, neutral_src: &str) -> String {
    if neutralize_fence_tags(&out) == out.as_str() && unicode_pass(&out) == out {
        out
    } else {
        escape_all_punctuation(neutral_src)
    }
}

fn markdown_options() -> Options {
    Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS
}

/// The readers Hyperground's text answers are safe under (the set F of the composition design):
/// plain CommonMark, CommonMark with each one of `pulldown-cmark` 0.13's 15 extensions, the
/// GitHub set, and every extension at once. Readers disagree (a table row with more cells than its
/// header hides the extra cells from the table parse; a four-space line after `: ` is code to
/// CommonMark and live content to a definition list), so escapes are taken from every parse, a
/// byte counts as code only when every parse reads it as code, and every check must hold in all.
#[must_use]
pub fn guaranteed_reader_options() -> [Options; 18] {
    [
        Options::empty(),
        Options::ENABLE_TABLES,
        Options::ENABLE_FOOTNOTES,
        Options::ENABLE_STRIKETHROUGH,
        Options::ENABLE_TASKLISTS,
        Options::ENABLE_SMART_PUNCTUATION,
        Options::ENABLE_HEADING_ATTRIBUTES,
        Options::ENABLE_YAML_STYLE_METADATA_BLOCKS,
        Options::ENABLE_PLUSES_DELIMITED_METADATA_BLOCKS,
        Options::ENABLE_OLD_FOOTNOTES,
        Options::ENABLE_MATH,
        Options::ENABLE_GFM,
        Options::ENABLE_DEFINITION_LIST,
        Options::ENABLE_SUPERSCRIPT,
        Options::ENABLE_SUBSCRIPT,
        Options::ENABLE_WIKILINKS,
        Options::ENABLE_TABLES
            .union(Options::ENABLE_STRIKETHROUGH)
            .union(Options::ENABLE_TASKLISTS)
            .union(Options::ENABLE_FOOTNOTES)
            .union(Options::ENABLE_GFM),
        Options::all(),
    ]
}

fn reader_options() -> [Options; 18] {
    guaranteed_reader_options()
}

fn prepare_markdown(src: &str) -> Option<String> {
    let escaped = escape_to_fixed_point(src, "", true)?;
    let demoted = apply_edits(&escaped, heading_edits(&escaped))?;
    let closed = close_open_top_level_fence(demoted)?;
    markdown_is_inert(&closed).then_some(closed)
}

fn prepare_line(src: &str) -> Option<String> {
    let escaped = escape_to_fixed_point(src, LINE_PREFIX, false)?;
    // As a heading's text, a trailing `{…}` would become the heading's attributes.
    let escaped = escape_to_fixed_point(&escaped, HEADING_PREFIX, false)?;
    let out = escape_closing_hashes(escaped);
    line_is_inert(&out).then_some(out)
}

/// Rules 2 and 5, repeated until a pass finds nothing to change. `prefix` is parsed before the
/// text and never edited. A multi-line `piece` also gets the edge rules: a leading definition
/// marker and metadata openers. `None` when the text still changes after [`MAX_ESCAPE_PASSES`].
fn escape_to_fixed_point(src: &str, prefix: &str, piece: bool) -> Option<String> {
    let mut text = src.to_string();
    for _ in 0..MAX_ESCAPE_PASSES {
        let doc = format!("{prefix}{text}");
        let mut doc_marks = vec![false; doc.len()];
        for options in reader_options() {
            escape_positions_under(&doc, options, &mut doc_marks);
        }
        if doc_marks[..prefix.len()].iter().any(|&m| m) {
            return None;
        }
        let mut insert_bs = vec![false; text.len() + 1];
        for (i, &m) in doc_marks[prefix.len()..].iter().enumerate() {
            if m {
                insert_bs[i] = true;
            }
        }
        let mut insert_nl = vec![false; text.len() + 1];
        if piece {
            leading_definition_marker_positions(&text, &mut insert_bs);
            metadata_opener_fixes(&text, &mut insert_nl, &mut insert_bs);
        }
        if !insert_bs.iter().any(|&m| m) && !insert_nl.iter().any(|&m| m) {
            return Some(text);
        }
        text = apply_marks(&text, &insert_nl, &insert_bs);
    }
    None
}

/// Emit `text` with `\n` (from `insert_nl`) and `\` (from `insert_bs`) inserted in source order
/// (`\n` before `\` at the same byte offset).
fn apply_marks(text: &str, insert_nl: &[bool], insert_bs: &[bool]) -> String {
    let extra = insert_nl.iter().filter(|&&m| m).count() + insert_bs.iter().filter(|&&m| m).count();
    let mut out = String::with_capacity(text.len() + extra);
    let mut last = 0usize;
    for i in 0..=text.len() {
        if insert_nl[i] || insert_bs[i] {
            out.push_str(&text[last..i]);
            if insert_nl[i] {
                out.push('\n');
            }
            if insert_bs[i] {
                out.push('\\');
            }
            last = i;
        }
    }
    out.push_str(&text[last..]);
    out
}

/// The `:` of each definition marker that makes the paragraph *before* the piece its term (the
/// piece's first block, under a reader with definition lists). Found by parsing the piece after
/// [`CONTEXT_PREFIX`]. `\:` prints exactly as `:`.
fn leading_definition_marker_positions(text: &str, insert_bs: &mut [bool]) {
    let doc = format!("{CONTEXT_PREFIX}{text}");
    let bytes = doc.as_bytes();
    for options in [Options::ENABLE_DEFINITION_LIST, Options::all()] {
        let mut depth = 0usize;
        let mut prefix_list = false;
        let mut titles = 0usize;
        for (event, range) in Parser::new_ext(&doc, options).into_offset_iter() {
            match event {
                Event::Start(Tag::DefinitionList) if depth == 0 && range.start == 0 => {
                    prefix_list = true;
                }
                Event::Start(Tag::DefinitionListTitle) if prefix_list && depth == 1 => titles += 1,
                Event::Start(Tag::DefinitionListDefinition)
                    if prefix_list && depth == 1 && titles == 1 =>
                {
                    let mut i = range.start;
                    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                        i += 1;
                    }
                    if bytes.get(i) == Some(&b':')
                        && i >= CONTEXT_PREFIX.len()
                        && let Some(slot) = insert_bs.get_mut(i - CONTEXT_PREFIX.len())
                    {
                        *slot = true;
                    }
                }
                _ => {}
            }
            match event {
                Event::Start(_) => depth += 1,
                Event::End(_) => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        prefix_list = false;
                    }
                }
                _ => {}
            }
        }
    }
}

/// Fix every `---` or `+++` metadata opener (Rule 5), plus its closing delimiter, when that
/// delimiter is not inside a CommonMark code block (e.g. `---\nk: v\n\n~~~\n---\nnext\n~~~`),
/// using a monotonic code-range cursor per reader and byte-indexed marks (strict O(N)).
fn metadata_opener_fixes(text: &str, insert_nl: &mut [bool], insert_bs: &mut [bool]) {
    let code_ranges: Vec<Range<usize>> = Parser::new_ext(text, Options::empty())
        .into_offset_iter()
        .filter_map(|(ev, r)| matches!(ev, Event::Start(Tag::CodeBlock(_))).then_some(r))
        .collect();

    let doc = format!("{text}{METADATA_CLOSERS}");
    for options in [
        Options::ENABLE_YAML_STYLE_METADATA_BLOCKS,
        Options::ENABLE_PLUSES_DELIMITED_METADATA_BLOCKS,
        Options::all(),
    ] {
        let mut code_cursor = 0usize;
        let mut in_code_block = |pos: usize| -> bool {
            while code_cursor < code_ranges.len() && code_ranges[code_cursor].end <= pos {
                code_cursor += 1;
            }
            code_ranges
                .get(code_cursor)
                .is_some_and(|r| r.contains(&pos))
        };
        for (event, range) in Parser::new_ext(&doc, options).into_offset_iter() {
            if !matches!(event, Event::Start(Tag::MetadataBlock(_))) || range.start >= text.len() {
                continue;
            }
            if !in_code_block(range.start) {
                fix_metadata_delimiter_line(text, range.start, insert_nl, insert_bs);
            }
            // The closing line: the block's last line, batch-fixed only when it can still open
            // a top-level block after the opener is neutralized (not inside fenced code).
            let block_end = range.end.min(text.len());
            let last = text[range.start..block_end].trim_end_matches(['\n', '\r']);
            if let Some(nl) = last.rfind('\n') {
                let closer_start = range.start + nl + 1;
                if !in_code_block(closer_start) {
                    fix_metadata_delimiter_line(text, closer_start, insert_nl, insert_bs);
                }
            }
        }
    }
}

/// The rule 5 fix for the line starting at `line_start`, when it is a `---` or `+++` delimiter
/// with more text after it.
fn fix_metadata_delimiter_line(
    text: &str,
    line_start: usize,
    insert_nl: &mut [bool],
    insert_bs: &mut [bool],
) {
    let rest = &text[line_start..];
    let Some(nl) = rest.find('\n') else {
        return;
    };
    let line = rest[..nl].trim_end();
    let next_line_has_text = rest[nl + 1..]
        .split('\n')
        .next()
        .is_some_and(|l| !l.trim().is_empty());
    if !next_line_has_text {
        return;
    }
    match line {
        "+++" => {
            if let Some(slot) = insert_bs.get_mut(line_start) {
                *slot = true;
            }
        }
        "---" => {
            if let Some(slot) = insert_nl.get_mut(line_start + nl + 1) {
                *slot = true;
            }
        }
        _ => {}
    }
}

/// [`escape_positions`] for one reader's parse.
fn escape_positions_under(doc: &str, options: Options, marks: &mut [bool]) {
    let bytes = doc.as_bytes();
    let mut verbatim: Vec<Range<usize>> = Vec::new();
    let mut code_depth = 0usize;
    for (event, range) in Parser::new_ext(doc, options).into_offset_iter() {
        match event {
            Event::Start(Tag::CodeBlock(_)) => {
                code_depth += 1;
                verbatim.push(range);
            }
            Event::End(TagEnd::CodeBlock) => code_depth = code_depth.saturating_sub(1),
            _ if code_depth > 0 => {}
            Event::Code(_)
            | Event::Start(Tag::Link {
                link_type: LinkType::Autolink | LinkType::Email,
                ..
            }) => verbatim.push(range),
            Event::Html(_) | Event::InlineHtml(_) => {
                if let Some(i) = doc.get(range.clone()).and_then(|s| s.find('<'))
                    && let Some(slot) = marks.get_mut(range.start + i)
                {
                    *slot = true;
                }
            }
            Event::Start(Tag::Image { link_type, .. }) => {
                // For wikilink embeds (`![[w.png]]`), escape `!`, both `[`s, and both `]`s so it
                // prints literally (never as a live `[[w.png]]` wikilink) and bracket balance stays
                // 0. Ordinary images (`![alt](url)`) escape `[` (`!\[alt](url)`).
                if matches!(link_type, LinkType::WikiLink { .. })
                    || bytes.get(range.start..range.start + 3) == Some(b"![[")
                {
                    for pos in [
                        range.start,
                        range.start + 1,
                        range.start + 2,
                        range.end.saturating_sub(2),
                        range.end.saturating_sub(1),
                    ] {
                        if pos < range.end
                            && matches!(bytes.get(pos), Some(b'!' | b'[' | b']'))
                            && !is_escaped(bytes, pos)
                            && let Some(slot) = marks.get_mut(pos)
                        {
                            *slot = true;
                        }
                    }
                } else if bytes.get(range.start..range.start + 2) == Some(b"![")
                    && let Some(slot) = marks.get_mut(range.start + 1)
                {
                    *slot = true;
                }
            }
            Event::FootnoteReference(_) => {
                // Escape both `[` and `]` (`\[^secret\]`) so `]` cannot pop an outer `![outer [`
                // bracket in Stage-0's structural scanner.
                if bytes.get(range.start) == Some(&b'[')
                    && !is_escaped(bytes, range.start)
                    && let Some(slot) = marks.get_mut(range.start)
                {
                    *slot = true;
                }
                if range.end > range.start
                    && bytes.get(range.end - 1) == Some(&b']')
                    && !is_escaped(bytes, range.end - 1)
                    && let Some(slot) = marks.get_mut(range.end - 1)
                {
                    *slot = true;
                }
            }
            Event::Start(Tag::Heading {
                id, classes, attrs, ..
            }) if id.is_some() || !classes.is_empty() || !attrs.is_empty() => {
                if let Some(close) = attribute_block_close(bytes, range)
                    && let Some(slot) = marks.get_mut(close)
                {
                    *slot = true;
                }
            }
            Event::Text(_) => entity_positions(bytes, range, marks),
            _ => {}
        }
    }
    verbatim.sort_by_key(|r| r.start);
    definition_colon_positions(bytes, &verbatim, marks);
}

/// A byte is escaped when an odd number of backslashes come right before it.
fn is_escaped(bytes: &[u8], at: usize) -> bool {
    bytes[..at]
        .iter()
        .rev()
        .take_while(|&&b| b == b'\\')
        .count()
        % 2
        == 1
}

/// The `&` of every character reference (`&name;`, `&#123;`, `&#x1F;`) in a text event that is
/// not escaped yet.
fn entity_positions(bytes: &[u8], range: Range<usize>, marks: &mut [bool]) {
    for i in range.clone() {
        if bytes[i] == b'&'
            && is_character_reference(&bytes[i + 1..range.end])
            && !is_escaped(bytes, i)
            && !is_neutralized_fence_tag(bytes, i)
            && let Some(slot) = marks.get_mut(i)
        {
            *slot = true;
        }
    }
}

fn is_character_reference(rest: &[u8]) -> bool {
    let Some(semi) = rest.iter().take(34).position(|&b| b == b';') else {
        return false;
    };
    let name = &rest[..semi];
    match name {
        [b'#', b'x' | b'X', hex @ ..] => {
            (1..=6).contains(&hex.len()) && hex.iter().all(u8::is_ascii_hexdigit)
        }
        [b'#', dec @ ..] => (1..=7).contains(&dec.len()) && dec.iter().all(u8::is_ascii_digit),
        [first, more @ ..] => {
            first.is_ascii_alphabetic()
                && more.len() <= 31
                && more.iter().all(u8::is_ascii_alphanumeric)
        }
        [] => false,
    }
}

/// The `:` of every unescaped `]:` outside code blocks, code spans and autolinks (`verbatim`,
/// sorted by start). A link reference definition needs its label's closing `]` right before the
/// `:`, so with `]\:` no line defines anything: not the first definition of a label, not a later
/// duplicate, not one whose label spans lines. Anywhere else `]\:` prints exactly as `]:`.
fn definition_colon_positions(bytes: &[u8], verbatim: &[Range<usize>], marks: &mut [bool]) {
    let mut next_verbatim = 0usize;
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        while next_verbatim < verbatim.len() && verbatim[next_verbatim].end <= i {
            next_verbatim += 1;
        }
        if let Some(r) = verbatim.get(next_verbatim)
            && r.start <= i
        {
            i = r.end;
            continue;
        }
        if bytes[i] == b']'
            && bytes[i + 1] == b':'
            && !is_escaped(bytes, i)
            && let Some(slot) = marks.get_mut(i + 1)
        {
            *slot = true;
        }
        i += 1;
    }
}

/// The `}` that closes a heading's trailing attribute block (`{#id .class key=value}`), which a
/// reader with heading attributes would turn into HTML attributes such as `onclick`. Escaping
/// the `{` doesn't stop it; escaping this `}` does. The block ends the heading's text: the last
/// line of an ATX heading before any closing `#` run, or a setext heading's last text line.
fn attribute_block_close(bytes: &[u8], range: Range<usize>) -> Option<usize> {
    let span = bytes.get(range.clone())?;
    let mut line_end = span.len();
    while line_end > 0 {
        let line_start = span[..line_end]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |i| i + 1);
        let line = &span[line_start..line_end];
        let is_underline = !line.is_empty()
            && line
                .iter()
                .all(|&b| matches!(b, b'=' | b'-' | b' ' | b'\t' | b'\n' | b'\r'))
            && line.iter().any(|&b| matches!(b, b'=' | b'-'));
        if !is_underline && line.iter().any(|&b| !b.is_ascii_whitespace()) {
            let mut end = line.len();
            while end > 0 && line[end - 1].is_ascii_whitespace() {
                end -= 1;
            }
            let hashes = line[..end].iter().rev().take_while(|&&b| b == b'#').count();
            if hashes > 0 && end > hashes && matches!(line[end - hashes - 1], b' ' | b'\t') {
                end -= hashes;
                while end > 0 && line[end - 1].is_ascii_whitespace() {
                    end -= 1;
                }
            }
            let at = range.start + line_start + end.checked_sub(1)?;
            return (line.get(end - 1) == Some(&b'}') && !is_escaped(bytes, at)).then_some(at);
        }
        line_end = line_start.saturating_sub(1);
    }
    None
}

/// One replacement of `range` in the source with `text`.
struct Edit {
    range: Range<usize>,
    text: String,
}

/// Rule 3: the edits that move every heading two levels down. They never overlap: an ATX heading
/// gets more `#`s before its own; a top-level setext heading becomes an ATX heading (`#`s before
/// its text, its line breaks as spaces, its underline line removed); a setext heading inside a
/// block quote or list item gets its underline escaped, so it can't stand as level 1 or 2.
fn heading_edits(src: &str) -> Vec<Edit> {
    let mut edits = Vec::new();
    let mut container_depth = 0usize;
    for (event, range) in Parser::new_ext(src, markdown_options()).into_offset_iter() {
        match event {
            Event::Start(Tag::BlockQuote(_) | Tag::List(_) | Tag::Item) => container_depth += 1,
            Event::End(TagEnd::BlockQuote(_) | TagEnd::List(_) | TagEnd::Item) => {
                container_depth = container_depth.saturating_sub(1);
            }
            Event::Start(Tag::Heading { level, .. }) => {
                demote_heading(src, range, level, container_depth, &mut edits);
            }
            _ => {}
        }
    }
    edits
}

fn demote_heading(
    src: &str,
    range: Range<usize>,
    level: HeadingLevel,
    container_depth: usize,
    edits: &mut Vec<Edit>,
) {
    let target = (level as usize + HEADING_DEMOTION).min(MAX_HEADING_LEVEL);
    let bytes = src.as_bytes();
    let mut start = range.start;
    while start < range.end && matches!(bytes[start], b' ' | b'\t') {
        start += 1;
    }
    let hashes = bytes[start..range.end]
        .iter()
        .take_while(|&&b| b == b'#')
        .count();
    // ATX: 1–6 `#` followed by a space, a tab or the end of the line.
    let atx = (1..=MAX_HEADING_LEVEL).contains(&hashes)
        && matches!(bytes.get(start + hashes), None | Some(b' ' | b'\t' | b'\n'));
    if atx {
        if target > hashes {
            edits.push(Edit {
                range: start..start,
                text: "#".repeat(target - hashes),
            });
        }
        return;
    }
    // Setext: the text lines, then the `===` or `---` underline as the last line of the range.
    let end = range.start + src[range.clone()].trim_end_matches('\n').len();
    let Some(underline_break) = src[start..end].rfind('\n').map(|i| start + i) else {
        return;
    };
    if container_depth > 0 {
        let offset = bytes[underline_break + 1..end]
            .iter()
            .take_while(|&&b| matches!(b, b' ' | b'\t' | b'>'))
            .count();
        let at = underline_break + 1 + offset;
        edits.push(Edit {
            range: at..at,
            text: "\\".to_string(),
        });
        return;
    }
    edits.push(Edit {
        range: start..start,
        text: format!("{} ", "#".repeat(target)),
    });
    for (i, &b) in bytes[start..underline_break].iter().enumerate() {
        if b == b'\n' {
            edits.push(Edit {
                range: start + i..start + i + 1,
                text: " ".to_string(),
            });
        }
    }
    edits.push(Edit {
        range: underline_break..end,
        text: String::new(),
    });
}

/// Apply edits in order of position. `None` if two edits overlap: the edits are built never to,
/// so an overlap is a bug, and the caller falls back to escaping all punctuation.
fn apply_edits(src: &str, mut edits: Vec<Edit>) -> Option<String> {
    edits.sort_by_key(|e| (e.range.start, e.range.end));
    let mut out = String::with_capacity(src.len() + edits.len() * 4);
    let mut last = 0usize;
    for edit in edits {
        if edit.range.start < last {
            return None;
        }
        out.push_str(src.get(last..edit.range.start)?);
        out.push_str(&edit.text);
        last = edit.range.end;
    }
    out.push_str(src.get(last..)?);
    Some(out)
}

/// Rule 4: when a heading written after the text would land inside a fenced code block, close
/// the last top-level fenced block with the same character, as many times as its opener has.
fn close_open_top_level_fence(text: String) -> Option<String> {
    if ends_clean(&text) {
        return Some(text);
    }
    let mut depth = 0usize;
    let mut last_fence: Option<usize> = None;
    for (event, range) in Parser::new_ext(&text, markdown_options()).into_offset_iter() {
        match event {
            Event::Start(Tag::BlockQuote(_) | Tag::List(_) | Tag::Item) => depth += 1,
            Event::End(TagEnd::BlockQuote(_) | TagEnd::List(_) | TagEnd::Item) => {
                depth = depth.saturating_sub(1);
            }
            Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(_))) if depth == 0 => {
                last_fence = Some(range.start);
            }
            _ => {}
        }
    }
    let bytes = text.as_bytes();
    let mut at = last_fence?;
    while bytes.get(at) == Some(&b' ') {
        at += 1;
    }
    let fence_char = *bytes.get(at)?;
    if fence_char != b'`' && fence_char != b'~' {
        return None;
    }
    let fence_len = bytes[at..].iter().take_while(|&&b| b == fence_char).count();
    let mut out = text;
    out.push('\n');
    out.push_str(&String::from(fence_char as char).repeat(fence_len));
    ends_clean(&out).then_some(out)
}

/// A level-1 heading written after the text, after a blank line, starts a top-level heading
/// exactly where it was written.
fn ends_clean(text: &str) -> bool {
    reader_options()
        .into_iter()
        .all(|options| ends_clean_under(text, options))
}

/// [`ends_clean`] for one reader's parse.
fn ends_clean_under(text: &str, options: Options) -> bool {
    let doc = format!("{text}{SENTINEL_HEADING}");
    let sentinel_at = text.len() + 2;
    let mut depth = 0usize;
    for (event, range) in Parser::new_ext(&doc, options).into_offset_iter() {
        match event {
            Event::Start(Tag::BlockQuote(_) | Tag::List(_) | Tag::Item) => depth += 1,
            Event::End(TagEnd::BlockQuote(_) | TagEnd::List(_) | TagEnd::Item) => {
                depth = depth.saturating_sub(1);
            }
            Event::Start(Tag::Heading {
                level: HeadingLevel::H1,
                ..
            }) if depth == 0 && range.start == sentinel_at => return true,
            _ => {}
        }
    }
    false
}

/// The final check on multi-line text, read in the worst context Hyperground could give it
/// ([`CONTEXT_PREFIX`], the piece, [`CONTEXT_SUFFIX`]) under every reader: the piece is
/// context-free.
fn markdown_is_inert(text: &str) -> bool {
    let doc = format!("{CONTEXT_PREFIX}{text}{CONTEXT_SUFFIX}");
    let piece = CONTEXT_PREFIX.len()..CONTEXT_PREFIX.len() + text.len();
    let end_heading_at = doc.len() - "# end\n".len();
    crate::sanitize_pure_text_capped_for_read(&doc, usize::MAX).is_ok()
        && reader_options()
            .into_iter()
            .all(|options| context_free_under(&doc, &piece, end_heading_at, options))
        && ends_clean(text)
}

/// [`markdown_is_inert`] for one reader:
/// - nothing anywhere fetches, hides or runs anything: no HTML, image, metadata block, footnote
///   definition, link reference definition, or heading id, class or attribute;
/// - the paragraph before the piece stays a plain paragraph (not a definition term, a table head
///   or a setext heading);
/// - every block that starts in the piece ends in it, before the blank line that follows it;
/// - no heading in the piece is above level 3;
/// - the heading after the piece starts at the top level, as a level-1 heading.
fn context_free_under(
    doc: &str,
    piece: &Range<usize>,
    end_heading_at: usize,
    options: Options,
) -> bool {
    let mut events = Parser::new_ext(doc, options).into_offset_iter();
    let mut depth = 0usize;
    let mut first = true;
    let mut end_heading_ok = false;
    for (event, range) in events.by_ref() {
        if first {
            first = false;
            let plain_prefix = matches!(event, Event::Start(Tag::Paragraph))
                && range.start == 0
                && range.end <= piece.start;
            if !plain_prefix {
                return false;
            }
        }
        match &event {
            Event::Html(_)
            | Event::InlineHtml(_)
            | Event::FootnoteReference(_)
            | Event::Start(
                Tag::Image { .. } | Tag::MetadataBlock(_) | Tag::FootnoteDefinition(_),
            ) => return false,
            Event::Start(Tag::Heading {
                level,
                id,
                classes,
                attrs,
            }) => {
                if id.is_some() || !classes.is_empty() || !attrs.is_empty() {
                    return false;
                }
                if piece.contains(&range.start) && (*level as usize) < 1 + HEADING_DEMOTION {
                    return false;
                }
                if range.start == end_heading_at {
                    end_heading_ok = depth == 0 && *level == HeadingLevel::H1;
                }
            }
            _ => {}
        }
        match event {
            Event::Start(_) => {
                // The blank line after the piece is the most a block of it may take.
                if piece.contains(&range.start) && range.end > piece.end + 2 {
                    return false;
                }
                depth += 1;
            }
            Event::End(_) => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    end_heading_ok && events.reference_definitions().iter().next().is_none()
}

/// The final check on a one-line value, in each place Hyperground puts one: after a label, as a
/// heading's text, and on a server list item's second line. No HTML, image, metadata block,
/// footnote definition, link reference definition or heading attribute is left.
fn line_is_inert(line: &str) -> bool {
    crate::sanitize_pure_text_capped_for_read(line, usize::MAX).is_ok()
        && [LINE_PREFIX, HEADING_PREFIX, LIST_ITEM_PREFIX]
            .into_iter()
            .all(|prefix| {
                let doc = format!("{prefix}{line}");
                reader_options()
                    .into_iter()
                    .all(|options| line_is_inert_under(&doc, options))
            })
}

/// [`line_is_inert`] for one context and one reader's parse.
fn line_is_inert_under(doc: &str, options: Options) -> bool {
    let mut parser = Parser::new_ext(doc, options);
    for event in parser.by_ref() {
        match event {
            Event::Html(_)
            | Event::InlineHtml(_)
            | Event::FootnoteReference(_)
            | Event::Start(
                Tag::Image { .. } | Tag::MetadataBlock(_) | Tag::FootnoteDefinition(_),
            ) => return false,
            Event::Start(Tag::Heading {
                id, classes, attrs, ..
            }) if id.is_some() || !classes.is_empty() || !attrs.is_empty() => return false,
            _ => {}
        }
    }
    parser.reference_definitions().iter().next().is_none()
}

/// Escape a closing run of `#` (one that is the whole value or follows a space or tab), which a
/// heading would otherwise drop: `C# 2 #` → `C# 2 \#`, `#` → `\#`.
fn escape_closing_hashes(mut line: String) -> String {
    let run = line.bytes().rev().take_while(|&b| b == b'#').count();
    if run == 0 {
        return line;
    }
    let run_start = line.len() - run;
    let opens_run = run_start == 0 || matches!(line.as_bytes()[run_start - 1], b' ' | b'\t');
    if opens_run && !is_escaped(line.as_bytes(), run_start) {
        line.insert(run_start, '\\');
    }
    line
}

/// The fallback: every ASCII punctuation character backslash-escaped (with `<` written as `&lt;` so
/// no raw `<` byte survives to trip the Stage-0 media-tag scanner, even after truncation), so the
/// text shows as written with no Markdown, HTML, image, definition, heading or fence.
fn escape_all_punctuation(text: &str) -> String {
    escape_all_punctuation_bounded(text, usize::MAX).0
}

/// Like [`escape_all_punctuation`], stopping before emitting any character whose escaped form
/// would exceed `max_bytes` so neither UTF-8 sequences, `&lt;`, nor `\x` escapes are ever split.
fn escape_all_punctuation_bounded(text: &str, max_bytes: usize) -> (String, bool) {
    let mut out = String::with_capacity(text.len().saturating_mul(2).min(max_bytes));
    for ch in text.chars() {
        let added = if ch == '<' {
            4
        } else if ch.is_ascii_punctuation() {
            1 + ch.len_utf8()
        } else {
            ch.len_utf8()
        };
        if out.len().saturating_add(added) > max_bytes {
            return (out, true);
        }
        if ch == '<' {
            out.push_str("&lt;");
        } else {
            if ch.is_ascii_punctuation() {
                out.push('\\');
            }
            out.push(ch);
        }
    }
    (out, false)
}

/// `&lt;` that starts a neutralized fence tag (`&lt;bba-untrusted-data`, `&lt;/ bba-untrusted-data`,
/// any case, whitespace allowed as [`neutralize_fence_tags`] allows it). It stays as written: it
/// is the wrap's own neutralizing, done early, and it prints as the tag's text.
fn is_neutralized_fence_tag(bytes: &[u8], at: usize) -> bool {
    if bytes.get(at..at + 4) != Some(b"&lt;") {
        return false;
    }
    let is_tag_space = |b: u8| b.is_ascii_whitespace() || b == 0x0B;
    let mut i = at + 4;
    while i < bytes.len() && is_tag_space(bytes[i]) {
        i += 1;
    }
    if bytes.get(i) == Some(&b'/') {
        i += 1;
        while i < bytes.len() && is_tag_space(bytes[i]) {
            i += 1;
        }
    }
    bytes
        .get(i..i + FENCE_TAG_NAME.len())
        .is_some_and(|name| name.eq_ignore_ascii_case(FENCE_TAG_NAME.as_bytes()))
}

/// One Stage-0 character pass: NFKC, deceptive controls stripped, form feed as a space (the
/// transform of [`crate::sanitize_pure_text`], without its refusals).
fn unicode_pass(text: &str) -> String {
    text.nfkc()
        .filter(|&ch| !crate::is_deceptive_control(ch))
        .map(|ch| if ch == '\u{000C}' { ' ' } else { ch })
        .collect()
}

/// The text in the Unicode form every reader ends with. Stage-0 is not idempotent: stripping a
/// zero-width character can leave a base character next to a combining mark that a second NFKC
/// composes (`<` + U+0338 → `≮`), turning an invalid tag into a valid one after this helper has
/// judged it. Repeat the pass until nothing changes (a handful of passes at most).
fn unicode_fixed_point(text: &str) -> String {
    let mut current = text.to_string();
    for _ in 0..8 {
        let next = unicode_pass(&current);
        if next == current {
            break;
        }
        current = next;
    }
    current
}
