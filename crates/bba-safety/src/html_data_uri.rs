//! Linear-time HTML5, CSS, JavaScript, and CommonMark `data:` URI detection for Stage-0
//! pure-text sanitization.
//!
//! Enforces strict O(N) scanning across:
//! - CommonMark parsed link destinations (`[label](data:...)`).
//! - Persistent HTML5 tokenization across the full rendered Markdown HTML stream (skipping
//!   escaped code spans and fenced/indented code blocks so literal code examples never open
//!   HTML quotes or tags) PLUS independent per-HTML-block fallback when an earlier block leaves
//!   the stream inside an unclosed tag, comment, or raw-text state.
//! - HTML5 start tags, end tags with attributes (`</p x="...">`), bogus comments (`</123>`),
//!   abrupt comments (`<!-->`, `<!--->`, `--!>`), raw-text / RCDATA elements (`<style>`,
//!   `<script>`, `<textarea>`, `<title>`, `<noframes>`, `<noembed>`, `<xmp>`), dual-mode
//!   `<noscript>` (both scripting-enabled raw-text termination and scripting-disabled inner HTML),
//!   and foreign `<math>`/`<svg>` contexts (where `<style>`/`<title>` can contain live child tags
//!   or re-enter HTML raw text at integration points).
//! - CSS Syntax Level 3 escape decoding (`\64 ata:...`) and quote-aware comment stripping in
//!   `style=` attributes and `<style>` blocks, JS comment stripping and escape decoding in
//!   `<script>` blocks, and `<meta content="...">` refresh-URL scoping so benign prose such as
//!   `<meta content="Response data: 42">` and `<script>// Response data: none</script>` never
//!   false-positive.

use crate::is_deceptive_control;
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};

/// Maximum recursion depth for nested `srcdoc` or JS-string HTML inner scans (keeps worst-case
/// runtime strictly O(N)).
const MAX_HTML_SCAN_DEPTH: usize = 4;

/// Rendered HTML byte multiplier for fail-closed scanning (`8 * max_bytes`, e.g. 512 KiB for a
/// 64 KiB post or 8 MiB for a 1 MiB paid text item, exceeding the worst-case 6x `&quot;` expansion
/// of pure-text input). Rendered HTML exceeding this bound fails closed (`true`) rather than
/// bypassing scanning.
const MAX_SCANNED_HTML_MULTIPLIER: usize = 8;

/// Compute the fail-closed rendered HTML byte bound for an input cap `max_bytes`.
#[inline]
pub(crate) const fn max_scanned_html_bytes_for_cap(max_bytes: usize) -> usize {
    max_bytes.saturating_mul(MAX_SCANNED_HTML_MULTIPLIER)
}

fn push_escaped_html_text(out: &mut String, text: &str, escape_quotes: bool) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if escape_quotes => out.push_str("&quot;"),
            other => out.push(other),
        }
    }
}

/// Full GFM Markdown options covering tables, footnotes (standard and legacy syntax),
/// strikethrough, and task lists so GFM renderers (such as `pandoc -f gfm`) cannot expose raw HTML
/// or link destinations that plain CommonMark kept inert.
const GFM_OPTIONS: Options = Options::ENABLE_TABLES
    .union(Options::ENABLE_FOOTNOTES)
    .union(Options::ENABLE_OLD_FOOTNOTES)
    .union(Options::ENABLE_STRIKETHROUGH)
    .union(Options::ENABLE_TASKLISTS);

/// Render `pulldown_cmark` events into an HTML stream without requiring the optional `html` Cargo
/// feature. With `escape_quotes = false`, prose and code spans keep `"` unescaped (matching
/// `pulldown-cmark::html::push_html`); with `escape_quotes = true`, `"` is escaped to `&quot;`
/// (matching `cmark` / `markdown-it`).
///
/// Consecutive empty GFM table cells within a single row are collapsed to one `<td></td>` so
/// sparse wide tables padded by `pulldown-cmark` stay strictly O(|input|) instead of blowing up
/// quadratically and tripping the fail-closed scanned HTML byte bound (`8 * max_bytes`).
fn render_markdown_events_to_html(s: &str, options: Options, escape_quotes: bool) -> String {
    let mut out = String::with_capacity(s.len().saturating_add(64));
    let mut in_cell = false;
    let mut cell_buf = String::new();
    let mut emitted_empty_cell_in_row = false;

    for ev in Parser::new_ext(s, options) {
        let dst = if in_cell { &mut cell_buf } else { &mut out };
        match ev {
            Event::Html(html) | Event::InlineHtml(html) => dst.push_str(&html),
            Event::Text(text) => push_escaped_html_text(dst, &text, escape_quotes),
            Event::Code(code) => {
                dst.push_str("<code>");
                push_escaped_html_text(dst, &code, escape_quotes);
                dst.push_str("</code>");
            }
            Event::Start(Tag::Paragraph) => dst.push_str("<p>"),
            Event::End(TagEnd::Paragraph) => dst.push_str("</p>\n"),
            Event::Start(Tag::FootnoteDefinition(_)) => dst.push_str("<div>"),
            Event::End(TagEnd::FootnoteDefinition) => dst.push_str("</div>\n"),
            Event::Start(Tag::CodeBlock(_)) => dst.push_str("<pre><code>"),
            Event::End(TagEnd::CodeBlock) => dst.push_str("</code></pre>\n"),
            Event::Start(Tag::Table(_)) => dst.push_str("<table>"),
            Event::End(TagEnd::Table) => dst.push_str("</table>\n"),
            Event::Start(Tag::TableHead | Tag::TableRow) => {
                emitted_empty_cell_in_row = false;
                dst.push_str("<tr>");
            }
            Event::End(TagEnd::TableHead | TagEnd::TableRow) => {
                emitted_empty_cell_in_row = false;
                dst.push_str("</tr>\n");
            }
            Event::Start(Tag::TableCell) => {
                in_cell = true;
                cell_buf.clear();
            }
            Event::End(TagEnd::TableCell) => {
                in_cell = false;
                if !cell_buf.is_empty() {
                    out.push_str("<td>");
                    out.push_str(&cell_buf);
                    out.push_str("</td>");
                    cell_buf.clear();
                    emitted_empty_cell_in_row = false;
                } else if !emitted_empty_cell_in_row {
                    out.push_str("<td></td>");
                    emitted_empty_cell_in_row = true;
                }
            }
            Event::SoftBreak | Event::HardBreak => dst.push('\n'),
            _ => {}
        }
    }
    if in_cell && !cell_buf.is_empty() {
        out.push_str("<td>");
        out.push_str(&cell_buf);
        out.push_str("</td>");
    }
    out
}

fn link_dest_contains_data_uri(dest_url: &str, max_scanned_html_bytes: usize) -> bool {
    let lowered = dest_url.to_ascii_lowercase();
    let decoded = if lowered.contains('&') {
        decode_html_entities_ascii_lower(&lowered).1
    } else {
        lowered
    };
    let trimmed: String = decoded
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c > ' ' && !is_deceptive_control(*c))
        .collect();
    // Any `data:` scheme prefix inside a parsed link or reference-definition destination is
    // disallowed outright (including slashless MIME forms such as `data:application;base64,...`
    // and padded forms such as `data: text/html ;base64,...`), as is an embedded HTML or URL-
    // context `data:` URI inside the destination.
    if trimmed.starts_with("data:") {
        return true;
    }
    if contains_url_context_data_uri(&decoded) {
        return true;
    }
    if decoded.contains('<') && scan_html_for_data_uri(&decoded, 0, max_scanned_html_bytes) {
        return true;
    }
    false
}

/// Detect RFC 2397 `data:` URIs inside parsed CommonMark and GFM link destinations (including
/// unused link reference definitions and footnote definitions) AND inside the rendered HTML stream
/// (both `pulldown-cmark`-style unescaped `"` in prose/code spans and `cmark`/`markdown-it`-style
/// `&quot;`-escaped rendering, plus GFM table/footnote rendering and independent per-HTML-block
/// fallback for block-isolating renderers).
pub(crate) fn contains_markdown_or_html_data_uri(s: &str, max_scanned_html_bytes: usize) -> bool {
    let mut raw_fragments: Vec<String> = Vec::new();
    let mut html_block_buf: Option<String> = None;
    let mut saw_html = false;

    let parser = Parser::new_ext(s, Options::empty());
    // Inspect ALL parsed reference definitions (including unreferenced ones) so unused
    // `[label]: <...>` definitions cannot smuggle `data:` destinations or HTML fragments into
    // renderers that treat them as footnotes or extensions.
    for (_, def) in parser.reference_definitions().iter() {
        if link_dest_contains_data_uri(&def.dest, max_scanned_html_bytes) {
            return true;
        }
    }
    for ev in parser {
        match ev {
            Event::Start(Tag::Link { dest_url, .. }) => {
                if link_dest_contains_data_uri(&dest_url, max_scanned_html_bytes) {
                    return true;
                }
            }
            Event::Start(Tag::HtmlBlock) => {
                html_block_buf = Some(String::new());
            }
            Event::Html(html) => {
                saw_html = true;
                if let Some(buf) = html_block_buf.as_mut() {
                    buf.push_str(&html);
                } else {
                    raw_fragments.push(html.into_string());
                }
            }
            Event::End(TagEnd::HtmlBlock) => {
                if let Some(buf) = html_block_buf.take() {
                    raw_fragments.push(buf);
                }
            }
            Event::InlineHtml(html) => {
                saw_html = true;
                raw_fragments.push(html.into_string());
            }
            _ => {}
        }
    }
    if let Some(buf) = html_block_buf.take() {
        raw_fragments.push(buf);
    }

    // Also inspect full GFM parsing (tables, footnotes, strikethrough, tasklists) when any GFM
    // trigger character appears, because GFM tables can split backtick code spans and GFM
    // footnotes render `[^1]: <a href="data:...">` definitions as live HTML.
    let mut gfm_html_exact: Option<String> = None;
    let mut gfm_html_escaped: Option<String> = None;
    if s.contains('|') || s.contains("[^") || s.contains('~') {
        let gfm_parser = Parser::new_ext(s, GFM_OPTIONS);
        for (_, def) in gfm_parser.reference_definitions().iter() {
            if link_dest_contains_data_uri(&def.dest, max_scanned_html_bytes) {
                return true;
            }
        }
        let mut saw_gfm_html = false;
        for ev in gfm_parser {
            match ev {
                Event::Start(Tag::Link { dest_url, .. }) => {
                    if link_dest_contains_data_uri(&dest_url, max_scanned_html_bytes) {
                        return true;
                    }
                }
                Event::Html(_) | Event::InlineHtml(_) => {
                    saw_gfm_html = true;
                }
                _ => {}
            }
        }
        if saw_gfm_html {
            saw_html = true;
            let exact = render_markdown_events_to_html(s, GFM_OPTIONS, false);
            let escaped = render_markdown_events_to_html(s, GFM_OPTIONS, true);
            if escaped != exact {
                gfm_html_escaped = Some(escaped);
            }
            gfm_html_exact = Some(exact);
        }
    }

    if !saw_html {
        return false;
    }

    // 1. Scan `pulldown-cmark`-equivalent rendered HTML (unescaped `"` in prose and code spans).
    let rendered_exact = render_markdown_events_to_html(s, Options::empty(), false);
    if scan_html_for_data_uri(
        &rendered_exact.to_ascii_lowercase(),
        0,
        max_scanned_html_bytes,
    ) {
        return true;
    }

    // 2. Scan quote-escaped rendered output matching CommonMark renderers (`cmark`, `markdown-it`)
    //    that escape `"` in text and code spans as `&quot;`.
    let rendered_escaped = render_markdown_events_to_html(s, Options::empty(), true);
    if rendered_escaped != rendered_exact
        && scan_html_for_data_uri(
            &rendered_escaped.to_ascii_lowercase(),
            0,
            max_scanned_html_bytes,
        )
    {
        return true;
    }

    // 3. Scan GFM rendered HTML (exact and quote-escaped) when GFM extensions exposed raw HTML.
    if let Some(table_html) = gfm_html_exact
        && table_html != rendered_exact
        && scan_html_for_data_uri(&table_html.to_ascii_lowercase(), 0, max_scanned_html_bytes)
    {
        return true;
    }
    if let Some(table_html_esc) = gfm_html_escaped
        && table_html_esc != rendered_escaped
        && scan_html_for_data_uri(
            &table_html_esc.to_ascii_lowercase(),
            0,
            max_scanned_html_bytes,
        )
    {
        return true;
    }

    // 4. Also scan each standalone HTML block/fragment cleanly in case an earlier block left an
    //    unclosed quote, comment, or raw-text element that a block-isolating renderer closes at
    //    the Markdown block boundary.
    if raw_fragments.len() > 1 {
        for frag in &raw_fragments {
            if scan_html_for_data_uri(&frag.to_ascii_lowercase(), 0, max_scanned_html_bytes) {
                return true;
            }
        }
    }

    false
}

/// Decode HTML5 numeric character references (`&#<digits>;?`, `&#[xX]<hex>;?`, including
/// zero-padded and semicolon-less forms) and URI/whitespace-relevant named entities (`&colon;`,
/// `&comma;`, `&semi;`, `&sol;`, `&tab;`, `&newline;`) in a single O(N) pass over ASCII-lowercased
/// text.
///
/// Returns `(decoded, decoded_without_entity_ws)` where the second string omits `\t`/`\r`/`\n`
/// produced specifically by HTML entities (`&#9;`, `&#10;`, `&#13;`, `&tab;`, `&newline;`), while
/// preserving raw newlines in ordinary prose. Deceptive control code points decoded from entities
/// (such as `&#8203;` U+200B) are stripped and fullwidth ASCII entities (`&#xFF1A;`) are folded.
pub(crate) fn decode_html_entities_ascii_lower(lower: &str) -> (String, String) {
    let bytes = lower.as_bytes();
    let mut decoded = String::with_capacity(lower.len());
    let mut decoded_no_entity_ws = String::with_capacity(lower.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] != b'&' {
            let ch = lower[i..].chars().next().unwrap_or('\0');
            decoded.push(ch);
            decoded_no_entity_ws.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if let Some((entity_ch, next_i)) = parse_html_entity_at(bytes, i) {
            // Fold fullwidth ASCII forms (`U+FF01..=U+FF5E`, e.g. `&#xFF1A;` fullwidth colon)
            // just as Stage-0 NFKC folds raw fullwidth characters.
            let folded = fold_fullwidth_ascii_lower(entity_ch);
            // Normalize entity-decoded form feed (`&#12;`) to ASCII space matching Stage-0 raw
            // normalization, and drop deceptive controls.
            let normalized = if folded == '\u{000C}' { ' ' } else { folded };
            if normalized != '\0' && !is_deceptive_control(normalized) {
                decoded.push(normalized);
                if !matches!(normalized, '\t' | '\r' | '\n') {
                    decoded_no_entity_ws.push(normalized);
                }
            }
            i = next_i;
            continue;
        }

        decoded.push('&');
        decoded_no_entity_ws.push('&');
        i += 1;
    }

    (decoded, decoded_no_entity_ws)
}

fn fold_fullwidth_ascii_lower(ch: char) -> char {
    match ch as u32 {
        0xFF01..=0xFF5E => char::from_u32((ch as u32) - 0xFEE0)
            .unwrap_or(ch)
            .to_ascii_lowercase(),
        _ => ch.to_ascii_lowercase(),
    }
}

/// Attempt to parse an HTML5 numeric character reference or URI-relevant named entity beginning at
/// `bytes[start] == b'&'` on ASCII-lowercased UTF-8 bytes. Returns `(decoded_char, next_byte_idx)`.
fn parse_html_entity_at(bytes: &[u8], start: usize) -> Option<(char, usize)> {
    debug_assert_eq!(bytes[start], b'&');
    let rest = &bytes[start + 1..];

    if rest.first() == Some(&b'#') {
        let mut idx = start + 2;
        let (radix, is_hex) = if matches!(bytes.get(idx), Some(b'x' | b'X')) {
            idx += 1;
            (16u32, true)
        } else {
            (10u32, false)
        };
        let digits_start = idx;
        let mut codepoint: u32 = 0;
        while idx < bytes.len() {
            let digit = match bytes[idx] {
                b'0'..=b'9' => Some((bytes[idx] - b'0') as u32),
                b'a'..=b'f' if is_hex => Some((bytes[idx] - b'a' + 10) as u32),
                b'A'..=b'F' if is_hex => Some((bytes[idx] - b'A' + 10) as u32),
                _ => None,
            };
            let Some(d) = digit else {
                break;
            };
            // Cap at 0x110000 (first invalid Unicode scalar) so arbitrarily long zero-padded or
            // huge numeric references never overflow while still consuming all digits cleanly.
            if codepoint < 0x11_0000 {
                codepoint = codepoint.saturating_mul(radix).saturating_add(d);
                if codepoint > 0x11_0000 {
                    codepoint = 0x11_0000;
                }
            }
            idx += 1;
        }
        if idx == digits_start {
            return None;
        }
        // HTML5 §13.2.5.72-80 accepts numeric references both with and without a trailing `;`.
        if bytes.get(idx) == Some(&b';') {
            idx += 1;
        }
        let ch = char::from_u32(codepoint).unwrap_or('\u{FFFD}');
        return Some((ch, idx));
    }

    const NAMED_ENTITIES: &[(&[u8], char)] = &[
        (b"colon;", ':'),
        (b"comma;", ','),
        (b"semi;", ';'),
        (b"sol;", '/'),
        (b"tab;", '\t'),
        (b"newline;", '\n'),
        (b"quot;", '"'),
        (b"apos;", '\''),
        (b"lt;", '<'),
        (b"gt;", '>'),
        (b"bsol;", '\\'),
    ];
    for &(name, ch) in NAMED_ENTITIES {
        if rest.starts_with(name) {
            return Some((ch, start + 1 + name.len()));
        }
    }
    None
}

/// Detect HTML-entity obfuscated `data:` URIs (zero-padded numeric entities, semicolon-less
/// numeric references, entity-encoded scheme letters, entity-encoded `,`/`;`/`/` delimiters,
/// and entity-encoded `\t`/`\r`/`\n` whitespace) across the full document in O(N) time.
pub(crate) fn contains_entity_encoded_data_uri(lower: &str) -> bool {
    if !lower.contains('&') {
        return false;
    }
    let (decoded, decoded_no_entity_ws) = decode_html_entities_ascii_lower(lower);
    contains_data_uri(&decoded) || contains_data_uri(&decoded_no_entity_ws)
}

/// Detect `data:` schemes obfuscated by inserting raw ASCII `\t`/`\r`/`\n` inside the word `data:`
/// itself (`da\tta:text/html,...`, `d\nata:,payload`, `data\t:text/html,...`) anywhere in the
/// document. Mid-word splits (`da\tta:`) are rejected unconditionally; whitespace solely between
/// `data` and `:` (`data\n:` / `data\t:`) requires a data-URI tail after `:` so definition lists
/// (`Raw data\n: values`), tab-aligned tables (`Data\t: 42`), and emoji shortcodes (`data\n:rocket:`)
/// never false-positive.
pub(crate) fn contains_split_data_scheme(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    const TARGET: &[u8; 5] = b"data:";
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'd' {
            let preceded_by_ident = i > 0
                && (bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'-');
            if !preceded_by_ident {
                let mut pos = i + 1;
                let mut t = 1usize;
                let mut saw_ws_inside_word = false;
                let mut saw_ws_before_colon = false;
                while pos < bytes.len() && t < TARGET.len() {
                    if matches!(bytes[pos], b'\t' | b'\r' | b'\n') {
                        if t < 4 {
                            saw_ws_inside_word = true;
                        } else {
                            saw_ws_before_colon = true;
                        }
                        pos += 1;
                        continue;
                    }
                    if bytes[pos] == TARGET[t] {
                        t += 1;
                        pos += 1;
                    } else {
                        break;
                    }
                }
                if t == TARGET.len()
                    && (saw_ws_inside_word
                        || (saw_ws_before_colon && is_data_uri_tail(&lower[pos..])))
                {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Return whether an ASCII-lowercased HTML/SVG attribute name (including namespaced forms such as
/// `xlink:href`) can carry a navigable, loadable, or legacy background URL (excluding `content`,
/// `style`, and `srcdoc` which have dedicated context-specific handlers).
fn is_direct_url_attr_name(local: &[u8]) -> bool {
    matches!(
        local,
        b"href"
            | b"src"
            | b"srcset"
            | b"imagesrcset"
            | b"action"
            | b"formaction"
            | b"data"
            | b"poster"
            | b"cite"
            | b"background"
            | b"longdesc"
            | b"ping"
            | b"codebase"
            | b"manifest"
            | b"usemap"
            | b"archive"
            | b"profile"
            | b"dynsrc"
            | b"lowsrc"
            | b"icon"
    )
}

/// Map raw-text / RCDATA / `<noscript>` HTML element names to a compact bit index (`0..8`) so we
/// can memoize missing close tags in O(1) and guarantee strict O(N) runtime on pathological inputs.
fn raw_text_tag_bit(tag: &[u8]) -> Option<u8> {
    match tag {
        b"style" => Some(0),
        b"script" => Some(1),
        b"textarea" => Some(2),
        b"title" => Some(3),
        b"noframes" => Some(4),
        b"noembed" => Some(5),
        b"noscript" => Some(6),
        b"xmp" => Some(7),
        _ => None,
    }
}

/// Advance through HTML5 tag attributes (`§13.2.5.32-40`) from `start` until the unquoted closing
/// `>` (returning `(after_tag, closed_tag, is_self_closing, hit_data_uri)`).
///
/// When `inspect_attrs` is `false` (for HTML5 end tags `</tag ...>`), attributes are tokenized
/// purely to maintain exact quote/bracket synchronization without triggering URL checks on
/// ignored close-tag attributes.
fn consume_html_tag_attributes(
    lower: &str,
    tag_name: &[u8],
    start: usize,
    inspect_attrs: bool,
    depth: usize,
    max_scanned_html_bytes: usize,
) -> (usize, bool, bool, bool) {
    let bytes = lower.as_bytes();
    let mut i = start;
    let mut closed_tag = false;
    let mut is_self_closing = false;
    let mut saw_http_equiv_refresh = false;
    let mut meta_content_values: Vec<String> = Vec::new();

    while i < bytes.len() {
        let mut saw_slash_immediately_before_gt = false;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | b'\x0C' | b'/') {
            // HTML5 §13.2.5.40: self-closing start-tag flag applies ONLY when `/` is immediately
            // followed by `>` (any whitespace or subsequent attribute reconsumes cleanly and does
            // NOT mark the tag self-closing).
            saw_slash_immediately_before_gt = bytes[i] == b'/';
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'>' {
            i += 1;
            closed_tag = true;
            is_self_closing = saw_slash_immediately_before_gt;
            break;
        }
        // HTML5 §13.2.5.32 (Before attribute name state): the FIRST character of an attribute
        // name — including a leading `=`, `"`, `'`, or `<` — is consumed as part of the name
        // rather than acting as the attribute name/value separator.
        let name_start = i;
        i += 1;
        while i < bytes.len()
            && !matches!(
                bytes[i],
                b' ' | b'\t' | b'\n' | b'\r' | b'\x0C' | b'/' | b'>' | b'='
            )
        {
            i += 1;
        }
        let attr_name = &bytes[name_start..i];
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | b'\x0C') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'>' {
            if i < bytes.len() {
                i += 1;
                closed_tag = true;
            }
            break;
        }
        if bytes[i] != b'=' {
            continue;
        }
        i += 1; // consume `=`
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | b'\x0C') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'>' {
            if i < bytes.len() {
                i += 1;
                closed_tag = true;
            }
            break;
        }

        let val_slice = match bytes[i] {
            q @ (b'"' | b'\'') => {
                i += 1;
                let vstart = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                let slice = &lower[vstart..i];
                if i < bytes.len() {
                    i += 1;
                }
                slice
            }
            _ => {
                let vstart = i;
                while i < bytes.len()
                    && !matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | b'\x0C' | b'>')
                {
                    i += 1;
                }
                &lower[vstart..i]
            }
        };

        if inspect_attrs {
            let local = attr_name.rsplit(|&b| b == b':').next().unwrap_or(attr_name);
            if tag_name == b"meta" && local == b"http-equiv" {
                let decoded = if val_slice.contains('&') {
                    decode_html_entities_ascii_lower(val_slice).1
                } else {
                    val_slice.to_string()
                };
                if decoded.trim_matches(|c: char| c <= ' ') == "refresh" {
                    saw_http_equiv_refresh = true;
                }
            } else if tag_name == b"meta" && local == b"content" {
                let decoded = if val_slice.contains('&') {
                    decode_html_entities_ascii_lower(val_slice).1
                } else {
                    val_slice.to_string()
                };
                let stripped: String = decoded
                    .chars()
                    .filter(|&c| !matches!(c, '\t' | '\r' | '\n'))
                    .collect();
                if contains_data_uri(&stripped) {
                    return (i, closed_tag, false, true);
                }
                meta_content_values.push(stripped);
            } else if html_attr_value_contains_data_uri(
                attr_name,
                val_slice,
                depth,
                max_scanned_html_bytes,
            ) {
                return (i, closed_tag, false, true);
            }
        }
    }

    if inspect_attrs
        && saw_http_equiv_refresh
        && meta_content_values
            .iter()
            .any(|v| meta_content_contains_refresh_data_uri(v))
    {
        return (i, closed_tag, false, true);
    }

    (i, closed_tag, closed_tag && is_self_closing, false)
}

/// Find the byte offsets `(body_end, after_close)` of the matching HTML5 closing tag `</tag`
/// (followed by ASCII whitespace, `/`, or `>`) starting at `from` inside ASCII-lowercased
/// `lower`, advancing past any HTML5 close-tag attributes (`</style x=">">`) using full HTML5
/// quote-aware attribute tokenization so quoted `>` inside close-tag attributes never terminates
/// early.
fn find_raw_text_close_tag(lower: &str, from: usize, tag: &[u8]) -> Option<(usize, usize)> {
    let bytes = lower.as_bytes();
    let mut pos = from;
    while let Some(rel) = lower[pos..].find("</") {
        let open = pos + rel;
        let name_start = open + 2;
        let name_end = name_start + tag.len();
        if name_end <= bytes.len() && &bytes[name_start..name_end] == tag {
            if name_end == bytes.len() {
                return Some((open, bytes.len()));
            }
            match bytes[name_end] {
                b'>' => return Some((open, name_end + 1)),
                b' ' | b'\t' | b'\n' | b'\r' | b'\x0C' | b'/' => {
                    let (after, _, _, _) =
                        consume_html_tag_attributes(lower, tag, name_end, false, 0, 0);
                    return Some((open, after));
                }
                _ => {}
            }
        }
        pos = open + 2;
    }
    None
}

/// Find the end byte offset (exclusive) of an HTML5 comment beginning at `bytes[start..]` which
/// starts with `<!--`, honoring HTML5 abrupt closing (`<!-->`, `<!--->`) and `--!>` end states.
fn find_html5_comment_end(lower: &str, start: usize) -> usize {
    let bytes = lower.as_bytes();
    let body = start + 4;
    if body >= bytes.len() {
        return bytes.len();
    }
    if bytes[body] == b'>' {
        return body + 1; // `<!-->`
    }
    if bytes[body..].starts_with(b"->") {
        return body + 2; // `<!--->`
    }
    let mut pos = body;
    while pos + 2 < bytes.len() {
        if bytes[pos] == b'-' && bytes[pos + 1] == b'-' {
            if bytes[pos + 2] == b'>' {
                return pos + 3; // `-->`
            }
            if bytes.get(pos + 2) == Some(&b'!') && bytes.get(pos + 3) == Some(&b'>') {
                return pos + 4; // `--!>`
            }
        }
        pos += 1;
    }
    bytes.len()
}

/// Scan ASCII-lowercased HTML for RFC 2397 `data:` URIs hidden inside tag attributes, `<style>`
/// CSS rules, `<script>` string literals, `<noscript>` bodies, and foreign `<math>`/`<svg>`
/// elements using HTML5 tokenization rules in strict O(N) time.
///
/// Runs up to two non-recursive linear passes:
/// 1. Inline pass (`raw_text_for_dual = false`): tokenizes `<noscript>` and raw-text tags inside
///    `<math>`/`<svg>` inline while preserving the exact foreign-element stack, so quoted
///    `</style>` / `</noscript>` inside attribute values and nested foreign tags (`<math><style>
///    <title><a href="data:...">`) are always tokenized accurately in O(N).
/// 2. Raw-text pass (`raw_text_for_dual = true`, run only when `<noscript`, `<math`, or `<svg`
///    appears): treats `<noscript>` and raw-text tags inside HTML integration points as opaque
///    raw-text spans jumping to their closing tag so an unclosed quote inside the raw-text span
///    cannot mask live HTML that follows `</noscript>` or `</style>`.
fn scan_html_for_data_uri(lower: &str, depth: usize, max_scanned_html_bytes: usize) -> bool {
    if lower.len() > max_scanned_html_bytes {
        // Fail closed if rendered HTML ever exceeds the scaled safety bound (`8 * max_bytes`).
        return true;
    }
    if !lower.contains('<') {
        return false;
    }
    if scan_html_pass(lower, depth, false, max_scanned_html_bytes) {
        return true;
    }
    if lower.contains("<noscript") || lower.contains("<math") || lower.contains("<svg") {
        return scan_html_pass(lower, depth, true, max_scanned_html_bytes);
    }
    false
}

fn scan_html_pass(
    lower: &str,
    depth: usize,
    raw_text_for_dual: bool,
    max_scanned_html_bytes: usize,
) -> bool {
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    let mut foreign_stack: Vec<u8> = Vec::new();
    let mut saw_foreign_open = false;
    let mut saw_raw_text_or_noscript = false;
    let mut checked_foreign_raw_text = false;
    let mut missing_close_mask: u8 = 0;
    // High-water byte offsets already scanned as CSS (`<style>`) or JS (`<script>`) so repeated
    // nested/unclosed `<style>` or `<script>` tags inside foreign content stay strictly O(N).
    let mut scanned_style_end = 0usize;
    let mut scanned_script_end = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        // Skip HTML5 comments (`<!-- ... -->`, `<!-->`, `<!--->`, `--!>`) cleanly.
        if bytes[i..].starts_with(b"<!--") {
            i = find_html5_comment_end(lower, i);
            continue;
        }
        // Skip bogus comments / processing instructions / declarations (`<?...>`, `<!...>`).
        if matches!(bytes.get(i + 1), Some(b'?' | b'!')) {
            if let Some(end) = lower[i + 2..].find('>') {
                i = i + 2 + end + 1;
                continue;
            }
            break;
        }
        // HTML5 end tags (`</tag ...>`) and bogus comments (`</123>`, `</>`).
        if bytes.get(i + 1) == Some(&b'/') {
            let mut j = i + 2;
            if j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                let tag_start = j;
                while j < bytes.len()
                    && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'-' | b':' | b'_'))
                {
                    j += 1;
                }
                let end_tag = &bytes[tag_start..j];
                let foreign_kind = match end_tag {
                    b"math" => Some(b'm'),
                    b"svg" => Some(b's'),
                    _ => None,
                };
                // Pop ONLY when a matching foreign ancestor is actually on the stack so a stray
                // `</svg>` inside `<math>` cannot exit foreign mode prematurely.
                if let Some(kind) = foreign_kind
                    && let Some(pos) = foreign_stack.iter().rposition(|&k| k == kind)
                {
                    foreign_stack.truncate(pos);
                }
                if j < bytes.len() && bytes[j] == b'>' {
                    i = j + 1;
                } else if j < bytes.len()
                    && matches!(bytes[j], b' ' | b'\t' | b'\n' | b'\r' | b'\x0C' | b'/')
                {
                    let (after, _, _, _) = consume_html_tag_attributes(
                        lower,
                        end_tag,
                        j,
                        false,
                        depth,
                        max_scanned_html_bytes,
                    );
                    i = after;
                } else if let Some(rel) = lower[j..].find('>') {
                    i = j + rel + 1;
                } else {
                    break;
                }
                continue;
            }
            // HTML5 §13.2.5.41 (Bogus comment state for `</` not followed by ASCII letter).
            if let Some(rel) = lower[j..].find('>') {
                i = j + rel + 1;
                continue;
            }
            break;
        }

        i += 1;
        // HTML start tag must begin with an ASCII letter immediately after `<`.
        if i >= bytes.len() || !bytes[i].is_ascii_alphabetic() {
            continue;
        }
        let tag_start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b':' | b'_'))
        {
            i += 1;
        }
        let tag_name = &bytes[tag_start..i];
        let mut closed_tag = false;
        let mut self_closing = false;
        if i < bytes.len() && bytes[i] == b'>' {
            i += 1;
            closed_tag = true;
        } else if i < bytes.len()
            && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | b'\x0C' | b'/')
        {
            let (after, closed, is_sc, hit) = consume_html_tag_attributes(
                lower,
                tag_name,
                i,
                true,
                depth,
                max_scanned_html_bytes,
            );
            if hit {
                return true;
            }
            i = after;
            closed_tag = closed;
            self_closing = is_sc;
        }

        if !closed_tag {
            continue;
        }

        // Foreign HTML5 namespaces (`<math>` / `<svg>`) combined with raw-text, RCDATA, or
        // `<noscript>` tags create browser-dependent integration-point / breakout parsing
        // differentials (HTML5 §13.2.6.5). Whenever such mixed markup also contains any raw,
        // whitespace-split, HTML-entity-encoded, CSS-escaped, or JS-escaped `data:` scheme,
        // reject fail-closed while allowing benign `<svg><title>Chart</title></svg>` and
        // `<math><title>Formula</title></math>` that carry no `data:` scheme at all.
        if let Some(kind) = match tag_name {
            b"math" => Some(b'm'),
            b"svg" => Some(b's'),
            _ => None,
        } {
            if !self_closing {
                saw_foreign_open = true;
                if saw_raw_text_or_noscript && !checked_foreign_raw_text {
                    checked_foreign_raw_text = true;
                    if html_has_any_data_scheme_candidate(lower) {
                        return true;
                    }
                }
                if foreign_stack.len() < 64 {
                    foreign_stack.push(kind);
                }
            }
            continue;
        }

        // Raw-text / RCDATA elements (`<style>`, `<script>`, `<textarea>`, `<title>`, `<noframes>`,
        // `<noembed>`, `<xmp>`) plus dual-mode `<noscript>`.
        if let Some(bit) = raw_text_tag_bit(tag_name) {
            saw_raw_text_or_noscript = true;
            if saw_foreign_open && !checked_foreign_raw_text {
                checked_foreign_raw_text = true;
                if html_has_any_data_scheme_candidate(lower) {
                    return true;
                }
            }
            let body_start = i;
            let in_foreign = !foreign_stack.is_empty();
            let dual_inline = !raw_text_for_dual && (tag_name == b"noscript" || in_foreign);

            if dual_inline {
                // Tokenize inner HTML linearly with the active `foreign_stack` intact (never
                // jumping past quoted `</style>` / `</noscript>`), while checking `<style>` CSS
                // and `<script>` JS bodies at most once per non-overlapping span so repeated
                // nested `<style>` tags stay strictly O(N).
                if tag_name == b"style" && body_start >= scanned_style_end {
                    let body_end = if (missing_close_mask & (1u8 << bit)) != 0 {
                        bytes.len()
                    } else if let Some((end, _)) =
                        find_raw_text_close_tag(lower, body_start, tag_name)
                    {
                        end
                    } else {
                        missing_close_mask |= 1u8 << bit;
                        bytes.len()
                    };
                    if style_body_contains_data_uri(&lower[body_start..body_end], in_foreign) {
                        return true;
                    }
                    scanned_style_end = body_end;
                } else if tag_name == b"script" && body_start >= scanned_script_end {
                    let body_end = if (missing_close_mask & (1u8 << bit)) != 0 {
                        bytes.len()
                    } else if let Some((end, _)) =
                        find_raw_text_close_tag(lower, body_start, tag_name)
                    {
                        end
                    } else {
                        missing_close_mask |= 1u8 << bit;
                        bytes.len()
                    };
                    if script_body_contains_data_uri(
                        &lower[body_start..body_end],
                        depth,
                        max_scanned_html_bytes,
                    ) {
                        return true;
                    }
                    scanned_script_end = body_end;
                }
                continue;
            }

            let close_bounds = if (missing_close_mask & (1u8 << bit)) != 0 {
                None
            } else {
                let found = find_raw_text_close_tag(lower, body_start, tag_name);
                if found.is_none() {
                    missing_close_mask |= 1u8 << bit;
                }
                found
            };
            let (body_end, after_close) = match close_bounds {
                Some(bounds) => bounds,
                None => (bytes.len(), bytes.len()),
            };
            let raw_body = &lower[body_start..body_end];
            if tag_name == b"style" && body_start >= scanned_style_end {
                if style_body_contains_data_uri(raw_body, in_foreign) {
                    return true;
                }
                scanned_style_end = body_end;
            } else if tag_name == b"script" && body_start >= scanned_script_end {
                if script_body_contains_data_uri(raw_body, depth, max_scanned_html_bytes) {
                    return true;
                }
                scanned_script_end = body_end;
            }
            i = after_close;
        }
    }

    false
}

/// Fast O(N) check for whether ASCII-lowercased HTML contains any raw, whitespace-split,
/// HTML-entity-encoded (including double-encoded `srcdoc`), CSS-escaped, or JS-escaped `data:`
/// scheme token. Used only when foreign `<math>`/`<svg>` markup is mixed with raw-text or
/// `<noscript>` elements so benign accessible SVGs (`<svg><title>Chart</title></svg>`) never
/// false-positive while every `<math>`/`<svg>` parsing-differential `data:` payload is blocked.
fn html_has_any_data_scheme_candidate(lower: &str) -> bool {
    let has_raw_or_split = |s: &str| s.contains("data:") || contains_split_data_scheme(s);
    if has_raw_or_split(lower) {
        return true;
    }
    if lower.contains('&') {
        let (_, once) = decode_html_entities_ascii_lower(lower);
        if has_raw_or_split(&once) {
            return true;
        }
        if once.contains('&') {
            let (_, twice) = decode_html_entities_ascii_lower(&once);
            if has_raw_or_split(&twice) {
                return true;
            }
        }
    }
    if lower.contains('\\') {
        let css_dec = decode_css_escapes_ascii_lower(lower);
        if has_raw_or_split(&css_dec) {
            return true;
        }
        let js_dec = decode_js_string_escapes_ascii_lower(lower);
        if has_raw_or_split(&js_dec) {
            return true;
        }
    }
    false
}

fn html_attr_value_contains_data_uri(
    attr_name: &[u8],
    val_lower: &str,
    depth: usize,
    max_scanned_html_bytes: usize,
) -> bool {
    let decoded = if val_lower.contains('&') {
        decode_html_entities_ascii_lower(val_lower).1
    } else {
        val_lower.to_string()
    };
    let stripped: String = decoded
        .chars()
        .filter(|&c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    let local = attr_name.rsplit(|&b| b == b':').next().unwrap_or(attr_name);

    if local == b"style" {
        return css_contains_data_uri(&decoded);
    }
    if local == b"srcdoc" {
        if depth < MAX_HTML_SCAN_DEPTH
            && scan_html_for_data_uri(&decoded, depth + 1, max_scanned_html_bytes)
        {
            return true;
        }
        return contains_data_uri(&stripped);
    }
    if local == b"content" {
        // `<meta http-equiv="refresh" content="...">` is handled in `consume_html_tag_attributes`
        // once `http-equiv` is resolved; other `content` attributes use only the strict plain-text
        // rule so `<meta name="d" content="2 data: none">` never false-positives.
        return contains_data_uri(&stripped);
    }
    if is_direct_url_attr_name(local) {
        // On direct URL-carrying attributes (`href`, `xlink:href`, `src`, `srcset`, `imagesrcset`,
        // `action`, `data`, `background`, ...), trim leading C0 controls / ASCII whitespace per
        // WHATWG URL parsing, reject any direct `data:` scheme outright, and run the
        // space-tolerant URL-context check for multi-value attributes (`srcset`, `imagesrcset`).
        if stripped
            .trim_start_matches(|c: char| c <= ' ')
            .starts_with("data:")
        {
            return true;
        }
        if matches!(local, b"srcset" | b"imagesrcset") {
            return contains_url_context_data_uri(&stripped);
        }
        return contains_data_uri(&stripped);
    }
    // On non-URL attributes (`title`, `alt`, etc.), apply the strict plain-text rule so prose such
    // as `<abbr title="Response data: application/json; charset=utf-8">` is never false-positived.
    contains_data_uri(&stripped)
}

/// Detect `<meta http-equiv="refresh" content="...">` redirects targeting `data:` URIs following
/// WHATWG HTML §4.2.5.3 shared declarative refresh steps (where `url=` is optional, e.g.
/// `content="0;data: text/html,x"` and `content="0 'data:x,hi'"`) without false-positiving on
/// ordinary `<meta content="Response data: 42">` text.
fn meta_content_contains_refresh_data_uri(stripped_lower: &str) -> bool {
    let bytes = stripped_lower.as_bytes();

    // 1. WHATWG §4.2.5.3 declarative refresh algorithm: leading optional whitespace + ASCII digit
    //    or `.` fractional delay (e.g. `.5;data:...`), followed by optional delay tail, optional
    //    `;`/`,` separator, optional `url=`, optional quote, and the refresh URL.
    let mut i = 0usize;
    while i < bytes.len() && bytes[i] <= b' ' {
        i += 1;
    }
    if i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        while i < bytes.len()
            && !matches!(
                bytes[i],
                b';' | b',' | b' ' | b'\t' | b'\n' | b'\r' | b'\x0C'
            )
        {
            i += 1;
        }
        while i < bytes.len() && bytes[i] <= b' ' {
            i += 1;
        }
        if i < bytes.len() && matches!(bytes[i], b';' | b',') {
            i += 1;
            while i < bytes.len() && bytes[i] <= b' ' {
                i += 1;
            }
        }
        // Optional `url` + optional whitespace + `=` + optional whitespace.
        if stripped_lower[i..].starts_with("url") {
            let mut k = i + 3;
            while k < bytes.len() && bytes[k] <= b' ' {
                k += 1;
            }
            if k < bytes.len() && bytes[k] == b'=' {
                k += 1;
                while k < bytes.len() && bytes[k] <= b' ' {
                    k += 1;
                }
                i = k;
            }
        }
        if i < bytes.len() && matches!(bytes[i], b'"' | b'\'') {
            i += 1;
            while i < bytes.len() && bytes[i] <= b' ' {
                i += 1;
            }
        }
        if stripped_lower[i..].starts_with("data:") {
            return true;
        }
    }

    // 2. Fallback scan for explicit `url=...data:` anywhere in `content`.
    let mut offset = 0usize;
    while let Some(rel) = stripped_lower[offset..].find("url") {
        let start = offset + rel;
        let prev_ok = start == 0
            || !(bytes[start - 1].is_ascii_alphanumeric()
                || bytes[start - 1] == b'_'
                || bytes[start - 1] == b'-');
        let mut j = start + 3;
        if prev_ok {
            while j < bytes.len() && bytes[j] <= b' ' {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'=' {
                j += 1;
                while j < bytes.len() && bytes[j] <= b' ' {
                    j += 1;
                }
                if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
                    j += 1;
                    while j < bytes.len() && bytes[j] <= b' ' {
                        j += 1;
                    }
                }
                if stripped_lower[j..].starts_with("data:") {
                    return true;
                }
            }
        }
        offset = start + 3;
    }
    false
}

/// Strip CSS `/* ... */` comments outside `'...'` and `"..."` string literals in O(N) time,
/// honoring CSS Syntax Level 3 backslash escapes outside strings (`\/*`, `\'`, `\"`) and
/// unescaped-newline bad-string termination (`§4.3.5`).
fn strip_css_comments_quote_aware(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push('\\');
                i += 1;
                if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                    out.push_str("\r\n");
                    i += 2;
                } else {
                    let ch = input[i..].chars().next().unwrap_or('\0');
                    out.push(ch);
                    i += ch.len_utf8();
                }
                continue;
            }
            // CSS Syntax Level 3 §4.3.5: an unescaped newline ends the bad-string token.
            if b == q || matches!(b, b'\n' | b'\r' | b'\x0C') {
                quote = None;
            }
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        // Outside strings, a backslash escapes the following code point (`\/*` is NOT a comment
        // open, and `\'` / `\"` do NOT open string literals).
        if b == b'\\' && i + 1 < bytes.len() {
            out.push('\\');
            i += 1;
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Decode CSS Syntax Level 3 §4.3.7 backslash escapes (`\<1..=6 hex>[optional single ws]`,
/// `\<newline>` string line continuations, and `\<char>` literal escapes) in a single O(N) pass.
fn decode_css_escapes_ascii_lower(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'\\' {
            let ch = input[i..].chars().next().unwrap_or('\0');
            let folded = fold_fullwidth_ascii_lower(ch);
            if folded != '\0' && !is_deceptive_control(folded) {
                out.push(folded);
            }
            i += ch.len_utf8();
            continue;
        }

        i += 1; // consume `\`
        if i >= bytes.len() {
            break;
        }
        // CSS string line continuation (`\LF`, `\CRLF`, `\CR`, `\FF`).
        if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            i += 2;
            continue;
        }
        if matches!(bytes[i], b'\n' | b'\r' | b'\x0C') {
            i += 1;
            continue;
        }
        if bytes[i].is_ascii_hexdigit() {
            let mut cp: u32 = 0;
            let mut count = 0usize;
            while i < bytes.len() && count < 6 && bytes[i].is_ascii_hexdigit() {
                let d = match bytes[i] {
                    b'0'..=b'9' => (bytes[i] - b'0') as u32,
                    b'a'..=b'f' => (bytes[i] - b'a' + 10) as u32,
                    b'A'..=b'F' => (bytes[i] - b'A' + 10) as u32,
                    _ => break,
                };
                cp = (cp << 4) | d;
                i += 1;
                count += 1;
            }
            // CSS Syntax §4.3.7 consumes at most ONE trailing whitespace token (`\r\n` or single ws).
            if bytes.get(i) == Some(&b'\r') && bytes.get(i + 1) == Some(&b'\n') {
                i += 2;
            } else if matches!(bytes.get(i), Some(b' ' | b'\t' | b'\n' | b'\r' | b'\x0C')) {
                i += 1;
            }
            let ch = if cp == 0 || cp > 0x10_FFFF {
                '\u{FFFD}'
            } else {
                char::from_u32(cp).unwrap_or('\u{FFFD}')
            };
            let folded = fold_fullwidth_ascii_lower(ch);
            let normalized = if folded == '\u{000C}' { ' ' } else { folded };
            if normalized != '\0' && !is_deceptive_control(normalized) {
                out.push(normalized);
            }
            continue;
        }

        // Escaped non-hex, non-newline character resolves literally.
        let ch = input[i..].chars().next().unwrap_or('\0');
        let folded = fold_fullwidth_ascii_lower(ch);
        if folded != '\0' && !is_deceptive_control(folded) {
            out.push(folded);
        }
        i += ch.len_utf8();
    }

    out
}

fn style_body_contains_data_uri(raw_lower: &str, decode_xml_entities: bool) -> bool {
    if css_contains_data_uri(raw_lower) {
        return true;
    }
    if decode_xml_entities && raw_lower.contains('&') {
        let decoded = decode_html_entities_ascii_lower(raw_lower).1;
        if css_contains_data_uri(&decoded) {
            return true;
        }
    }
    false
}

/// Detect `data:` URIs inside CSS (`<style>` bodies or `style=` attributes) after quote-aware
/// comment stripping AND on the unstripped escape-decoded form (so CSS comment-state desyncs can
/// never mask real URLs), checking `url(...)`, `@import`, `image-set(...)`, and any decoded CSS
/// string literal starting with a `data:` URI (covering custom properties such as
/// `--a:'data:image/png;...'; background-image: image-set(var(--a) 1x)`).
fn css_contains_data_uri(raw_lower: &str) -> bool {
    let no_comments = strip_css_comments_quote_aware(raw_lower);
    if css_decoded_contains_data_uri(&no_comments) {
        return true;
    }
    if raw_lower.contains("/*") && css_decoded_contains_data_uri(raw_lower) {
        return true;
    }
    false
}

fn css_decoded_contains_data_uri(input: &str) -> bool {
    let bytes = input.as_bytes();
    // Separate CSS string literals from non-string CSS tokens BEFORE decoding backslash escapes
    // so an escaped quote (`\'` / `\"`) outside a string can never flip string quote parity.
    let mut code_decoded = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        // Real quoted CSS string literal (`'...'` or `"..."`), terminated by matching unescaped
        // quote or unescaped newline (CSS Syntax Level 3 §4.3.5 bad-string).
        if b == b'"' || b == b'\'' {
            let q = b;
            i += 1;
            let sstart = i;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                        i += 2;
                    } else if let Some(ch) = input[i..].chars().next() {
                        i += ch.len_utf8();
                    }
                    continue;
                }
                if bytes[i] == q || matches!(bytes[i], b'\n' | b'\r' | b'\x0C') {
                    break;
                }
                i += 1;
            }
            let raw_lit = &input[sstart..i];
            if i < bytes.len() && bytes[i] == q {
                i += 1;
            }
            let decoded_lit = if raw_lit.contains('\\') {
                decode_css_escapes_ascii_lower(raw_lit)
            } else {
                raw_lit.to_string()
            };
            // Inside `url("...")`, ANY `data:` scheme prefix is disallowed; in general CSS
            // strings (covering `@import`, `image-set(...)`, and custom properties `--a:'data:...'`),
            // require a `data:` URI tail so benign `content: "data: none"` prose is allowed.
            let in_url_call = code_decoded.trim_end().ends_with("url(");
            if (in_url_call && css_url_token_is_data_uri(&decoded_lit))
                || css_string_literal_is_data_uri(&decoded_lit)
            {
                return true;
            }
            code_decoded.push_str("\"\"");
            continue;
        }
        // Outside strings: decode CSS backslash escapes while neutralizing escaped quotes so they
        // never confuse downstream `url(...)` argument parsing.
        if b == b'\\' {
            let esc_start = i;
            i += 1;
            if i < bytes.len() {
                if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                    i += 2;
                } else if matches!(bytes[i], b'\n' | b'\r' | b'\x0C') {
                    i += 1;
                } else if bytes[i].is_ascii_hexdigit() {
                    let mut count = 0usize;
                    while i < bytes.len() && count < 6 && bytes[i].is_ascii_hexdigit() {
                        i += 1;
                        count += 1;
                    }
                    if bytes.get(i) == Some(&b'\r') && bytes.get(i + 1) == Some(&b'\n') {
                        i += 2;
                    } else if matches!(bytes.get(i), Some(b' ' | b'\t' | b'\n' | b'\r' | b'\x0C')) {
                        i += 1;
                    }
                } else if let Some(ch) = input[i..].chars().next() {
                    i += ch.len_utf8();
                }
            }
            let decoded_piece = decode_css_escapes_ascii_lower(&input[esc_start..i]);
            for ch in decoded_piece.chars() {
                if ch == '"' || ch == '\'' {
                    code_decoded.push(' ');
                } else {
                    code_decoded.push(ch);
                }
            }
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        let folded = fold_fullwidth_ascii_lower(ch);
        if folded != '\0' && !is_deceptive_control(folded) {
            code_decoded.push(folded);
        }
        i += ch.len_utf8();
    }

    let cbytes = code_decoded.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = code_decoded[offset..].find("url(") {
        let start = offset + rel;
        let prev_ok = start == 0
            || !(cbytes[start - 1].is_ascii_alphanumeric()
                || cbytes[start - 1] == b'_'
                || cbytes[start - 1] == b'-');
        let mut next_offset = start + 4;
        if prev_ok {
            let (matched, ws_end) = css_url_after_paren_starts_with_data(cbytes, start + 4);
            if matched {
                return true;
            }
            // `ws_end` only skipped ASCII whitespace/controls and an optional opening quote
            // (none of which can start `"url("`), keeping repeated unterminated `url(` strictly O(N).
            next_offset = ws_end.max(start + 4);
        }
        offset = next_offset;
    }

    false
}

/// Check in O(1) non-whitespace steps whether the token immediately following `url(` begins with
/// optional whitespace/quote + `data:` (allowing interleaved `\t`/`\r`/`\n`), returning
/// `(matched, end_of_leading_ws_and_quote)` so the caller's scan stays strictly O(N) even on
/// inputs containing tens of thousands of unterminated `url(` tokens.
fn css_url_after_paren_starts_with_data(bytes: &[u8], start: usize) -> (bool, usize) {
    let mut j = start;
    while j < bytes.len() && bytes[j] <= b' ' {
        j += 1;
    }
    if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
        j += 1;
        while j < bytes.len() && bytes[j] <= b' ' {
            j += 1;
        }
    }
    let ws_end = j;
    const TARGET: &[u8; 5] = b"data:";
    let mut t = 0usize;
    while j < bytes.len() && t < TARGET.len() {
        if matches!(bytes[j], b'\t' | b'\r' | b'\n') {
            j += 1;
            continue;
        }
        if bytes[j] == TARGET[t] {
            t += 1;
            j += 1;
        } else {
            break;
        }
    }
    (t == TARGET.len(), ws_end)
}

/// Strict RFC 2397 `data:` URI check for non-`url()` CSS string literals (`@import`, `image-set`,
/// custom properties) and `<script>` string literals: requires an explicit `,` payload separator
/// and a valid MIME/parameter prefix so benign prose such as `<span style="content:'data: text/plain'">`
/// and `<script>console.log("data: none, ok")</script>` never false-positive.
fn is_data_uri_in_string_literal(raw_lit: &str) -> bool {
    let stripped: String = raw_lit
        .chars()
        .filter(|&c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    let trimmed = stripped.trim_start_matches(|c: char| c <= ' ');
    let Some(rest) = trimmed.strip_prefix("data:") else {
        return false;
    };
    let Some(comma_idx) = rest.find(',') else {
        return false;
    };
    let head = &rest[..comma_idx];
    let had_leading_space = head.starts_with(|c: char| c <= ' ');
    let trimmed_head = head.trim_matches(|c: char| c <= ' ');
    if trimmed_head.is_empty() || trimmed_head.starts_with(';') {
        return true;
    }
    let (media_part, has_params) = match trimmed_head.split_once(';') {
        Some((m, _)) => (m.trim_end_matches(|c: char| c <= ' '), true),
        None => (trimmed_head, false),
    };
    if let Some((ty, sub)) = media_part.split_once('/') {
        let valid_mime = !ty.is_empty()
            && !sub.is_empty()
            && ty
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
            && sub
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'));
        if valid_mime {
            return true;
        }
    }
    let single_token = !media_part.is_empty()
        && media_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'));
    single_token && (has_params || !had_leading_space)
}

fn css_string_literal_is_data_uri(raw_lit: &str) -> bool {
    is_data_uri_in_string_literal(raw_lit)
}

fn css_url_token_is_data_uri(raw_arg: &str) -> bool {
    let trimmed = raw_arg.trim_matches(|c: char| c <= ' ');
    let unquoted = if (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2)
    {
        &trimmed[1..trimmed.len() - 1]
    } else if let Some(rest) = trimmed
        .strip_prefix('"')
        .or_else(|| trimmed.strip_prefix('\''))
    {
        rest
    } else {
        trimmed
    };
    let stripped: String = unquoted
        .chars()
        .filter(|&c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    stripped
        .trim_start_matches(|c: char| c <= ' ')
        .starts_with("data:")
}

/// Decode JavaScript string escapes (`\xHH`, `\uHHHH`, `\u{H...}`, `\<newline>` continuations,
/// and simple escaped characters) in O(N) time for `<script>` string-literal inspection.
fn decode_js_string_escapes_ascii_lower(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'\\' {
            let ch = raw[i..].chars().next().unwrap_or('\0');
            let folded = fold_fullwidth_ascii_lower(ch);
            if folded != '\0' && !is_deceptive_control(folded) {
                out.push(folded);
            }
            i += ch.len_utf8();
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            break;
        }
        match bytes[i] {
            b'\r' => {
                i += if bytes.get(i + 1) == Some(&b'\n') {
                    2
                } else {
                    1
                };
            }
            b'\n' => {
                i += 1;
            }
            b'n' => {
                out.push('\n');
                i += 1;
            }
            b'r' => {
                out.push('\r');
                i += 1;
            }
            b't' => {
                out.push('\t');
                i += 1;
            }
            b'x' if i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit() =>
            {
                if let Ok(v) = u32::from_str_radix(&raw[i + 1..i + 3], 16)
                    && let Some(ch) = char::from_u32(v)
                {
                    let folded = fold_fullwidth_ascii_lower(ch);
                    if folded != '\0' && !is_deceptive_control(folded) {
                        out.push(folded);
                    }
                }
                i += 3;
            }
            b'u' if bytes.get(i + 1) == Some(&b'{') => {
                let hstart = i + 2;
                let mut hend = hstart;
                while hend < bytes.len() && bytes[hend].is_ascii_hexdigit() && hend - hstart < 8 {
                    hend += 1;
                }
                if hend > hstart && bytes.get(hend) == Some(&b'}') {
                    if let Ok(v) = u32::from_str_radix(&raw[hstart..hend], 16)
                        && let Some(ch) = char::from_u32(v)
                    {
                        let folded = fold_fullwidth_ascii_lower(ch);
                        if folded != '\0' && !is_deceptive_control(folded) {
                            out.push(folded);
                        }
                    }
                    i = hend + 1;
                } else {
                    out.push('u');
                    i += 1;
                }
            }
            b'u' if i + 4 < bytes.len()
                && bytes[i + 1..i + 5].iter().all(u8::is_ascii_hexdigit) =>
            {
                if let Ok(v) = u32::from_str_radix(&raw[i + 1..i + 5], 16)
                    && let Some(ch) = char::from_u32(v)
                {
                    let folded = fold_fullwidth_ascii_lower(ch);
                    if folded != '\0' && !is_deceptive_control(folded) {
                        out.push(folded);
                    }
                }
                i += 5;
            }
            _ => {
                let ch = raw[i..].chars().next().unwrap_or('\0');
                let folded = fold_fullwidth_ascii_lower(ch);
                if folded != '\0' && !is_deceptive_control(folded) {
                    out.push(folded);
                }
                i += ch.len_utf8();
            }
        }
    }
    out
}

/// Inspect `<script>` body text for `data:` URIs inside JavaScript string/template literals while
/// skipping `// ...` and `/* ... */` comments so benign comments such as
/// `<script>// Response data: none</script>` never false-positive.
fn script_body_contains_data_uri(
    raw_lower: &str,
    depth: usize,
    max_scanned_html_bytes: usize,
) -> bool {
    let bytes = raw_lower.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        // Skip single-line `// ...` JS comments to end-of-line.
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r') {
                i += 1;
            }
            continue;
        }
        // Skip block `/* ... */` JS comments.
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        // Inspect single-quoted, double-quoted, and template string literals.
        if matches!(b, b'"' | b'\'' | b'`') {
            let q = b;
            i += 1;
            let sstart = i;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 1;
                    if let Some(ch) = raw_lower[i..].chars().next() {
                        i += ch.len_utf8();
                    }
                    continue;
                }
                if bytes[i] == q {
                    break;
                }
                i += 1;
            }
            let lit = &raw_lower[sstart..i];
            if i < bytes.len() {
                i += 1;
            }
            let decoded = if lit.contains('\\') {
                decode_js_string_escapes_ascii_lower(lit)
            } else {
                lit.to_string()
            };
            if is_data_uri_in_string_literal(&decoded) {
                return true;
            }
            if (decoded.contains("url(")
                || decoded.contains("@import")
                || decoded.contains("image-set")
                || decoded.contains('\\'))
                && css_contains_data_uri(&decoded)
            {
                return true;
            }
            if depth < MAX_HTML_SCAN_DEPTH
                && decoded.contains('<')
                && scan_html_for_data_uri(&decoded, depth + 1, max_scanned_html_bytes)
            {
                return true;
            }
            continue;
        }
        i += 1;
    }

    false
}

/// Detect `data:` URIs inside multi-value URL-carrying HTML attribute values (`srcset`,
/// `imagesrcset`), allowing WHATWG ASCII whitespace / C0 controls on both sides of the MIME type
/// and slashless `;base64,` / `,` forms.
fn contains_url_context_data_uri(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut offset = 0;
    while let Some(rel) = lower[offset..].find("data:") {
        let start = offset + rel;
        let preceded_by_ident = start > 0
            && (bytes[start - 1].is_ascii_alphanumeric()
                || bytes[start - 1] == b'_'
                || bytes[start - 1] == b'-');
        let rest = &lower[start + 5..];
        if !preceded_by_ident && is_url_context_data_uri_tail(rest) {
            return true;
        }
        offset = start + 5;
    }
    false
}

fn is_url_context_data_uri_tail(rest: &str) -> bool {
    let trimmed = rest.trim_start_matches(|c: char| c <= ' ');
    let Some(first) = trimmed.chars().next() else {
        return false;
    };
    if first == ',' || first == ';' {
        return true;
    }
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    let mut saw_slash = false;
    let mut after_slash = false;
    let mut idx = 0usize;
    let bytes = trimmed.as_bytes();
    while idx < bytes.len() {
        let b = bytes[idx];
        if b == b'/' && !saw_slash {
            saw_slash = true;
            idx += 1;
            continue;
        }
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-') {
            if saw_slash {
                after_slash = true;
            }
            idx += 1;
            continue;
        }
        break;
    }
    let after_token = trimmed[idx..].trim_start_matches(|c: char| c <= ' ');
    if after_token.starts_with(',') || after_token.starts_with(';') {
        return true;
    }
    saw_slash && after_slash
}

/// Detects RFC 2397 `data:` URIs in plain text (for example `data:text/html,...`,
/// `data:image/png;base64,...`, `data:;base64,...`, or `data:,payload`) while
/// avoiding false positives on ordinary prose such as `"data: 42"`,
/// `"Response data: application/json; charset=utf-8"`, or `"metadata: foo"`.
pub(crate) fn contains_data_uri(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut offset = 0;
    while let Some(rel) = lower[offset..].find("data:") {
        let start = offset + rel;
        let preceded_by_ident = start > 0
            && (bytes[start - 1].is_ascii_alphanumeric()
                || bytes[start - 1] == b'_'
                || bytes[start - 1] == b'-');
        let rest = &lower[start + 5..];
        if !preceded_by_ident && is_data_uri_tail(rest) {
            return true;
        }
        offset = start + 5;
    }
    false
}

fn is_data_uri_tail(rest: &str) -> bool {
    let mut chars = rest.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if first == ',' || first == ';' {
        return true;
    }
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    // Check for `<type>/<subtype>` MIME prefix (e.g. `text/html`, `image/png`, `application/pdf`).
    let mut saw_slash = false;
    let mut after_slash = false;
    for ch in rest.chars() {
        if ch == '/' && !saw_slash {
            saw_slash = true;
            continue;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '+' | '-') {
            if saw_slash {
                after_slash = true;
            }
            continue;
        }
        return saw_slash && after_slash;
    }
    saw_slash && after_slash
}
