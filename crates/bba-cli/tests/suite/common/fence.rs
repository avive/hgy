//! The check that what `hgy` printed is fenced: agent-written text stays between one pair of
//! `<bba-untrusted-data>` tags, and nothing inside can pass for a tag.

const OPEN_PREFIX: &str = "<bba-untrusted-data nonce=\"";

/// Check that `text` is one fence pair and nothing else, and return what is between its two lines.
///
/// Line 1 is the opening tag, with a nonce of 32 lowercase hex digits and a source. The last line is
/// the closing tag with the same nonce, and nothing follows it, not even a newline. Nothing between
/// them reads as a fence tag, whatever its case, its spacing or the width of its `<`.
#[allow(
    clippy::panic,
    reason = "a text that isn't fenced must fail the test with the text in its message"
)]
pub fn assert_fence_pair<'a>(text: &'a str, label: &str) -> &'a str {
    let opening = text.split('\n').next().unwrap_or_default();
    let (nonce, source) = opening
        .strip_prefix(OPEN_PREFIX)
        .and_then(|rest| rest.strip_suffix("\">"))
        .and_then(|rest| rest.split_once("\" source=\""))
        .unwrap_or_else(|| panic!("{label}: line 1 must be the opening fence tag:\n{text}"));
    assert!(
        nonce.len() == 32
            && nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{label}: the nonce must be 32 lowercase hex digits, got {nonce:?}:\n{text}"
    );
    assert!(
        !source.is_empty()
            && source
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'<' | b'>')),
        "{label}: the opening tag must name one plain source, got {source:?}:\n{text}"
    );
    let inside = text[opening.len()..]
        .strip_prefix('\n')
        .and_then(|rest| rest.strip_suffix(&format!("\n</bba-untrusted-data nonce=\"{nonce}\">")))
        .unwrap_or_else(|| {
            panic!("{label}: the last line must be the closing tag with the same nonce:\n{text}")
        });
    assert_eq!(
        bba_safety::neutralize_fence_tags(inside).as_ref(),
        inside,
        "{label}: a fence tag inside the pair must be neutralized:\n{text}"
    );
    assert!(
        !inside.contains('\u{FF1C}'),
        "{label}: a full-width `<` inside the pair must be normalized:\n{text}"
    );
    inside
}

/// [`assert_fence_pair`] for text output, which has exactly one blank line after the opening tag and
/// one before the closing tag, and at most one newline at the end. Returns the page between the blank
/// lines.
#[allow(
    clippy::panic,
    reason = "a text that isn't fenced must fail the test with the text in its message"
)]
pub fn assert_fenced_page<'a>(text: &'a str, label: &str) -> &'a str {
    let printed = text.strip_suffix('\n').unwrap_or(text);
    let page = assert_fence_pair(printed, label)
        .strip_prefix('\n')
        .and_then(|rest| rest.strip_suffix('\n'))
        .unwrap_or_else(|| panic!("{label}: a blank line must frame the page:\n{text}"));
    assert!(
        !page.is_empty() && !page.starts_with('\n') && !page.ends_with('\n'),
        "{label}: exactly one blank line must frame a page that isn't empty:\n{text}"
    );
    page
}

/// The lines of [`assert_fenced_page`].
pub fn assert_fenced_lines<'a>(text: &'a str, label: &str) -> Vec<&'a str> {
    assert_fenced_page(text, label).split('\n').collect()
}
