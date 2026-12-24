//! The check of a whole Hyperground text answer assembled from agents' pieces (a readable page,
//! an `hgy` text answer), under every reader in [`crate::guaranteed_reader_options`].
//!
//! Each piece is prepared by [`crate::agent_markdown`] or [`crate::agent_line`] and is
//! context-free on its own. Hyperground's layout puts a heading or `---` before every multi-line
//! piece and a blank line after it. This check is the net under both: it parses the assembled
//! answer once per reader and names every piece that a forbidden construct, a crossing block or a
//! swallowed Hyperground heading touches. The composer shows those pieces with every ASCII
//! punctuation character escaped ([`crate::agent_markdown_plain`], [`crate::agent_line_plain`])
//! and checks again.

use crate::guaranteed_reader_options;
use pulldown_cmark::{Event, Options, Parser, Tag};
use std::ops::Range;

/// One piece of agent text in an assembled answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposedPiece {
    /// The piece's bytes in the answer.
    pub range: Range<usize>,
    /// `true` for a one-line value inside a line Hyperground wrote (after a label, in a heading,
    /// on a list item's second line); `false` for multi-line text, which stands as its own blocks.
    pub inline: bool,
}

/// Why an assembled answer failed [`check_composed_answer`]: the pieces to show as plain text.
/// Empty when the fault lies in Hyperground's own lines, which no piece can fix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposedAnswerFault {
    /// Indexes into the `pieces` passed in, sorted.
    pub pieces: Vec<usize>,
}

/// Check an assembled answer, before [`crate::NonceFence::wrap`] (whose two tag lines are an HTML
/// block by design), under every reader in [`crate::guaranteed_reader_options`]:
/// - no HTML, image, metadata block, footnote definition, link reference definition, or heading
///   id, class or attribute, anywhere;
/// - every heading Hyperground wrote (`hg_headings`, the byte range of each heading line) is a
///   top-level heading starting where it was written, with no id, class or attribute;
/// - no block crosses a piece's edge: one that starts in a multi-line piece ends within it or the
///   blank line after it, one that starts in a one-line value ends within it, and no block that
///   starts outside a multi-line piece covers any of its bytes.
///
/// `pieces` must be sorted and disjoint.
///
/// # Errors
/// [`ComposedAnswerFault`] naming the pieces each failure touches.
pub fn check_composed_answer(
    doc: &str,
    pieces: &[ComposedPiece],
    hg_headings: &[Range<usize>],
) -> Result<(), ComposedAnswerFault> {
    let mut blamer = PieceBlamer::new(doc.len(), pieces);
    for options in guaranteed_reader_options() {
        check_under(doc, pieces, hg_headings, options, &mut blamer);
    }
    if let Err((_, spans)) =
        crate::validate_pure_text_with_spans(doc, usize::MAX, true, crate::PureTextMode::Read)
    {
        for span in spans {
            blamer.blame_overlap(span);
        }
    }
    blamer.finish()
}

/// Linear-time fault-attribution tracker over sorted, disjoint `pieces`.
///
/// On clean documents `next_piece` stays `None` (zero extra allocation). Once any fault occurs, a
/// single `O(doc.len())` byte-to-piece table answers every span lookup in `O(1)` while iterative
/// path-halving skip pointers ensure each piece is blamed at most once even under overlapping
/// multi-piece spans.
struct PieceBlamer<'a> {
    doc_len: usize,
    pieces: &'a [ComposedPiece],
    next_piece: Option<Vec<u32>>,
    next_unblamed: Vec<usize>,
    next_unblamed_multiline: Vec<usize>,
    blamed: Vec<bool>,
    unattributed: bool,
}

fn find_next_unblamed(next: &mut [usize], mut i: usize) -> usize {
    while i < next.len() && next[i] != i {
        let parent = next[i];
        if parent < next.len() {
            next[i] = next[parent];
        }
        i = parent;
    }
    i
}

impl<'a> PieceBlamer<'a> {
    fn new(doc_len: usize, pieces: &'a [ComposedPiece]) -> Self {
        let len = pieces.len();
        let next_unblamed: Vec<usize> = (0..=len).collect();
        let mut next_unblamed_multiline = Vec::with_capacity(len + 1);
        for (i, p) in pieces.iter().enumerate() {
            next_unblamed_multiline.push(if p.inline { i + 1 } else { i });
        }
        next_unblamed_multiline.push(len);
        Self {
            doc_len,
            pieces,
            next_piece: None,
            next_unblamed,
            next_unblamed_multiline,
            blamed: vec![false; len],
            unattributed: false,
        }
    }

    fn first_piece_ending_after(&mut self, at: usize) -> usize {
        let pieces = self.pieces;
        let doc_len = self.doc_len;
        let table = self.next_piece.get_or_insert_with(|| {
            let sentinel = u32::try_from(pieces.len()).unwrap_or(u32::MAX);
            let mut tbl = vec![sentinel; doc_len + 1];
            let mut cursor = 0usize;
            for (idx, p) in pieces.iter().enumerate() {
                let idx_u32 = u32::try_from(idx).unwrap_or(sentinel);
                let fill_end = p.range.end.min(doc_len);
                while cursor < fill_end {
                    tbl[cursor] = idx_u32;
                    cursor += 1;
                }
            }
            tbl
        });
        let idx = table[at.min(doc_len)] as usize;
        idx.min(pieces.len())
    }

    fn mark_blamed(&mut self, idx: usize) {
        self.blamed[idx] = true;
        self.next_unblamed[idx] = idx + 1;
        if !self.pieces[idx].inline {
            self.next_unblamed_multiline[idx] = idx + 1;
        }
    }

    fn blame_overlap(&mut self, range: Range<usize>) {
        let end = range.end.max(range.start.saturating_add(1));
        let first = self.first_piece_ending_after(range.start);
        if !self.pieces.get(first).is_some_and(|p| p.range.start < end) {
            self.unattributed = true;
            return;
        }
        let mut idx = find_next_unblamed(&mut self.next_unblamed, first);
        while idx < self.pieces.len() && self.pieces[idx].range.start < end {
            self.mark_blamed(idx);
            idx = find_next_unblamed(&mut self.next_unblamed, idx + 1);
        }
    }

    /// A fault that starts in a piece is that piece's doing. One that starts in Hyperground's own
    /// lines is the doing of every piece it overlaps (a heading's attributes come from the value
    /// in its text); one that overlaps no piece is in Hyperground's own lines.
    fn blame_event(&mut self, range: Range<usize>) {
        let first = self.first_piece_ending_after(range.start);
        if self
            .pieces
            .get(first)
            .is_some_and(|p| p.range.contains(&range.start))
        {
            self.mark_blamed(first);
            return;
        }
        self.blame_overlap(range);
    }

    fn blame_multiline_overlap(&mut self, start_cursor: usize, end: usize) {
        let mut idx = find_next_unblamed(&mut self.next_unblamed_multiline, start_cursor);
        while idx < self.pieces.len() && self.pieces[idx].range.start < end {
            self.mark_blamed(idx);
            idx = find_next_unblamed(&mut self.next_unblamed_multiline, idx + 1);
        }
    }

    fn finish(self) -> Result<(), ComposedAnswerFault> {
        let fault_pieces: Vec<usize> = self
            .blamed
            .into_iter()
            .enumerate()
            .filter_map(|(i, b)| b.then_some(i))
            .collect();
        if fault_pieces.is_empty() && !self.unattributed {
            Ok(())
        } else {
            Err(ComposedAnswerFault {
                pieces: fault_pieces,
            })
        }
    }
}

fn check_under(
    doc: &str,
    pieces: &[ComposedPiece],
    hg_headings: &[Range<usize>],
    options: Options,
    blamer: &mut PieceBlamer<'_>,
) {
    let mut depth = 0usize;
    let mut seen_hg_headings = vec![false; hg_headings.len()];
    let mut tl_idx = 0usize;
    let mut start_cursor = 0usize;
    let mut prev_start = 0usize;
    let mut events = Parser::new_ext(doc, options).into_offset_iter();
    for (event, range) in events.by_ref() {
        match &event {
            Event::Html(_)
            | Event::InlineHtml(_)
            | Event::FootnoteReference(_)
            | Event::Start(
                Tag::Image { .. } | Tag::MetadataBlock(_) | Tag::FootnoteDefinition(_),
            ) => blamer.blame_event(range.clone()),
            Event::Start(Tag::Heading {
                id, classes, attrs, ..
            }) => {
                if id.is_some() || !classes.is_empty() || !attrs.is_empty() {
                    blamer.blame_event(range.clone());
                } else if depth == 0 {
                    if range.start < prev_start {
                        tl_idx = hg_headings.partition_point(|h| h.start < range.start);
                    }
                    while tl_idx < hg_headings.len() && hg_headings[tl_idx].start < range.start {
                        tl_idx += 1;
                    }
                    if tl_idx < hg_headings.len() && hg_headings[tl_idx].start == range.start {
                        seen_hg_headings[tl_idx] = true;
                        tl_idx += 1;
                    }
                }
            }
            _ => {}
        }
        match event {
            Event::Start(_) => {
                if range.start < prev_start {
                    start_cursor = pieces.partition_point(|p| p.range.end <= range.start);
                }
                prev_start = range.start;
                while start_cursor < pieces.len() && pieces[start_cursor].range.end <= range.start {
                    start_cursor += 1;
                }
                if start_cursor < pieces.len() && pieces[start_cursor].range.contains(&range.start)
                {
                    let p = &pieces[start_cursor];
                    let slack = if p.inline { 0 } else { 2 };
                    if range.end > p.range.end + slack {
                        blamer.mark_blamed(start_cursor);
                    }
                } else {
                    blamer.blame_multiline_overlap(start_cursor, range.end);
                }
                depth += 1;
            }
            Event::End(_) => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    for (_, def) in events.reference_definitions().iter() {
        blamer.blame_event(def.span.clone());
    }
    let mut last_multiline: Option<usize> = None;
    let mut p_idx = 0usize;
    for (h_idx, heading) in hg_headings.iter().enumerate() {
        while p_idx < pieces.len() && pieces[p_idx].range.end <= heading.start {
            if !pieces[p_idx].inline {
                last_multiline = Some(p_idx);
            }
            p_idx += 1;
        }
        if !seen_hg_headings[h_idx] {
            // The piece that swallowed it: the last multi-line piece before it.
            match last_multiline {
                Some(i) => {
                    blamer.mark_blamed(i);
                }
                None => blamer.unattributed = true,
            }
        }
    }
}
