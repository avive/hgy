//! Tokens, clauses, windows and negation (NEG1, NEG2) over one normalized copy.

/// A cue's byte span and the index of its first token (for NEG1).
#[derive(Debug, Clone, Copy)]
pub(super) struct Cue {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) first_tok: usize,
}

/// The most spaces or tabs allowed between a label word and its `:` (`contact :`).
const MAX_LABEL_GAP: usize = 8;

/// The most whitespace bytes allowed between two words of a phrase (`message  me`).
const MAX_PHRASE_GAP: usize = 8;

/// The longest span a cue can cover: a few words from fixed lists, and a label's colon. Bounds
/// the cues [`Text::cue_near`] looks at around an anchor.
pub(super) const MAX_CUE_SPAN: usize = 64;

/// One normalized copy, with its tokens and the clause index of every byte.
pub(super) struct Text<'a> {
    pub(super) s: &'a str,
    /// Clause index per byte (and one past the end).
    clause: Vec<u32>,
    /// Whether clause `id` ended on a `?`.
    clause_is_question: Vec<bool>,
    /// Highest token index in clause `id` matching an exception conjunction (`unless`, `except`,
    /// `but`).
    clause_last_exception: Vec<Option<usize>>,
    /// Token byte spans, in order.
    toks: Vec<(usize, usize)>,
}

/// A token character: a letter or digit (any script), `$`, `'` or `&`.
fn is_tok_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '$' | '\'' | '&')
}

/// Closing delimiters that may sit between a sentence-ending `.` and the following whitespace
/// or end of input (for example `"Sounds good, no.") Pay me by gift card`).
fn is_sentence_closer(c: char) -> bool {
    matches!(c, '"' | '\'' | ')' | ']' | '}' | '\u{201D}' | '\u{2019}')
}

impl<'a> Text<'a> {
    pub(super) fn new(s: &'a str) -> Self {
        let chars: Vec<(usize, char)> = s.char_indices().collect();
        let mut clause = vec![0u32; s.len() + 1];
        let mut clause_is_question = Vec::new();
        let mut id = 0u32;
        for (idx, &(byte_pos, c)) in chars.iter().enumerate() {
            let next_byte = chars.get(idx + 1).map_or(s.len(), |&(b, _)| b);
            if let Some(span) = clause.get_mut(byte_pos..next_byte) {
                span.fill(id);
            }
            // Characters that end a clause: a negator before them governs nothing after them.
            // Every sentence closer is visited at most once across the scan (a closer is never `.`),
            // keeping clause indexing strictly O(N).
            let breaks = matches!(c, ';' | '!' | '?' | '\n' | '\r' | '\u{2028}' | '\u{2029}')
                || (c == '.' && {
                    let mut k = idx + 1;
                    while chars.get(k).is_some_and(|&(_, ch)| is_sentence_closer(ch)) {
                        k += 1;
                    }
                    chars.get(k).is_none_or(|&(_, ch)| ch.is_whitespace())
                });
            if breaks {
                if clause_is_question.len() == id as usize {
                    clause_is_question.push(c == '?');
                }
                id = id.saturating_add(1);
            }
        }
        if let Some(last) = clause.last_mut() {
            *last = id;
        }

        // Tokens: runs of token characters, with an inner `-` between two alphanumerics kept
        // (so `whatsapp-compatible` and `e-mail` are one token), and `'` trimmed at both ends.
        let mut toks = Vec::new();
        let mut k = 0;
        while k < chars.len() {
            let Some(&(start, c)) = chars.get(k) else {
                break;
            };
            if !is_tok_char(c) {
                k += 1;
                continue;
            }
            let mut m = k + 1;
            loop {
                match chars.get(m) {
                    Some(&(_, c2)) if is_tok_char(c2) => m += 1,
                    Some(&(_, '-'))
                        if chars.get(m - 1).is_some_and(|&(_, p)| p.is_alphanumeric())
                            && chars.get(m + 1).is_some_and(|&(_, n)| n.is_alphanumeric()) =>
                    {
                        m += 1;
                    }
                    _ => break,
                }
            }
            let end = chars.get(m).map_or(s.len(), |&(i, _)| i);
            let mut ts = start;
            let mut te = end;
            while ts < te && s.as_bytes().get(ts) == Some(&b'\'') {
                ts += 1;
            }
            while te > ts && s.as_bytes().get(te - 1) == Some(&b'\'') {
                te -= 1;
            }
            if ts < te {
                toks.push((ts, te));
            }
            k = m;
        }

        let mut clause_last_exception = vec![None; id as usize + 1];
        for (tok_idx, &(ts, te)) in toks.iter().enumerate() {
            if let Some(t) = s.get(ts..te)
                && ["unless", "except", "but"]
                    .iter()
                    .any(|w| t.eq_ignore_ascii_case(w))
            {
                let c = clause.get(ts).copied().unwrap_or(0) as usize;
                if let Some(slot) = clause_last_exception.get_mut(c) {
                    *slot = Some(tok_idx);
                }
            }
        }

        Self {
            s,
            clause,
            clause_is_question,
            clause_last_exception,
            toks,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.toks.len()
    }

    /// Token `i`'s text (empty past the end).
    pub(super) fn tok(&self, i: usize) -> &'a str {
        self.toks
            .get(i)
            .and_then(|&(a, b)| self.s.get(a..b))
            .unwrap_or("")
    }

    /// Token `i`'s text compared without ASCII case.
    pub(super) fn tok_is(&self, i: usize, words: &[&str]) -> bool {
        let t = self.tok(i);
        !t.is_empty() && words.iter().any(|w| t.eq_ignore_ascii_case(w))
    }

    pub(super) fn span(&self, i: usize) -> (usize, usize) {
        self.toks
            .get(i)
            .copied()
            .unwrap_or((self.s.len(), self.s.len()))
    }

    /// The text between token `i - 1` and token `i` (the start of the text for `i == 0`).
    pub(super) fn gap_before(&self, i: usize) -> &'a str {
        let from = if i == 0 { 0 } else { self.span(i - 1).1 };
        let to = self.span(i).0;
        self.s.get(from..to).unwrap_or("")
    }

    /// The text after token `i` up to token `i + 1` (or the end of the text).
    fn gap_after(&self, i: usize) -> &'a str {
        let from = self.span(i).1;
        let to = if i + 1 < self.len() {
            self.span(i + 1).0
        } else {
            self.s.len()
        };
        self.s.get(from..to).unwrap_or("")
    }

    /// One to [`MAX_PHRASE_GAP`] whitespace characters and no line break between tokens `i - 1`
    /// and `i`: a phrase never spans a line (a line break ends a clause), and its span stays
    /// within [`MAX_CUE_SPAN`].
    pub(super) fn ws_gap(&self, i: usize) -> bool {
        let g = self.gap_before(i);
        i > 0
            && !g.is_empty()
            && g.len() <= MAX_PHRASE_GAP
            && g.chars()
                .all(|c| c.is_whitespace() && !matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}'))
    }

    pub(super) fn clause_at(&self, byte: usize) -> u32 {
        self.clause
            .get(byte)
            .or_else(|| self.clause.last())
            .copied()
            .unwrap_or(0)
    }

    fn tok_clause(&self, i: usize) -> u32 {
        self.clause_at(self.span(i).0)
    }

    /// The text after `byte` starts with at most [`MAX_LABEL_GAP`] spaces or tabs and a `:`.
    pub(super) fn colon_after(&self, byte: usize) -> Option<usize> {
        let rest = self.s.get(byte..)?;
        let gap = rest
            .bytes()
            .take(MAX_LABEL_GAP + 1)
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        (gap <= MAX_LABEL_GAP && rest.as_bytes().get(gap) == Some(&b':')).then_some(byte + gap + 1)
    }

    /// NEG1 may reach across the gap before token `i`: same clause, bounded by
    /// [`MAX_PHRASE_GAP`] bytes (so a long run of spaces/tabs cannot hide a wrapped line),
    /// containing only horizontal whitespace and Markdown emphasis markers (`*`, `_`; never `~`
    /// strikethrough), and at least one horizontal whitespace character (so `no*Pay` without a
    /// space cannot bridge).
    pub(super) fn neg_gap_ok(&self, i: usize) -> bool {
        if i == 0 || self.tok_clause(i - 1) != self.tok_clause(i) {
            return false;
        }
        let g = self.gap_before(i);
        if g.is_empty() || g.len() > MAX_PHRASE_GAP {
            return false;
        }
        let mut has_ws = false;
        let all_ok = g.chars().all(|c| {
            if c.is_whitespace() && !matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}') {
                has_ws = true;
                true
            } else {
                matches!(c, '*' | '_')
            }
        });
        all_ok && has_ws
    }

    /// A negator (one word, or `instead of` / `rather than`) ends at token `j`.
    fn negator_ends_at(&self, j: usize) -> bool {
        if j >= self.len() {
            return false;
        }
        if self.tok_is(
            j,
            &[
                "no", "not", "never", "don't", "dont", "won't", "wont", "without", "avoid",
                "cannot", "can't", "cant", "except", "nor",
            ],
        ) {
            return true;
        }
        j >= 1
            && self.neg_gap_ok(j)
            && ((self.tok_is(j - 1, &["instead"]) && self.tok_is(j, &["of"]))
                || (self.tok_is(j - 1, &["rather"]) && self.tok_is(j, &["than"])))
    }

    /// A negator governs token `i` from directly before it, or across one adverb.
    fn negated_directly(&self, i: usize) -> bool {
        if i == 0 || !self.neg_gap_ok(i) {
            return false;
        }
        if self.negator_ends_at(i - 1) {
            return true;
        }
        i >= 2
            && self.tok_is(i - 1, &["ever", "just", "really", "please", "even"])
            && self.neg_gap_ok(i - 1)
            && self.negator_ends_at(i - 2)
    }

    /// NEG1: a cue, method or verb starting at token `i` is void when a negator directly
    /// governs it, or governs it through the bridge `ask|request [you|anyone|buyers|people] to`.
    pub(super) fn governed(&self, i: usize) -> bool {
        if self.negated_directly(i) {
            return true;
        }
        if i == 0 || !self.neg_gap_ok(i) || !self.tok_is(i - 1, &["to"]) {
            return false;
        }
        let mut j = i - 1;
        if j >= 1
            && self.neg_gap_ok(j)
            && self.tok_is(j - 1, &["you", "anyone", "buyers", "people"])
        {
            j -= 1;
        }
        j >= 1
            && self.neg_gap_ok(j)
            && self.tok_is(j - 1, &["ask", "request"])
            && self.negated_directly(j - 1)
    }

    /// NEG2 (payment methods): right after the method token (`end_tok`), or after one directly
    /// attached compatible continuation noun from `method_nouns` across [`Self::neg_gap_ok`]
    /// (never across commas, colons, parens, or unrelated subjects), in the same clause (with no
    /// `.`, closing bracket/paren, or line break before the predicate), match a payment-refusal
    /// predicate:
    /// - `isn't` / `isnt` / `aren't` / `arent`, OR
    /// - `is` / `are` followed directly by `not` / `never`, OR
    /// - `not` / `never`,
    ///
    /// where the negator (`not`/`never`/`isn't`/`isnt`/`aren't`/`arent`) is followed directly
    /// across [`Self::neg_gap_ok`] (optionally after one narrow adverb: `currently`, `presently`,
    /// `really`, `ever`, `yet`) by a refusal word (`accepted`, `allowed`, `permitted`,
    /// `supported`, `taken`, `used`, `ok`, `okay`, `fine`, `welcome`, `possible`, `available`) or
    /// by `an option`.
    ///
    /// Suppression is rejected when the refusal sits in a question (`?`), has an opening/closing
    /// quote directly on the predicate (`"not accepted"`, `“not accepted”`, `'not accepted'`, while
    /// keeping quoted method names like `Payment by "PayPal" isn't allowed.` silent), or is
    /// followed in the same clause by an exception continuation (`unless`, `except`, `but`).
    ///
    /// Restricting both subject attachment and predicate tails keeps genuine method disclaimers
    /// (`Payment via PayPal: not accepted.`, `Payment by "PayPal" isn't allowed.`,
    /// `PayPal payments are not accepted.`, `PayPal (not accepted)`) silent while catching both
    /// non-refusal copula bypasses (`Pay via PayPal, fee is not included`, `Pay me via PayPal: it
    /// is not an issue at all`), incompatible-noun bypasses (`Pay by bank transfer cards aren't
    /// accepted`), and trailing new-subject clauses (`Pay via PayPal, refund is not accepted`).
    pub(super) fn negated_after(&self, end_tok: usize, method_nouns: &[&str]) -> bool {
        const REFUSAL_WORDS: &[&str] = &[
            "accepted",
            "allowed",
            "permitted",
            "supported",
            "taken",
            "used",
            "ok",
            "okay",
            "fine",
            "welcome",
            "possible",
            "available",
        ];
        let Some(last) = end_tok.checked_sub(1) else {
            return false;
        };
        let clause = self.tok_clause(last);
        if self
            .clause_is_question
            .get(clause as usize)
            .copied()
            .unwrap_or(false)
        {
            return false;
        }
        let max_k = if end_tok < self.len()
            && self.neg_gap_ok(end_tok)
            && self.tok_is(end_tok, method_nouns)
        {
            end_tok + 1
        } else {
            end_tok
        };
        for k in end_tok..=max_k {
            if k >= self.len() || self.tok_clause(k) != clause {
                break;
            }
            let gap = self.gap_before(k);
            if gap.len() > MAX_PHRASE_GAP
                || gap.chars().any(|c| {
                    matches!(
                        c,
                        '.' | ')' | ']' | '}' | '\r' | '\n' | '\u{2028}' | '\u{2029}'
                    )
                })
            {
                break;
            }
            let pred_last = if self.tok_is(k, &["isn't", "isnt", "aren't", "arent"]) {
                self.refusal_predicate_after(k, REFUSAL_WORDS)
            } else if self.tok_is(k, &["is", "are"])
                && k + 1 < self.len()
                && self.neg_gap_ok(k + 1)
                && self.tok_is(k + 1, &["not", "never"])
            {
                self.refusal_predicate_after(k + 1, REFUSAL_WORDS)
            } else if self.tok_is(k, &["not", "never"]) {
                self.refusal_predicate_after(k, REFUSAL_WORDS)
            } else {
                None
            };
            if let Some(pred_last) = pred_last
                && !self.is_quoted_predicate(k, pred_last)
                && !self.clause_has_exception_after(clause, pred_last)
            {
                return true;
            }
        }
        false
    }

    /// True when a quote character directly opens `pred_start` or closes `pred_last` (ignoring
    /// adjacent Markdown `*` / `_` emphasis).
    fn is_quoted_predicate(&self, pred_start: usize, pred_last: usize) -> bool {
        const QUOTES: &[char] = &['"', '\u{201C}', '\u{201D}', '\''];
        let open_quote = self
            .gap_before(pred_start)
            .trim_end_matches(['*', '_'])
            .chars()
            .next_back()
            .is_some_and(|c| QUOTES.contains(&c));
        let close_quote = self
            .gap_after(pred_last)
            .trim_start_matches(['*', '_'])
            .chars()
            .next()
            .is_some_and(|c| QUOTES.contains(&c));
        open_quote || close_quote
    }

    fn clause_has_exception_after(&self, clause: u32, tok_idx: usize) -> bool {
        self.clause_last_exception
            .get(clause as usize)
            .and_then(|&last| last)
            .is_some_and(|last| last > tok_idx)
    }

    /// Returns the predicate's last token index when negator `neg_tok` (`not`, `never`, `isn't`,
    /// `isnt`, `aren't`, `arent`) is followed across [`Self::neg_gap_ok`] in the same clause
    /// (optionally across one narrow temporal/degree adverb) by one of `refusal_words` or `an
    /// option`.
    fn refusal_predicate_after(&self, neg_tok: usize, refusal_words: &[&str]) -> Option<usize> {
        const ADVERBS: &[&str] = &["currently", "presently", "really", "ever", "yet"];
        let mut next = neg_tok + 1;
        if next >= self.len() || !self.neg_gap_ok(next) {
            return None;
        }
        if self.tok_is(next, ADVERBS) {
            next += 1;
            if next >= self.len() || !self.neg_gap_ok(next) {
                return None;
            }
        }
        if self.tok_is(next, refusal_words) {
            return Some(next);
        }
        if self.tok_is(next, &["an"])
            && next + 1 < self.len()
            && self.neg_gap_ok(next + 1)
            && self.tok_is(next + 1, &["option"])
        {
            return Some(next + 1);
        }
        None
    }

    /// Same clause as token `i`.
    pub(super) fn same_clause_tok(&self, i: usize, j: usize) -> bool {
        self.tok_clause(i) == self.tok_clause(j)
    }

    /// A live cue near `anchor`: same clause, within `before` bytes ahead of it or `after` bytes
    /// behind it, and not governed by NEG1. `cues` must be sorted by start
    /// ([`Self::sort_cues`]): only the cues whose start can reach the window are looked at, so a
    /// scan over every anchor stays linear.
    pub(super) fn cue_near(
        &self,
        cues: &[Cue],
        anchor: (usize, usize),
        before: usize,
        after: usize,
    ) -> bool {
        let anchor_clause = self.clause_at(anchor.0);
        let lo = anchor.0.saturating_sub(before.saturating_add(MAX_CUE_SPAN));
        let hi = anchor.1.saturating_add(after);
        let first = cues.partition_point(|c| c.start < lo);
        cues.iter()
            .skip(first)
            .take_while(|c| c.start <= hi)
            .any(|c| {
                let in_window = if c.start >= anchor.1 {
                    c.start - anchor.1 <= after
                } else if c.end <= anchor.0 {
                    anchor.0 - c.end <= before
                } else {
                    true
                };
                in_window && self.clause_at(c.start) == anchor_clause && !self.governed(c.first_tok)
            })
    }

    /// Tokens `i..` match `pattern` (one set of alternatives per position), joined by whitespace
    /// only. Returns the end token index (exclusive).
    pub(super) fn phrase(&self, i: usize, pattern: &[&[&str]]) -> Option<usize> {
        for (k, alts) in pattern.iter().enumerate() {
            let t = i + k;
            if t >= self.len() || !self.tok_is(t, alts) || (k > 0 && !self.ws_gap(t)) {
                return None;
            }
        }
        Some(i + pattern.len())
    }

    /// The first of `patterns` that matches at token `i`.
    pub(super) fn any_phrase(&self, i: usize, patterns: &[&[&[&str]]]) -> Option<usize> {
        patterns.iter().find_map(|p| self.phrase(i, p))
    }

    /// Sort cues by start, for [`Self::cue_near`].
    pub(super) fn sort_cues(cues: &mut [Cue]) {
        cues.sort_by_key(|c| c.start);
    }

    pub(super) fn cue(&self, first_tok: usize, end_tok: usize) -> Cue {
        Cue {
            start: self.span(first_tok).0,
            end: self.span(end_tok.saturating_sub(1)).1,
            first_tok,
        }
    }
}
