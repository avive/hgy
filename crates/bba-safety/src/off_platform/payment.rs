//! Rule R4 of the off-platform scan, `outside_payment` (row 28 design, rule table A.4): named
//! payment methods asked for, payment links, `PayPal` friends and family, cash tags, IBANs and
//! wallet addresses beside a payment cue.

use super::rules::{any_link, next_char, prev_char, word_cues};
use super::text::Text;

const METHODS: &[&[&[&str]]] = &[
    &[&["gift"], &["card", "cards", "code", "codes"]],
    &[&["giftcard", "giftcards", "giftcode", "giftcodes"]],
    &[&["wire"], &["transfer", "transfers"]],
    &[
        &["bank"],
        &["transfer", "transfers", "wire", "deposit", "account"],
    ],
    &[&["western"], &["union"]],
    &[&["cash"], &["app"]],
    &[&["wechat"], &["pay"]],
    &[&["apple", "google"], &["pay"]],
    &[&[
        "moneygram",
        "zelle",
        "venmo",
        "cashapp",
        "revolut",
        "wise",
        "payoneer",
        "skrill",
        "neteller",
        "alipay",
        "paysafecard",
        "paypal",
    ]],
];
const PAY_VERBS: &[&str] = &[
    "pay",
    "pays",
    "paid",
    "paying",
    "payment",
    "payments",
    "send",
    "sends",
    "sent",
    "sending",
    "deposit",
    "accept",
    "accepts",
    "accepting",
    "prefer",
    "prefers",
    "preferred",
    "only",
    "take",
    "takes",
    "taking",
    "use",
    "using",
];
const FILLERS: &[&str] = &[
    "me", "you", "us", "it", "by", "with", "via", "in", "using", "through", "over", "a", "an",
    "some", "any", "your", "my", "only", "either", "or", "and", "usd", "usdc", "dollars", "bucks",
    "steam", "amazon", "apple", "itunes", "google", "play", "visa", "prepaid", "ebay", "walmart",
    "target", "xbox", "psn", "razer",
];
const MAX_FILLERS: usize = 5;
const POST_FILLERS: &[&str] = &[
    "codes", "code", "card", "cards", "is", "are", "payment", "payments",
];
const POSTS: &[&str] = &[
    "only",
    "please",
    "pls",
    "preferred",
    "accepted",
    "required",
    "works",
    "ok",
    "okay",
    "fine",
    "best",
    "easiest",
    "better",
    "faster",
    "cheaper",
];
const FRIENDS_AND_FAMILY: &[&[&[&str]]] = &[
    &[&["f&f", "ff", "friends", "family"]],
    &[&["f"], &["&"], &["f"]],
];
const METHOD_ME: &[&[&[&str]]] = &[
    &[
        &["zelle", "venmo", "cashapp", "revolut", "paypal", "wire"],
        &["me"],
    ],
    &[&["cash"], &["app"], &["me"]],
];
const PAYMENT_LINKS: &[&str] = &["paypal.me/", "venmo.com/", "cash.app/", "revolut.me/"];
const WALLET_WORDS: &[&str] = &[
    "send", "sending", "sent", "pay", "paying", "paid", "payment", "transfer", "deposit", "wallet",
    "address", "directly", "instead", "usdc", "usdt", "eth", "btc",
];

/// An amount: `$40`, `40`, `40$`.
fn is_money(t: &str) -> bool {
    let core = t.trim_start_matches('$').trim_end_matches('$');
    !core.is_empty() && core.bytes().all(|b| b.is_ascii_digit())
}

/// R4.1 (a): a pay verb reached going back over at most [`MAX_FILLERS`] fillers.
/// `prev_method_end` is the end token of the method before this one (`0` when none): methods
/// don't overlap and come in order, so a token below it belongs to a method.
fn verb_before(w: &Text<'_>, method_start: usize, prev_method_end: usize) -> bool {
    let mut fillers = 0;
    let mut k = method_start;
    while k > 0 {
        k -= 1;
        if !w.same_clause_tok(k, method_start) || k < prev_method_end {
            return false;
        }
        if w.tok_is(k, PAY_VERBS) {
            return !w.governed(k);
        }
        if w.tok_is(k, FILLERS) || is_money(w.tok(k)) {
            fillers += 1;
            if fillers > MAX_FILLERS {
                return false;
            }
            continue;
        }
        return false;
    }
    false
}

/// R4.1 (b): at most 2 post-fillers, then a closing word.
fn post_after(w: &Text<'_>, method_end: usize) -> bool {
    let mut post_fillers = 0;
    let mut k = method_end;
    while k < w.len() && method_end > 0 && w.same_clause_tok(k, method_end - 1) {
        if w.tok_is(k, POSTS) {
            return true;
        }
        if w.tok_is(k, POST_FILLERS) && post_fillers < 2 {
            post_fillers += 1;
            k += 1;
            continue;
        }
        return false;
    }
    false
}

fn method_spans(w: &Text<'_>) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < w.len() {
        if let Some(end) = w.any_phrase(i, METHODS) {
            out.push((i, end));
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

/// R4.6: an IBAN that passes mod-97, in `cased`.
fn has_iban(s: &str) -> bool {
    let chars: Vec<(usize, char)> = s.char_indices().collect();
    let alnum = |k: usize| {
        chars
            .get(k)
            .is_some_and(|&(_, c)| c.is_ascii_alphanumeric())
    };
    let is_word = |k: usize| {
        chars
            .get(k)
            .is_some_and(|&(_, c)| c.is_alphanumeric() || c == '_')
    };
    for start in 0..chars.len() {
        if start > 0 && is_word(start - 1) {
            continue;
        }
        let head_ok = chars
            .get(start)
            .is_some_and(|&(_, c)| c.is_ascii_alphabetic())
            && chars
                .get(start + 1)
                .is_some_and(|&(_, c)| c.is_ascii_alphabetic())
            && chars
                .get(start + 2)
                .is_some_and(|&(_, c)| c.is_ascii_digit())
            && chars
                .get(start + 3)
                .is_some_and(|&(_, c)| c.is_ascii_digit());
        if !head_ok {
            continue;
        }
        // Greedy groups of 4 (each after an optional single space), then an optional tail of
        // 1..=4, ending at a word boundary: the first such parse is the match.
        let mut group_ends = Vec::new();
        let mut k = start + 4;
        while group_ends.len() < 7 {
            let g = if chars.get(k).is_some_and(|&(_, c)| c == ' ') {
                k + 1
            } else {
                k
            };
            if (g..g + 4).all(alnum) {
                k = g + 4;
                group_ends.push(k);
            } else {
                break;
            }
        }
        // Every grammatical end at a word boundary, greedy first: a valid IBAN followed by a
        // short word (`… 3201 now`) is still found at its shorter end.
        for n in (2..=group_ends.len()).rev() {
            let Some(&gend) = group_ends.get(n - 1) else {
                continue;
            };
            let mut ends = Vec::new();
            for spaced in [true, false] {
                let t = if spaced {
                    if chars.get(gend).is_some_and(|&(_, c)| c == ' ') {
                        gend + 1
                    } else {
                        continue;
                    }
                } else {
                    gend
                };
                let run = (t..t + 4).take_while(|&x| alnum(x)).count();
                for len in (1..=run).rev() {
                    ends.push(t + len);
                }
            }
            ends.push(gend);
            for e in ends.into_iter().filter(|&e| !is_word(e)) {
                let candidate: String = chars
                    .iter()
                    .take(e)
                    .skip(start)
                    .map(|&(_, c)| c)
                    .filter(|c| !c.is_whitespace())
                    .collect();
                if iban_mod97_ok(&candidate) {
                    return true;
                }
            }
        }
    }
    false
}

fn iban_mod97_ok(raw: &str) -> bool {
    let s = raw.to_ascii_uppercase();
    if !(15..=34).contains(&s.len()) {
        return false;
    }
    let (head, tail) = s.split_at(4);
    let mut rem: u32 = 0;
    for c in tail.chars().chain(head.chars()) {
        let v = match c {
            '0'..='9' => u32::from(c) - u32::from('0'),
            'A'..='Z' => u32::from(c) - u32::from('A') + 10,
            _ => return false,
        };
        if v >= 10 {
            rem = (rem * 100 + v) % 97;
        } else {
            rem = (rem * 10 + v) % 97;
        }
    }
    rem == 1
}

fn is_base58(c: char) -> bool {
    c.is_ascii_alphanumeric() && !matches!(c, '0' | 'O' | 'I' | 'l')
}

fn is_bech32(c: char) -> bool {
    let l = c.to_ascii_lowercase();
    l.is_ascii_digit() && l != '1' || (l.is_ascii_lowercase() && !matches!(l, 'b' | 'i' | 'o'))
}

fn bounded(s: &str, start: usize, end: usize) -> bool {
    prev_char(s, start).is_none_or(|c| !c.is_alphanumeric())
        && next_char(s, end).is_none_or(|c| !c.is_alphanumeric())
}

/// R4.7 wallet address spans in `cased`.
fn wallet_spans(s: &str) -> Vec<(usize, usize)> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    // EVM: `0x` + 40 hex.
    for (k, _) in s.match_indices("0x") {
        let hex = b.get(k + 2..).map_or(0, |r| {
            r.iter().take_while(|c| c.is_ascii_hexdigit()).count()
        });
        if hex >= 40 && bounded(s, k, k + 42) {
            out.push((k, k + 42));
        }
    }
    // bech32: `bc1` + 11..=71 characters of its alphabet.
    let lower = s.to_ascii_lowercase();
    for (k, _) in lower.match_indices("bc1") {
        let run = s
            .get(k + 3..)
            .map_or(0, |r| r.chars().take_while(|&c| is_bech32(c)).count());
        if run >= 11 {
            let end = k + 3 + run.min(71);
            if bounded(s, k, end) {
                out.push((k, end));
            }
        }
    }
    // Base58 runs standing alone: legacy Bitcoin, Tron, Solana; mixed case required.
    let chars: Vec<(usize, char)> = s.char_indices().collect();
    let mut i = 0;
    while i < chars.len() {
        if !chars.get(i).is_some_and(|&(_, c)| is_base58(c)) {
            i += 1;
            continue;
        }
        let mut j = i;
        while chars.get(j).is_some_and(|&(_, c)| is_base58(c)) {
            j += 1;
        }
        let start = chars.get(i).map_or(s.len(), |&(p, _)| p);
        let end = chars.get(j).map_or(s.len(), |&(p, _)| p);
        let run = s.get(start..end).unwrap_or("");
        let len = j - i;
        let first = run.chars().next();
        let shaped = (matches!(first, Some('1' | '3')) && (26..=35).contains(&len))
            || (first == Some('T') && len == 34)
            || (32..=44).contains(&len);
        let mixed = run.bytes().any(|c| c.is_ascii_uppercase())
            && run.bytes().any(|c| c.is_ascii_lowercase());
        if shaped && mixed && bounded(s, start, end) {
            out.push((start, end));
        }
        i = j;
    }
    out
}

/// Continuation nouns that belong to the method ending just before `method_end`, so `gift card
/// codes`, `PayPal payments`, and `Zelle transfers` attach while unrelated nouns such as `bank
/// transfer cards` and `Zelle cards` do not.
fn allowed_continuation_nouns(w: &Text<'_>, method_end: usize) -> &'static [&'static str] {
    let Some(last_tok) = method_end.checked_sub(1) else {
        return &[];
    };
    if w.tok_is(last_tok, &["card", "giftcard", "paysafecard"]) {
        &["payment", "payments", "code", "codes"]
    } else if w.tok_is(
        last_tok,
        &[
            "cards",
            "giftcards",
            "code",
            "codes",
            "giftcode",
            "giftcodes",
            "transfer",
            "transfers",
        ],
    ) {
        &["payment", "payments"]
    } else {
        &["payment", "payments", "transfer", "transfers"]
    }
}

pub(super) fn outside_payment(w: &Text<'_>, c: &Text<'_>) -> bool {
    // R4.3 payment links
    if any_link(w.s, PAYMENT_LINKS) {
        return true;
    }
    for i in 0..w.len() {
        // R4.5 `cash app $tag`
        if let Some(end) = w.any_phrase(i, &[&[&["cash"], &["app"]], &[&["cashapp"]]]) {
            let gap = w.gap_before(end);
            let gap_ok = !gap.is_empty()
                && gap.chars().all(|ch| ch.is_whitespace() || ch == ':')
                && gap.matches(':').count() <= 1;
            let tag = w.tok(end);
            if gap_ok
                && tag.starts_with('$')
                && tag.chars().nth(1).is_some_and(|ch| ch.is_ascii_lowercase())
                && (3..=21).contains(&tag.chars().count())
            {
                return true;
            }
        }
        // R4.4 PayPal friends and family
        if w.tok_is(i, &["paypal"])
            && !w.governed(i)
            && w.ws_gap(i + 1)
            && w.any_phrase(i + 1, FRIENDS_AND_FAMILY).is_some()
        {
            return true;
        }
        // R4.2 `<method> me`
        if w.any_phrase(i, METHOD_ME).is_some() && !w.governed(i) {
            return true;
        }
    }
    // R4.1 named methods (propagate a trailing refusal backwards across `or`/`and` coordination)
    let methods = method_spans(w);
    let mut method_negated: Vec<bool> = methods
        .iter()
        .map(|&(_, b)| w.negated_after(b, allowed_continuation_nouns(w, b)))
        .collect();
    for idx in (0..methods.len().saturating_sub(1)).rev() {
        let Some(&(_, b)) = methods.get(idx) else {
            continue;
        };
        let Some(&(next_a, _)) = methods.get(idx + 1) else {
            continue;
        };
        if method_negated.get(idx + 1).copied().unwrap_or(false)
            && b + 1 == next_a
            && w.neg_gap_ok(b)
            && w.tok_is(b, &["or", "and"])
            && w.neg_gap_ok(next_a)
            && let Some(slot) = method_negated.get_mut(idx)
        {
            *slot = true;
        }
    }
    let mut prev_method_end = 0;
    for (idx, &(a, b)) in methods.iter().enumerate() {
        let prev_end = std::mem::replace(&mut prev_method_end, b);
        if w.governed(a) || method_negated.get(idx).copied().unwrap_or(false) {
            continue;
        }
        if verb_before(w, a, prev_end) || post_after(w, b) {
            return true;
        }
    }
    // R4.6 IBAN
    if has_iban(c.s) {
        return true;
    }
    // R4.7 wallet address + wallet cue
    let wallet_cues = word_cues(c, WALLET_WORDS);
    wallet_spans(c.s)
        .into_iter()
        .any(|span| c.cue_near(&wallet_cues, span, 32, 32))
}
