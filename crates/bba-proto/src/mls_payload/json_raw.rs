//! Safe iterative RFC 8259 JSON splitter and depth-bounded value parser for tolerant MLS
//! metadata handling.
//!
//! Splits top-level object members into `(key, raw_slice)` pairs without building a full
//! `serde_json::Value` tree so a deeply nested or out-of-range metadata field never causes the
//! required message fields to fail, while preserving exact JSON number lexemes verbatim.

use std::collections::{HashMap, HashSet};
use zeroize::Zeroize;

/// Maximum container nesting depth permitted on inbound metadata values and outbound `v3` JSON.
pub const MAX_MLS_METADATA_DEPTH: usize = 32;

/// Maximum UTF-8 byte length permitted for CLI `--fields` metadata JSON input.
pub const MAX_MLS_METADATA_INPUT_BYTES: usize = 16_384;

/// Fixed safe placeholder emitted when a single metadata value fails JSON parsing or exceeds
/// [`MAX_MLS_METADATA_DEPTH`].
pub const MLS_METADATA_UNREADABLE_PLACEHOLDER: &str = "[metadata not shown: unreadable]";

/// How duplicate member keys are handled while splitting a JSON object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DuplicateKeyPolicy {
    /// Keep the last occurrence's value (matching standard JSON object decoding on receive).
    LastValueWins,
    /// Refuse duplicate keys loudly (enforced on outbound `--fields` input).
    RejectDuplicates,
}

/// Decoded JSON metadata value preserving exact RFC 8259 number spellings and isolating broken
/// or over-deep fields into [`MlsMetadataValue::Unreadable`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum MlsMetadataValue {
    #[default]
    Null,
    Bool(bool),
    /// Exact RFC 8259 JSON number spelling preserved verbatim (e.g. `"10.00"`,
    /// `"99999999999999999999999999999999"`, `"1e500"`).
    Number(String),
    String(String),
    Array(Vec<MlsMetadataValue>),
    Object(Vec<(String, MlsMetadataValue)>),
    /// Metadata value that could not be parsed as valid RFC 8259 JSON or exceeded
    /// [`MAX_MLS_METADATA_DEPTH`]; serialized as `"[metadata not shown: unreadable]"`.
    Unreadable,
}

impl Zeroize for MlsMetadataValue {
    fn zeroize(&mut self) {
        let mut stack: Vec<&mut MlsMetadataValue> = vec![self];
        while let Some(node) = stack.pop() {
            match node {
                MlsMetadataValue::Null | MlsMetadataValue::Unreadable => {}
                MlsMetadataValue::Bool(b) => b.zeroize(),
                MlsMetadataValue::Number(s) | MlsMetadataValue::String(s) => s.zeroize(),
                MlsMetadataValue::Array(items) => {
                    for item in items.iter_mut() {
                        stack.push(item);
                    }
                }
                MlsMetadataValue::Object(entries) => {
                    for (k, v) in entries.iter_mut() {
                        k.zeroize();
                        stack.push(v);
                    }
                }
            }
        }
    }
}

impl MlsMetadataValue {
    /// Compute the maximum container nesting depth inside this value (`0` for scalars).
    #[must_use]
    pub fn container_depth(&self) -> usize {
        let mut max_depth = 0usize;
        let mut stack: Vec<(&MlsMetadataValue, usize)> = vec![(self, 0)];
        while let Some((node, depth)) = stack.pop() {
            match node {
                Self::Array(items) => {
                    let next = depth.saturating_add(1);
                    if next > max_depth {
                        max_depth = next;
                    }
                    for item in items {
                        stack.push((item, next));
                    }
                }
                Self::Object(entries) => {
                    let next = depth.saturating_add(1);
                    if next > max_depth {
                        max_depth = next;
                    }
                    for (_, v) in entries {
                        stack.push((v, next));
                    }
                }
                Self::Null
                | Self::Bool(_)
                | Self::Number(_)
                | Self::String(_)
                | Self::Unreadable => {}
            }
        }
        max_depth
    }

    /// Return `true` when this value is safe to emit in an outbound `v3` payload parsed by
    /// earlier readers: zero [`MlsMetadataValue::Unreadable`] nodes, container depth at most
    /// `max_container_depth`, and every number parseable as a finite 64-bit `serde_json::Number`.
    #[must_use]
    pub fn is_valid_for_outbound(&self, max_container_depth: usize) -> bool {
        let mut stack: Vec<(&MlsMetadataValue, usize)> = vec![(self, 0)];
        while let Some((node, depth)) = stack.pop() {
            match node {
                Self::Unreadable => return false,
                Self::Null | Self::Bool(_) | Self::String(_) => {}
                Self::Number(raw) => {
                    if !is_valid_rfc8259_number(raw)
                        || serde_json::from_str::<serde_json::Number>(raw).is_err()
                    {
                        return false;
                    }
                }
                Self::Array(items) => {
                    let next = depth.saturating_add(1);
                    if next > max_container_depth {
                        return false;
                    }
                    for item in items {
                        stack.push((item, next));
                    }
                }
                Self::Object(entries) => {
                    let next = depth.saturating_add(1);
                    if next > max_container_depth {
                        return false;
                    }
                    let mut seen_keys = HashSet::with_capacity(entries.len());
                    for (k, v) in entries {
                        if !seen_keys.insert(k.as_str()) {
                            return false;
                        }
                        stack.push((v, next));
                    }
                }
            }
        }
        true
    }

    /// Format this metadata value as compact JSON while preserving exact number spellings.
    #[must_use]
    pub fn to_compact_json(&self) -> String {
        let mut out = String::new();
        self.write_compact_json(&mut out);
        out
    }

    /// Append compact JSON for this metadata value into `out`, preserving exact number lexemes.
    pub fn write_compact_json(&self, out: &mut String) {
        enum WriteFrame<'a> {
            Value(&'a MlsMetadataValue),
            ArrayRest {
                items: &'a [MlsMetadataValue],
                idx: usize,
            },
            ObjectRest {
                entries: &'a [(String, MlsMetadataValue)],
                idx: usize,
            },
        }

        let mut stack: Vec<WriteFrame<'_>> = vec![WriteFrame::Value(self)];
        while let Some(frame) = stack.pop() {
            match frame {
                WriteFrame::Value(node) => match node {
                    Self::Null => out.push_str("null"),
                    Self::Bool(true) => out.push_str("true"),
                    Self::Bool(false) => out.push_str("false"),
                    Self::Number(raw) => {
                        if is_valid_rfc8259_number(raw) {
                            out.push_str(raw);
                        } else {
                            push_json_escaped_str(MLS_METADATA_UNREADABLE_PLACEHOLDER, out);
                        }
                    }
                    Self::String(s) => push_json_escaped_str(s, out),
                    Self::Unreadable => {
                        push_json_escaped_str(MLS_METADATA_UNREADABLE_PLACEHOLDER, out);
                    }
                    Self::Array(items) => {
                        out.push('[');
                        if let Some(first) = items.first() {
                            stack.push(WriteFrame::ArrayRest { items, idx: 1 });
                            stack.push(WriteFrame::Value(first));
                        } else {
                            out.push(']');
                        }
                    }
                    Self::Object(entries) => {
                        out.push('{');
                        if let Some((k, v)) = entries.first() {
                            push_json_escaped_str(k, out);
                            out.push(':');
                            stack.push(WriteFrame::ObjectRest { entries, idx: 1 });
                            stack.push(WriteFrame::Value(v));
                        } else {
                            out.push('}');
                        }
                    }
                },
                WriteFrame::ArrayRest { items, idx } => {
                    if let Some(next) = items.get(idx) {
                        out.push(',');
                        stack.push(WriteFrame::ArrayRest {
                            items,
                            idx: idx + 1,
                        });
                        stack.push(WriteFrame::Value(next));
                    } else {
                        out.push(']');
                    }
                }
                WriteFrame::ObjectRest { entries, idx } => {
                    if let Some((k, v)) = entries.get(idx) {
                        out.push(',');
                        push_json_escaped_str(k, out);
                        out.push(':');
                        stack.push(WriteFrame::ObjectRest {
                            entries,
                            idx: idx + 1,
                        });
                        stack.push(WriteFrame::Value(v));
                    } else {
                        out.push('}');
                    }
                }
            }
        }
    }
}

/// Encode `(key, value)` metadata pairs as one compact JSON object preserving entry order and
/// exact number spellings.
#[must_use]
pub fn encode_metadata_entries_compact_json(entries: &[(String, MlsMetadataValue)]) -> String {
    let mut out = String::from("{");
    for (idx, (k, v)) in entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_escaped_str(k, &mut out);
        out.push(':');
        v.write_compact_json(&mut out);
    }
    out.push('}');
    out
}

pub(crate) fn push_json_escaped_str(s: &str, out: &mut String) {
    if let Ok(escaped) = serde_json::to_string(s) {
        out.push_str(&escaped);
    } else {
        out.push_str("\"\"");
    }
}

#[inline]
pub(crate) const fn is_json_ws_byte(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

#[inline]
pub(crate) const fn is_json_ws_char(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

fn skip_ws(bytes: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = bytes.get(pos) {
        if !is_json_ws_byte(b) {
            break;
        }
        pos += 1;
    }
    pos
}

/// Scan a double-quoted span `[start..end]` ignoring escape syntax details so broken escapes
/// inside a single value stay isolated while unbalanced quotes fail outer splitting.
fn scan_string_span(bytes: &[u8], start: usize) -> Result<usize, ()> {
    if bytes.get(start) != Some(&b'"') {
        return Err(());
    }
    let mut i = start + 1;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'"' => return Ok(i + 1),
            b'\\' => {
                if i + 1 >= bytes.len() {
                    return Err(());
                }
                i += 2;
            }
            _ => i += 1,
        }
    }
    Err(())
}

/// Scan the raw byte span `[start..end]` of one top-level member value without parsing scalars,
/// checking depth limits, or failing on nested malformed primitives.
fn scan_raw_json_value_span(bytes: &[u8], start: usize) -> Result<usize, ()> {
    let first = *bytes.get(start).ok_or(())?;
    match first {
        b'{' | b'[' => {
            let mut stack = vec![first];
            let mut i = start + 1;
            while let Some(&b) = bytes.get(i) {
                match b {
                    b'"' => {
                        i = scan_string_span(bytes, i)?;
                    }
                    b'{' | b'[' => {
                        stack.push(b);
                        i += 1;
                    }
                    b'}' => {
                        if stack.pop() != Some(b'{') {
                            return Err(());
                        }
                        i += 1;
                        if stack.is_empty() {
                            return Ok(i);
                        }
                    }
                    b']' => {
                        if stack.pop() != Some(b'[') {
                            return Err(());
                        }
                        i += 1;
                        if stack.is_empty() {
                            return Ok(i);
                        }
                    }
                    _ => i += 1,
                }
            }
            Err(())
        }
        b'"' => scan_string_span(bytes, start),
        _ => {
            let mut i = start;
            while let Some(&b) = bytes.get(i) {
                if is_json_ws_byte(b) || b == b',' || b == b'}' {
                    break;
                }
                i += 1;
            }
            if i == start {
                return Err(());
            }
            Ok(i)
        }
    }
}

/// Split a JSON object string into top-level `(decoded_key, raw_value_slice)` pairs without
/// recursively parsing member values.
pub(crate) fn split_top_level_json_object_raw(
    text: &str,
    dup_policy: DuplicateKeyPolicy,
) -> Result<Vec<(String, &str)>, String> {
    let bytes = text.as_bytes();
    let mut pos = skip_ws(bytes, 0);
    if bytes.get(pos) != Some(&b'{') {
        return Err("expected JSON object starting with `{`".into());
    }
    pos = skip_ws(bytes, pos + 1);
    let mut entries: Vec<(String, &str)> = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();

    if bytes.get(pos) == Some(&b'}') {
        pos = skip_ws(bytes, pos + 1);
        if pos != bytes.len() {
            return Err("unexpected trailing bytes after JSON object".into());
        }
        return Ok(entries);
    }

    loop {
        if bytes.get(pos) != Some(&b'"') {
            return Err("expected JSON object member name string".into());
        }
        let key_end =
            scan_string_span(bytes, pos).map_err(|()| "unterminated JSON object key string")?;
        let key_slice = text
            .get(pos..key_end)
            .ok_or_else(|| "invalid UTF-8 boundary in JSON object key".to_string())?;
        let key: String = serde_json::from_str(key_slice)
            .map_err(|e| format!("invalid JSON object key string: {e}"))?;
        pos = skip_ws(bytes, key_end);
        if bytes.get(pos) != Some(&b':') {
            return Err(format!("expected `:` after JSON key `{key}`"));
        }
        pos = skip_ws(bytes, pos + 1);
        let val_end = scan_raw_json_value_span(bytes, pos)
            .map_err(|()| format!("malformed raw value structure for key `{key}`"))?;
        let val_slice = text
            .get(pos..val_end)
            .ok_or_else(|| "invalid UTF-8 boundary in JSON object value".to_string())?;
        if let Some(&idx) = seen.get(&key) {
            match dup_policy {
                DuplicateKeyPolicy::LastValueWins => {
                    if let Some(slot) = entries.get_mut(idx) {
                        slot.1 = val_slice;
                    }
                }
                DuplicateKeyPolicy::RejectDuplicates => {
                    return Err(format!("duplicate metadata key `{key}`"));
                }
            }
        } else {
            seen.insert(key.clone(), entries.len());
            entries.push((key, val_slice));
        }
        pos = skip_ws(bytes, val_end);
        match bytes.get(pos) {
            Some(&b',') => {
                pos = skip_ws(bytes, pos + 1);
            }
            Some(&b'}') => {
                pos = skip_ws(bytes, pos + 1);
                if pos != bytes.len() {
                    return Err("unexpected trailing bytes after JSON object".into());
                }
                return Ok(entries);
            }
            _ => return Err("expected `,` or `}` after JSON object member".into()),
        }
    }
}

/// Return `true` when `raw` matches the exact RFC 8259 JSON number grammar:
/// `-? (0 | [1-9][0-9]*) (\.[0-9]+)? ([eE][+-]?[0-9]+)?`.
#[must_use]
pub(crate) fn is_valid_rfc8259_number(raw: &str) -> bool {
    let b = raw.as_bytes();
    let mut i = 0;
    if b.get(i) == Some(&b'-') {
        i += 1;
    }
    match b.get(i) {
        Some(&b'0') => {
            i += 1;
            if b.get(i).is_some_and(u8::is_ascii_digit) {
                return false;
            }
        }
        Some(d) if matches!(*d, b'1'..=b'9') => {
            i += 1;
            while b.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
        }
        _ => return false,
    }
    if b.get(i) == Some(&b'.') {
        i += 1;
        let frac_start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == frac_start {
            return false;
        }
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        let exp_start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == exp_start {
            return false;
        }
    }
    i == b.len()
}

/// Return `true` when `raw` is a plain non-negative base-10 integer string with no sign,
/// decimal point, or exponent (`0` or `[1-9][0-9]*`).
#[must_use]
pub(crate) fn is_plain_decimal_u64(raw: &str) -> bool {
    if raw == "0" {
        return true;
    }
    let Some(first) = raw.as_bytes().first() else {
        return false;
    };
    matches!(*first, b'1'..=b'9') && raw.bytes().all(|b| b.is_ascii_digit())
}

/// Decode one standalone JSON string literal (exact RFC 8259) from a raw member slice.
pub(crate) fn parse_json_string_scalar(raw: &str) -> Result<String, ()> {
    let trimmed = raw.trim_matches(is_json_ws_char);
    if !trimmed.starts_with('"') {
        return Err(());
    }
    serde_json::from_str::<String>(trimmed).map_err(|_| ())
}

fn parse_string_at(text: &str, bytes: &[u8], pos: &mut usize) -> Result<String, ()> {
    let start = *pos;
    let end = scan_string_span(bytes, start)?;
    let slice = text.get(start..end).ok_or(())?;
    let decoded = serde_json::from_str::<String>(slice).map_err(|_| ())?;
    *pos = end;
    Ok(decoded)
}

fn scan_number_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while let Some(&b) = bytes.get(i) {
        if is_json_ws_byte(b) || matches!(b, b',' | b']' | b'}') {
            break;
        }
        i += 1;
    }
    i
}

/// Iteratively parse a single RFC 8259 JSON value up to `max_container_depth` container levels,
/// preserving exact number lexemes and avoiding call-stack recursion.
pub(crate) fn parse_single_json_value(
    raw: &str,
    max_container_depth: usize,
    dup_policy: DuplicateKeyPolicy,
) -> Result<MlsMetadataValue, ()> {
    enum OpenContainer {
        Array {
            items: Vec<MlsMetadataValue>,
        },
        Object {
            entries: Vec<(String, MlsMetadataValue)>,
            seen: HashMap<String, usize>,
            current_key: String,
        },
    }

    let bytes = raw.as_bytes();
    let mut pos = skip_ws(bytes, 0);
    let mut stack: Vec<OpenContainer> = Vec::new();
    let root: MlsMetadataValue;

    'outer: loop {
        pos = skip_ws(bytes, pos);
        let first = *bytes.get(pos).ok_or(())?;
        let completed: MlsMetadataValue = match first {
            b'[' => {
                if stack.len() >= max_container_depth {
                    return Err(());
                }
                pos = skip_ws(bytes, pos + 1);
                if bytes.get(pos) == Some(&b']') {
                    pos += 1;
                    MlsMetadataValue::Array(Vec::new())
                } else {
                    stack.push(OpenContainer::Array { items: Vec::new() });
                    continue;
                }
            }
            b'{' => {
                if stack.len() >= max_container_depth {
                    return Err(());
                }
                pos = skip_ws(bytes, pos + 1);
                if bytes.get(pos) == Some(&b'}') {
                    pos += 1;
                    MlsMetadataValue::Object(Vec::new())
                } else {
                    let key = parse_string_at(raw, bytes, &mut pos)?;
                    pos = skip_ws(bytes, pos);
                    if bytes.get(pos) != Some(&b':') {
                        return Err(());
                    }
                    pos += 1;
                    stack.push(OpenContainer::Object {
                        entries: Vec::new(),
                        seen: HashMap::new(),
                        current_key: key,
                    });
                    continue;
                }
            }
            b'"' => {
                let s = parse_string_at(raw, bytes, &mut pos)?;
                MlsMetadataValue::String(s)
            }
            b't' => {
                if bytes.get(pos..pos + 4) == Some(b"true") {
                    pos += 4;
                    MlsMetadataValue::Bool(true)
                } else {
                    return Err(());
                }
            }
            b'f' => {
                if bytes.get(pos..pos + 5) == Some(b"false") {
                    pos += 5;
                    MlsMetadataValue::Bool(false)
                } else {
                    return Err(());
                }
            }
            b'n' => {
                if bytes.get(pos..pos + 4) == Some(b"null") {
                    pos += 4;
                    MlsMetadataValue::Null
                } else {
                    return Err(());
                }
            }
            b'-' | b'0'..=b'9' => {
                let end = scan_number_end(bytes, pos);
                let num_slice = raw.get(pos..end).ok_or(())?;
                if !is_valid_rfc8259_number(num_slice) {
                    return Err(());
                }
                pos = end;
                MlsMetadataValue::Number(num_slice.to_string())
            }
            _ => return Err(()),
        };

        let mut pending = Some(completed);
        loop {
            let Some(top) = stack.last_mut() else {
                root = pending.take().ok_or(())?;
                break 'outer;
            };
            let val = pending.take().ok_or(())?;
            pos = skip_ws(bytes, pos);
            match top {
                OpenContainer::Array { items } => {
                    items.push(val);
                    match bytes.get(pos) {
                        Some(&b',') => {
                            pos += 1;
                            continue 'outer;
                        }
                        Some(&b']') => {
                            pos += 1;
                            let Some(OpenContainer::Array { items }) = stack.pop() else {
                                return Err(());
                            };
                            pending = Some(MlsMetadataValue::Array(items));
                        }
                        _ => return Err(()),
                    }
                }
                OpenContainer::Object {
                    entries,
                    seen,
                    current_key,
                } => {
                    let key = std::mem::take(current_key);
                    if let Some(&idx) = seen.get(&key) {
                        match dup_policy {
                            DuplicateKeyPolicy::LastValueWins => {
                                if let Some(slot) = entries.get_mut(idx) {
                                    slot.1 = val;
                                }
                            }
                            DuplicateKeyPolicy::RejectDuplicates => return Err(()),
                        }
                    } else {
                        seen.insert(key.clone(), entries.len());
                        entries.push((key, val));
                    }
                    match bytes.get(pos) {
                        Some(&b',') => {
                            pos = skip_ws(bytes, pos + 1);
                            let next_key = parse_string_at(raw, bytes, &mut pos)?;
                            pos = skip_ws(bytes, pos);
                            if bytes.get(pos) != Some(&b':') {
                                return Err(());
                            }
                            pos += 1;
                            *current_key = next_key;
                            continue 'outer;
                        }
                        Some(&b'}') => {
                            pos += 1;
                            let Some(OpenContainer::Object { entries, .. }) = stack.pop() else {
                                return Err(());
                            };
                            pending = Some(MlsMetadataValue::Object(entries));
                        }
                        _ => return Err(()),
                    }
                }
            }
        }
    }

    pos = skip_ws(bytes, pos);
    if pos != bytes.len() {
        return Err(());
    }
    Ok(root)
}
