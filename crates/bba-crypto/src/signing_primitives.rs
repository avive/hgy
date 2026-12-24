//! Shared canonical signed-bytes primitive encoders for domain-separated ML-DSA-87 envelopes.
//!
//! Every new `v2`/`v3` signing layout uses these exact big-endian primitives:
//! - `HDR(label) = label_utf8 || 0x00 || protocol_version u16 BE || suite u16 BE`
//! - `LP(b) = (b.len() as u32 BE) || b`
//! - `opt_u8(x) = 0x00 | (0x01 || x)`
//! - `opt_u32(x) = 0x00 | (0x01 || x u32 BE)`
//! - `opt_u64(x) = 0x00 | (0x01 || x u64 BE)`
//! - `opt_lp(s) = 0x00 | (0x01 || LP(s))`
//! - `u64_list(xs) = count u32 BE || (x u64 BE)*`
//! - `str_list(xs) = count u32 BE || LP(s)*`
//! - `opt_u64_list(xs) = 0x00 | (0x01 || u64_list(xs))`
//! - `opt_str_list(xs) = 0x00 | (0x01 || str_list(xs))`
//! - `opt(f) = 0x00 | (0x01 || f)`
//! - `bool = 0x00 | 0x01`
//! - every list/element count is `u32 BE` (never `u16`).

use bba_proto::CipherSuiteId;

/// Allocate a signing buffer initialized with the canonical domain-separated header:
/// `label || 0x00 || protocol_version u16 BE || suite u16 BE`.
#[must_use]
pub fn push_hdr(label: &str, protocol_version: u16, suite: CipherSuiteId) -> Vec<u8> {
    let mut out = Vec::with_capacity(label.len() + 64);
    out.extend_from_slice(label.as_bytes());
    out.push(0);
    out.extend_from_slice(&protocol_version.to_be_bytes());
    out.extend_from_slice(&(suite as u16).to_be_bytes());
    out
}

/// Append a `u32` big-endian count (saturating to `u32::MAX` only if a slice ever exceeded 4 GiB).
pub fn push_u32_count(out: &mut Vec<u8>, len: usize) {
    let count = u32::try_from(len).unwrap_or(u32::MAX);
    out.extend_from_slice(&count.to_be_bytes());
}

/// Append a length-prefixed byte slice (`u32 BE len || bytes`).
pub fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    push_u32_count(out, bytes.len());
    out.extend_from_slice(bytes);
}

/// Append an optional length-prefixed text or byte string (`0x00` or `0x01 || LP(s)`).
pub fn push_opt_lp<B: AsRef<[u8]> + ?Sized>(out: &mut Vec<u8>, val: Option<&B>) {
    match val {
        None => out.push(0),
        Some(s) => {
            out.push(1);
            push_lp(out, s.as_ref());
        }
    }
}

/// Append a single unsigned byte.
pub fn push_u8(out: &mut Vec<u8>, val: u8) {
    out.push(val);
}

/// Append a canonical boolean byte (`0` for `false`, `1` for `true`).
pub fn push_bool(out: &mut Vec<u8>, val: bool) {
    out.push(u8::from(val));
}

/// Append a big-endian `u16`.
pub fn push_u16(out: &mut Vec<u8>, val: u16) {
    out.extend_from_slice(&val.to_be_bytes());
}

/// Append a big-endian `u32`.
pub fn push_u32(out: &mut Vec<u8>, val: u32) {
    out.extend_from_slice(&val.to_be_bytes());
}

/// Append a big-endian `u64`.
pub fn push_u64(out: &mut Vec<u8>, val: u64) {
    out.extend_from_slice(&val.to_be_bytes());
}

/// Append an optional `u8` (`0x00` or `0x01 || val`).
pub fn push_opt_u8(out: &mut Vec<u8>, val: Option<u8>) {
    match val {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            out.push(v);
        }
    }
}

/// Append an optional big-endian `u32` (`0x00` or `0x01 || val u32 BE`).
pub fn push_opt_u32(out: &mut Vec<u8>, val: Option<u32>) {
    match val {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            out.extend_from_slice(&v.to_be_bytes());
        }
    }
}

/// Append an optional big-endian `u64` (`0x00` or `0x01 || val u64 BE`).
pub fn push_opt_u64(out: &mut Vec<u8>, val: Option<u64>) {
    match val {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            out.extend_from_slice(&v.to_be_bytes());
        }
    }
}

/// Append a `u64` list (`count u32 BE || (item u64 BE)*`).
pub fn push_u64_list(out: &mut Vec<u8>, items: &[u64]) {
    push_u32_count(out, items.len());
    for &item in items {
        out.extend_from_slice(&item.to_be_bytes());
    }
}

/// Append a string list in exact wire order (`count u32 BE || LP(item)*`).
pub fn push_str_list<S: AsRef<str>>(out: &mut Vec<u8>, items: &[S]) {
    push_u32_count(out, items.len());
    for item in items {
        push_lp(out, item.as_ref().as_bytes());
    }
}

/// Append an optional `u64` list (`0x00` or `0x01 || u64_list(items)`).
pub fn push_opt_u64_list(out: &mut Vec<u8>, items: Option<&[u64]>) {
    push_opt(out, items, push_u64_list);
}

/// Append an optional string list in exact wire order (`0x00` or `0x01 || str_list(items)`).
pub fn push_opt_str_list<S: AsRef<str>>(out: &mut Vec<u8>, items: Option<&[S]>) {
    push_opt(out, items, |buf, xs| push_str_list(buf, xs));
}

/// Append an arbitrary optional payload (`0x00` or `0x01 || encode(val)`).
pub fn push_opt<T: ?Sized, F>(out: &mut Vec<u8>, val: Option<&T>, encode: F)
where
    F: FnOnce(&mut Vec<u8>, &T),
{
    match val {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            encode(out, v);
        }
    }
}
