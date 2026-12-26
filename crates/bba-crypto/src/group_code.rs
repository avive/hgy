//! The 40-digit group code derived from an MLS group's current epoch authenticator.
//!
//! Two members at the same MLS epoch hold the same `epoch_authenticator` and therefore compute
//! the same 40-digit code. The code changes with every MLS commit.
//!
//! The 40 digits come from the exact same `key_code_groups` step as an agent's key code
//! ([`crate::key_code_groups`]), then are printed in **10 groups of 4 digits** (rather than 8
//! groups of 5) so a group code never looks like an agent's key code if pasted into
//! `hgy keys confirm`.
//!
//! The byte layout of `bba-group-code-v1` and its 10x4 formatting are final once released: a
//! later form needs a new domain label.

use crate::device_certificate::key_code_groups;
use crate::signing_primitives::{push_lp, push_u64};
use crate::{MlsGroup, sha384};

/// Domain label of the MLS group code digest.
pub const GROUP_CODE_V1_DOMAIN: &str = "bba-group-code-v1";
/// Number of 4-digit groups in a formatted group code (`10 * 4 = 40` digits).
pub const GROUP_CODE_DISPLAY_GROUPS: usize = 10;
/// Decimal digits per group in a formatted group code.
pub const GROUP_CODE_DIGITS_PER_DISPLAY_GROUP: usize = 4;

/// Compute the 48-byte SHA-384 group-code digest:
/// `SHA-384("bba-group-code-v1" || 0x00 || LP(group_id) || epoch (u64 BE) || LP(epoch_authenticator))`.
#[must_use]
pub fn group_code_hash(group_id: &[u8], epoch: u64, epoch_authenticator: &[u8]) -> [u8; 48] {
    let mut input = Vec::with_capacity(
        GROUP_CODE_V1_DOMAIN.len() + 1 + 4 + group_id.len() + 8 + 4 + epoch_authenticator.len(),
    );
    input.extend_from_slice(GROUP_CODE_V1_DOMAIN.as_bytes());
    input.push(0);
    push_lp(&mut input, group_id);
    push_u64(&mut input, epoch);
    push_lp(&mut input, epoch_authenticator);
    sha384(&input)
}

/// Format the 40-digit group code as 10 groups of 4 digits separated by single spaces, deriving
/// the 40 decimal digits through [`crate::key_code_groups`] (shared with an agent's key code).
#[must_use]
pub fn group_code_from_parts(group_id: &[u8], epoch: u64, epoch_authenticator: &[u8]) -> String {
    let digest = group_code_hash(group_id, epoch, epoch_authenticator);
    let digits_40: String = key_code_groups(&digest)
        .into_iter()
        .map(|g| format!("{g:05}"))
        .collect();
    let mut out = String::with_capacity(
        GROUP_CODE_DISPLAY_GROUPS * GROUP_CODE_DIGITS_PER_DISPLAY_GROUP
            + (GROUP_CODE_DISPLAY_GROUPS - 1),
    );
    for idx in 0..GROUP_CODE_DISPLAY_GROUPS {
        if idx > 0 {
            out.push(' ');
        }
        let start = idx * GROUP_CODE_DIGITS_PER_DISPLAY_GROUP;
        out.push_str(&digits_40[start..start + GROUP_CODE_DIGITS_PER_DISPLAY_GROUP]);
    }
    out
}

/// Compute the 40-digit group code (10 groups of 4) for an active OpenMLS `MlsGroup` at its
/// current epoch.
#[must_use]
pub fn group_code_for_mls_group(group: &MlsGroup) -> String {
    group_code_from_parts(
        group.group_id().as_slice(),
        group.epoch().as_u64(),
        group.epoch_authenticator().as_slice(),
    )
}
