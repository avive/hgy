//! An agent's identity hash and its key code are the same in every release.
//!
//! People compare the code across two versions of `hgy`, and publish it on websites and in DNS,
//! so a changed digit would read as another key.
//!
//! The expected values were made outside this crate: the Root public key with OpenSSL 4.1.1 from
//! the seed `00 01 .. 1f`, and the hash and the digits with a script that follows
//! `docs/crypto-and-auth-spec.md` §3.1. The agent ID was picked so that some groups start with
//! zeros.

use bba_crypto::{RootIdentity, agent_identity_hash, format_key_code, key_code_groups};

const AGENT_ID: u64 = 0x0102_0304_0506_071b;
const IDENTITY_HASH_HEX: &str = "\
    65e869d7a7c5f0d136fa7b0ad2fa885c88b4818c4e37a95ce342e37788f3cb431181ba3a8c08f45212e90188ed08848e";
const KEY_CODE: &str = "47495 00250 76264 22252 95331 03411 81882 00242";

#[test]
fn an_agents_identity_hash_and_key_code_are_fixed() {
    let root = RootIdentity::from_seed(std::array::from_fn(|i| i as u8)).expect("root from seed");
    let hash = agent_identity_hash(AGENT_ID, root.public_key_bytes());
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, IDENTITY_HASH_HEX);
    assert_eq!(format_key_code(&key_code_groups(&hash)), KEY_CODE);
}
