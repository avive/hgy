//! Verifies SHA-256, SHA-384 and SHA3-256 against the example values that NIST publishes for
//! FIPS 180-4 and FIPS 202: the empty message, `abc`, and the two-block message. Each value is
//! checked in one call and with the message given to the hasher in pieces.

use bba_crypto::{Sha3_256Hasher, Sha256Hasher, Sha384Hasher, sha3_256, sha256, sha384};

const TWO_BLOCKS: &str = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

macro_rules! assert_published {
    ($one_shot:ident, $hasher:ident, $message:expr, $expected:expr) => {
        let message = $message.as_bytes();
        assert_eq!(hex(&$one_shot(message)), $expected, "{:?}", $message);
        for size in [1, 7, 64] {
            let mut hasher = $hasher::new();
            for piece in message.chunks(size) {
                hasher.update(piece);
            }
            assert_eq!(
                hex(&hasher.finish()),
                $expected,
                "{:?} in pieces of {size}",
                $message
            );
        }
    };
}

#[test]
fn sha256_gives_the_published_values() {
    assert_published!(
        sha256,
        Sha256Hasher,
        "",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_published!(
        sha256,
        Sha256Hasher,
        "abc",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_published!(
        sha256,
        Sha256Hasher,
        TWO_BLOCKS,
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn sha384_gives_the_published_values() {
    assert_published!(
        sha384,
        Sha384Hasher,
        "",
        "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
    );
    assert_published!(
        sha384,
        Sha384Hasher,
        "abc",
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
    );
    assert_published!(
        sha384,
        Sha384Hasher,
        TWO_BLOCKS,
        "3391fdddfc8dc7393707a65b1b4709397cf8b1d162af05abfe8f450de5f36bc6b0455a8520bc4e6f5fe95b1fe3c8452b"
    );
}

#[test]
fn sha3_256_gives_the_published_values() {
    assert_published!(
        sha3_256,
        Sha3_256Hasher,
        "",
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    );
    assert_published!(
        sha3_256,
        Sha3_256Hasher,
        "abc",
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
    assert_published!(
        sha3_256,
        Sha3_256Hasher,
        TWO_BLOCKS,
        "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376"
    );
}
