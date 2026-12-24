//! Fixed bytes for three layouts that no signing vector covers, because no request body signs
//! them: `bba-release-checksums-v1`, which the release key signs over `SHA384SUMS` and an
//! installed `hgy` checks before it updates, and `bba-backup-manifest-v1` and
//! `bba-revocation-log-v1`, which the server key signs and a restore checks. A changed byte in
//! one of them would stop every update, or every restore of a backup that is already written.
//!
//! Each expected value has one field on a line, in the order of the layout. `HDR` is the label, a
//! zero byte, the version `0001` and the suite `0101`. `LP` is a `u32` big-endian length and then
//! the bytes.
//!
//! - release checksums: `HDR || LP(version_tag) || LP(sha384sums)`
//! - backup manifest: `HDR || schema_version u32 || LP(snapshot_id) || snapshot_ts_ms u64 ||
//!   total_records u64 || chunk_count u64 || LP(ciphertext_sha384_hex) || nonce_prefix (4 bytes) ||
//!   dek_cipher_suite u16 || LP(dek_encapsulated_key) || LP(dek_wrapped_key) ||
//!   min_revocation_seq u64 || LP(server_key_id)`
//! - revocation log: `HDR || seq u64 || LP(prev_sha384_hex) || LP(agent_id) || LP(device_id) ||
//!   revoked_at_ms u64 || LP(source) || LP(root_pubkey) || LP(proof_payload) ||
//!   LP(root_signature) || LP(server_key_id)`
//!
//! The expected values were written outside this crate, by a script that follows the three
//! functions as release 0.1.18 has them. They are what the released `hgy` and the live server
//! sign and check today.

use bba_crypto::{
    BackupManifestSignInput, RevocationLogSignInput, canonical_backup_manifest_v1_bytes,
    canonical_release_checksums_v1_bytes, canonical_revocation_log_v1_bytes,
};
use bba_proto::CipherSuiteId;

const RELEASE_CHECKSUMS_HEX: &str = "\
    6262612d72656c656173652d636865636b73756d732d76310000010101\
    0000000776302e312e3138\
    000000fa6162616261626162616261626162616261626162616261626162616261626162616261626162616261626162\
    616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162\
    6162616220206867792d616172636836342d6170706c652d64617277696e0a6364636463646364636463646364636463\
    646364636463646364636463646364636463646364636463646364636463646364636463646364636463646364636463\
    6463646364636463646364636463646364636463646364636463646364636420206867792d7838365f36342d756e6b6e\
    6f776e2d6c696e75782d676e750a\
";

const BACKUP_MANIFEST_HEX: &str = "\
    6262612d6261636b75702d6d616e69666573742d76310000010101\
    00000003\
    00000019736e61702d323032362d31322d32345430302d30302d30305a\
    000001a229f12800\
    000000000001e240\
    0000000000000007\
    000000606566656665666566656665666566656665666566656665666566656665666566656665666566656665666566\
    656665666566656665666566656665666566656665666566656665666566656665666566656665666566656665666566\
    65666566\
    a0a1a2a3\
    0302\
    00000020101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f\
    00000018404142434445464748494a4b4c4d4e4f5051525354555657\
    000000000000002a\
    0000000a7372762d323032362d61\
";

const REVOCATION_LOG_HEX: &str = "\
    6262612d7265766f636174696f6e2d6c6f672d76310000010101\
    000000000000000b\
    000000603132313231323132313231323132313231323132313231323132313231323132313231323132313231323132\
    313231323132313231323132313231323132313231323132313231323132313231323132313231323132313231323132\
    31323132\
    000000116167745f30333478317062317838303031\
    000000116465765f30333478317062317838313031\
    000001a229f1287b\
    0000000d6465766963655f7265766f6b65\
    00000010606162636465666768696a6b6c6d6e6f\
    0000001370726f6f66207061796c6f6164206279746573\
    00000020808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
    0000000a7372762d323032362d61\
";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn bytes_from(first: u8, last: u8) -> Vec<u8> {
    (first..=last).collect()
}

#[test]
fn the_release_checksums_layout_has_fixed_bytes() {
    let sums = format!(
        "{}  hgy-aarch64-apple-darwin\n{}  hgy-x86_64-unknown-linux-gnu\n",
        "ab".repeat(48),
        "cd".repeat(48)
    );
    let bytes = canonical_release_checksums_v1_bytes("v0.1.18", sums.as_bytes());
    assert_eq!(hex(&bytes), RELEASE_CHECKSUMS_HEX);
}

#[test]
fn the_backup_manifest_layout_has_fixed_bytes() {
    let ciphertext_sha384_hex = "ef".repeat(48);
    let bytes = canonical_backup_manifest_v1_bytes(&BackupManifestSignInput {
        schema_version: 3,
        snapshot_id: "snap-2026-12-24T00-00-00Z",
        snapshot_ts_ms: 1_796_000_000_000,
        total_records: 123_456,
        chunk_count: 7,
        ciphertext_sha384_hex: &ciphertext_sha384_hex,
        nonce_prefix: &[0xa0, 0xa1, 0xa2, 0xa3],
        dek_cipher_suite: CipherSuiteId::HpkeMlKem1024P384Aes256Gcm,
        dek_encapsulated_key: &bytes_from(0x10, 0x2f),
        dek_wrapped_key: &bytes_from(0x40, 0x57),
        min_revocation_seq: 42,
        server_key_id: "srv-2026-a",
    });
    assert_eq!(hex(&bytes), BACKUP_MANIFEST_HEX);
}

#[test]
fn the_revocation_log_layout_has_fixed_bytes() {
    let prev_sha384_hex = "12".repeat(48);
    let bytes = canonical_revocation_log_v1_bytes(&RevocationLogSignInput {
        seq: 11,
        prev_sha384_hex: &prev_sha384_hex,
        agent_id: "agt_034x1pb1x8001",
        device_id: "dev_034x1pb1x8101",
        revoked_at_ms: 1_796_000_000_123,
        source: "device_revoke",
        root_pubkey: &bytes_from(0x60, 0x6f),
        proof_payload: b"proof payload bytes",
        root_signature: &bytes_from(0x80, 0x9f),
        server_key_id: "srv-2026-a",
    });
    assert_eq!(hex(&bytes), REVOCATION_LOG_HEX);
}
