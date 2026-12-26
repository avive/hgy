//! Every member reads the parts in a commit's authenticated data the same way, whatever release
//! of `hgy` it runs.
//!
//! Members that decide differently about one commit can no longer read each other. So bytes that
//! aren't a list count as no parts, and a part from a later `hgy` is skipped.
//!
//! The expected bytes were made outside this crate, with a script that follows the layout in
//! `docs/crypto-and-auth-spec.md` §5.3.

use bba_crypto::{
    CommitAadPart, CryptoError, MAX_COMMIT_PARTS, MAX_COMMIT_PARTS_BYTES, PROTOCOL_VERSION,
    RootIdentity, SignedDeviceRevocation, canonical_device_revoke_bytes, decode_commit_parts,
    encode_commit_parts,
};
use bba_proto::CipherSuiteId;

/// The label and a zero byte, the version and the MLS suite.
const HEADER_HEX: &str = "6262612d636f6d6d69742d70617274732d7631\
    00\
    00010201";
/// Kind 1, its length of 35 bytes, and the part: agent 42, device 7, the time, the version, the
/// suite, and a signature of three bytes with its length.
const REVOCATION_HEX: &str = "0001\
    00000023\
    000000000000002a\
    0000000000000007\
    000001a2a126bc00\
    0001\
    0101\
    00000003aabbcc";

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn bytes_of(hex: &str) -> Result<Vec<u8>, std::num::ParseIntError> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
        .collect()
}

fn revocation(signature: Vec<u8>) -> SignedDeviceRevocation {
    SignedDeviceRevocation {
        agent_id: 42,
        device_id: 7,
        signed_at_ms: 1_798_000_000_000,
        protocol_version: PROTOCOL_VERSION,
        signature_suite: CipherSuiteId::MlDsa87,
        signature,
    }
}

fn short_part() -> CommitAadPart {
    CommitAadPart::DeviceRevocation(revocation(vec![0xaa, 0xbb, 0xcc]))
}

#[test]
fn a_list_has_its_documented_bytes() -> TestResult {
    let documented = bytes_of(&format!("{HEADER_HEX}0001{REVOCATION_HEX}"))?;
    assert_eq!(encode_commit_parts(&[short_part()])?, documented);
    assert_eq!(decode_commit_parts(&documented), [short_part()]);
    assert!(encode_commit_parts(&[])?.is_empty());
    Ok(())
}

#[test]
fn a_part_that_this_hgy_cannot_read_is_skipped_and_the_others_count() -> TestResult {
    // A kind of a later release, and a revocation with a signature suite of a later release.
    let later_kind = "7fff00000002beef";
    let later_suite = REVOCATION_HEX.replace("00010101", "00010102");
    let list = bytes_of(&format!(
        "{HEADER_HEX}0003{later_kind}{REVOCATION_HEX}{later_suite}"
    ))?;
    assert_eq!(decode_commit_parts(&list), [short_part()]);
    Ok(())
}

#[test]
fn bytes_that_are_not_a_list_count_as_no_parts() -> TestResult {
    let good = format!("{HEADER_HEX}0001{REVOCATION_HEX}");
    let another_version = good.replacen("00010201", "00020201", 1);
    let another_suite = good.replacen("00010201", "00010202", 1);
    let count_too_high = good.replacen(
        &format!("{HEADER_HEX}0001"),
        &format!("{HEADER_HEX}0002"),
        1,
    );
    let no_parts = format!("{HEADER_HEX}0000");
    let more_after_the_end = format!("{good}00");
    let cut_off = good[..good.len() - 2].to_string();
    for not_a_list in [
        String::new(),
        "00".to_string(),
        another_version,
        another_suite,
        count_too_high,
        no_parts,
        more_after_the_end,
        cut_off,
    ] {
        assert!(
            decode_commit_parts(&bytes_of(&not_a_list)?).is_empty(),
            "{not_a_list}"
        );
    }
    Ok(())
}

#[test]
fn a_list_over_a_limit_is_neither_made_nor_read() -> TestResult {
    let most = vec![short_part(); MAX_COMMIT_PARTS];
    assert_eq!(decode_commit_parts(&encode_commit_parts(&most)?), most);

    let one_more = vec![short_part(); MAX_COMMIT_PARTS + 1];
    assert!(encode_commit_parts(&one_more).is_err());
    let list = bytes_of(&format!(
        "{HEADER_HEX}{:04x}{}",
        MAX_COMMIT_PARTS + 1,
        REVOCATION_HEX.repeat(MAX_COMMIT_PARTS + 1)
    ))?;
    assert!(decode_commit_parts(&list).is_empty());

    // The header, the count, one kind and one length, and one byte more than the rest allows.
    let part_len = MAX_COMMIT_PARTS_BYTES - 24 - 2 - 6 + 1;
    let mut too_long = bytes_of(&format!("{HEADER_HEX}00017fff{part_len:08x}"))?;
    too_long.resize(MAX_COMMIT_PARTS_BYTES + 1, 0);
    assert!(decode_commit_parts(&too_long).is_empty());
    let signature = vec![0; MAX_COMMIT_PARTS_BYTES];
    assert!(
        encode_commit_parts(&[CommitAadPart::DeviceRevocation(revocation(signature))]).is_err()
    );
    Ok(())
}

#[test]
fn a_revocation_from_a_commit_counts_only_under_its_agents_root_key() -> TestResult {
    let root = RootIdentity::from_seed([1; 32])?;
    let other_root = RootIdentity::from_seed([2; 32])?;
    let unsigned = revocation(Vec::new());
    // The signature that the agent's owner makes with `hgy device revoke`.
    let signature = root.sign_bytes(&canonical_device_revoke_bytes(
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
        unsigned.agent_id,
        unsigned.device_id,
        unsigned.signed_at_ms,
    ))?;
    let sent = [CommitAadPart::DeviceRevocation(revocation(signature))];
    let read = decode_commit_parts(&encode_commit_parts(&sent)?);
    let [CommitAadPart::DeviceRevocation(from_commit)] = read.as_slice() else {
        return Err(format!("expected one revocation, got {read:?}").into());
    };
    from_commit.verify(root.public_key_bytes())?;
    assert!(matches!(
        from_commit.verify(other_root.public_key_bytes()),
        Err(CryptoError::MlDsaVerify)
    ));
    let another_device = SignedDeviceRevocation {
        device_id: 8,
        ..from_commit.clone()
    };
    assert!(another_device.verify(root.public_key_bytes()).is_err());
    Ok(())
}
