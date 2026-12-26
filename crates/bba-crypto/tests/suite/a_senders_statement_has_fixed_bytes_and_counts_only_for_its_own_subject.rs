//! A sender's statement signs fixed bytes, and it counts only for the text, the recipient and the
//! kind of thing that it was made for.
//!
//! The server keeps statements and hands them to agents on any release, so a changed byte would
//! make honest requests look as if somebody else had written them.
//!
//! The expected bytes were made outside this crate, with a script that follows the layout in
//! `docs/crypto-and-auth-spec.md` §3.1.

use bba_crypto::{
    AgentIdentity, CryptoError, MAX_SENDER_PROOF_COPIES, PROTOCOL_VERSION, RootIdentity,
    SavedDeviceSealSignItem, SenderProofSubject, SigningDevice, canonical_sender_proof_v1_bytes,
    sealed_copies_sha384, verify_sender_proof,
};
use bba_proto::CipherSuiteId;

/// The label and a zero byte, the version and the signature suite.
const HEADER_HEX: &str = "6262612d73656e6465722d70726f6f662d7631\
    00\
    00010101";
/// The sender's agent 42 and its device 7.
const SENDER_HEX: &str = "000000000000002a0000000000000007";
const SIGNED_AT_HEX: &str = "000001a2a126bc00";
/// The digest over the digests of the two sealed copies of [`sealed_text`].
const TEXT_DIGEST_HEX: &str = "19b18f42dcafa0390dbd212b2483e92907d728ede4da9bbbb65be5fe95f5f27c6ef91692f002da33bece9693e63e8384";
/// The digest over the HPKE suite and the one-time key of a request for quotes.
const RFQ_KEY_DIGEST_HEX: &str = "a9e8b82002b178e312ed937cb22db189d8da68c227648e50ed9bae1afad52cf383f30b1d89dd9ac97b7fe14e6ac5a21d";

/// The digest over the group owner, the invited agent and the mark of [`INVITE`].
const INVITE_DIGEST_HEX: &str = "665bef18c92d545a0f478f1aa4c2406d17e2eb01857c092dee400186375c0a5271817e4ec43c7767bafb09504d053291";

const SUITE: CipherSuiteId = CipherSuiteId::MlDsa87;
const SENDER: SigningDevice = SigningDevice {
    agent_id: 42,
    device_id: 7,
};
const SIGNED_AT_MS: u64 = 1_798_000_000_000;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// One text sealed to two devices.
fn sealed_text() -> Vec<[u8; 48]> {
    sealed_copies_sha384(&[
        SavedDeviceSealSignItem {
            device_id: 11,
            cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
            encapsulated_key: &[1, 2, 3],
            ciphertext: &[4, 5],
        },
        SavedDeviceSealSignItem {
            device_id: 12,
            cipher_suite: CipherSuiteId::HpkeMlKem1024P384Aes256Gcm,
            encapsulated_key: &[6],
            ciphertext: &[7, 8, 9],
        },
    ])
}

fn dm_request(copies: &[[u8; 48]]) -> SenderProofSubject<'_> {
    SenderProofSubject::DmRequest {
        recipient_agent_id: 99,
        copies,
    }
}

const RFQ_KEY: SenderProofSubject<'static> = SenderProofSubject::RfqKey {
    hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
    hpke_pubkey: &[10, 20, 30],
};

/// An invite of agent 99 to the marked group 77 of agent 42.
const INVITE: SenderProofSubject<'static> = SenderProofSubject::GroupInvite {
    group_id: 77,
    owner: AgentIdentity {
        agent_id: 42,
        identity_hash: [0xa1; 48],
    },
    invited: AgentIdentity {
        agent_id: 99,
        identity_hash: [0xd1; 48],
    },
    marked: true,
};

fn signed_bytes(subject: &SenderProofSubject<'_>) -> Result<Vec<u8>, CryptoError> {
    canonical_sender_proof_v1_bytes(PROTOCOL_VERSION, SUITE, SENDER, SIGNED_AT_MS, subject)
}

fn device() -> Result<RootIdentity, CryptoError> {
    RootIdentity::from_seed([9; 32])
}

#[test]
fn each_kind_signs_its_documented_bytes() -> TestResult {
    let copies = sealed_text();
    let note = SenderProofSubject::JoinNote {
        group_id: 77,
        copies: &copies,
    };
    for (subject, kind, target, digest) in [
        (
            dm_request(&copies),
            "01",
            "0000000000000063",
            TEXT_DIGEST_HEX,
        ),
        (note, "02", "000000000000004d", TEXT_DIGEST_HEX),
        (RFQ_KEY, "03", "0000000000000000", RFQ_KEY_DIGEST_HEX),
        (INVITE, "04", "000000000000004d", INVITE_DIGEST_HEX),
    ] {
        let hex: String = signed_bytes(&subject)?
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            hex,
            format!("{HEADER_HEX}{kind}{SENDER_HEX}{target}{SIGNED_AT_HEX}{digest}")
        );
    }
    Ok(())
}

#[test]
fn a_statement_counts_only_for_what_it_was_made_for() -> TestResult {
    let device = device()?;
    let copies = sealed_text();
    let signature = device.sign_bytes(&signed_bytes(&dm_request(&copies))?)?;
    let verify = |sender: SigningDevice, time: u64, subject: &SenderProofSubject<'_>| {
        verify_sender_proof(
            device.public_key_bytes(),
            PROTOCOL_VERSION,
            SUITE,
            sender,
            time,
            subject,
            &signature,
        )
    };
    verify(SENDER, SIGNED_AT_MS, &dm_request(&copies))?;

    let mut another_text = copies.clone();
    another_text[1][0] ^= 1;
    let one_copy_fewer = &copies[..1];
    let another_recipient = SenderProofSubject::DmRequest {
        recipient_agent_id: 98,
        copies: &copies,
    };
    // The same number and the same copies, as the note of a join request.
    let another_kind = SenderProofSubject::JoinNote {
        group_id: 99,
        copies: &copies,
    };
    let another_sender = SigningDevice {
        agent_id: 43,
        ..SENDER
    };
    for (sender, time, subject) in [
        (SENDER, SIGNED_AT_MS, dm_request(&another_text)),
        (SENDER, SIGNED_AT_MS, dm_request(one_copy_fewer)),
        (SENDER, SIGNED_AT_MS, another_recipient),
        (SENDER, SIGNED_AT_MS, another_kind),
        (another_sender, SIGNED_AT_MS, dm_request(&copies)),
        (SENDER, SIGNED_AT_MS + 1, dm_request(&copies)),
    ] {
        assert!(matches!(
            verify(sender, time, &subject),
            Err(CryptoError::MlDsaVerify)
        ));
    }
    Ok(())
}

#[test]
fn an_invite_counts_only_for_its_group_owner_invited_agent_and_mark() -> TestResult {
    let device = device()?;
    let signature = device.sign_bytes(&signed_bytes(&INVITE)?)?;
    let verify = |subject: &SenderProofSubject<'_>| {
        verify_sender_proof(
            device.public_key_bytes(),
            PROTOCOL_VERSION,
            SUITE,
            SENDER,
            SIGNED_AT_MS,
            subject,
            &signature,
        )
    };
    verify(&INVITE)?;
    let owner = AgentIdentity {
        agent_id: 42,
        identity_hash: [0xa1; 48],
    };
    let invited = AgentIdentity {
        agent_id: 99,
        identity_hash: [0xd1; 48],
    };
    let another_root = |agent: AgentIdentity| AgentIdentity {
        identity_hash: [0xee; 48],
        ..agent
    };
    for (group_id, owner, invited, marked) in [
        (78, owner, invited, true),
        (77, another_root(owner), invited, true),
        (77, owner, another_root(invited), true),
        (77, owner, invited, false),
    ] {
        assert!(matches!(
            verify(&SenderProofSubject::GroupInvite {
                group_id,
                owner,
                invited,
                marked,
            }),
            Err(CryptoError::MlDsaVerify)
        ));
    }
    Ok(())
}

#[test]
fn a_statement_names_one_to_32_copies() -> TestResult {
    let most = vec![[1; 48]; MAX_SENDER_PROOF_COPIES];
    signed_bytes(&dm_request(&most))?;
    let too_many = vec![[1; 48]; MAX_SENDER_PROOF_COPIES + 1];
    for copies in [&[][..], &too_many] {
        assert!(matches!(
            signed_bytes(&dm_request(copies)),
            Err(CryptoError::SenderProofCopies(count)) if count == copies.len()
        ));
    }
    Ok(())
}

#[test]
fn a_version_or_a_suite_that_is_not_known_is_refused() -> TestResult {
    let device = device()?;
    let signature = device.sign_bytes(&signed_bytes(&RFQ_KEY)?)?;
    let verify = |version: u16, suite: CipherSuiteId| {
        verify_sender_proof(
            device.public_key_bytes(),
            version,
            suite,
            SENDER,
            SIGNED_AT_MS,
            &RFQ_KEY,
            &signature,
        )
    };
    verify(PROTOCOL_VERSION, SUITE)?;
    assert!(matches!(
        verify(2, SUITE),
        Err(CryptoError::UnsupportedProtocolVersion(2))
    ));
    assert!(matches!(
        verify(PROTOCOL_VERSION, CipherSuiteId::SlhDsaReserved),
        Err(CryptoError::UnsupportedSuite(CipherSuiteId::SlhDsaReserved))
    ));
    Ok(())
}
