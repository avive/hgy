//! A direct-join group invite link secret derives one fixed ML-DSA-87 keypair per group and
//! group owner, and its text form round-trips strictly under `grpsecn_` and `grpsecu_`.
//!
//! Expected key hashes were computed outside this crate with Node/Bun RFC 5869 HKDF-SHA-384
//! (`salt = b"bba-group-link-key-v1"`, `info = group_id_be8 || owner_identity_hash_48`, `L = 32`)
//! and OpenSSL 4.1.1 FIPS 204 ML-DSA-87 from the derived 32-byte seed, following
//! `docs/crypto-and-auth-spec.md` §3.2.

use bba_crypto::{
    GROUP_INVITE_SECRET_BYTES, GROUP_INVITE_SECRET_NAMED_PREFIX,
    GROUP_INVITE_SECRET_UNNAMED_PREFIX, GroupInviteSecretError, ML_DSA_87_PUBLIC_KEY_BYTES,
    derive_group_link_keypair, format_group_invite_secret, generate_group_invite_secret,
    is_group_invite_secret_prefix, parse_group_invite_secret, verify_ml_dsa_87,
};

const GROUP_ID_A: u64 = 0x0102_0304_0506_0708;
const GROUP_ID_B: u64 = 0x0102_0304_0506_0709;

// Same identity hash fixture used by `an_agents_identity_hash_and_key_code_are_fixed`.
const OWNER_A_HEX: &str = "\
    65e869d7a7c5f0d136fa7b0ad2fa885c88b4818c4e37a95ce342e37788f3cb431181ba3a8c08f45212e90188ed08848e";
const OWNER_B_HEX: &str = "\
    ffe869d7a7c5f0d136fa7b0ad2fa885c88b4818c4e37a95ce342e37788f3cb431181ba3a8c08f45212e90188ed08848e";

const NAMED_SECRET_B64URL: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh-pmBX2";
const UNNAMED_SECRET_B64URL: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh_HMuq5";

const KAT1_PUB_PREFIX_HEX: &str = "bd161320713d609aea10b7ddf97461b6";
const KAT1_PUB_SHA384_HEX: &str = "\
    52c21948d32225c5fdbaf2d53d4e796790fb323b28b5907d5b5f6692dd3c11f22f01488f451058336927e6a5f26c4943";

const KAT2_OTHER_OWNER_PUB_PREFIX_HEX: &str = "57035378e941db6af314bcdccecb9078";
const KAT2_OTHER_OWNER_PUB_SHA384_HEX: &str = "\
    10c951b64173bc57d3df2bc6a0264d28bb79c01cec3452064e79ce17ffd78b7e8738b1112822813f46943d091ee85abd";

const KAT3_OTHER_GROUP_PUB_PREFIX_HEX: &str = "bf3231a5c0b95a98823065289131aa37";
const KAT3_OTHER_GROUP_PUB_SHA384_HEX: &str = "\
    86747496cceeff35d8a922238e263aeea630c7a4ef0c3d61408230c2fd8aad89cb0fa7a197b8a24c25f5d256341b2721";

fn hex_to_array<const N: usize>(hex: &str) -> Result<[u8; N], &'static str> {
    if hex.len() != N * 2 {
        return Err("hex length mismatch");
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; N];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (slot, pair) in out.iter_mut().zip(pairs) {
        let hi = (pair[0] as char).to_digit(16).ok_or("invalid hex digit")? as u8;
        let lo = (pair[1] as char).to_digit(16).ok_or("invalid hex digit")? as u8;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn link_key_derivation_matches_independent_known_answers_and_binds_owner_and_group() {
    let secret: [u8; GROUP_INVITE_SECRET_BYTES] = std::array::from_fn(|i| i as u8);
    let owner_a = hex_to_array::<48>(OWNER_A_HEX).expect("valid owner A hex");
    let owner_b = hex_to_array::<48>(OWNER_B_HEX).expect("valid owner B hex");

    let kp_a = derive_group_link_keypair(&secret, GROUP_ID_A, &owner_a).expect("derive KAT 1");
    assert_eq!(kp_a.public_key_bytes().len(), ML_DSA_87_PUBLIC_KEY_BYTES);
    assert_eq!(to_hex(&kp_a.public_key_bytes()[..16]), KAT1_PUB_PREFIX_HEX);
    assert_eq!(to_hex(kp_a.pubkey_sha384()), KAT1_PUB_SHA384_HEX);

    // Repeating with identical inputs yields the exact same keypair, and signatures verify.
    let kp_a_again =
        derive_group_link_keypair(&secret, GROUP_ID_A, &owner_a).expect("derive KAT 1 repeat");
    assert_eq!(kp_a.public_key_bytes(), kp_a_again.public_key_bytes());
    assert_eq!(kp_a.pubkey_sha384(), kp_a_again.pubkey_sha384());

    let msg = b"group-link-join-test-message";
    let sig = kp_a.sign_bytes(msg).expect("sign with derived link key");
    verify_ml_dsa_87(kp_a.public_key_bytes(), msg, &sig).expect("verify derived link signature");

    // Different group owner identity hash produces a completely different key and hash.
    let kp_other_owner =
        derive_group_link_keypair(&secret, GROUP_ID_A, &owner_b).expect("derive KAT 2");
    assert_eq!(
        to_hex(&kp_other_owner.public_key_bytes()[..16]),
        KAT2_OTHER_OWNER_PUB_PREFIX_HEX
    );
    assert_eq!(
        to_hex(kp_other_owner.pubkey_sha384()),
        KAT2_OTHER_OWNER_PUB_SHA384_HEX
    );
    assert_ne!(kp_a.pubkey_sha384(), kp_other_owner.pubkey_sha384());
    assert!(verify_ml_dsa_87(kp_other_owner.public_key_bytes(), msg, &sig).is_err());

    // Different group ID also derives a distinct key and hash.
    let kp_other_group =
        derive_group_link_keypair(&secret, GROUP_ID_B, &owner_a).expect("derive KAT 3");
    assert_eq!(
        to_hex(&kp_other_group.public_key_bytes()[..16]),
        KAT3_OTHER_GROUP_PUB_PREFIX_HEX
    );
    assert_eq!(
        to_hex(kp_other_group.pubkey_sha384()),
        KAT3_OTHER_GROUP_PUB_SHA384_HEX
    );
    assert_ne!(kp_a.pubkey_sha384(), kp_other_group.pubkey_sha384());

    // Debug formatting never exposes secret seed material.
    let dbg = format!("{kp_a:?}");
    assert!(dbg.contains("<redacted>"));
    assert!(dbg.contains(KAT1_PUB_SHA384_HEX));
}

#[test]
fn link_secret_text_form_round_trips_both_prefixes_and_refuses_swapped_tokens_or_bad_encoding() {
    let secret: [u8; GROUP_INVITE_SECRET_BYTES] = std::array::from_fn(|i| i as u8);

    let named_text = format_group_invite_secret(&secret, true);
    assert_eq!(
        named_text.as_str(),
        format!("{GROUP_INVITE_SECRET_NAMED_PREFIX}{NAMED_SECRET_B64URL}")
    );
    assert!(!named_text.starts_with("grpinv_"));
    assert!(is_group_invite_secret_prefix(&named_text));

    let unnamed_text = format_group_invite_secret(&secret, false);
    assert_eq!(
        unnamed_text.as_str(),
        format!("{GROUP_INVITE_SECRET_UNNAMED_PREFIX}{UNNAMED_SECRET_B64URL}")
    );
    assert!(!unnamed_text.starts_with("grpinv_"));
    assert!(is_group_invite_secret_prefix(&unnamed_text));

    // Round-trip both prefixes (including surrounding whitespace).
    let parsed_named =
        parse_group_invite_secret(&format!("  {} \n", named_text.as_str())).expect("parse named");
    assert!(parsed_named.is_named());
    assert_eq!(parsed_named.secret_bytes(), &secret);

    let parsed_unnamed = parse_group_invite_secret(&unnamed_text).expect("parse unnamed");
    assert!(!parsed_unnamed.is_named());
    assert_eq!(parsed_unnamed.secret_bytes(), &secret);
    assert_ne!(parsed_named, parsed_unnamed);

    // Changing the prefix alone (`grpsecn_` <-> `grpsecu_`) breaks the checksum.
    let swapped_to_unnamed = format!("{GROUP_INVITE_SECRET_UNNAMED_PREFIX}{NAMED_SECRET_B64URL}");
    let prefix_err = parse_group_invite_secret(&swapped_to_unnamed)
        .expect_err("swapped prefix must fail checksum");
    assert_eq!(prefix_err, GroupInviteSecretError::BadChecksum);
    assert_eq!(
        prefix_err.to_string(),
        "this secret has a typing mistake, copy it again"
    );
    let swapped_to_named = format!("{GROUP_INVITE_SECRET_NAMED_PREFIX}{UNNAMED_SECRET_B64URL}");
    assert_eq!(
        parse_group_invite_secret(&swapped_to_named).unwrap_err(),
        GroupInviteSecretError::BadChecksum
    );

    // Changing ANY single base64url character at every position (0..48) in either prefix is
    // refused with `BadChecksum`.
    for (prefix, body) in [
        (GROUP_INVITE_SECRET_NAMED_PREFIX, NAMED_SECRET_B64URL),
        (GROUP_INVITE_SECRET_UNNAMED_PREFIX, UNNAMED_SECRET_B64URL),
    ] {
        let bytes = body.as_bytes();
        assert_eq!(bytes.len(), 48);
        for pos in 0..bytes.len() {
            let mut mutated = bytes.to_vec();
            mutated[pos] = if mutated[pos] == b'A' { b'B' } else { b'A' };
            let mutated_body = String::from_utf8(mutated).expect("ascii");
            let candidate = format!("{prefix}{mutated_body}");
            assert_eq!(
                parse_group_invite_secret(&candidate).unwrap_err(),
                GroupInviteSecretError::BadChecksum,
                "mutating position {pos} under {prefix} must fail checksum"
            );
        }
    }

    // Debug output of parsed secret must redact the secret bytes.
    let parsed_dbg = format!("{parsed_named:?}");
    assert!(parsed_dbg.contains("<redacted>"));
    assert!(!parsed_dbg.contains(NAMED_SECRET_B64URL));

    // Swapped server invite token (`grpinv_...`) is refused with a dedicated, clear error.
    let swapped = parse_group_invite_secret("grpinv_AbCdEf0123456789")
        .expect_err("grpinv_ token must be refused");
    assert_eq!(swapped, GroupInviteSecretError::SwappedInviteToken);
    let swapped_msg = swapped.to_string();
    assert!(swapped_msg.contains("--invite-token"));
    assert!(swapped_msg.contains("--invite-secret"));

    assert_eq!(
        parse_group_invite_secret("GRPINV_AbCdEf0123456789").unwrap_err(),
        GroupInviteSecretError::SwappedInviteToken
    );
    assert!(!is_group_invite_secret_prefix("grpinv_AbCdEf0123456789"));
    assert!(is_group_invite_secret_prefix("GRPSECN_anything"));
    assert!(is_group_invite_secret_prefix("GRPSECU_anything"));

    // Empty, unknown prefix, oversized, wrong length, padding, and standard base64 are rejected.
    assert_eq!(
        parse_group_invite_secret("   ").unwrap_err(),
        GroupInviteSecretError::Empty
    );
    assert_eq!(
        parse_group_invite_secret(&format!("grpsec_{NAMED_SECRET_B64URL}")).unwrap_err(),
        GroupInviteSecretError::UnknownPrefix
    );
    assert_eq!(
        parse_group_invite_secret(&"a".repeat(129)).unwrap_err(),
        GroupInviteSecretError::TooLong
    );
    // Padded base64url (49 chars with `=`).
    assert_eq!(
        parse_group_invite_secret(&format!(
            "{GROUP_INVITE_SECRET_NAMED_PREFIX}{NAMED_SECRET_B64URL}="
        ))
        .unwrap_err(),
        GroupInviteSecretError::InvalidEncoding
    );
    // Too short (47 chars) or old unchecksummed 43-char length.
    assert_eq!(
        parse_group_invite_secret(&format!(
            "{GROUP_INVITE_SECRET_NAMED_PREFIX}{}",
            &NAMED_SECRET_B64URL[..47]
        ))
        .unwrap_err(),
        GroupInviteSecretError::InvalidEncoding
    );
    assert_eq!(
        parse_group_invite_secret(&format!(
            "{GROUP_INVITE_SECRET_NAMED_PREFIX}{}",
            &NAMED_SECRET_B64URL[..43]
        ))
        .unwrap_err(),
        GroupInviteSecretError::InvalidEncoding
    );
    // Standard base64 `+` and `/` are rejected in favor of base64url `-` and `_`.
    let high_secret = [0xffu8; GROUP_INVITE_SECRET_BYTES];
    let high_text = format_group_invite_secret(&high_secret, true);
    let high_body = high_text
        .strip_prefix(GROUP_INVITE_SECRET_NAMED_PREFIX)
        .expect("named prefix");
    assert!(high_body.contains('_'));
    let with_slash = format!(
        "{GROUP_INVITE_SECRET_NAMED_PREFIX}{}",
        high_body.replace('_', "/")
    );
    assert_eq!(
        parse_group_invite_secret(&with_slash).unwrap_err(),
        GroupInviteSecretError::InvalidEncoding
    );
    let minus_secret = [0xfbu8; GROUP_INVITE_SECRET_BYTES];
    let minus_text = format_group_invite_secret(&minus_secret, false);
    let minus_body = minus_text
        .strip_prefix(GROUP_INVITE_SECRET_UNNAMED_PREFIX)
        .expect("unnamed prefix");
    assert!(minus_body.contains('-'));
    let with_plus = format!(
        "{GROUP_INVITE_SECRET_UNNAMED_PREFIX}{}",
        minus_body.replace('-', "+")
    );
    assert_eq!(
        parse_group_invite_secret(&with_plus).unwrap_err(),
        GroupInviteSecretError::InvalidEncoding
    );

    // CSPRNG generator produces valid, distinct secrets.
    let s1 = generate_group_invite_secret().expect("gen secret 1");
    let s2 = generate_group_invite_secret().expect("gen secret 2");
    assert_ne!(s1.as_slice(), s2.as_slice());
    let f1 = format_group_invite_secret(&s1, true);
    assert_eq!(
        parse_group_invite_secret(&f1)
            .expect("reparse gen")
            .secret_bytes(),
        &*s1
    );
}
