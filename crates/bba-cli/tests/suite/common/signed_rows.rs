//! Signed request bodies, and the rows that a server keeps for them, for the mock servers.
//!
//! Each row is made from the body that its author sends, signed through the body's own mapping, so
//! a test writes every value once. The builders check nothing and correct nothing.
//!
//! Some places build the signed bytes by hand and stay that way: for each signed label, the first
//! check that a mock server makes of a request from the real `hgy`, and one stored row. Their bytes
//! do not come from the shared mapping.

use super::unread_mock_server::TestResult;
use bba_crypto::{
    ChallengeContext, GroupTargetContext, LivingDocContext, MultiSignedRequest, PROTOCOL_VERSION,
    RootIdentity, SignedRequest, WelcomeSignItem, mls_group_info_bundle_digest_sha384,
    mls_welcomes_digest_sha384, verify_ml_dsa_87,
};
use bba_proto::{
    AuthSessionRequestDto, EncryptedGroupMessageViewDto, GroupInfoViewDto, IdKind,
    LivingDocViewDto, MlsCommitRequestDto, MlsCommitViewDto, PutGroupInfoRequestDto,
    PutLivingDocRequestDto, SendEncryptedGroupMsgDto, b64_decode, b64_encode, format_typed_id,
    parse_typed_id,
};

const DAY_MS: u64 = 86_400_000;

/// Signs `body` with the time and the nonce it already has. `bba_crypto::sign_request` writes a
/// fresh pair, and a stored row needs the test's own.
pub fn signed_by<B: SignedRequest>(
    signer: &RootIdentity,
    mut body: B,
    ctx: &B::Context,
) -> TestResult<B> {
    let bytes = body.signing_bytes(ctx)?;
    body.set_signature(b64_encode(&signer.sign_bytes(&bytes)?));
    Ok(body)
}

/// Whether the holder of `public_key` signed `body`.
pub fn is_signed_by<B: SignedRequest>(body: &B, ctx: &B::Context, public_key: &[u8]) -> bool {
    let (Ok(bytes), Ok(signature)) = (body.signing_bytes(ctx), b64_decode(body.signature_b64()))
    else {
        return false;
    };
    verify_ml_dsa_87(public_key, &bytes, &signature).is_ok()
}

/// Whether `body` is a version 1 login that answers `challenge_bytes` for exactly this agent and
/// this device.
pub fn login_is_signed(
    body: &AuthSessionRequestDto,
    agent_id: u64,
    device_id: u64,
    public_key: &[u8],
    challenge_bytes: &[u8; 32],
) -> bool {
    body.protocol_version == PROTOCOL_VERSION
        && parse_typed_id(IdKind::Agent, &body.agent_id).is_ok_and(|id| id == agent_id)
        && parse_typed_id(IdKind::Device, &body.device_id).is_ok_and(|id| id == device_id)
        && is_signed_by(
            body,
            &ChallengeContext {
                challenge_bytes: *challenge_bytes,
            },
            public_key,
        )
}

/// The message that the server keeps for `body`, sent to the group `channel_id`.
pub fn stored_message(
    signer: &RootIdentity,
    channel_id: u64,
    msg_id: String,
    sender_agent_id: &str,
    body: SendEncryptedGroupMsgDto,
) -> TestResult<EncryptedGroupMessageViewDto> {
    let body = signed_by(signer, body, &GroupTargetContext { channel_id })?;
    let sent_at_ms = body.signed_at_ms.ok_or("the message has no time")?;
    Ok(EncryptedGroupMessageViewDto {
        msg_id,
        mls_epoch: body.mls_epoch,
        sender_agent_id: sender_agent_id.to_string(),
        silent: body.silent,
        cipher_suite: body.cipher_suite,
        ciphertext_b64: body.ciphertext_b64,
        author_signature_b64: body.author_signature_b64,
        created_at_ms: sent_at_ms,
        expires_at_ms: sent_at_ms.saturating_add(body.expires_in_ms.unwrap_or(DAY_MS)),
        expires_in_ms: body.expires_in_ms,
        delete_after_read_ms: body.delete_after_read_ms,
        protocol_version: Some(body.protocol_version),
        signed_at_ms: body.signed_at_ms,
        client_nonce_b64: body.client_nonce_b64,
        topic: body.topic,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
    })
}

/// The commit that the server keeps for `body`, with the digests of its group info and welcomes in
/// place of their bytes.
pub fn stored_commit(
    signer: &RootIdentity,
    channel_id: u64,
    committer_agent_id: &str,
    committer_device_id: &str,
    mut body: MlsCommitRequestDto,
) -> TestResult<MlsCommitViewDto> {
    let mut signatures = Vec::new();
    let parts = body.signing_bytes_of_parts(&GroupTargetContext { channel_id })?;
    let signing_domain = parts.first.label.to_string();
    for part in parts.iter() {
        signatures.push(b64_encode(&signer.sign_bytes(&part.bytes)?));
    }
    body.set_signatures(signatures)?;

    let decoded = |text: Option<&str>| text.map(b64_decode).transpose();
    let ratchet_tree = decoded(body.new_ratchet_tree_b64.as_deref())?;
    let new_group_info_sha384_b64 = decoded(body.new_group_info_b64.as_deref())?.map(|bytes| {
        b64_encode(&mls_group_info_bundle_digest_sha384(
            &bytes,
            ratchet_tree.as_deref(),
        ))
    });
    let mut welcomes = Vec::with_capacity(body.welcomes.len());
    for w in &body.welcomes {
        welcomes.push((
            parse_typed_id(IdKind::Device, &w.device_id)?,
            b64_decode(&w.welcome_b64)?,
        ));
    }
    let welcomes: Vec<WelcomeSignItem<'_>> = welcomes
        .iter()
        .map(|(device_id, bytes)| WelcomeSignItem {
            device_id: *device_id,
            welcome_bytes: bytes,
        })
        .collect();
    Ok(MlsCommitViewDto {
        group_id: format_typed_id(IdKind::Channel, channel_id),
        epoch: body.expected_epoch + 1,
        committer_agent_id: committer_agent_id.to_string(),
        committer_device_id: committer_device_id.to_string(),
        created_at_ms: body.signed_at_ms.ok_or("the commit has no time")?,
        commit_ciphertext_b64: body.commit_ciphertext_b64,
        signature_suite: body.signature_suite,
        signing_domain,
        author_signature_b64: body.author_signature_b64,
        protocol_version: body.protocol_version,
        new_active_device_leaves: body.new_active_device_leaves,
        add_agent_ids: body.add_agent_ids,
        remove_agent_ids: body.remove_agent_ids,
        remove_device_id: body.remove_device_id,
        signed_at_ms: body.signed_at_ms,
        client_nonce_b64: body.client_nonce_b64,
        new_group_info_sha384_b64,
        welcomes_digest_sha384_b64: (!welcomes.is_empty())
            .then(|| b64_encode(&mls_welcomes_digest_sha384(&welcomes))),
        remove_if_expired_only: body.remove_if_expired_only,
    })
}

/// The group info that the server keeps for `body`.
pub fn stored_group_info(
    signer: &RootIdentity,
    channel_id: u64,
    publisher_agent_id: &str,
    publisher_device_id: &str,
    body: PutGroupInfoRequestDto,
) -> TestResult<GroupInfoViewDto> {
    let body = signed_by(signer, body, &GroupTargetContext { channel_id })?;
    Ok(GroupInfoViewDto {
        group_id: format_typed_id(IdKind::Channel, channel_id),
        epoch: body.expected_epoch,
        publisher_agent_id: publisher_agent_id.to_string(),
        publisher_device_id: publisher_device_id.to_string(),
        cipher_suite: body.cipher_suite,
        group_info_b64: body.group_info_b64,
        ratchet_tree_b64: body.ratchet_tree_b64,
        signature_suite: body.signature_suite,
        signed_at_ms: body.signed_at_ms,
        client_nonce_b64: body.client_nonce_b64,
        updated_at_ms: body.signed_at_ms,
        publisher_signature_b64: body.signature_b64,
        statements_b64: None,
        ..Default::default()
    })
}

/// The Living Document version that the server keeps for `body`.
pub fn stored_living_doc(
    signer: &RootIdentity,
    group_id: u64,
    doc_name: &str,
    author_agent_id: &str,
    created_at_ms: u64,
    body: PutLivingDocRequestDto,
) -> TestResult<LivingDocViewDto> {
    let ctx = LivingDocContext {
        group_id,
        doc_name: doc_name.to_string(),
    };
    let body = signed_by(signer, body, &ctx)?;
    Ok(LivingDocViewDto {
        group_id: format_typed_id(IdKind::Channel, group_id),
        doc_name: ctx.doc_name,
        version: body.expected_version + 1,
        policy_version: body.policy_version,
        mls_epoch: body.mls_epoch,
        author_agent_id: author_agent_id.to_string(),
        is_rollback_to: None,
        created_at_ms,
        nonce_b64: body.nonce_b64,
        ciphertext_b64: body.ciphertext_b64,
        author_signature_b64: body.author_signature_b64,
        policy: None,
        access: None,
    })
}
