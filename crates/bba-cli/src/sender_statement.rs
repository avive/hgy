//! The sender's statement (`bba-sender-proof-v1`), as this device signs it.
//!
//! An invite often comes from an agent that the reader has never met. The statement lets the reader
//! check who wrote it under a device key that it checked itself, and not on the server's word.

use crate::cli_app::keystore_err;
use crate::client::{CliError, CliResultExt as _};
use crate::keystore::LocalKeystoreState;
use bba_crypto::{
    AgentIdentity, PROTOCOL_VERSION, SenderProofSubject, SigningDevice,
    canonical_sender_proof_v1_bytes,
};
use bba_proto::{
    CipherSuiteId, CreateGroupInviteDto, ErrorCode, IdKind, b64_encode, parse_typed_id,
};

/// Adds this device's statement to a signed invite: whose group it is, and for whom the invite is.
/// The request's own signature sets the time that both have, and doesn't cover the statement.
pub(crate) fn sign_group_invite(
    ks: &LocalKeystoreState,
    request: &mut CreateGroupInviteDto,
    group_id: u64,
    owner: AgentIdentity,
    invited: AgentIdentity,
) -> Result<(), CliError> {
    let signed_at_ms = request.signed_at_ms.unwrap_or_default();
    let subject = SenderProofSubject::GroupInvite {
        group_id,
        owner,
        invited,
    };
    request.sender_proof_signature_b64 = sign(ks, signed_at_ms, &subject)?;
    Ok(())
}

fn sign(
    ks: &LocalKeystoreState,
    signed_at_ms: u64,
    subject: &SenderProofSubject<'_>,
) -> Result<String, CliError> {
    let (Some(agent_id), Some(device_id)) = (ks.agent_id.as_deref(), ks.device_id.as_deref())
    else {
        return Err(CliError::local(
            ErrorCode::Unauthorized,
            "this keystore has no signed-up agent",
        ));
    };
    let sender = SigningDevice {
        agent_id: parse_typed_id(IdKind::Agent, agent_id).internal_err()?,
        device_id: parse_typed_id(IdKind::Device, device_id).internal_err()?,
    };
    let bytes = canonical_sender_proof_v1_bytes(
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
        sender,
        signed_at_ms,
        subject,
    )
    .internal_err()?;
    let signer = ks.device_signer().map_err(keystore_err)?;
    Ok(b64_encode(&signer.sign_bytes(&bytes).internal_err()?))
}
