//! Group log signed requests: appending an entry, updating the entry length limit, clearing the
//! log, and resealing older entries under a newer epoch.

use super::{
    Envelope, EnvelopeVersions, GroupActionContext, SignedRequest, SigningInputError,
    SigningInputProblem, base64_array, base64_bytes, decode_client_nonce,
};
use crate::{
    GroupLogAddV2SignInput, GroupLogClearV2SignInput, GroupLogResealEntrySignItem,
    GroupLogResealV2SignInput, GroupLogSettingsV2SignInput, canonical_group_log_add_v2_bytes,
    canonical_group_log_clear_v2_bytes, canonical_group_log_reseal_v2_bytes,
    canonical_group_log_settings_v2_bytes, sha384,
};
use bba_proto::{
    AddGroupLogEntryRequestDto, ClearGroupLogRequestDto, GROUP_LOG_AEAD_NONCE_BYTES,
    GROUP_LOG_ENTRY_NONCE_BYTES, GROUP_LOG_MAX_RESEAL_ENTRIES, GROUP_LOG_TEXT_DIGEST_BYTES,
    PutGroupLogSettingsRequestDto, ResealGroupLogRequestDto,
};

impl SignedRequest for AddGroupLogEntryRequestDto {
    type Context = GroupActionContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &GroupActionContext) -> Result<Vec<u8>, SigningInputError> {
        let entry_nonce =
            base64_array::<GROUP_LOG_ENTRY_NONCE_BYTES>("entry_nonce_b64", &self.entry_nonce_b64)?;
        let text_digest =
            base64_array::<GROUP_LOG_TEXT_DIGEST_BYTES>("text_digest_b64", &self.text_digest_b64)?;
        let nonce = base64_array::<GROUP_LOG_AEAD_NONCE_BYTES>("nonce_b64", &self.nonce_b64)?;
        let ciphertext = base64_bytes("ciphertext_b64", &self.ciphertext_b64)?;
        let ciphertext_sha384 = sha384(&ciphertext);
        let client_nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_group_log_add_v2_bytes(&GroupLogAddV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            group_id: ctx.group_id,
            entry_nonce: &entry_nonce,
            text_digest: &text_digest,
            mls_epoch: self.mls_epoch,
            nonce: &nonce,
            ciphertext_sha384: &ciphertext_sha384,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &client_nonce,
        }))
    }
}

impl SignedRequest for PutGroupLogSettingsRequestDto {
    type Context = GroupActionContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &GroupActionContext) -> Result<Vec<u8>, SigningInputError> {
        let client_nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_group_log_settings_v2_bytes(
            &GroupLogSettingsV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                group_id: ctx.group_id,
                max_entry_chars: self.max_entry_chars,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &client_nonce,
            },
        ))
    }
}

impl SignedRequest for ClearGroupLogRequestDto {
    type Context = GroupActionContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &GroupActionContext) -> Result<Vec<u8>, SigningInputError> {
        let client_nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_group_log_clear_v2_bytes(
            &GroupLogClearV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                group_id: ctx.group_id,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &client_nonce,
            },
        ))
    }
}

impl SignedRequest for ResealGroupLogRequestDto {
    type Context = GroupActionContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &GroupActionContext) -> Result<Vec<u8>, SigningInputError> {
        if self.entries.len() > GROUP_LOG_MAX_RESEAL_ENTRIES {
            return Err(SigningInputError {
                field: "entries",
                problem: SigningInputProblem::Invalid("exceeds maximum reseal entry count"),
            });
        }
        let mut decoded = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            let nonce =
                base64_array::<GROUP_LOG_AEAD_NONCE_BYTES>("entries.nonce_b64", &entry.nonce_b64)?;
            let ciphertext = base64_bytes("entries.ciphertext_b64", &entry.ciphertext_b64)?;
            decoded.push((entry.number, nonce, ciphertext));
        }
        let items: Vec<GroupLogResealEntrySignItem<'_>> = decoded
            .iter()
            .map(|(number, nonce, ciphertext)| GroupLogResealEntrySignItem {
                number: *number,
                nonce,
                ciphertext,
            })
            .collect();
        let client_nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_group_log_reseal_v2_bytes(
            &GroupLogResealV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                group_id: ctx.group_id,
                mls_epoch: self.mls_epoch,
                entries: &items,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &client_nonce,
            },
        ))
    }
}
