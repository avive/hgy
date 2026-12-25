//! A group's topics and its encrypted messages. A topic is signed in lower case, as the server
//! keeps it.

use super::{
    Envelope, EnvelopeVersions, GroupActionContext, GroupTargetContext, SignedRequest,
    SigningInputError, SigningInputProblem, base64_bytes, decode_client_nonce, required_stamp,
};
use crate::{
    ChannelMsgTopicV2SignInput, ChannelTopicCreateV2SignInput, ChannelTopicUpdateV2SignInput,
    canonical_channel_msg_topic_v2_bytes, canonical_channel_msg_v2_bytes,
    canonical_channel_topic_create_v2_bytes, canonical_channel_topic_update_v2_bytes,
};
use bba_proto::{
    CreateGroupTopicRequestDto, SendEncryptedGroupMsgDto, UpdateGroupTopicRequestDto,
    normalize_channel_topic_slug,
};

/// The signer, and the group and the topic in the path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupTopicContext {
    pub agent_id: u64,
    pub group_id: u64,
    pub slug: String,
}

fn topic_slug(field: &'static str, text: &str) -> Result<String, SigningInputError> {
    normalize_channel_topic_slug(text).map_err(|why| SigningInputError {
        field,
        problem: SigningInputProblem::Invalid(why),
    })
}

impl SignedRequest for CreateGroupTopicRequestDto {
    type Context = GroupActionContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &GroupActionContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_channel_topic_create_v2_bytes(
            &ChannelTopicCreateV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                channel_id: ctx.group_id,
                slug: &topic_slug("slug", &self.slug)?,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &decode_client_nonce(&self.client_nonce_b64)?,
            },
        ))
    }
}

impl SignedRequest for UpdateGroupTopicRequestDto {
    type Context = GroupTopicContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &GroupTopicContext) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_channel_topic_update_v2_bytes(
            &ChannelTopicUpdateV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                channel_id: ctx.group_id,
                slug: &topic_slug("slug", &ctx.slug)?,
                closed: self.closed,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &decode_client_nonce(&self.client_nonce_b64)?,
            },
        ))
    }
}

/// A message with a topic has its own label. `notify_agent_ids` is not signed.
impl SignedRequest for SendEncryptedGroupMsgDto {
    type Context = GroupTargetContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_optional_time_and_nonce!(author_signature_b64);

    fn signing_bytes(&self, ctx: &GroupTargetContext) -> Result<Vec<u8>, SigningInputError> {
        let (signed_at_ms, nonce) =
            required_stamp(self.signed_at_ms, self.client_nonce_b64.as_deref())?;
        let ciphertext = base64_bytes("ciphertext_b64", &self.ciphertext_b64)?;
        let Some(topic) = self.topic.as_deref() else {
            return Ok(canonical_channel_msg_v2_bytes(
                self.signature_suite,
                ctx.channel_id,
                self.mls_epoch,
                self.cipher_suite,
                &ciphertext,
                self.silent,
                self.expires_in_ms,
                self.delete_after_read_ms,
                signed_at_ms,
                &nonce,
            ));
        };
        Ok(canonical_channel_msg_topic_v2_bytes(
            &ChannelMsgTopicV2SignInput {
                suite: self.signature_suite,
                channel_id: ctx.channel_id,
                mls_epoch: self.mls_epoch,
                msg_suite: self.cipher_suite,
                ciphertext: &ciphertext,
                silent: self.silent,
                expires_in_ms: self.expires_in_ms,
                delete_after_read_ms: self.delete_after_read_ms,
                signed_at_ms,
                client_nonce: &nonce,
                topic: Some(&topic_slug("topic", topic)?),
            },
        ))
    }
}
