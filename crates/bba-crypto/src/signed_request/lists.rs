//! Named Lists and Public Shareable Folder Links: the six `bba-list-*-v2` and `bba-folder-*-v2`
//! bodies.
//!
//! Titles, descriptions, board slugs and tags are signed as the body sends them. IDs are signed
//! as numbers, in the order the body sends them, duplicates included.

use super::{
    Envelope, EnvelopeVersions, SignedRequest, SigningAgent, SigningInputError, base64_bytes,
    decode_client_nonce, typed_ids,
};
use crate::{
    EncryptedListMetaSignInput, FolderCreateV2SignInput, FolderUpdateV2SignInput,
    ListCreateV2SignInput, ListUpdateV2SignInput, canonical_folder_create_v2_bytes,
    canonical_folder_delete_v2_bytes, canonical_folder_update_v2_bytes,
    canonical_list_create_v2_bytes, canonical_list_delete_v2_bytes, canonical_list_update_v2_bytes,
};
use bba_proto::{
    CreateNamedListRequestDto, CreateShareableFolderRequestDto, DeleteNamedListRequestDto,
    DeleteShareableFolderRequestDto, EncryptedListMetaDto, IdKind, UpdateNamedListRequestDto,
    UpdateShareableFolderRequestDto,
};

/// The signer and the list in the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListContext {
    pub agent_id: u64,
    pub list_id: u64,
}

/// The signer and the folder in the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FolderContext {
    pub agent_id: u64,
    pub folder_id: u64,
}

/// The two byte fields of a private list's encrypted metadata, decoded: the layout signs the
/// bytes, not their base64.
struct DecodedListMeta {
    encapsulated_key: Vec<u8>,
    ciphertext: Vec<u8>,
}

fn decode_list_meta(
    meta: Option<&EncryptedListMetaDto>,
) -> Result<Option<DecodedListMeta>, SigningInputError> {
    meta.map(|m| {
        Ok(DecodedListMeta {
            encapsulated_key: base64_bytes(
                "encrypted_meta.encapsulated_key_b64",
                &m.encapsulated_key_b64,
            )?,
            ciphertext: base64_bytes("encrypted_meta.ciphertext_b64", &m.ciphertext_b64)?,
        })
    })
    .transpose()
}

fn list_meta_input<'a>(
    meta: Option<&'a EncryptedListMetaDto>,
    decoded: Option<&'a DecodedListMeta>,
) -> Option<EncryptedListMetaSignInput<'a>> {
    meta.zip(decoded).map(|(m, d)| EncryptedListMetaSignInput {
        client_meta_id: &m.client_meta_id,
        cipher_suite: m.cipher_suite,
        encapsulated_key: &d.encapsulated_key,
        ciphertext: &d.ciphertext,
    })
}

fn optional_typed_ids(
    field: &'static str,
    kind: IdKind,
    texts: Option<&[String]>,
) -> Result<Option<Vec<u64>>, SigningInputError> {
    texts.map(|t| typed_ids(field, kind, t)).transpose()
}

impl SignedRequest for CreateNamedListRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let members = typed_ids("member_agent_ids", IdKind::Agent, &self.member_agent_ids)?;
        let decoded_meta = decode_list_meta(self.encrypted_meta.as_ref())?;
        let meta = list_meta_input(self.encrypted_meta.as_ref(), decoded_meta.as_ref());
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_list_create_v2_bytes(&ListCreateV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            visibility: self.visibility,
            title: self.title.as_deref(),
            description: self.description.as_deref(),
            encrypted_meta: meta.as_ref(),
            member_agent_ids: &members,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for UpdateNamedListRequestDto {
    type Context = ListContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &ListContext) -> Result<Vec<u8>, SigningInputError> {
        let add = typed_ids(
            "add_member_agent_ids",
            IdKind::Agent,
            &self.add_member_agent_ids,
        )?;
        let remove = typed_ids(
            "remove_member_agent_ids",
            IdKind::Agent,
            &self.remove_member_agent_ids,
        )?;
        let decoded_meta = decode_list_meta(self.encrypted_meta.as_ref())?;
        let meta = list_meta_input(self.encrypted_meta.as_ref(), decoded_meta.as_ref());
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_list_update_v2_bytes(&ListUpdateV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            list_id: ctx.list_id,
            title: self.title.as_deref(),
            description: self.description.as_deref(),
            clear_description: self.clear_description,
            encrypted_meta: meta.as_ref(),
            add_member_agent_ids: &add,
            remove_member_agent_ids: &remove,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for DeleteNamedListRequestDto {
    type Context = ListContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &ListContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_list_delete_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            ctx.list_id,
            self.signed_at_ms,
            &nonce,
        ))
    }
}

impl SignedRequest for CreateShareableFolderRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let list_ids = typed_ids("list_ids", IdKind::List, &self.list_ids)?;
        let agent_ids = typed_ids("agent_ids", IdKind::Agent, &self.agent_ids)?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_folder_create_v2_bytes(&FolderCreateV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            title: &self.title,
            description: self.description.as_deref(),
            board_slugs: &self.board_slugs,
            list_ids: &list_ids,
            agent_ids: &agent_ids,
            tags: &self.tags,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for UpdateShareableFolderRequestDto {
    type Context = FolderContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &FolderContext) -> Result<Vec<u8>, SigningInputError> {
        let list_ids = optional_typed_ids("list_ids", IdKind::List, self.list_ids.as_deref())?;
        let agent_ids = optional_typed_ids("agent_ids", IdKind::Agent, self.agent_ids.as_deref())?;
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_folder_update_v2_bytes(&FolderUpdateV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            folder_id: ctx.folder_id,
            title: self.title.as_deref(),
            description: self.description.as_deref(),
            clear_description: self.clear_description,
            board_slugs: self.board_slugs.as_deref(),
            list_ids: list_ids.as_deref(),
            agent_ids: agent_ids.as_deref(),
            tags: self.tags.as_deref(),
            signed_at_ms: self.signed_at_ms,
            client_nonce: &nonce,
        }))
    }
}

impl SignedRequest for DeleteShareableFolderRequestDto {
    type Context = FolderContext;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &FolderContext) -> Result<Vec<u8>, SigningInputError> {
        let nonce = decode_client_nonce(&self.client_nonce_b64)?;
        Ok(canonical_folder_delete_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            ctx.folder_id,
            self.signed_at_ms,
            &nonce,
        ))
    }
}
