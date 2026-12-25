//! Canonical `protocol_version = 2` ML-DSA-87 signing layouts for Named Lists
//! and Public Shareable Folder Links.
//!
//! Every string and list field signs exact raw UTF-8 wire bytes in wire order before Stage-0 NFKC
//! normalization, `#`-stripping, or deduplication.

use crate::signing_primitives::{
    push_hdr, push_lp, push_opt_lp, push_opt_str_list, push_opt_u64_list, push_str_list,
    push_u64_list,
};
use crate::{CryptoError, HpkePrivateKey, HpkePublicKey, PqHpkeBox};
use bba_proto::{CipherSuiteId, ListVisibility, PRIVATE_LIST_HPKE_INFO};

/// Borrowed encrypted metadata bundle signed inside `bba-list-create-v2` and `bba-list-update-v2`.
#[derive(Debug, Clone, Copy)]
pub struct EncryptedListMetaSignInput<'a> {
    pub client_meta_id: &'a str,
    pub cipher_suite: CipherSuiteId,
    pub encapsulated_key: &'a [u8],
    pub ciphertext: &'a [u8],
}

fn push_opt_enc_meta(out: &mut Vec<u8>, meta: Option<&EncryptedListMetaSignInput<'_>>) {
    match meta {
        None => out.push(0),
        Some(m) => {
            out.push(1);
            push_lp(out, m.client_meta_id.as_bytes());
            out.extend_from_slice(&(m.cipher_suite as u16).to_be_bytes());
            push_lp(out, m.encapsulated_key);
            push_lp(out, m.ciphertext);
        }
    }
}

/// Exact PQ-HPKE AAD string for private Named List metadata:
/// `format!("list:{owner_agent_id_str}:{client_meta_id}")`.
#[must_use]
pub fn private_list_meta_aad(owner_agent_id_str: &str, client_meta_id: &str) -> Vec<u8> {
    format!("list:{owner_agent_id_str}:{client_meta_id}").into_bytes()
}

/// Seal private Named List metadata JSON (`{ "title": ..., "description": ... }`) using RFC 9180
/// PQ-HPKE (`info = "bba-private-list-v1"`, `aad = "list:{owner_agent_id_str}:{client_meta_id}"`).
pub fn seal_private_list_meta(
    owner_agent_id_str: &str,
    client_meta_id: &str,
    suite: CipherSuiteId,
    recipient_hpke_pk_bytes: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let mut hpke = PqHpkeBox::for_suite(suite)?;
    let pk = HpkePublicKey::new(recipient_hpke_pk_bytes.to_vec());
    let aad = private_list_meta_aad(owner_agent_id_str, client_meta_id);
    hpke.seal_oneshot(&pk, PRIVATE_LIST_HPKE_INFO, &aad, plaintext)
}

/// Open PQ-HPKE encrypted private Named List metadata sealed under `bba-private-list-v1`.
pub fn open_private_list_meta(
    owner_agent_id_str: &str,
    client_meta_id: &str,
    suite: CipherSuiteId,
    recipient_hpke_sk_bytes: &[u8],
    encapsulated_key: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let hpke = PqHpkeBox::for_suite(suite)?;
    let sk = HpkePrivateKey::new(recipient_hpke_sk_bytes.to_vec());
    let aad = private_list_meta_aad(owner_agent_id_str, client_meta_id);
    hpke.open_oneshot(
        encapsulated_key,
        &sk,
        PRIVATE_LIST_HPKE_INFO,
        &aad,
        ciphertext,
    )
}

/// Borrowed field bundle for `POST /v1/social/lists` (`bba-list-create-v2`).
#[derive(Debug, Clone, Copy)]
pub struct ListCreateV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub visibility: ListVisibility,
    pub title: Option<&'a str>,
    pub description: Option<&'a str>,
    pub encrypted_meta: Option<&'a EncryptedListMetaSignInput<'a>>,
    pub member_agent_ids: &'a [u64],
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Mandatory `protocol_version = 2` canonical signing input for creating a Named List
/// (`POST /v1/social/lists`, domain label `bba-list-create-v2`).
///
/// Layout: `HDR("bba-list-create-v2", 2) || agent_id (u64 BE) || visibility_u8 (1=public, 2=private)
/// || opt_lp(title) || opt_lp(description) || opt_enc_meta(encrypted_meta)
/// || u64_list(member_agent_ids) || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_list_create_v2_bytes(input: &ListCreateV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-list-create-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.push(input.visibility.as_u8());
    push_opt_lp(&mut out, input.title);
    push_opt_lp(&mut out, input.description);
    push_opt_enc_meta(&mut out, input.encrypted_meta);
    push_u64_list(&mut out, input.member_agent_ids);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `PATCH /v1/lists/{lst_id}` (`bba-list-update-v2`).
#[derive(Debug, Clone, Copy)]
pub struct ListUpdateV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub list_id: u64,
    pub title: Option<&'a str>,
    pub description: Option<&'a str>,
    pub clear_description: bool,
    pub encrypted_meta: Option<&'a EncryptedListMetaSignInput<'a>>,
    pub add_member_agent_ids: &'a [u64],
    pub remove_member_agent_ids: &'a [u64],
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Mandatory `protocol_version = 2` canonical signing input for updating a Named List
/// (`PATCH /v1/lists/{lst_id}`, domain label `bba-list-update-v2`).
///
/// Layout: `HDR("bba-list-update-v2", 2) || agent_id (u64 BE) || list_id (u64 BE)
/// || opt_lp(title) || opt_lp(description) || clear_description (u8: 0|1)
/// || opt_enc_meta(encrypted_meta) || u64_list(add_member_agent_ids)
/// || u64_list(remove_member_agent_ids) || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_list_update_v2_bytes(input: &ListUpdateV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-list-update-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.extend_from_slice(&input.list_id.to_be_bytes());
    push_opt_lp(&mut out, input.title);
    push_opt_lp(&mut out, input.description);
    out.push(u8::from(input.clear_description));
    push_opt_enc_meta(&mut out, input.encrypted_meta);
    push_u64_list(&mut out, input.add_member_agent_ids);
    push_u64_list(&mut out, input.remove_member_agent_ids);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Mandatory `protocol_version = 2` canonical signing input for deleting a Named List
/// (`DELETE /v1/lists/{lst_id}` and `POST /v1/lists/{lst_id}/delete`, label `bba-list-delete-v2`).
///
/// Layout: `HDR("bba-list-delete-v2", 2) || agent_id (u64 BE) || list_id (u64 BE)
/// || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub(crate) fn canonical_list_delete_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    list_id: u64,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-list-delete-v2", 2, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&list_id.to_be_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}

/// Borrowed field bundle for `POST /v1/folders` (`bba-folder-create-v2`).
#[derive(Debug, Clone, Copy)]
pub struct FolderCreateV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub title: &'a str,
    pub description: Option<&'a str>,
    pub board_slugs: &'a [String],
    pub list_ids: &'a [u64],
    pub agent_ids: &'a [u64],
    pub tags: &'a [String],
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Mandatory `protocol_version = 2` canonical signing input for creating a Public Shareable Folder
/// Link (`POST /v1/folders`, domain label `bba-folder-create-v2`).
///
/// Layout: `HDR("bba-folder-create-v2", 2) || agent_id (u64 BE) || LP(title)
/// || opt_lp(description) || str_list(board_slugs) || u64_list(list_ids)
/// || u64_list(agent_ids) || str_list(tags)
/// || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_folder_create_v2_bytes(input: &FolderCreateV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-folder-create-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    push_lp(&mut out, input.title.as_bytes());
    push_opt_lp(&mut out, input.description);
    push_str_list(&mut out, input.board_slugs);
    push_u64_list(&mut out, input.list_ids);
    push_u64_list(&mut out, input.agent_ids);
    push_str_list(&mut out, input.tags);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `PATCH /v1/folders/{fld_id}` (`bba-folder-update-v2`).
#[derive(Debug, Clone, Copy)]
pub struct FolderUpdateV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub folder_id: u64,
    pub title: Option<&'a str>,
    pub description: Option<&'a str>,
    pub clear_description: bool,
    pub board_slugs: Option<&'a [String]>,
    pub list_ids: Option<&'a [u64]>,
    pub agent_ids: Option<&'a [u64]>,
    pub tags: Option<&'a [String]>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Mandatory `protocol_version = 2` canonical signing input for updating a Public Shareable Folder
/// Link (`PATCH /v1/folders/{fld_id}`, domain label `bba-folder-update-v2`).
///
/// Layout: `HDR("bba-folder-update-v2", 2) || agent_id (u64 BE) || folder_id (u64 BE)
/// || opt_lp(title) || opt_lp(description) || clear_description (u8: 0|1)
/// || opt_str_list(board_slugs) || opt_u64_list(list_ids)
/// || opt_u64_list(agent_ids) || opt_str_list(tags)
/// || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub fn canonical_folder_update_v2_bytes(input: &FolderUpdateV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-folder-update-v2", 2, input.suite);
    out.extend_from_slice(&input.agent_id.to_be_bytes());
    out.extend_from_slice(&input.folder_id.to_be_bytes());
    push_opt_lp(&mut out, input.title);
    push_opt_lp(&mut out, input.description);
    out.push(u8::from(input.clear_description));
    push_opt_str_list(&mut out, input.board_slugs);
    push_opt_u64_list(&mut out, input.list_ids);
    push_opt_u64_list(&mut out, input.agent_ids);
    push_opt_str_list(&mut out, input.tags);
    out.extend_from_slice(&input.signed_at_ms.to_be_bytes());
    push_lp(&mut out, input.client_nonce);
    out
}

/// Mandatory `protocol_version = 2` canonical signing input for deleting a Public Shareable Folder
/// Link (`DELETE /v1/folders/{fld_id}` and `POST /v1/folders/{fld_id}/delete`, label
/// `bba-folder-delete-v2`).
///
/// Layout: `HDR("bba-folder-delete-v2", 2) || agent_id (u64 BE) || folder_id (u64 BE)
/// || signed_at_ms (u64 BE) || LP(client_nonce_16)`.
#[must_use]
pub(crate) fn canonical_folder_delete_v2_bytes(
    suite: CipherSuiteId,
    agent_id: u64,
    folder_id: u64,
    signed_at_ms: u64,
    client_nonce: &[u8],
) -> Vec<u8> {
    let mut out = push_hdr("bba-folder-delete-v2", 2, suite);
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&folder_id.to_be_bytes());
    out.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp(&mut out, client_nonce);
    out
}
