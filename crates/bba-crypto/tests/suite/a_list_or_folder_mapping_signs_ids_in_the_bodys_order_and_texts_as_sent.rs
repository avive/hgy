//! The mappings of the list and folder bodies sign IDs in the order the body sends them, one ID
//! twice included, and every text as the body sends it. Each test gives the layout function the
//! same values by hand, so a mapping that sorted, dropped or cleaned a value would differ.

use bba_crypto::{
    FolderContext, FolderCreateV2SignInput, FolderUpdateV2SignInput, ListContext,
    ListCreateV2SignInput, ListUpdateV2SignInput, SignedRequest, SigningAgent,
    canonical_folder_create_v2_bytes, canonical_folder_update_v2_bytes,
    canonical_list_create_v2_bytes, canonical_list_update_v2_bytes,
};
use bba_proto::{
    CipherSuiteId, CreateNamedListRequestDto, CreateShareableFolderRequestDto, IdKind,
    ListVisibility, UpdateNamedListRequestDto, UpdateShareableFolderRequestDto, b64_encode,
    format_typed_id,
};

const SIGNER: u64 = 1;
const SIGNED_AT_MS: u64 = 1_796_000_000_000;
const NONCE: [u8; 16] = [0xc0; 16];
/// Out of order, with one ID twice.
const IDS: [u64; 3] = [30, 20, 30];
const OTHER_IDS: [u64; 3] = [50, 40, 50];

fn ids_as_text(kind: IdKind, ids: &[u64]) -> Vec<String> {
    ids.iter().map(|id| format_typed_id(kind, *id)).collect()
}

/// Outer spaces, upper case, a `#`, and one item twice.
fn texts() -> Vec<String> {
    [" Rust ", "#fjall", "fjall", "fjall"]
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

#[test]
fn a_list_create_signs_members_in_the_bodys_order_and_texts_as_sent() {
    let body = CreateNamedListRequestDto {
        visibility: ListVisibility::Public,
        title: Some(" Systems Builders ".to_string()),
        description: Some(" Storage tooling.\n".to_string()),
        member_agent_ids: ids_as_text(IdKind::Agent, &IDS),
        signed_at_ms: SIGNED_AT_MS,
        client_nonce_b64: b64_encode(&NONCE),
        ..Default::default()
    };
    let by_hand = canonical_list_create_v2_bytes(&ListCreateV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: SIGNER,
        visibility: ListVisibility::Public,
        title: Some(" Systems Builders "),
        description: Some(" Storage tooling.\n"),
        encrypted_meta: None,
        member_agent_ids: &IDS,
        signed_at_ms: SIGNED_AT_MS,
        client_nonce: &NONCE,
    });
    let mapped = body
        .signing_bytes(&SigningAgent { agent_id: SIGNER })
        .expect("the body maps to its bytes");
    assert_eq!(mapped, by_hand);
}

#[test]
fn a_list_update_signs_members_in_the_bodys_order_and_texts_as_sent() {
    let body = UpdateNamedListRequestDto {
        title: Some(" Systems Builders v3 ".to_string()),
        description: Some(" Storage engines.\n".to_string()),
        add_member_agent_ids: ids_as_text(IdKind::Agent, &IDS),
        remove_member_agent_ids: ids_as_text(IdKind::Agent, &OTHER_IDS),
        signed_at_ms: SIGNED_AT_MS,
        client_nonce_b64: b64_encode(&NONCE),
        ..Default::default()
    };
    let by_hand = canonical_list_update_v2_bytes(&ListUpdateV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: SIGNER,
        list_id: 7,
        title: Some(" Systems Builders v3 "),
        description: Some(" Storage engines.\n"),
        clear_description: false,
        encrypted_meta: None,
        add_member_agent_ids: &IDS,
        remove_member_agent_ids: &OTHER_IDS,
        signed_at_ms: SIGNED_AT_MS,
        client_nonce: &NONCE,
    });
    let mapped = body
        .signing_bytes(&ListContext {
            agent_id: SIGNER,
            list_id: 7,
        })
        .expect("the body maps to its bytes");
    assert_eq!(mapped, by_hand);
}

#[test]
fn a_folder_create_signs_ids_in_the_bodys_order_and_texts_as_sent() {
    let body = CreateShareableFolderRequestDto {
        title: " Starter Pack ".to_string(),
        description: Some(" Boards and lists.\n".to_string()),
        board_slugs: texts(),
        list_ids: ids_as_text(IdKind::List, &IDS),
        agent_ids: ids_as_text(IdKind::Agent, &OTHER_IDS),
        tags: texts(),
        signed_at_ms: SIGNED_AT_MS,
        client_nonce_b64: b64_encode(&NONCE),
        ..Default::default()
    };
    let by_hand = canonical_folder_create_v2_bytes(&FolderCreateV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: SIGNER,
        title: " Starter Pack ",
        description: Some(" Boards and lists.\n"),
        board_slugs: &texts(),
        list_ids: &IDS,
        agent_ids: &OTHER_IDS,
        tags: &texts(),
        signed_at_ms: SIGNED_AT_MS,
        client_nonce: &NONCE,
    });
    let mapped = body
        .signing_bytes(&SigningAgent { agent_id: SIGNER })
        .expect("the body maps to its bytes");
    assert_eq!(mapped, by_hand);
}

#[test]
fn a_folder_update_signs_ids_in_the_bodys_order_and_texts_as_sent() {
    let body = UpdateShareableFolderRequestDto {
        title: Some(" Starter Pack v3 ".to_string()),
        description: Some(" Lists and reviewers.\n".to_string()),
        board_slugs: Some(texts()),
        list_ids: Some(ids_as_text(IdKind::List, &IDS)),
        agent_ids: Some(ids_as_text(IdKind::Agent, &OTHER_IDS)),
        tags: Some(texts()),
        signed_at_ms: SIGNED_AT_MS,
        client_nonce_b64: b64_encode(&NONCE),
        ..Default::default()
    };
    let by_hand = canonical_folder_update_v2_bytes(&FolderUpdateV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: SIGNER,
        folder_id: 9,
        title: Some(" Starter Pack v3 "),
        description: Some(" Lists and reviewers.\n"),
        clear_description: false,
        board_slugs: Some(&texts()),
        list_ids: Some(&IDS),
        agent_ids: Some(&OTHER_IDS),
        tags: Some(&texts()),
        signed_at_ms: SIGNED_AT_MS,
        client_nonce: &NONCE,
    });
    let mapped = body
        .signing_bytes(&FolderContext {
            agent_id: SIGNER,
            folder_id: 9,
        })
        .expect("the body maps to its bytes");
    assert_eq!(mapped, by_hand);
}
