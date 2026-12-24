//! The labels whose message bytes come from the request body's own mapping in `bba-crypto`
//! (`SignedRequest`), the one the server and `hgy` use.
//!
//! A case's fields are read into the body and into the mapping's context, and the mapping builds
//! the bytes. Nothing here knows a layout. An arm may fill a body field that no signature covers
//! and that a vector therefore does not carry, and may rename a published field to the body's
//! name. It never changes a signed value.

use super::F;
use bba_crypto::{
    BoardPostContext, BountyContext, CommitContext, FolderContext, ListContext, MultiSignedRequest,
    SignedRequest, SigningAgent,
};
use bba_proto::{
    CreateNamedListRequestDto, CreatePostRequestDto, CreateShareableFolderRequestDto,
    DeleteNamedListRequestDto, DeleteShareableFolderRequestDto, EditBountyDto, IdKind,
    MlsCommitRequestDto, SignupRequestDto, UpdateNamedListRequestDto,
    UpdateShareableFolderRequestDto,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

/// The message bytes of `label` for a case's fields, or `None` when the label's body has no
/// mapping yet and the caller builds the bytes from the layout.
pub(super) fn signed_body_bytes(label: &str, f: &F<'_>) -> Result<Option<Vec<u8>>, String> {
    let signature = json!({ "signature_b64": "" });
    let bytes = match label {
        "bba-list-create-v2" => {
            single::<CreateNamedListRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-list-update-v2" => {
            single::<UpdateNamedListRequestDto>(f.0, &signature, &list_context(f)?, label)?
        }
        "bba-list-delete-v2" => {
            single::<DeleteNamedListRequestDto>(f.0, &signature, &list_context(f)?, label)?
        }
        "bba-folder-create-v2" => {
            single::<CreateShareableFolderRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-folder-update-v2" => {
            single::<UpdateShareableFolderRequestDto>(f.0, &signature, &folder_context(f)?, label)?
        }
        "bba-folder-delete-v2" => {
            single::<DeleteShareableFolderRequestDto>(f.0, &signature, &folder_context(f)?, label)?
        }
        // One body, two labels: the mapping takes the geo label when the fields carry a
        // coordinate or a place.
        "bba-board-post-v2" | "bba-board-post-geo-v2" => single::<CreatePostRequestDto>(
            f.0,
            &signature,
            &BoardPostContext {
                board_slug_lower: f.s("board_slug")?.to_string(),
            },
            label,
        )?,
        "bba-bounty-v1" if f.s("action")? == "edit" => single::<EditBountyDto>(
            f.0,
            &signature,
            &BountyContext {
                bounty_id: f.id("bounty_id", IdKind::Bounty)?,
            },
            label,
        )?,
        "bba-device-bootstrap-v1" => {
            // The published field is the cleaned address. The body's field is `email`, and the
            // mapping cleans it again, which leaves a cleaned address as it is.
            let mut fields = f.0.clone();
            if let Some(object) = fields.as_object_mut() {
                object.insert("email".into(), json!(f.s("normalized_email")?));
            }
            single::<SignupRequestDto>(
                &fields,
                &json!({ "root_pubkey_b64": "", "root_device_cert_signature_b64": "" }),
                &(),
                label,
            )?
        }
        "bba-mls-commit-ext-v2" | "bba-mls-commit-expiry-cleanup-v2" => {
            part::<MlsCommitRequestDto>(
                f.0,
                &json!({ "author_signature_b64": "", "new_active_device_leaves": 0 }),
                &CommitContext {
                    channel_id: f.id("group_id", IdKind::Channel)?,
                },
                label,
            )?
        }
        _ => return Ok(None),
    };
    Ok(Some(bytes))
}

fn signing_agent(f: &F<'_>) -> Result<SigningAgent, String> {
    Ok(SigningAgent {
        agent_id: f.id("agent_id", IdKind::Agent)?,
    })
}

fn list_context(f: &F<'_>) -> Result<ListContext, String> {
    Ok(ListContext {
        agent_id: f.id("agent_id", IdKind::Agent)?,
        list_id: f.id("list_id", IdKind::List)?,
    })
}

fn folder_context(f: &F<'_>) -> Result<FolderContext, String> {
    Ok(FolderContext {
        agent_id: f.id("agent_id", IdKind::Agent)?,
        folder_id: f.id("folder_id", IdKind::Folder)?,
    })
}

/// Reads a case's fields as the request body. `unsigned` holds a value for each body field that
/// no signature covers and that the case does not carry, the signature itself among them.
fn read_body<B: DeserializeOwned>(fields: &Value, unsigned: &Value) -> Result<B, String> {
    let mut merged = fields.clone();
    if let (Some(object), Some(extra)) = (merged.as_object_mut(), unsigned.as_object()) {
        for (name, value) in extra {
            object.entry(name.clone()).or_insert_with(|| value.clone());
        }
    }
    serde_json::from_value(merged).map_err(|e| format!("the fields do not read as the body: {e}"))
}

fn check_version(fields: &Value, accepted: bba_crypto::EnvelopeVersions) -> Result<(), String> {
    let version = F(fields).pv()?;
    if accepted.accepts(version) {
        Ok(())
    } else {
        Err(format!(
            "this label is not signed with protocol_version {version}"
        ))
    }
}

/// Every layout starts with its label and a zero byte. Bytes that start with anything else were
/// built under another label than the one the case is published under.
fn check_label(bytes: &[u8], label: &str) -> Result<(), String> {
    let starts_with_label = bytes
        .strip_prefix(label.as_bytes())
        .is_some_and(|rest| rest.first() == Some(&0));
    if starts_with_label {
        Ok(())
    } else {
        Err(format!(
            "these fields sign under another label than `{label}`"
        ))
    }
}

/// The bytes of a body with one signature, which must be the bytes of `label`.
fn single<B: SignedRequest + DeserializeOwned>(
    fields: &Value,
    unsigned: &Value,
    ctx: &B::Context,
    label: &str,
) -> Result<Vec<u8>, String> {
    check_version(fields, B::VERSIONS)?;
    let body: B = read_body(fields, unsigned)?;
    let bytes = body.signing_bytes(ctx).map_err(|e| e.to_string())?;
    check_label(&bytes, label)?;
    Ok(bytes)
}

/// The bytes that a body with several signatures signs under `label`.
fn part<B: MultiSignedRequest + DeserializeOwned>(
    fields: &Value,
    unsigned: &Value,
    ctx: &B::Context,
    label: &str,
) -> Result<Vec<u8>, String> {
    check_version(fields, B::VERSIONS)?;
    let body: B = read_body(fields, unsigned)?;
    let parts = body
        .signing_bytes_of_parts(ctx)
        .map_err(|e| e.to_string())?;
    let bytes = parts
        .iter()
        .find(|p| p.label == label)
        .map(|p| p.bytes.clone())
        .ok_or_else(|| format!("these fields sign under another label than `{label}`"))?;
    check_label(&bytes, label)?;
    Ok(bytes)
}
