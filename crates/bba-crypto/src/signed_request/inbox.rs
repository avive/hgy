//! The inbox and its delivery: how long the inbox keeps an entry, what was read, how far a stream
//! was read, a message the agent saves for itself, the webhook and the wake address.
//!
//! The URLs of the webhook and the wake address are signed as the body sends them. The read markers
//! and the stream positions are signed by value: every target, ID, lane and cursor is read without
//! the spaces around it.

use super::{
    DecodedSeals, Envelope, EnvelopeVersions, SignedRequest, SigningAgent, SigningDevice,
    SigningInputError, SigningInputProblem, base64_bytes, decode_client_nonce, missing, typed_id,
};
use crate::{
    InboxMarkerV2SignItem, InboxMarkersV2SignInput, InboxRetentionV2SignInput,
    InboxSavedV2SignInput, StreamPositionV2SignInput, StreamPositionV2SignItem, WakePutV2SignInput,
    WebhookPutV3SignInput, canonical_inbox_markers_v2_bytes, canonical_inbox_retention_v2_bytes,
    canonical_inbox_saved_v2_bytes, canonical_stream_position_v2_bytes,
    canonical_wake_delete_v2_bytes, canonical_wake_put_v2_bytes, canonical_webhook_delete_v2_bytes,
    canonical_webhook_put_v3_bytes,
};
use bba_proto::{
    DeleteWakeRequestDto, DeleteWebhookRequestDto, IdKind, InboxLane, PutInboxMarkersRequestDto,
    PutWakeRequestDto, PutWebhookRequestDto, STREAM_POSITION_SCOPE_FOLLOWING,
    STREAM_POSITION_SCOPE_GROUP, STREAM_POSITION_SCOPE_SSE, SaveInboxMessageRequestDto,
    SetInboxRetentionRequestDto, UpdateStreamPositionItemDto, UpdateStreamPositionRequestDto,
    WEBHOOK_HINT_FOLLOWING, encode_sse_stream_subkey, parse_unread_marker_target,
};

const fn invalid(field: &'static str, why: &'static str) -> SigningInputError {
    SigningInputError {
        field,
        problem: SigningInputProblem::Invalid(why),
    }
}

fn inbox_lane(field: &'static str, name: &str) -> Result<InboxLane, SigningInputError> {
    InboxLane::from_name(name).ok_or(invalid(field, "names an unknown inbox lane"))
}

/// The hints as the number the layout signs. A hint sent twice is refused, as an unknown one is.
fn webhook_hints(hints: &[String]) -> Result<u8, SigningInputError> {
    let mut mask = 0u8;
    for hint in hints {
        if hint != "following" || mask & WEBHOOK_HINT_FOLLOWING != 0 {
            return Err(invalid("hints", "names an unknown hint, or one twice"));
        }
        mask |= WEBHOOK_HINT_FOLLOWING;
    }
    Ok(mask)
}

/// The stream that a position belongs to, as the two numbers the layout signs. The lanes are a
/// set: their order and a lane sent twice change nothing, and no lanes at all stands for every
/// lane.
fn stream_of(item: &UpdateStreamPositionItemDto) -> Result<(u8, u64), SigningInputError> {
    match item.scope.trim() {
        "sse" => {
            let lanes = match item.lanes.as_deref() {
                None => InboxLane::ALL.to_vec(),
                Some(names) => names
                    .iter()
                    .map(|name| inbox_lane("positions.lanes", name.trim()))
                    .collect::<Result<_, _>>()?,
            };
            let subkey = encode_sse_stream_subkey(
                &lanes,
                item.exclude_silent.unwrap_or(false),
                item.metadata_only.unwrap_or(false),
            )
            .ok_or(invalid("positions.lanes", "must name an inbox lane"))?;
            Ok((STREAM_POSITION_SCOPE_SSE, subkey))
        }
        "following" => Ok((STREAM_POSITION_SCOPE_FOLLOWING, 0)),
        "group" => {
            const FIELD: &str = "positions.group_id";
            let group_id = item.group_id.as_deref().ok_or(missing(FIELD))?;
            Ok((
                STREAM_POSITION_SCOPE_GROUP,
                typed_id(FIELD, IdKind::Channel, group_id.trim())?,
            ))
        }
        _ => Err(invalid("positions.scope", "names an unknown stream")),
    }
}

/// The values of a read marker that the body holds as text and the layout signs as numbers.
struct ReadMarker {
    scope_kind: u8,
    target_id: u64,
    through_event_id: Option<u64>,
    acked_event_ids: Vec<u64>,
}

impl SignedRequest for SetInboxRetentionRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_inbox_retention_v2_bytes(
            &InboxRetentionV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                retention_u8: self.retention.as_u8(),
                signed_at_ms: self.signed_at_ms,
                client_nonce: &decode_client_nonce(&self.client_nonce_b64)?,
            },
        ))
    }
}

impl SignedRequest for PutInboxMarkersRequestDto {
    type Context = SigningDevice;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningDevice) -> Result<Vec<u8>, SigningInputError> {
        let event_id = |field, text: &str| typed_id(field, IdKind::Event, text.trim());
        let read: Vec<ReadMarker> = self
            .markers
            .iter()
            .map(|marker| {
                let (scope_kind, target_id, _) = parse_unread_marker_target(&marker.target)
                    .map_err(|_| invalid("markers.target", "is not a valid target"))?;
                Ok(ReadMarker {
                    scope_kind,
                    target_id,
                    through_event_id: marker
                        .through_event_id
                        .as_deref()
                        .map(|id| event_id("markers.through_event_id", id))
                        .transpose()?,
                    acked_event_ids: marker
                        .acked_event_ids
                        .iter()
                        .map(|id| event_id("markers.acked_event_ids", id))
                        .collect::<Result<_, _>>()?,
                })
            })
            .collect::<Result<_, SigningInputError>>()?;
        // The layout itself drops the spaces around a cursor and a token.
        let markers: Vec<InboxMarkerV2SignItem<'_>> = self
            .markers
            .iter()
            .zip(&read)
            .map(|(marker, read)| InboxMarkerV2SignItem {
                scope_kind: read.scope_kind,
                target_id: read.target_id,
                through_event_id: read.through_event_id,
                through_cursor: marker.through_cursor.as_deref(),
                acked_event_ids: &read.acked_event_ids,
                opening_acked: marker.opening_acked,
                acked_timestamp_ms: marker.acked_timestamp_ms,
                ack_token: marker.ack_token.as_deref(),
            })
            .collect();
        Ok(canonical_inbox_markers_v2_bytes(&InboxMarkersV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            device_id: ctx.device_id,
            markers: &markers,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &decode_client_nonce(&self.client_nonce_b64)?,
        }))
    }
}

impl SignedRequest for UpdateStreamPositionRequestDto {
    type Context = SigningDevice;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningDevice) -> Result<Vec<u8>, SigningInputError> {
        // The layout itself drops the spaces around a position.
        let positions: Vec<StreamPositionV2SignItem<'_>> = self
            .positions
            .iter()
            .map(|item| {
                let (scope_kind, scope_subkey) = stream_of(item)?;
                Ok(StreamPositionV2SignItem {
                    scope_kind,
                    scope_subkey,
                    through: &item.through,
                })
            })
            .collect::<Result<_, SigningInputError>>()?;
        Ok(canonical_stream_position_v2_bytes(
            &StreamPositionV2SignInput {
                suite: self.signature_suite,
                agent_id: ctx.agent_id,
                device_id: ctx.device_id,
                positions: &positions,
                signed_at_ms: self.signed_at_ms,
                client_nonce: &decode_client_nonce(&self.client_nonce_b64)?,
            },
        ))
    }
}

impl SignedRequest for PutWebhookRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let lanes: Vec<InboxLane> = self
            .lanes
            .iter()
            .map(|name| inbox_lane("lanes", name))
            .collect::<Result<_, _>>()?;
        Ok(canonical_webhook_put_v3_bytes(&WebhookPutV3SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            url: &self.url,
            lanes: &lanes,
            enabled: self.enabled,
            suppress_silent: self.suppress_silent,
            hints: webhook_hints(&self.hints)?,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &decode_client_nonce(&self.client_nonce_b64)?,
        }))
    }
}

impl SignedRequest for DeleteWebhookRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_webhook_delete_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            self.signed_at_ms,
            &decode_client_nonce(&self.client_nonce_b64)?,
        ))
    }
}

impl SignedRequest for PutWakeRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_wake_put_v2_bytes(&WakePutV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            url: &self.url,
            key: self.key.as_str(),
            signed_at_ms: self.signed_at_ms,
            client_nonce: &decode_client_nonce(&self.client_nonce_b64)?,
        }))
    }
}

impl SignedRequest for DeleteWakeRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        Ok(canonical_wake_delete_v2_bytes(
            self.signature_suite,
            ctx.agent_id,
            self.signed_at_ms,
            &decode_client_nonce(&self.client_nonce_b64)?,
        ))
    }
}

impl SignedRequest for SaveInboxMessageRequestDto {
    type Context = SigningAgent;
    const VERSIONS: EnvelopeVersions = EnvelopeVersions::V2;
    envelope_with_time_and_nonce!();

    fn signing_bytes(&self, ctx: &SigningAgent) -> Result<Vec<u8>, SigningInputError> {
        let seals = DecodedSeals::of("device_seals", &self.device_seals)?;
        Ok(canonical_inbox_saved_v2_bytes(&InboxSavedV2SignInput {
            suite: self.signature_suite,
            agent_id: ctx.agent_id,
            client_saved_id: &self.client_saved_id,
            cipher_suite: self.cipher_suite,
            encapsulated_key: &base64_bytes("encapsulated_key_b64", &self.encapsulated_key_b64)?,
            ciphertext: &base64_bytes("ciphertext_b64", &self.ciphertext_b64)?,
            device_seals: &seals.sign_items(),
            silent: self.silent,
            auto_delete_ttl_ms: self.auto_delete_ttl_ms,
            signed_at_ms: self.signed_at_ms,
            client_nonce: &decode_client_nonce(&self.client_nonce_b64)?,
        }))
    }
}
