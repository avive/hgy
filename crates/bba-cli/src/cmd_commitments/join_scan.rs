use super::{CandidateCommitment, CommitmentsScanState, resolve_self_wallet_lazy};
use crate::cli_app::GlobalOpts;
use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::hooks_config::PostDecryptHookConfig;
use crate::keystore::LocalKeystoreState;
use crate::mls_payload_codec::{InboundRenderOptions, render_inbound_sealed_opening_or_note};
use crate::screened_message::{ScreenedMessage, screen_mls_message};
use bba_crypto::{
    CHANNEL_JOIN_NOTE_HPKE_INFO, HpkePrivateKey, PqHpkeBox, channel_join_note_aead_aad,
};
use bba_proto::{
    DecodedMlsPayloadOutcome, DecodedSealedOpeningOrNote, ErrorCode, GroupDto,
    GroupJoinRequestsResponseDto, IdKind, MlsDecodedKind, b64_decode,
    decode_sealed_opening_or_note, format_typed_id, parse_typed_id,
};
use zeroize::Zeroizing;

const MAX_COMMITMENTS_GROUPS: usize = 50;
const MAX_COMMITMENTS_JOIN_REQUESTS_PER_GROUP: usize = 200;

#[allow(
    clippy::too_many_arguments,
    reason = "collects owned pending join-request commitments into shared scan state without mutating server read markers"
)]
pub(super) async fn collect_join_request_commitments(
    opts: &GlobalOpts,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    self_agent_id: &str,
    self_device_id: &str,
    post_decrypt_cfg: Option<&PostDecryptHookConfig>,
    explicit_group: bool,
    show_all: bool,
    now_ms: u64,
    now_secs: u64,
    state: &mut CommitmentsScanState,
) -> Result<(), CliError> {
    if !explicit_group && state.join_request_groups.len() > MAX_COMMITMENTS_GROUPS {
        state.join_request_groups.truncate(MAX_COMMITMENTS_GROUPS);
        state.incomplete = true;
    }

    let join_request_groups = std::mem::take(&mut state.join_request_groups);
    for grp_id in join_request_groups {
        let group_dto: GroupDto = match client
            .authed_get_json(
                &format!("/v1/groups/{}", percent_encode(&grp_id)),
                ks,
                &opts.keystore_path,
                pass,
            )
            .await
        {
            Ok(g) => g,
            Err(err)
                if !explicit_group
                    && matches!(err.body.code, ErrorCode::NotFound | ErrorCode::Forbidden) =>
            {
                continue;
            }
            Err(err) => return Err(err),
        };
        if group_dto.owner_agent_id != self_agent_id {
            continue;
        }
        let Ok(grp_raw) = parse_typed_id(IdKind::Channel, &grp_id) else {
            continue;
        };
        let canon_grp = format_typed_id(IdKind::Channel, grp_raw);

        let mut after: Option<String> = None;
        let mut inspected_in_group = 0usize;
        let mut requests = Vec::new();
        loop {
            let remaining =
                MAX_COMMITMENTS_JOIN_REQUESTS_PER_GROUP.saturating_sub(inspected_in_group);
            if remaining == 0 {
                state.incomplete = true;
                break;
            }
            let mut path = format!(
                "/v1/groups/{}/join-requests?limit={}",
                percent_encode(&canon_grp),
                remaining.min(200)
            );
            if let Some(ref cur) = after {
                path.push_str(&format!("&after={}", percent_encode(cur)));
            }
            let page: GroupJoinRequestsResponseDto = client
                .authed_get_json(&path, ks, &opts.keystore_path, pass)
                .await?;
            let empty = page.requests.is_empty();
            inspected_in_group = inspected_in_group.saturating_add(page.requests.len());
            requests.extend(page.requests);
            match page.next_cursor {
                Some(nc) if Some(nc.as_str()) != after.as_deref() && !empty => {
                    if inspected_in_group >= MAX_COMMITMENTS_JOIN_REQUESTS_PER_GROUP {
                        state.incomplete = true;
                        break;
                    }
                    after = Some(nc);
                }
                Some(_) => {
                    state.incomplete = true;
                    break;
                }
                None => break,
            }
        }

        for req in requests {
            if req.sealed_note_seals.is_empty() {
                continue;
            }
            let Some(seal) = req
                .sealed_note_seals
                .iter()
                .find(|s| s.device_id == self_device_id)
            else {
                state.incomplete = true;
                continue;
            };
            let (Ok(enc), Ok(ct), Ok(hpke)) = (
                b64_decode(&seal.encapsulated_key_b64),
                b64_decode(&seal.ciphertext_b64),
                PqHpkeBox::for_suite(seal.cipher_suite),
            ) else {
                state.incomplete = true;
                continue;
            };
            let aad = channel_join_note_aead_aad(&canon_grp, &req.applicant_agent_id);
            let Ok(plain) = hpke
                .open_oneshot(
                    &enc,
                    &HpkePrivateKey::new(ks.device.hpke_private_key.clone()),
                    CHANNEL_JOIN_NOTE_HPKE_INFO,
                    &aad,
                    &ct,
                )
                .map(Zeroizing::new)
            else {
                state.incomplete = true;
                continue;
            };
            match decode_sealed_opening_or_note(&plain) {
                DecodedSealedOpeningOrNote::PlainText(_) => continue,
                DecodedSealedOpeningOrNote::Framed(Ok(
                    DecodedMlsPayloadOutcome::UnsupportedVersion { .. },
                ))
                | DecodedSealedOpeningOrNote::Framed(Err(_)) => {
                    state.incomplete = true;
                    continue;
                }
                DecodedSealedOpeningOrNote::Framed(Ok(DecodedMlsPayloadOutcome::Supported(d))) => {
                    let MlsDecodedKind::Message(msg) = &d.payload else {
                        continue;
                    };
                    let Some(Ok(ref pc)) = msg.payment_commitment else {
                        continue;
                    };
                    if !show_all && pc.valid_before.saturating_mul(1_000) <= now_ms {
                        continue;
                    }
                }
            }

            let self_wallet =
                resolve_self_wallet_lazy(&mut state.self_wallet_cache, client, ks).await;
            let note_src = format!("{}:note", req.applicant_agent_id);
            let rendered = render_inbound_sealed_opening_or_note(
                &req.applicant_agent_id,
                &note_src,
                &plain,
                InboundRenderOptions {
                    is_group_or_stream: false,
                    self_payable_x402_address: self_wallet,
                    now_secs,
                    unsafe_raw: opts.unsafe_raw,
                },
            )?;
            let msg_id_for_hook = format!("{canon_grp}:{}", req.applicant_agent_id);
            let screened = screen_mls_message(
                post_decrypt_cfg,
                &msg_id_for_hook,
                "admin",
                &note_src,
                rendered,
            )
            .await?;
            match screened.primary {
                ScreenedMessage::Quarantined(_) => {
                    state.quarantined = state.quarantined.saturating_add(1);
                }
                ScreenedMessage::Allowed(a) => {
                    if let Some(pc) = a.payment_commitment.clone() {
                        state.candidates.push(CandidateCommitment {
                            canonical_id: format!(
                                "join_request:{canon_grp}:{}",
                                req.applicant_agent_id
                            ),
                            source: "join_request",
                            dm_id: None,
                            msg_id: None,
                            group_id: Some(canon_grp.clone()),
                            sender_agent_id: req.applicant_agent_id,
                            created_at_ms: req.created_at_ms,
                            same_nonce_as: Vec::new(),
                            payment_commitment: pc,
                        });
                    }
                }
                ScreenedMessage::KeptForRetry(_) => {}
            }
        }
    }

    Ok(())
}
