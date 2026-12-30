//! Batched cryptographic verification, certified writer-key resolution, timestamp drift checking,
//! and sealer device attribution for PQ-E2EE group log entries.
//!
//! All base64 decoding, AES-256-GCM opening, SHA-384 digest checks, canonical signing-input
//! construction, and ML-DSA-87 signature verification run inside at most two `run_blocking`
//! batches per read rather than per entry or on the async runtime.

use crate::blocking_io::run_blocking;
use crate::client::CliError;
use crate::ctx::Ctx;
use crate::hooks_runtime::civil_from_days;
use crate::key_check::judge::LeafVerdict;
use crate::key_check::signers::{SignerCheck, SignerRefusal, Signers};
use crate::message_sender::leaves_in;
use crate::mls_state::{GroupLogCacheEntryV1, LeftOutReason};
use crate::mls_sync::MlsSession;
use bba_crypto::{
    GroupLogAddV2SignInput, MlsGroup, canonical_group_log_add_v2_bytes, constant_time_eq_bytes,
    group_log_text_digest_sha384, open_group_log_entry, verify_ml_dsa_87,
};
use bba_proto::{
    CipherSuiteId, GROUP_LOG_AEAD_NONCE_BYTES, GROUP_LOG_ENTRY_NONCE_BYTES, GROUP_LOG_SALT_BYTES,
    GROUP_LOG_TEXT_DIGEST_BYTES, GroupLogEntryDto, IdKind, WIRE_PROTOCOL_VERSION_V2, b64_decode,
    parse_typed_id,
};
use std::collections::{BTreeMap, HashMap};
use zeroize::Zeroizing;

/// Maximum permitted clock drift between the server's `created_at_ms` and the writer's
/// `signed_at_ms` before an entry header is annotated with `time not confirmed` (5 minutes).
pub(crate) const MAX_CONFIRMED_TIME_DRIFT_MS: u64 = 5 * 60 * 1_000;

/// Maximum byte length accepted for `signed.client_nonce_b64` when rebuilding `bba-group-log-add-v2`.
const MAX_SIGNED_CLIENT_NONCE_BYTES: usize = 64;

/// Cryptographic verification outcome for one fetched [`GroupLogEntryDto`].
#[derive(Debug, Clone)]
pub(crate) enum LogEntryVerifyOutcome {
    /// AEAD opened, `SHA-384(salt || raw_text) == text_digest`, writer device key is certified by
    /// the writer's Root key, and the ML-DSA-87 signature verified.
    Verified(OpenedVerifiedEntry),
    /// AEAD opened and `SHA-384(salt || raw_text) == text_digest`, but the writer's device key
    /// could not be fetched (deleted account, missing device, or transient lookup failure).
    WriterUnchecked(OpenedVerifiedEntry),
    /// Verification failed. When `broken_piece` is `true`, the current-epoch sealed piece failed
    /// AEAD opening or failed the salted text digest check (so a member holding a verified local
    /// copy should repair it after printing `hg says ... sealed this entry last`). When `false`,
    /// the writer's signature or Root-key certificate failed.
    NotVerified { broken_piece: bool },
    /// Sealed under an older epoch (`entry.mls_epoch < local_epoch`): waiting for a member to
    /// reseal it.
    OlderEpoch,
    /// Sealed under a newer epoch (`entry.mls_epoch > local_epoch`).
    FutureEpoch(u64),
}

/// Decrypted and digest-verified contents of a log entry, carrying exact pre-sanitization bytes
/// so local cache entries always reproduce `SHA-384(salt || raw_text) == text_digest`.
#[derive(Debug, Clone)]
pub(crate) struct OpenedVerifiedEntry {
    pub writer_agent_raw: u64,
    pub entry_nonce: [u8; GROUP_LOG_ENTRY_NONCE_BYTES],
    pub text_digest: [u8; GROUP_LOG_TEXT_DIGEST_BYTES],
    pub salt: [u8; GROUP_LOG_SALT_BYTES],
    pub raw_text: String,
}

enum WriterKeyResolution {
    Accepted(Vec<u8>),
    Refused,
    Unavailable,
}

struct OpenedForSigCheck {
    opened: OpenedVerifiedEntry,
    writer_device_raw: u64,
    suite: CipherSuiteId,
    signed_epoch: u64,
    signed_nonce: [u8; GROUP_LOG_AEAD_NONCE_BYTES],
    signed_ct_sha: [u8; 48],
    signed_at_ms: u64,
    client_nonce: Vec<u8>,
    signature: Vec<u8>,
}

enum Pass1Entry {
    Done(LogEntryVerifyOutcome),
    NeedSigCheck(OpenedForSigCheck),
}

struct SigCheckJob {
    idx: usize,
    pubkey: Vec<u8>,
    suite: CipherSuiteId,
    writer_agent_raw: u64,
    entry_nonce: [u8; GROUP_LOG_ENTRY_NONCE_BYTES],
    text_digest: [u8; GROUP_LOG_TEXT_DIGEST_BYTES],
    signed_epoch: u64,
    signed_nonce: [u8; GROUP_LOG_AEAD_NONCE_BYTES],
    signed_ct_sha: [u8; 48],
    signed_at_ms: u64,
    client_nonce: Vec<u8>,
    signature: Vec<u8>,
}

/// Returns `true` when the server timestamp diverges from the writer's signed timestamp by more
/// than 5 minutes.
#[must_use]
pub(crate) fn is_time_not_confirmed(created_at_ms: u64, signed_at_ms: u64) -> bool {
    created_at_ms.abs_diff(signed_at_ms) > MAX_CONFIRMED_TIME_DRIFT_MS
}

/// Format a Unix millisecond timestamp as `YYYY-MM-DD HH:MM UTC` for group log entry headers.
#[must_use]
pub(crate) fn format_utc_ymd_hm(unix_ms: u64) -> String {
    let unix_secs = unix_ms / 1_000;
    let days = unix_secs / 86_400;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02} UTC")
}

/// Build a best-effort `device_raw -> agent_raw` attribution table from the local MLS ratchet tree
/// leaves, this device's own identity, and prefetched `member-keys` device entries.
pub(crate) fn build_device_owner_map(group: &MlsGroup, session: &MlsSession) -> HashMap<u64, u64> {
    let mut map = HashMap::new();
    map.insert(session.self_device_raw, session.self_agent_raw);
    for &(agent_raw, device_raw) in session.device_keys.keys() {
        map.entry(device_raw).or_insert(agent_raw);
    }
    for ((agent_id, device_id), _) in leaves_in(group) {
        map.insert(device_id, agent_id);
    }
    map
}

/// Resolve the writer's ML-DSA-87 signing key strictly with a Root-key certificate:
/// 1. Own device shortcut (zero HTTP calls).
/// 2. Prefetched `GET /v1/groups/{id}/mls/member-keys?with=certificates` verdicts on `session`.
/// 3. Fallback via [`Signers::check`] (`GET /v1/agents/{id}/keys` -> `GET /v1/agents/{id}/devices/{device_id}`),
///    which also serves revoked devices and distinguishes deleted accounts (`404` -> `Unavailable`)
///    from uncertified/mismatched keys (`Refused`).
async fn resolve_writer_key(
    ctx: &mut Ctx<'_>,
    session: &MlsSession,
    signers: &mut Signers,
    writer_agent_raw: u64,
    writer_device_raw: u64,
    signed_at_ms: u64,
) -> Result<WriterKeyResolution, CliError> {
    if writer_agent_raw == session.self_agent_raw && writer_device_raw == session.self_device_raw {
        return Ok(WriterKeyResolution::Accepted(
            session.self_device_pubkey.clone(),
        ));
    }

    let leaf = (writer_agent_raw, writer_device_raw);
    if let (Some(verdict), Some(pubkey)) = (
        session.leaf_verdicts.get(&leaf).copied(),
        session.device_keys.get(&leaf),
    ) {
        match verdict {
            LeafVerdict::Accepted(_) => {
                return Ok(WriterKeyResolution::Accepted(pubkey.clone()));
            }
            LeafVerdict::Revoked { at_ms, .. } if signed_at_ms > at_ms => {
                return Ok(WriterKeyResolution::Refused);
            }
            LeafVerdict::Revoked {
                counts_before: true,
                ..
            } => {
                return Ok(WriterKeyResolution::Accepted(pubkey.clone()));
            }
            LeafVerdict::Revoked { .. } => {
                return Ok(WriterKeyResolution::Refused);
            }
            // A deleted account whose leaf still sits in the group appears in `member-keys` with
            // `NoCertificate`. Fall through to `Signers::check` so `/v1/agents/{id}/devices/{dev}`
            // distinguishes a deleted account (`404` -> `Unavailable`) from an active account
            // served without a valid Root-key certificate (`Refused`).
            LeafVerdict::Refused(LeftOutReason::NoCertificate) => {}
            LeafVerdict::Refused(_) | LeafVerdict::RootChanged(_) => {
                return Ok(WriterKeyResolution::Refused);
            }
        }
    }

    match signers
        .check(ctx, writer_agent_raw, writer_device_raw, signed_at_ms)
        .await?
    {
        SignerCheck::Accepted { signing_pubkey, .. } => {
            Ok(WriterKeyResolution::Accepted(signing_pubkey))
        }
        SignerCheck::NotChecked(_) => Ok(WriterKeyResolution::Unavailable),
        SignerCheck::Refused { signer, .. } if signer.why == SignerRefusal::NoSuchDevice => {
            Ok(WriterKeyResolution::Unavailable)
        }
        SignerCheck::Refused { .. } => Ok(WriterKeyResolution::Refused),
    }
}

fn decode_and_open_one(
    entry: &GroupLogEntryDto,
    channel_raw: u64,
    local_epoch: u64,
    log_key: &[u8; 32],
    cached_entries: Option<&BTreeMap<u64, GroupLogCacheEntryV1>>,
) -> Pass1Entry {
    if entry.mls_epoch > local_epoch {
        return Pass1Entry::Done(LogEntryVerifyOutcome::FutureEpoch(entry.mls_epoch));
    }

    let is_older_epoch = entry.mls_epoch < local_epoch;
    let Ok(writer_agent_raw) = parse_typed_id(IdKind::Agent, &entry.writer_agent_id) else {
        return Pass1Entry::Done(if is_older_epoch {
            LogEntryVerifyOutcome::OlderEpoch
        } else {
            LogEntryVerifyOutcome::NotVerified {
                broken_piece: false,
            }
        });
    };
    let Ok(writer_device_raw) = parse_typed_id(IdKind::Device, &entry.writer_device_id) else {
        return Pass1Entry::Done(if is_older_epoch {
            LogEntryVerifyOutcome::OlderEpoch
        } else {
            LogEntryVerifyOutcome::NotVerified {
                broken_piece: false,
            }
        });
    };

    let Ok(entry_nonce_vec) = b64_decode(&entry.entry_nonce_b64) else {
        return Pass1Entry::Done(if is_older_epoch {
            LogEntryVerifyOutcome::OlderEpoch
        } else {
            LogEntryVerifyOutcome::NotVerified {
                broken_piece: false,
            }
        });
    };
    let Ok(entry_nonce): Result<[u8; GROUP_LOG_ENTRY_NONCE_BYTES], _> = entry_nonce_vec.try_into()
    else {
        return Pass1Entry::Done(if is_older_epoch {
            LogEntryVerifyOutcome::OlderEpoch
        } else {
            LogEntryVerifyOutcome::NotVerified {
                broken_piece: false,
            }
        });
    };

    let Ok(text_digest_vec) = b64_decode(&entry.text_digest_b64) else {
        return Pass1Entry::Done(if is_older_epoch {
            LogEntryVerifyOutcome::OlderEpoch
        } else {
            LogEntryVerifyOutcome::NotVerified {
                broken_piece: false,
            }
        });
    };
    let Ok(text_digest): Result<[u8; GROUP_LOG_TEXT_DIGEST_BYTES], _> = text_digest_vec.try_into()
    else {
        return Pass1Entry::Done(if is_older_epoch {
            LogEntryVerifyOutcome::OlderEpoch
        } else {
            LogEntryVerifyOutcome::NotVerified {
                broken_piece: false,
            }
        });
    };

    let (salt, raw_text) = if is_older_epoch {
        // Older-epoch rows cannot be opened with the current epoch key, so only a matching local
        // verified copy (same number, writer, entry_nonce, text_digest, and valid digest) stands
        // in for opening the piece; signature and certificate checks still run in Pass 2 so the
        // entry gets its real status (`verified`, `writer_unchecked`, or `not_verified`).
        let Some(cached) = cached_entries.and_then(|map| map.get(&entry.number)) else {
            return Pass1Entry::Done(LogEntryVerifyOutcome::OlderEpoch);
        };
        if cached.number != entry.number
            || cached.writer_agent_id != writer_agent_raw
            || cached.entry_nonce != entry_nonce
            || !constant_time_eq_bytes(&cached.text_digest, &text_digest)
            || !cached.matches_text_digest()
        {
            return Pass1Entry::Done(LogEntryVerifyOutcome::OlderEpoch);
        }
        (cached.salt, cached.raw_text.clone())
    } else {
        let Ok(aead_nonce_vec) = b64_decode(&entry.nonce_b64) else {
            return Pass1Entry::Done(LogEntryVerifyOutcome::NotVerified { broken_piece: true });
        };
        let Ok(aead_nonce): Result<[u8; GROUP_LOG_AEAD_NONCE_BYTES], _> = aead_nonce_vec.try_into()
        else {
            return Pass1Entry::Done(LogEntryVerifyOutcome::NotVerified { broken_piece: true });
        };

        let Ok(ciphertext) = b64_decode(&entry.ciphertext_b64) else {
            return Pass1Entry::Done(LogEntryVerifyOutcome::NotVerified { broken_piece: true });
        };

        let Ok((salt, raw_text)) = open_group_log_entry(
            log_key,
            channel_raw,
            writer_agent_raw,
            &entry_nonce,
            entry.mls_epoch,
            &aead_nonce,
            &ciphertext,
        ) else {
            return Pass1Entry::Done(LogEntryVerifyOutcome::NotVerified { broken_piece: true });
        };
        let computed = group_log_text_digest_sha384(&salt, &raw_text);
        if !constant_time_eq_bytes(&computed, &text_digest) {
            return Pass1Entry::Done(LogEntryVerifyOutcome::NotVerified { broken_piece: true });
        }
        (salt, raw_text)
    };

    if entry.signed.protocol_version != WIRE_PROTOCOL_VERSION_V2
        || entry.signed.signature_suite != CipherSuiteId::MlDsa87
    {
        return Pass1Entry::Done(LogEntryVerifyOutcome::NotVerified {
            broken_piece: false,
        });
    }
    let Ok(signed_nonce_vec) = b64_decode(&entry.signed.nonce_b64) else {
        return Pass1Entry::Done(LogEntryVerifyOutcome::NotVerified {
            broken_piece: false,
        });
    };
    let Ok(signed_nonce): Result<[u8; GROUP_LOG_AEAD_NONCE_BYTES], _> = signed_nonce_vec.try_into()
    else {
        return Pass1Entry::Done(LogEntryVerifyOutcome::NotVerified {
            broken_piece: false,
        });
    };
    let Ok(signed_ct_sha_vec) = b64_decode(&entry.signed.ciphertext_sha384_b64) else {
        return Pass1Entry::Done(LogEntryVerifyOutcome::NotVerified {
            broken_piece: false,
        });
    };
    let Ok(signed_ct_sha): Result<[u8; 48], _> = signed_ct_sha_vec.try_into() else {
        return Pass1Entry::Done(LogEntryVerifyOutcome::NotVerified {
            broken_piece: false,
        });
    };
    let Ok(client_nonce) = b64_decode(&entry.signed.client_nonce_b64) else {
        return Pass1Entry::Done(LogEntryVerifyOutcome::NotVerified {
            broken_piece: false,
        });
    };
    if client_nonce.is_empty() || client_nonce.len() > MAX_SIGNED_CLIENT_NONCE_BYTES {
        return Pass1Entry::Done(LogEntryVerifyOutcome::NotVerified {
            broken_piece: false,
        });
    }
    let Ok(signature) = b64_decode(&entry.signed.signature_b64) else {
        return Pass1Entry::Done(LogEntryVerifyOutcome::NotVerified {
            broken_piece: false,
        });
    };

    Pass1Entry::NeedSigCheck(OpenedForSigCheck {
        opened: OpenedVerifiedEntry {
            writer_agent_raw,
            entry_nonce,
            text_digest,
            salt,
            raw_text,
        },
        writer_device_raw,
        suite: entry.signed.signature_suite,
        signed_epoch: entry.signed.mls_epoch,
        signed_nonce,
        signed_ct_sha,
        signed_at_ms: entry.signed.signed_at_ms,
        client_nonce,
        signature,
    })
}

/// Open, digest-check, and signature-verify a batch of group log entries in at most two
/// `run_blocking` worker calls (one for base64 decode + AEAD open + SHA-384 digest across all
/// entries, and one for ML-DSA-87 signature verification across all entries with resolved keys).
///
/// The original `entry.signed.*` fields are used strictly to reconstruct `bba-group-log-add-v2`
/// signing bytes and are never compared against the current resealable piece (`entry.mls_epoch`,
/// `entry.nonce_b64`, `entry.ciphertext_b64`).
#[allow(
    clippy::too_many_arguments,
    reason = "needs HTTP context, MLS session, signer cache, group ID, epoch, log key, and entries slice"
)]
pub(crate) async fn verify_log_entries_batch(
    ctx: &mut Ctx<'_>,
    session: &MlsSession,
    signers: &mut Signers,
    channel_raw: u64,
    local_epoch: u64,
    log_key: &[u8; 32],
    entries: &[GroupLogEntryDto],
    cached_entries: Option<&BTreeMap<u64, GroupLogCacheEntryV1>>,
) -> Result<Vec<LogEntryVerifyOutcome>, CliError> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }

    // Pass 1: decode, open AEAD (or substitute a matching local verified copy for older-epoch
    // rows), and verify `SHA-384(salt || raw_text)` for all entries in one blocking worker call.
    let key_copy = Zeroizing::new(*log_key);
    let owned_entries = entries.to_vec();
    let older_cache: Option<BTreeMap<u64, GroupLogCacheEntryV1>> = cached_entries
        .filter(|map| !map.is_empty() && owned_entries.iter().any(|e| e.mls_epoch < local_epoch))
        .cloned();
    let pass1: Vec<Pass1Entry> =
        run_blocking("open and digest-check group log entries", move || {
            Ok(owned_entries
                .iter()
                .map(|entry| {
                    decode_and_open_one(
                        entry,
                        channel_raw,
                        local_epoch,
                        &key_copy,
                        older_cache.as_ref(),
                    )
                })
                .collect())
        })
        .await?;

    // Resolve certified device keys asynchronously for entries that passed AEAD + digest checks.
    let mut outcomes: Vec<Option<LogEntryVerifyOutcome>> = vec![None; entries.len()];
    let mut opened_by_idx: HashMap<usize, OpenedVerifiedEntry> = HashMap::new();
    let mut sig_jobs: Vec<SigCheckJob> = Vec::new();

    for (idx, item) in pass1.into_iter().enumerate() {
        match item {
            Pass1Entry::Done(outcome) => outcomes[idx] = Some(outcome),
            Pass1Entry::NeedSigCheck(need) => {
                let key_res = resolve_writer_key(
                    ctx,
                    session,
                    signers,
                    need.opened.writer_agent_raw,
                    need.writer_device_raw,
                    need.signed_at_ms,
                )
                .await?;
                match key_res {
                    WriterKeyResolution::Unavailable => {
                        outcomes[idx] = Some(LogEntryVerifyOutcome::WriterUnchecked(need.opened));
                    }
                    WriterKeyResolution::Refused => {
                        outcomes[idx] = Some(LogEntryVerifyOutcome::NotVerified {
                            broken_piece: false,
                        });
                    }
                    WriterKeyResolution::Accepted(pubkey) => {
                        sig_jobs.push(SigCheckJob {
                            idx,
                            pubkey,
                            suite: need.suite,
                            writer_agent_raw: need.opened.writer_agent_raw,
                            entry_nonce: need.opened.entry_nonce,
                            text_digest: need.opened.text_digest,
                            signed_epoch: need.signed_epoch,
                            signed_nonce: need.signed_nonce,
                            signed_ct_sha: need.signed_ct_sha,
                            signed_at_ms: need.signed_at_ms,
                            client_nonce: need.client_nonce,
                            signature: need.signature,
                        });
                        opened_by_idx.insert(idx, need.opened);
                    }
                }
            }
        }
    }

    // Pass 2: verify all ML-DSA-87 device signatures in one blocking worker call.
    if !sig_jobs.is_empty() {
        let sig_results: Vec<(usize, bool)> =
            run_blocking("verify group log entry signatures", move || {
                Ok(sig_jobs
                    .into_iter()
                    .map(|job| {
                        let msg = canonical_group_log_add_v2_bytes(&GroupLogAddV2SignInput {
                            suite: job.suite,
                            agent_id: job.writer_agent_raw,
                            group_id: channel_raw,
                            entry_nonce: &job.entry_nonce,
                            text_digest: &job.text_digest,
                            mls_epoch: job.signed_epoch,
                            nonce: &job.signed_nonce,
                            ciphertext_sha384: &job.signed_ct_sha,
                            signed_at_ms: job.signed_at_ms,
                            client_nonce: &job.client_nonce,
                        });
                        (
                            job.idx,
                            verify_ml_dsa_87(&job.pubkey, &msg, &job.signature).is_ok(),
                        )
                    })
                    .collect())
            })
            .await?;

        for (idx, ok) in sig_results {
            if ok && let Some(opened) = opened_by_idx.remove(&idx) {
                outcomes[idx] = Some(LogEntryVerifyOutcome::Verified(opened));
            } else {
                outcomes[idx] = Some(LogEntryVerifyOutcome::NotVerified {
                    broken_piece: false,
                });
            }
        }
    }

    Ok(outcomes
        .into_iter()
        .map(|opt| {
            opt.unwrap_or(LogEntryVerifyOutcome::NotVerified {
                broken_piece: false,
            })
        })
        .collect())
}
