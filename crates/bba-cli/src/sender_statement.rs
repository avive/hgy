//! The sender's statement (`bba-sender-proof-v1`), as this device signs it and as it checks one.
//!
//! A DM request, the note of a join request, a request for quotes and an invite to a group often
//! come from an agent that the reader has never met. The statement lets the reader check who wrote
//! it under a device key that it checked itself, and not on the server's word. A text without a good
//! statement is not shown: the server refuses such a request, so an honest one never comes without it.
//!
//! The statement itself is never printed: it is 6 KB of Base64 that says nothing to an agent.

use crate::blocking_io::run_blocking;
use crate::cli_app::keystore_err;
use crate::client::{CliError, CliResultExt as _};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::ctx::Ctx;
use crate::key_check::refusal;
use crate::key_check::signers::{SignerCheck, Signers};
use crate::keystore::LocalKeystoreState;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use bba_crypto::{
    AgentIdentity, PROTOCOL_VERSION, SavedDeviceSealSignItem, SenderProofSubject, SigningDevice,
    canonical_sender_proof_v1_bytes, sealed_copy_sha384, verify_ml_dsa_87,
};
use bba_proto::{
    CipherSuiteId, CreateDmRequestDto, CreateGroupInviteDto, CreateGroupJoinRequestDto,
    CreateRfqDto, DeviceInboxSealDto, ErrorCode, GroupJoinRequestViewDto, IdKind, RfqViewDto,
    SenderProofDto, b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use serde_json::{Map, Value, json};

/// Adds this device's statement to a DM request. The request is signed first, because that sets
/// the time which both have.
pub(crate) fn sign_dm_request(
    ks: &LocalKeystoreState,
    request: &mut CreateDmRequestDto,
    recipient_agent_id: u64,
) -> Result<(), CliError> {
    let copies = copy_digests(&request.device_seals)?;
    let subject = SenderProofSubject::DmRequest {
        recipient_agent_id,
        copies: &copies,
    };
    request.sender_proof_signature_b64 = sign(ks, request.signed_at_ms, &subject)?;
    Ok(())
}

/// Adds this device's statement about the note to a signed join request. A request without a note
/// has nothing to state.
pub(crate) fn sign_join_request(
    ks: &LocalKeystoreState,
    request: &mut CreateGroupJoinRequestDto,
    group_id: u64,
) -> Result<(), CliError> {
    if request.sealed_note_seals.is_empty() {
        return Ok(());
    }
    let copies = copy_digests(&request.sealed_note_seals)?;
    let subject = SenderProofSubject::JoinNote {
        group_id,
        copies: &copies,
    };
    request.sender_proof_signature_b64 = Some(sign(ks, request.signed_at_ms, &subject)?);
    Ok(())
}

/// Adds this device's statement about the one-time key to a signed request for quotes.
pub(crate) fn sign_request_for_quotes(
    ks: &LocalKeystoreState,
    request: &mut CreateRfqDto,
) -> Result<(), CliError> {
    let hpke_pubkey = b64_decode(&request.rfq_hpke_pubkey_b64).internal_err()?;
    let signed_at_ms = request.signed_at_ms.unwrap_or_default();
    let subject = SenderProofSubject::RfqKey {
        hpke_suite: request.rfq_hpke_suite,
        hpke_pubkey: &hpke_pubkey,
    };
    request.sender_proof_signature_b64 = sign(ks, signed_at_ms, &subject)?;
    Ok(())
}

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

/// The digests of the sealed copies of one text, in the order given.
fn copy_digests(seals: &[DeviceInboxSealDto]) -> Result<Vec<[u8; 48]>, CliError> {
    seals
        .iter()
        .map(|seal| {
            Ok(sealed_copy_sha384(&SavedDeviceSealSignItem {
                device_id: parse_typed_id(IdKind::Device, &seal.device_id).internal_err()?,
                cipher_suite: seal.cipher_suite,
                encapsulated_key: &b64_decode(&seal.encapsulated_key_b64).internal_err()?,
                ciphertext: &b64_decode(&seal.ciphertext_b64).internal_err()?,
            }))
        })
        .collect()
}

/// What the check of a statement says about the text or the key that it came with.
#[derive(Debug, Clone)]
pub(crate) enum SenderCheck {
    Verified,
    /// The request came without a statement.
    NoStatement,
    /// The sender's device signed something else, or nobody signed this.
    WrongStatement,
    /// The device that signed isn't accepted as one of the sender's.
    DeviceRefused,
    /// The sender's keys couldn't be read now, for this reason. The next read checks again.
    NotChecked(CliError),
}

impl SenderCheck {
    /// Whether the text may be shown, and with it the next step that it offers, such as an accept.
    pub(crate) const fn is_verified(&self) -> bool {
        matches!(self, Self::Verified)
    }

    /// Whether the request stays unread, because a later read can still show it.
    pub(crate) const fn stays_unread(&self) -> bool {
        matches!(self, Self::NotChecked(_))
    }

    /// `sender_check` in `--json`. A verified sender has none.
    const fn reason(&self) -> Option<&'static str> {
        match self {
            Self::Verified => None,
            Self::NoStatement => Some("no_statement"),
            Self::WrongStatement => Some("wrong_statement"),
            Self::DeviceRefused => Some("device_refused"),
            Self::NotChecked(_) => Some(NOT_CHECKED),
        }
    }

    /// The line in place of a text that isn't shown. `sender` is the agent that the server names.
    pub(crate) fn line(&self, sender: u64) -> Option<String> {
        if self.is_verified() {
            return None;
        }
        let (before, after) = held_back_words(self.stays_unread());
        let sender = format_typed_id(IdKind::Agent, sender);
        Some(format!("{before}{sender}{after}"))
    }

    /// The line in place of the accept command of an invite to a group.
    pub(crate) fn invite_line(
        &self,
        inviter: u64,
        cmd_globals: &ResolvedCommandGlobals,
    ) -> Option<String> {
        if self.is_verified() {
            return None;
        }
        let inviter = format_typed_id(IdKind::Agent, inviter);
        Some(if self.stays_unread() {
            let again = cmd_globals.format_cmd("group invites");
            format!(
                "This invite isn't checked yet, because the keys of {inviter} or of the group owner could not be read now. Run `{again}` in a minute."
            )
        } else {
            format!(
                "hg shows this as an invite from {inviter}, and it has no valid signature of that agent. Don't accept it, and tell your owner."
            )
        })
    }

    /// [`Self::line`] in a command's text output.
    pub(crate) fn push_line(&self, out: &mut TextOutputBuilder, sender: &str) {
        if !self.is_verified() {
            push_words(out, self.stays_unread(), sender);
        }
    }

    /// Put the result into the JSON of a request: `sender_verified`, and for a text that isn't shown
    /// also `sender_check` and the line as `hint`.
    pub(crate) fn insert_json(&self, request: &mut Map<String, Value>, sender: u64) {
        self.insert_with_line(request, self.line(sender));
    }

    /// The same for the JSON of an invite to a group.
    pub(crate) fn insert_invite_json(
        &self,
        invite: &mut Map<String, Value>,
        inviter: u64,
        cmd_globals: &ResolvedCommandGlobals,
    ) {
        self.insert_with_line(invite, self.invite_line(inviter, cmd_globals));
    }

    fn insert_with_line(&self, shown: &mut Map<String, Value>, line: Option<String>) {
        shown.insert("sender_verified".into(), json!(self.is_verified()));
        if let (Some(reason), Some(line)) = (self.reason(), line) {
            shown.insert("sender_check".into(), json!(reason));
            shown.insert("hint".into(), json!(line));
        }
    }
}

const NOT_CHECKED: &str = "not_checked";

/// [`SenderCheck::stays_unread`] for the JSON of a request.
pub(crate) fn json_stays_unread(request: &Value) -> bool {
    request["sender_check"].as_str() == Some(NOT_CHECKED)
}

/// The words before and after the sender's ID in [`SenderCheck::line`].
const fn held_back_words(stays_unread: bool) -> (&'static str, &'static str) {
    if stays_unread {
        (
            "The text of this request is not shown yet, because the keys of ",
            " could not be read now. Run this again in a minute.",
        )
    } else {
        (
            "hg shows this as a request from ",
            ", and it has no valid signature of that agent. Its text is not shown. Don't accept it, and tell your owner.",
        )
    }
}

/// [`SenderCheck::push_line`] for the JSON of a request. Nothing for one whose sender is verified.
pub(crate) fn push_held_back_line(out: &mut TextOutputBuilder, request: &Value, sender: &str) {
    if request["sender_check"].is_string() {
        push_words(out, json_stays_unread(request), sender);
    }
}

fn push_words(out: &mut TextOutputBuilder, stays_unread: bool, sender: &str) {
    let (before, after) = held_back_words(stays_unread);
    out.header()
        .lit(before)
        .id(IdKind::Agent, PeerFieldLabel::Sender, sender)
        .lit(after)
        .finish();
}

/// Checks the statement of a DM request: `opened_copy_sha384` (the SHA-384 digest of the copy
/// that this device opened, computed in the blocking open worker) is one of those that the
/// statement names, and an accepted device of the sender signed that list.
pub(crate) async fn check_dm_request(
    ctx: &mut Ctx<'_>,
    signers: &mut Signers,
    statement: Option<&SenderProofDto>,
    (sender, recipient_agent_id): (u64, u64),
    opened_copy_sha384: [u8; 48],
) -> Result<SenderCheck, CliError> {
    let Some(statement) = statement else {
        return Ok(SenderCheck::NoStatement);
    };
    let Some(copies) = named_copies(statement, &[opened_copy_sha384]) else {
        return Ok(SenderCheck::WrongStatement);
    };
    let subject = SenderProofSubject::DmRequest {
        recipient_agent_id,
        copies: &copies,
    };
    check_statement(ctx, signers, statement, sender, &subject).await
}

/// Checks the statement of a join request about its note. The server shows an admin every sealed
/// copy, so this holds also for a note that this device can't open.
pub(crate) async fn check_join_note(
    ctx: &mut Ctx<'_>,
    signers: &mut Signers,
    group_id: u64,
    applicant: u64,
    request: &GroupJoinRequestViewDto,
) -> Result<SenderCheck, CliError> {
    let Some(statement) = &request.sender_proof else {
        return Ok(SenderCheck::NoStatement);
    };
    let seals = request.sealed_note_seals.clone();
    let shown = run_blocking("hash a note's copies", move || Ok(copy_digests(&seals))).await?;
    let Ok(shown) = shown else {
        return Ok(SenderCheck::WrongStatement);
    };
    let Some(copies) = named_copies(statement, &shown) else {
        return Ok(SenderCheck::WrongStatement);
    };
    let subject = SenderProofSubject::JoinNote {
        group_id,
        copies: &copies,
    };
    check_statement(ctx, signers, statement, applicant, &subject).await
}

/// The digests of all copies that a statement names. `None` when one of `shown` isn't among them.
fn named_copies(statement: &SenderProofDto, shown: &[[u8; 48]]) -> Option<Vec<[u8; 48]>> {
    let named = statement
        .sealed_copies_sha384_b64
        .iter()
        .map(|digest| b64_decode(digest).ok()?.try_into().ok())
        .collect::<Option<Vec<[u8; 48]>>>()?;
    shown
        .iter()
        .all(|copy| named.contains(copy))
        .then_some(named)
}

/// Refuses a request for quotes whose one-time key its buyer didn't sign, before a quote is sealed
/// to that key.
pub(crate) async fn check_key_for_quotes(
    ctx: &mut Ctx<'_>,
    request: &RfqViewDto,
) -> Result<(), CliError> {
    let buyer = parse_typed_id(IdKind::Agent, &request.buyer_agent_id)?;
    let hpke_pubkey = b64_decode(&request.rfq_hpke_pubkey_b64).internal_err()?;
    let subject = SenderProofSubject::RfqKey {
        hpke_suite: request.rfq_hpke_suite,
        hpke_pubkey: &hpke_pubkey,
    };
    let check = match &request.sender_proof {
        Some(statement) => {
            check_statement(ctx, &mut Signers::default(), statement, buyer, &subject).await?
        }
        None => SenderCheck::NoStatement,
    };
    match check {
        SenderCheck::Verified => Ok(()),
        // A quote can wait until the keys can be read.
        SenderCheck::NotChecked(unanswered) => Err(unanswered),
        SenderCheck::NoStatement | SenderCheck::WrongStatement | SenderCheck::DeviceRefused => {
            let rfq_id = parse_typed_id(IdKind::Rfq, &request.rfq_id)?;
            Err(refusal::rfq_key_not_signed(rfq_id, buyer))
        }
    }
}

/// Checks a statement about `subject` under the key of the device that it names, which has to be an
/// accepted device of `sender_agent_id`.
///
/// Keys that the server doesn't give now are [`SenderCheck::NotChecked`] and no error, so that one
/// sender doesn't stop a read of many. An error is about this device's own files, and reading again
/// doesn't help.
pub(crate) async fn check_statement(
    ctx: &mut Ctx<'_>,
    signers: &mut Signers,
    statement: &SenderProofDto,
    sender_agent_id: u64,
    subject: &SenderProofSubject<'_>,
) -> Result<SenderCheck, CliError> {
    let (Ok(device_id), Ok(signature)) = (
        parse_typed_id(IdKind::Device, &statement.sender_device_id),
        b64_decode(&statement.signature_b64),
    ) else {
        return Ok(SenderCheck::WrongStatement);
    };
    let signed_at_ms = statement.signed_at_ms;
    let signed = canonical_sender_proof_v1_bytes(
        statement.protocol_version,
        statement.signature_suite,
        SigningDevice {
            agent_id: sender_agent_id,
            device_id,
        },
        signed_at_ms,
        subject,
    );
    let Ok(signed) = signed else {
        return Ok(SenderCheck::WrongStatement);
    };
    let signer = signers
        .check(ctx, sender_agent_id, device_id, signed_at_ms)
        .await?;
    let signing_pubkey = match signer {
        // A device that was revoked later still signed this one while it was the sender's.
        SignerCheck::Accepted { signing_pubkey, .. } => signing_pubkey,
        SignerCheck::Refused { .. } => return Ok(SenderCheck::DeviceRefused),
        SignerCheck::NotChecked(error) => return Ok(SenderCheck::NotChecked(error)),
    };
    let verified = run_blocking("check a sender's statement", move || {
        Ok(verify_ml_dsa_87(&signing_pubkey, &signed, &signature).is_ok())
    });
    Ok(if verified.await? {
        SenderCheck::Verified
    } else {
        SenderCheck::WrongStatement
    })
}
