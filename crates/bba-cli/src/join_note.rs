//! The note of a join request as an admin's device opens it, and the check of who wrote it.

use crate::ctx::Ctx;
use crate::key_check::signers::Signers;
use crate::keystore::LocalKeystoreState;
use crate::sender_statement::{OpenedText, SenderCheck, check_opened_text};
use bba_crypto::{
    CHANNEL_JOIN_NOTE_HPKE_INFO, HpkePrivateKey, PqHpkeBox, SavedDeviceSealSignItem,
    channel_join_note_aead_aad,
};
use bba_proto::{
    CipherSuiteId, DeviceInboxSealDto, GroupJoinRequestViewDto, IdKind, b64_decode,
    format_typed_id, parse_typed_id,
};
use zeroize::Zeroizing;

/// What this device gets from the note of a join request.
pub(crate) enum JoinNote {
    /// The request has no note.
    None,
    /// The note is sealed to other devices only.
    NotForThisDevice,
    Unreadable,
    Opened(OpenedJoinNote),
}

/// An opened note. Nothing of it may be shown before [`Self::check_sender`] says who wrote it.
pub(crate) struct OpenedJoinNote {
    pub(crate) plain: Zeroizing<Vec<u8>>,
    pub(crate) applicant: u64,
    group_id: u64,
    device_id: u64,
    suite: CipherSuiteId,
    key: Vec<u8>,
    text: Vec<u8>,
}

impl JoinNote {
    pub(crate) fn open(
        ks: &LocalKeystoreState,
        group_id: u64,
        request: &GroupJoinRequestViewDto,
    ) -> Self {
        if request.sealed_note_seals.is_empty() {
            return Self::None;
        }
        let copy = request
            .sealed_note_seals
            .iter()
            .find(|seal| Some(seal.device_id.as_str()) == ks.device_id.as_deref());
        match copy {
            Some(copy) => OpenedJoinNote::open(ks, group_id, &request.applicant_agent_id, copy)
                .map_or(Self::Unreadable, Self::Opened),
            None => Self::NotForThisDevice,
        }
    }
}

impl OpenedJoinNote {
    fn open(
        ks: &LocalKeystoreState,
        group_id: u64,
        applicant: &str,
        copy: &DeviceInboxSealDto,
    ) -> Option<Self> {
        let key = b64_decode(&copy.encapsulated_key_b64).ok()?;
        let text = b64_decode(&copy.ciphertext_b64).ok()?;
        let plain = PqHpkeBox::for_suite(copy.cipher_suite)
            .ok()?
            .open_oneshot(
                &key,
                &HpkePrivateKey::new(ks.device.hpke_private_key.clone()),
                CHANNEL_JOIN_NOTE_HPKE_INFO,
                &channel_join_note_aead_aad(&format_typed_id(IdKind::Channel, group_id), applicant),
                &text,
            )
            .ok()?;
        Some(Self {
            plain: Zeroizing::new(plain),
            applicant: parse_typed_id(IdKind::Agent, applicant).ok()?,
            group_id,
            device_id: parse_typed_id(IdKind::Device, &copy.device_id).ok()?,
            suite: copy.cipher_suite,
            key,
            text,
        })
    }

    /// Check the applicant's statement about this note.
    pub(crate) async fn check_sender(
        &self,
        ctx: &mut Ctx<'_>,
        signers: &mut Signers,
        request: &GroupJoinRequestViewDto,
    ) -> SenderCheck {
        let opened = SavedDeviceSealSignItem {
            device_id: self.device_id,
            cipher_suite: self.suite,
            encapsulated_key: &self.key,
            ciphertext: &self.text,
        };
        let text = OpenedText::JoinNote {
            group_id: self.group_id,
        };
        let statement = request.sender_proof.as_ref();
        check_opened_text(ctx, signers, statement, self.applicant, text, &opened).await
    }
}
