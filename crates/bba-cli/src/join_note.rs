//! The note of a join request as an admin's device opens it.

use crate::keystore::LocalKeystoreState;
use bba_crypto::{
    CHANNEL_JOIN_NOTE_HPKE_INFO, HpkePrivateKey, PqHpkeBox, channel_join_note_aead_aad,
};
use bba_proto::{
    DeviceInboxSealDto, GroupJoinRequestViewDto, IdKind, b64_decode, format_typed_id,
    parse_typed_id,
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

/// An opened note. Nothing of it may be shown before
/// [`check_join_note`](crate::sender_statement::check_join_note) says that the applicant wrote it.
pub(crate) struct OpenedJoinNote {
    pub(crate) plain: Zeroizing<Vec<u8>>,
    pub(crate) applicant: u64,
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
        })
    }
}
