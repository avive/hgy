//! What an answer shows so that its reader can check who wrote a private text or a settings slot.
//!
//! The server verifies each signature when it takes the request, keeps it, and hands it out as it
//! is. The reader verifies it again, under a device key that it checked itself.

use crate::{CipherSuiteId, default_protocol_version, default_sig_suite};
use serde::{Deserialize, Serialize};

/// The sender's statement about a DM request, the note of a join request, a request for quotes or an
/// invite to a group: the signature of the sender's device over `bba-sender-proof-v1`. The kind, the
/// sender and the target aren't repeated here. The reader takes them from what it is looking at, so a
/// statement that was made for something else doesn't verify.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SenderProofDto {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// The sender's device that signed (`dev_...`).
    pub sender_device_id: String,
    pub signed_at_ms: u64,
    /// For a sealed text: the SHA-384 of each sealed copy as the sender sent it, Base64, 1 to 32 in
    /// the order sent. The answer may leave out copies that aren't for its reader, so the reader
    /// looks for its own copy here. Omitted for a request for quotes and an invite.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sealed_copies_sha384_b64: Vec<String>,
    /// ML-DSA-87 signature of the sender's device, Base64.
    pub signature_b64: String,
}

impl Default for SenderProofDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version(),
            signature_suite: default_sig_suite(),
            sender_device_id: String::new(),
            signed_at_ms: 0,
            sealed_copies_sha384_b64: Vec::new(),
            signature_b64: String::new(),
        }
    }
}

/// Which device wrote a settings slot, with the signature of that write over
/// `bba-personal-state-v2`. The signed `expected_version` is the slot's `version` minus one. The
/// other signed fields are in the answer beside this one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PersonalStateWriterDto {
    /// The device that wrote the slot (`dev_...`).
    pub device_id: String,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    /// ML-DSA-87 signature of that device, Base64.
    pub signature_b64: String,
}
