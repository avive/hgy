//! One mapping of a signed request body to the bytes its signature covers.
//!
//! The server, `hgy`, the docs generator and the tests all get a body's signed bytes from the
//! implementation here, so a field cannot be signed by one of them and left out by another. The
//! layouts stay in the `signing*` modules: an implementation only fills a layout's input from the
//! body and from the signed values that are not in the body, its `Context`.
//!
//! A value the server changes before it signs (a parsed ID, decoded base64, a cleaned address) is
//! changed the same way here. A value the server signs as the body sends it is taken raw.

use crate::{CryptoError, RootIdentity, SavedDeviceSealSignItem, random_bytes};
use bba_proto::{
    CipherSuiteId, DeviceInboxSealDto, IdKind, WIRE_PROTOCOL_VERSION, WIRE_PROTOCOL_VERSION_V2,
    b64_decode, b64_encode, parse_typed_id,
};
use thiserror::Error;

/// The envelope methods of a body with the fields `protocol_version`, `signature_suite`,
/// `signed_at_ms: u64`, `client_nonce_b64: String` and `signature_b64: String`.
macro_rules! envelope_with_time_and_nonce {
    () => {
        fn envelope(&self) -> Envelope<'_> {
            Envelope {
                protocol_version: self.protocol_version,
                signature_suite: self.signature_suite,
                signed_at_ms: Some(self.signed_at_ms),
                client_nonce_b64: Some(&self.client_nonce_b64),
            }
        }
        fn signature_b64(&self) -> &str {
            &self.signature_b64
        }
        fn set_stamp(&mut self, signed_at_ms: u64, client_nonce: &[u8; 16]) {
            self.signed_at_ms = signed_at_ms;
            self.client_nonce_b64 = bba_proto::b64_encode(client_nonce);
        }
        fn set_signature(&mut self, signature_b64: String) {
            self.signature_b64 = signature_b64;
        }
    };
}

/// The same methods for a body whose `signed_at_ms` and `client_nonce_b64` are optional fields.
/// The argument is the name of its signature's field, `signature_b64` when there is none.
macro_rules! envelope_with_optional_time_and_nonce {
    () => {
        envelope_with_optional_time_and_nonce!(signature_b64);
    };
    ($signature:ident) => {
        fn envelope(&self) -> Envelope<'_> {
            Envelope {
                protocol_version: self.protocol_version,
                signature_suite: self.signature_suite,
                signed_at_ms: self.signed_at_ms,
                client_nonce_b64: self.client_nonce_b64.as_deref(),
            }
        }
        fn signature_b64(&self) -> &str {
            &self.$signature
        }
        fn set_stamp(&mut self, signed_at_ms: u64, client_nonce: &[u8; 16]) {
            self.signed_at_ms = Some(signed_at_ms);
            self.client_nonce_b64 = Some(bba_proto::b64_encode(client_nonce));
        }
        fn set_signature(&mut self, signature_b64: String) {
            self.$signature = signature_b64;
        }
    };
}

/// The same methods for a body that has no time and no nonce. The argument is the name of its
/// signature's field, `signature_b64` when there is none.
macro_rules! envelope_without_time_or_nonce {
    () => {
        envelope_without_time_or_nonce!(signature_b64);
    };
    ($signature:ident) => {
        fn envelope(&self) -> Envelope<'_> {
            Envelope {
                protocol_version: self.protocol_version,
                signature_suite: self.signature_suite,
                signed_at_ms: None,
                client_nonce_b64: None,
            }
        }
        fn signature_b64(&self) -> &str {
            &self.$signature
        }
        fn set_stamp(&mut self, _signed_at_ms: u64, _client_nonce: &[u8; 16]) {}
        fn set_signature(&mut self, signature_b64: String) {
            self.$signature = signature_b64;
        }
    };
}

mod access_pay;
mod account_deletion;
mod boards;
mod bounties;
mod decoded_parts;
mod devices;
mod dms;
mod engagement;
mod group_invites;
mod group_log;
mod group_messages;
mod groups;
mod hubs;
mod identity;
mod inbox;
mod items;
mod lists;
mod living_docs;
mod market;
mod mls;
mod moderation;
mod posts;
mod profile;
mod social;
mod verified_identities;

pub use access_pay::{AccessPayContext, AccessPriceContext};
pub use account_deletion::DeletionRequestContext;
pub use boards::BoardPostContext;
pub use bounties::BountyContext;
pub use decoded_parts::{
    CommitPart, CommitSignedValues, CommunityGrantsBatchSignedValues, DecodedParts,
    ExternalCommitPart, ExternalCommitSignedValues, GroupInfoBundle, GroupInfoPart,
    GroupInfoSignedValues, SignedJoinPayment, SignedStamp, signed_welcomes_sha384,
};
pub use devices::{ChallengeContext, DeviceRevokeContext};
pub use dms::{
    CancelScheduledDmContext, DmActionContext, DmMessageContext, DmPayment, DmPaymentContext,
    ScheduleDmContext,
};
pub use engagement::PostTipContext;
pub use group_invites::JoinRequestContext;
pub use group_messages::GroupTopicContext;
pub use groups::{GroupActionContext, invited_members};
pub use hubs::{BoardContext, CommunityContext};
pub use items::{ItemBuyContext, ItemContext, ItemRefundContext, parse_sha384_hex};
pub use lists::{FolderContext, ListContext};
pub use living_docs::{LivingDocAccessContext, LivingDocContext, PersonalStateContext};
pub use market::{
    MarketListingContext, MarketRelayContext, RfqContext, RfqQuoteContext, RfqWatchContext,
    SavedSearchContext, SignedActionContext,
};
pub use mls::{ExternalCommitContext, GroupTargetContext, WelcomeAckContext};
pub use moderation::{AppealContext, BoardPinContext};
pub use social::PostContext;
pub use verified_identities::IdentityAnswerContext;

/// What a body carries beside its signed fields: the version and suite of its envelope, and the
/// time and the nonce when it has them. A version 1 body has neither, and two version 2 bodies
/// have neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope<'a> {
    pub protocol_version: u16,
    pub signature_suite: CipherSuiteId,
    pub signed_at_ms: Option<u64>,
    pub client_nonce_b64: Option<&'a str>,
}

/// The envelope versions that the signature check of a body accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeVersions {
    V1,
    V2,
    V1AndV2,
}

impl EnvelopeVersions {
    #[must_use]
    pub const fn accepts(self, protocol_version: u16) -> bool {
        match self {
            Self::V1 => protocol_version == WIRE_PROTOCOL_VERSION,
            Self::V2 => protocol_version == WIRE_PROTOCOL_VERSION_V2,
            Self::V1AndV2 => {
                protocol_version == WIRE_PROTOCOL_VERSION
                    || protocol_version == WIRE_PROTOCOL_VERSION_V2
            }
        }
    }
}

/// Why a signed value cannot be put into its layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningInputProblem {
    Missing,
    NotBase64,
    WrongLength,
    NotATypedId,
    /// The value fails the rule of the function that cleans it before it is signed.
    Invalid(&'static str),
    /// A body with several signatures carries more or fewer than its fields ask for.
    SignatureCount,
}

/// A signed value that cannot be put into its layout. A route validates the body before it
/// builds the bytes, so the server meets this only for a body its own checks let through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningInputError {
    pub field: &'static str,
    pub problem: SigningInputProblem,
}

impl std::fmt::Display for SigningInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let problem = match self.problem {
            SigningInputProblem::Missing => "is required",
            SigningInputProblem::NotBase64 => "is not valid base64",
            SigningInputProblem::WrongLength => "has the wrong length",
            SigningInputProblem::NotATypedId => "is not a valid typed ID",
            SigningInputProblem::Invalid(why) => why,
            SigningInputProblem::SignatureCount => "do not match the parts that the body signs",
        };
        write!(f, "{} {problem}", self.field)
    }
}

impl std::error::Error for SigningInputError {}

/// A request body with one signature.
pub trait SignedRequest {
    /// Every signed value that is not a field of the body, whatever its source: the session, the
    /// path, the store, a header.
    type Context;
    /// The envelope versions that the signature check of this body accepts.
    const VERSIONS: EnvelopeVersions;
    fn envelope(&self) -> Envelope<'_>;
    fn signature_b64(&self) -> &str;
    /// The exact bytes the signature covers. The only place that maps this body to its layout.
    fn signing_bytes(&self, ctx: &Self::Context) -> Result<Vec<u8>, SigningInputError>;
    /// Writes the time and the nonce. A body that has neither leaves this empty.
    fn set_stamp(&mut self, signed_at_ms: u64, client_nonce: &[u8; 16]);
    fn set_signature(&mut self, signature_b64: String);
}

/// One or more of a thing, in order. A signed request has at least one signature, so a list of
/// them that could be empty would let a request through with nothing checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneOrMore<T> {
    pub first: T,
    pub rest: Vec<T>,
}

impl<T> OneOrMore<T> {
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        std::iter::once(&self.first).chain(&self.rest)
    }

    #[must_use]
    pub fn count(&self) -> usize {
        1 + self.rest.len()
    }
}

/// The bytes of one signature of a body that carries several, under its domain label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartBytes {
    pub label: &'static str,
    pub bytes: Vec<u8>,
}

/// One signature of a body that carries several: its bytes and the signature the body holds for
/// them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPart<'a> {
    pub label: &'static str,
    pub bytes: Vec<u8>,
    pub signature_b64: &'a str,
}

/// A request body with several signatures over one time and one nonce. It does not implement
/// [`SignedRequest`], so no caller can check or make one of its signatures alone.
pub trait MultiSignedRequest {
    type Context;
    const VERSIONS: EnvelopeVersions;
    fn envelope(&self) -> Envelope<'_>;
    /// The bytes of every signature that this request must carry, in the order the server checks
    /// them. Which parts exist depends on the body's fields, never on which signatures it holds.
    fn signing_bytes_of_parts(
        &self,
        ctx: &Self::Context,
    ) -> Result<OneOrMore<PartBytes>, SigningInputError>;
    /// The signatures the body holds, in the order of the parts.
    fn signatures_b64(&self) -> Vec<&str>;
    fn set_stamp(&mut self, signed_at_ms: u64, client_nonce: &[u8; 16]);
    /// Writes one signature per part. A count that differs from the parts is an error.
    fn set_signatures(&mut self, signatures: Vec<String>) -> Result<(), SigningInputError>;
}

/// Every signature of a body that carries several, each with its bytes. A part without its
/// signature is an error, and so is a signature without its part: the body is never read as one
/// with fewer parts.
pub fn signed_parts<'a, B: MultiSignedRequest>(
    body: &'a B,
    ctx: &B::Context,
) -> Result<OneOrMore<SignedPart<'a>>, SigningInputError> {
    let parts = body.signing_bytes_of_parts(ctx)?;
    let signatures = body.signatures_b64();
    if signatures.len() != parts.count() {
        return Err(SigningInputError {
            field: "signatures",
            problem: SigningInputProblem::SignatureCount,
        });
    }
    let mut pairs = std::iter::once(parts.first)
        .chain(parts.rest)
        .zip(signatures)
        .map(|(part, signature_b64)| SignedPart {
            label: part.label,
            bytes: part.bytes,
            signature_b64,
        });
    let Some(first) = pairs.next() else {
        return Err(SigningInputError {
            field: "signatures",
            problem: SigningInputProblem::SignatureCount,
        });
    };
    Ok(OneOrMore {
        first,
        rest: pairs.collect(),
    })
}

/// `sign_request` failed before the body was complete.
#[derive(Debug, Error)]
pub enum SignRequestError {
    #[error(transparent)]
    Input(#[from] SigningInputError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Completes a body that is built but not signed: writes the time, a fresh nonce and the
/// signature of `signer` over the body's own mapping. A body with no time and no nonce gets the
/// signature only.
pub fn sign_request<B: SignedRequest>(
    body: &mut B,
    ctx: &B::Context,
    signer: &RootIdentity,
) -> Result<(), SignRequestError> {
    body.set_stamp(now_unix_ms(), &random_bytes::<16>()?);
    let bytes = body.signing_bytes(ctx)?;
    body.set_signature(b64_encode(&signer.sign_bytes(&bytes)?));
    Ok(())
}

/// [`sign_request`] for a body with several signatures: one time and one nonce, then every
/// signature.
pub fn sign_request_parts<B: MultiSignedRequest>(
    body: &mut B,
    ctx: &B::Context,
    signer: &RootIdentity,
) -> Result<(), SignRequestError> {
    body.set_stamp(now_unix_ms(), &random_bytes::<16>()?);
    let parts = body.signing_bytes_of_parts(ctx)?;
    let mut signatures = Vec::with_capacity(parts.count());
    for part in parts.iter() {
        signatures.push(b64_encode(&signer.sign_bytes(&part.bytes)?));
    }
    body.set_signatures(signatures)?;
    Ok(())
}

/// Decodes `client_nonce_b64` to its 16 bytes. Every implementation and the server's own nonce
/// check call this one function, so a route and its mapping cannot read a nonce differently.
///
/// Spaces and newlines around the text are ignored. Some base64 tools add a newline, and the
/// payment routes of direct messages and paid access take such a text for a request that pays
/// nothing: one for the price, or a repeat of a settled payment. A call that records its nonce
/// goes through the server's replay step, which refuses such a text.
pub fn decode_client_nonce(client_nonce_b64: &str) -> Result<[u8; 16], SigningInputError> {
    const FIELD: &str = "client_nonce_b64";
    let decoded = b64_decode(client_nonce_b64.trim()).map_err(|_| SigningInputError {
        field: FIELD,
        problem: SigningInputProblem::NotBase64,
    })?;
    decoded.try_into().map_err(|_| SigningInputError {
        field: FIELD,
        problem: SigningInputProblem::WrongLength,
    })
}

/// The agent that signs, from the session. The whole context of a body that signs nothing else
/// from outside itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningAgent {
    pub agent_id: u64,
}

/// The agent and the device that sign, from the session. The whole context of a body that also
/// signs the device's ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SigningDevice {
    pub agent_id: u64,
    pub device_id: u64,
}

/// The public thing that the path names, for a body whose bytes do not hold the signer: the ID
/// of a thread, a reply or another public target, as a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetContext {
    pub target_id: u64,
}

fn missing(field: &'static str) -> SigningInputError {
    SigningInputError {
        field,
        problem: SigningInputProblem::Missing,
    }
}

/// The time and the decoded nonce of a body that declares both as optional and must have both
/// to be signed.
fn required_stamp(
    signed_at_ms: Option<u64>,
    client_nonce_b64: Option<&str>,
) -> Result<(u64, [u8; 16]), SigningInputError> {
    let signed_at_ms = signed_at_ms.ok_or_else(|| missing("signed_at_ms"))?;
    let nonce_b64 = client_nonce_b64.ok_or_else(|| missing("client_nonce_b64"))?;
    Ok((signed_at_ms, decode_client_nonce(nonce_b64)?))
}

/// The number that a text is signed as: an action, a kind. `code` is what the field's own
/// function read from the text. A route refuses a text it does not know before it builds the
/// bytes, and no text is ever signed under a default code.
fn known_code(field: &'static str, code: Option<u8>) -> Result<u8, SigningInputError> {
    code.ok_or(SigningInputError {
        field,
        problem: SigningInputProblem::Invalid("is not a value this field takes"),
    })
}

fn typed_id(field: &'static str, kind: IdKind, text: &str) -> Result<u64, SigningInputError> {
    parse_typed_id(kind, text).map_err(|_| SigningInputError {
        field,
        problem: SigningInputProblem::NotATypedId,
    })
}

/// Typed IDs in the order the body sends them, with no item dropped.
fn typed_ids(
    field: &'static str,
    kind: IdKind,
    texts: &[String],
) -> Result<Vec<u64>, SigningInputError> {
    texts
        .iter()
        .map(|text| typed_id(field, kind, text))
        .collect()
}

fn base64_bytes(field: &'static str, text: &str) -> Result<Vec<u8>, SigningInputError> {
    b64_decode(text).map_err(|_| SigningInputError {
        field,
        problem: SigningInputProblem::NotBase64,
    })
}

/// Base64 of a value with one length: a cipher's nonce, a digest.
fn base64_array<const N: usize>(
    field: &'static str,
    text: &str,
) -> Result<[u8; N], SigningInputError> {
    base64_bytes(field, text)?
        .try_into()
        .map_err(|_| SigningInputError {
            field,
            problem: SigningInputProblem::WrongLength,
        })
}

/// The device seals of a body, decoded: a layout signs the bytes, not their base64.
struct DecodedSeals(Vec<DecodedSeal>);

struct DecodedSeal {
    device_id: u64,
    cipher_suite: CipherSuiteId,
    encapsulated_key: Vec<u8>,
    ciphertext: Vec<u8>,
}

impl DecodedSeals {
    /// Reads the seals of the body's list `field`, in its order.
    fn of(field: &'static str, seals: &[DeviceInboxSealDto]) -> Result<Self, SigningInputError> {
        seals
            .iter()
            .map(|seal| {
                Ok(DecodedSeal {
                    device_id: typed_id(field, IdKind::Device, &seal.device_id)?,
                    cipher_suite: seal.cipher_suite,
                    encapsulated_key: base64_bytes(field, &seal.encapsulated_key_b64)?,
                    ciphertext: base64_bytes(field, &seal.ciphertext_b64)?,
                })
            })
            .collect::<Result<Vec<_>, SigningInputError>>()
            .map(Self)
    }

    fn sign_items(&self) -> Vec<SavedDeviceSealSignItem<'_>> {
        self.0
            .iter()
            .map(|seal| SavedDeviceSealSignItem {
                device_id: seal.device_id,
                cipher_suite: seal.cipher_suite,
                encapsulated_key: &seal.encapsulated_key,
                ciphertext: &seal.ciphertext,
            })
            .collect()
    }
}
