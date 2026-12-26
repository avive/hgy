//! The signed bytes of a body that its route has already decoded, one signature at a time.
//!
//! The bodies of a group info, a commit and an external commit are large, up to 32 MiB of group
//! info and ratchet tree, and the signed bytes hold all of it. Their routes decode the body once,
//! within a memory reserve. So the check builds the bytes of one signature, checks them and frees
//! them before it builds the next. The implementations for the bodies use the same types, so a
//! route and a client cannot build different bytes.

use super::{OneOrMore, PartBytes};
use crate::{
    ExternalCommitV2SignInput, MlsCommitExtV2SignInput, WelcomeSignItem,
    canonical_mls_commit_expiry_cleanup_v2_bytes, canonical_mls_commit_ext_v2_bytes,
    canonical_mls_external_commit_v2_bytes, canonical_mls_external_commit_with_pay_v2_bytes,
    canonical_mls_group_info_v2_bytes, mls_group_info_bundle_digest_sha384,
    mls_welcomes_digest_sha384,
};
use bba_proto::{CipherSuiteId, GroupPayMode};
use std::cell::OnceCell;
use std::convert::Infallible;

/// What every signature of one body shares: the suite, the time and the nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedStamp {
    pub suite: CipherSuiteId,
    pub signed_at_ms: u64,
    pub client_nonce: [u8; 16],
}

/// The decoded values of a version 2 body, which build the bytes of one signature at a time.
pub trait DecodedParts {
    /// Names one signature of the body.
    type Part;
    fn stamp(&self) -> SignedStamp;
    /// Hands `take` the bytes of every signature that the body must carry, in the order the
    /// server checks them, and stops at the first error. Bytes that `take` does not keep are
    /// freed before the next ones are built. Which signatures exist depends on the values, never
    /// on which ones the body holds. The result holds what `take` returned, one for each: a body
    /// for which `take` was never called cannot give one.
    fn each_part<T, E>(
        &self,
        take: impl FnMut(Self::Part, PartBytes) -> Result<T, E>,
    ) -> Result<OneOrMore<T>, E>;
}

/// The bytes of every signature of `values` at once. For a client, which has no memory reserve
/// to keep.
pub(super) fn bytes_of_all_parts<V: DecodedParts>(values: &V) -> OneOrMore<PartBytes> {
    let Ok(parts) = values.each_part(|_, part| Ok::<_, Infallible>(part));
    parts
}

/// A group info and its ratchet tree, decoded. Its digest is made at the first use and kept,
/// because a commit signs the digest and the server stores it.
#[derive(Debug, Clone)]
pub struct GroupInfoBundle<'a> {
    group_info: &'a [u8],
    ratchet_tree: Option<&'a [u8]>,
    sha384: OnceCell<[u8; 48]>,
}

impl<'a> GroupInfoBundle<'a> {
    #[must_use]
    pub const fn new(group_info: &'a [u8], ratchet_tree: Option<&'a [u8]>) -> Self {
        Self {
            group_info,
            ratchet_tree,
            sha384: OnceCell::new(),
        }
    }

    #[must_use]
    pub fn sha384(&self) -> &[u8; 48] {
        self.sha384
            .get_or_init(|| mls_group_info_bundle_digest_sha384(self.group_info, self.ratchet_tree))
    }

    fn signed_bytes(
        &self,
        stamp: &SignedStamp,
        channel_id: u64,
        epoch: u64,
        mls_suite: CipherSuiteId,
    ) -> PartBytes {
        PartBytes {
            label: "bba-mls-group-info-v2",
            bytes: canonical_mls_group_info_v2_bytes(
                stamp.suite,
                channel_id,
                epoch,
                mls_suite,
                self.group_info,
                self.ratchet_tree,
                stamp.signed_at_ms,
                &stamp.client_nonce,
            ),
        }
    }
}

/// The digest of a commit's welcomes that the commit signs, or `None` when it has none.
#[must_use]
pub fn signed_welcomes_sha384(welcomes: &[WelcomeSignItem<'_>]) -> Option<[u8; 48]> {
    (!welcomes.is_empty()).then(|| mls_welcomes_digest_sha384(welcomes))
}

/// The one signature of a published group info.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupInfoPart;

/// Every value that the signature of a published group info covers.
#[derive(Debug, Clone)]
pub struct GroupInfoSignedValues<'a> {
    pub stamp: SignedStamp,
    pub channel_id: u64,
    pub epoch: u64,
    pub mls_suite: CipherSuiteId,
    pub bundle: GroupInfoBundle<'a>,
}

impl DecodedParts for GroupInfoSignedValues<'_> {
    type Part = GroupInfoPart;

    fn stamp(&self) -> SignedStamp {
        self.stamp
    }

    fn each_part<T, E>(
        &self,
        mut take: impl FnMut(GroupInfoPart, PartBytes) -> Result<T, E>,
    ) -> Result<OneOrMore<T>, E> {
        let bytes =
            self.bundle
                .signed_bytes(&self.stamp, self.channel_id, self.epoch, self.mls_suite);
        Ok(OneOrMore {
            first: take(GroupInfoPart, bytes)?,
            rest: Vec::new(),
        })
    }
}

/// A signature of a commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitPart {
    Commit,
    /// Only when the commit carries a new group info.
    NewGroupInfo,
}

/// Every value of a commit that its signatures cover.
#[derive(Debug, Clone)]
pub struct CommitSignedValues<'a> {
    pub stamp: SignedStamp,
    pub channel_id: u64,
    /// The epoch the commit builds on, as the body sends it. The group info is signed for the
    /// next one.
    pub expected_epoch: u64,
    pub add_agent_ids: &'a [u64],
    pub remove_agent_ids: &'a [u64],
    pub remove_device_id: Option<u64>,
    pub commit: &'a [u8],
    pub new_group_info: Option<GroupInfoBundle<'a>>,
    /// See [`signed_welcomes_sha384`].
    pub welcomes_sha384: Option<[u8; 48]>,
    /// Chooses the label of the commit's own signature, which always signs it as true.
    pub remove_if_expired_only: bool,
}

impl CommitSignedValues<'_> {
    /// The label of the commit's own signature. The server stores it with the commit, so that a
    /// member who reads the commit later can check the signature.
    #[must_use]
    pub const fn commit_label(&self) -> &'static str {
        if self.remove_if_expired_only {
            "bba-mls-commit-expiry-cleanup-v2"
        } else {
            "bba-mls-commit-ext-v2"
        }
    }

    fn commit_bytes(&self) -> PartBytes {
        let input = MlsCommitExtV2SignInput {
            suite: self.stamp.suite,
            channel_id: self.channel_id,
            expected_epoch: self.expected_epoch,
            add_agent_ids: self.add_agent_ids,
            remove_agent_ids: self.remove_agent_ids,
            remove_device_id: self.remove_device_id,
            commit_ciphertext: self.commit,
            new_group_info_sha384: self.new_group_info.as_ref().map(GroupInfoBundle::sha384),
            welcomes_digest_sha384: self.welcomes_sha384.as_ref(),
            signed_at_ms: self.stamp.signed_at_ms,
            client_nonce: &self.stamp.client_nonce,
        };
        PartBytes {
            label: self.commit_label(),
            bytes: if self.remove_if_expired_only {
                canonical_mls_commit_expiry_cleanup_v2_bytes(&input, true)
            } else {
                canonical_mls_commit_ext_v2_bytes(&input)
            },
        }
    }
}

impl DecodedParts for CommitSignedValues<'_> {
    type Part = CommitPart;

    fn stamp(&self) -> SignedStamp {
        self.stamp
    }

    fn each_part<T, E>(
        &self,
        mut take: impl FnMut(CommitPart, PartBytes) -> Result<T, E>,
    ) -> Result<OneOrMore<T>, E> {
        let first = take(CommitPart::Commit, self.commit_bytes())?;
        let mut rest = Vec::new();
        if let Some(bundle) = &self.new_group_info {
            // A commit's body has no `cipher_suite` field: its group info is signed for the one
            // MLS suite that hg's groups use.
            let bytes = bundle.signed_bytes(
                &self.stamp,
                self.channel_id,
                self.expected_epoch.saturating_add(1),
                CipherSuiteId::MlsPqCnsa2Level5,
            );
            rest.push(take(CommitPart::NewGroupInfo, bytes)?);
        }
        Ok(OneOrMore { first, rest })
    }
}

/// A signature of an external commit. The body always carries all three.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalCommitPart {
    /// The request itself, with the invite token and the payment.
    Request,
    /// The commit as the server stores it for the other members, without the token and the
    /// payment.
    Commit,
    NewGroupInfo,
}

/// What an external commit signs when it carries a payment proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedJoinPayment<'a> {
    pub proof: &'a str,
    pub expected_pay_mode: Option<GroupPayMode>,
    pub expected_period_days: Option<u32>,
}

/// Every value of an external commit that its signatures cover.
#[derive(Debug, Clone)]
pub struct ExternalCommitSignedValues<'a> {
    pub stamp: SignedStamp,
    pub channel_id: u64,
    /// The agent that joins or resyncs, the only add of the stored commit.
    pub agent_id: u64,
    pub expected_epoch: u64,
    pub mls_suite: CipherSuiteId,
    pub commit: &'a [u8],
    pub new_group_info: GroupInfoBundle<'a>,
    pub invite_token: Option<&'a str>,
    /// Chooses the label of the request's own signature.
    pub payment: Option<SignedJoinPayment<'a>>,
}

impl ExternalCommitSignedValues<'_> {
    /// The label of the stored commit's signature.
    pub const COMMIT_LABEL: &'static str = "bba-mls-commit-ext-v2";

    fn request_bytes(&self) -> PartBytes {
        let input = ExternalCommitV2SignInput {
            suite: self.stamp.suite,
            channel_id: self.channel_id,
            expected_epoch: self.expected_epoch,
            mls_suite: self.mls_suite,
            external_commit_bytes: self.commit,
            new_group_info_bytes: self.new_group_info.group_info,
            new_ratchet_tree_bytes: self.new_group_info.ratchet_tree,
            invite_token: self.invite_token,
            signed_at_ms: self.stamp.signed_at_ms,
            client_nonce: &self.stamp.client_nonce,
        };
        match self.payment {
            Some(payment) => PartBytes {
                label: "bba-mls-external-commit-pay-v2",
                bytes: canonical_mls_external_commit_with_pay_v2_bytes(
                    &input,
                    payment.proof,
                    payment.expected_pay_mode,
                    payment.expected_period_days,
                ),
            },
            None => PartBytes {
                label: "bba-mls-external-commit-v2",
                bytes: canonical_mls_external_commit_v2_bytes(&input),
            },
        }
    }

    fn commit_bytes(&self) -> PartBytes {
        PartBytes {
            label: Self::COMMIT_LABEL,
            bytes: canonical_mls_commit_ext_v2_bytes(&MlsCommitExtV2SignInput {
                suite: self.stamp.suite,
                channel_id: self.channel_id,
                expected_epoch: self.expected_epoch,
                add_agent_ids: &[self.agent_id],
                remove_agent_ids: &[],
                remove_device_id: None,
                commit_ciphertext: self.commit,
                new_group_info_sha384: Some(self.new_group_info.sha384()),
                welcomes_digest_sha384: None,
                signed_at_ms: self.stamp.signed_at_ms,
                client_nonce: &self.stamp.client_nonce,
            }),
        }
    }
}

impl DecodedParts for ExternalCommitSignedValues<'_> {
    type Part = ExternalCommitPart;

    fn stamp(&self) -> SignedStamp {
        self.stamp
    }

    fn each_part<T, E>(
        &self,
        mut take: impl FnMut(ExternalCommitPart, PartBytes) -> Result<T, E>,
    ) -> Result<OneOrMore<T>, E> {
        let first = take(ExternalCommitPart::Request, self.request_bytes())?;
        let commit = take(ExternalCommitPart::Commit, self.commit_bytes())?;
        let bytes = self.new_group_info.signed_bytes(
            &self.stamp,
            self.channel_id,
            self.expected_epoch.saturating_add(1),
            self.mls_suite,
        );
        let group_info = take(ExternalCommitPart::NewGroupInfo, bytes)?;
        Ok(OneOrMore {
            first,
            rest: vec![commit, group_info],
        })
    }
}

/// Decoded batch payload for `POST /v1/communities/{id}/grants` (`bba-community-grants-batch-v2`)
/// so the server decodes each Base64 grant once inside its blocking worker and verifies the outer
/// signature without decoding the batch a second time.
#[derive(Debug, Clone, Copy)]
pub struct CommunityGrantsBatchSignedValues<'a> {
    pub stamp: SignedStamp,
    pub agent_id: u64,
    pub community_id: u64,
    pub signer_proof_bytes: &'a [u8],
    pub grants: &'a [(u64, &'a [u8])],
}

impl DecodedParts for CommunityGrantsBatchSignedValues<'_> {
    type Part = ();

    fn stamp(&self) -> SignedStamp {
        self.stamp
    }

    fn each_part<T, E>(
        &self,
        mut take: impl FnMut((), PartBytes) -> Result<T, E>,
    ) -> Result<OneOrMore<T>, E> {
        let batch_sha384 = crate::signing_hubs::community_grants_batch_sha384(
            self.signer_proof_bytes,
            self.grants,
        );
        let bytes = crate::signing_hubs::canonical_community_grants_batch_v2_bytes(
            &crate::signing_hubs::CommunityGrantsBatchV2SignInput {
                suite: self.stamp.suite,
                agent_id: self.agent_id,
                community_id: self.community_id,
                batch_sha384: &batch_sha384,
                signed_at_ms: self.stamp.signed_at_ms,
                client_nonce: &self.stamp.client_nonce,
            },
        );
        let first = take(
            (),
            PartBytes {
                label: "bba-community-grants-batch-v2",
                bytes,
            },
        )?;
        Ok(OneOrMore {
            first,
            rest: Vec::new(),
        })
    }
}
