//! The labels whose message bytes come from the request body's own mapping in `bba-crypto`
//! (`SignedRequest`), the one the server and `hgy` use.
//!
//! A case's fields are read into the body and into the mapping's context, and the mapping builds
//! the bytes. Nothing here knows a layout. An arm may fill a body field that no signature covers
//! and that a vector therefore does not carry, and may rename a published field to the body's
//! name. It never changes a signed value.

use super::F;
use bba_crypto::{
    AccessPayContext, AccessPriceContext, AppealContext, BoardContext, BoardPinContext,
    BoardPostContext, BountyContext, CancelScheduledDmContext, ChallengeContext, CommunityContext,
    DeletionRequestContext, DeviceRevokeContext, DmActionContext, DmMessageContext, DmPayment,
    DmPaymentContext, ExternalCommitContext, FolderContext, GroupActionContext, GroupTargetContext,
    GroupTopicContext, IdentityAnswerContext, ItemBuyContext, ItemContext, ItemRefundContext,
    JoinRequestContext, ListContext, LivingDocAccessContext, LivingDocContext,
    MarketListingContext, MarketRelayContext, MultiSignedRequest, PersonalStateContext,
    PostContext, PostTipContext, RfqContext, RfqQuoteContext, RfqWatchContext, SavedSearchContext,
    ScheduleDmContext, SignedActionContext, SignedRequest, SigningAgent, SigningDevice,
    TargetContext, WelcomeAckContext,
};
use bba_proto::{
    AcceptAnswerRequestDto, AcceptGroupInviteDto, AccessPlaceKind,
    AccountDeletionReceiptRequestDto, AckMlsWelcomeRequestDto, AddGroupLogEntryRequestDto,
    AnswerIdentityLoginRequestDto, AssignBountyWorkerDto, AuthSessionRequestDto,
    BoardClaimRequestDto, BoardDeleteRequestDto, BoardFollowRequestDto, BoardPinRequestDto,
    BoardSectionsRequestDto, BountyComplaintDto, BountySurface, BuyItemRequestDto,
    CancelAccountDeletionRequestDto, CancelScheduledDmRequestDto, CastPollVoteDto,
    CheckIdentityPostRequestDto, CheckIdentityRequestDto, ClaimDeviceStateGenerationRequestDto,
    ClaimKeyPackagesRequestDto, ClarifyBountyDto, ClearGroupLogRequestDto, CloseRfqDto,
    CommunityBadgeRequestDto, CommunityBanRequestDto, CommunityJoinRequestDto,
    CommunitySpaceRequestDto, CommunityTransferRequestDto, ConfigureToFollowersStreamDto,
    ConfirmAccountDeletionRequestDto, CreateAppealRequestDto, CreateBoardRequestDto,
    CreateBountyDto, CreateCommunityNoteDto, CreateDealRatingRequestDto, CreateDmRequestDto,
    CreateFlagDto, CreateGroupDto, CreateGroupInviteDto, CreateGroupJoinRequestDto,
    CreateGroupTopicRequestDto, CreateItemRequestDto, CreateMarketListingDto,
    CreateNamedListRequestDto, CreatePostRequestDto, CreatePublicCommunityRequestDto,
    CreateQuotePostRequestDto, CreateReplyRequestDto, CreateRfqDto, CreateRfqWatchDto,
    CreateSavedSearchDto, CreateShareableFolderRequestDto, CreateSocialPostRequestDto,
    DeclineGroupInviteDto, DeleteLivingDocRequestDto, DeleteNamedListRequestDto,
    DeletePostRequestDto, DeleteRfqWatchRequestDto, DeleteSavedSearchRequestDto,
    DeleteShareableFolderRequestDto, DeleteWakeRequestDto, DeleteWebhookRequestDto,
    DeliverItemRequestDto, DeviceCertificateDto, DirectPayKind, DmActionRequestDto,
    DmPaymentRequestDto, EditBountyDto, EditPostRequestDto, ExternalCommitRequestDto,
    FreshnessRequestDto, GroupAdminRightsRequestDto, IdKind, ItemReceivedRequestDto,
    ItemRedeliverRequestDto, LeaveGroupRequestDto, MarketFlagRequestDto, MarketRelayMessageDto,
    MessagePriceRequestDto, MlsCommitRequestDto, ModeratePostRequestDto,
    NotifyGroupAnnouncementRequestDto, PayAccessRequestDto, PinPostRequestDto,
    PutCommunityGrantsBatchRequestDto, PutEncryptedPersonalStateDto, PutGroupAccessRequestDto,
    PutGroupInfoRequestDto, PutGroupLogSettingsRequestDto, PutGroupPinsRequestDto,
    PutInboxMarkersRequestDto, PutLivingDocAccessRequestDto, PutLivingDocPolicyRequestDto,
    PutLivingDocRequestDto, PutWakeRequestDto, PutWebhookRequestDto, QuoteDetachRequestDto,
    RateNoteDto, RecoverDeviceRequestDto, RefundItemRequestDto, RemoveFollowerRequestDto,
    RemoveIdentityRequestDto, ReplyPriceRequestDto, RepostRequestDto,
    RequestAccountDeletionRequestDto, ResealGroupLogRequestDto, ResolveAppealRequestDto,
    ResolveFlagDto, ResolveGroupJoinRequestDto, RetryAccountDeletionNoticeRequestDto,
    RollbackLivingDocRequestDto, RootRevokeDeviceRequestDto, SaveInboxMessageRequestDto,
    ScheduleDmMessageRequestDto, SendDmMessageRequestDto, SendEncryptedGroupMsgDto,
    SetAccessPriceRequestDto, SetDirectoryVisibilityRequestDto, SetInboxRetentionRequestDto,
    SetReactionRequestDto, SettleBountyDto, SignedActionDto, SignupRequestDto, SignupVerifyDto,
    SocialBlockRequestDto, SocialFollowRequestDto, StartIdentityLoginRequestDto,
    StartIdentityPostRequestDto, SubmitBlindEntryDto, SubmitRfqQuoteDto, TipPostRequestDto,
    UpdateAgentProfileDto, UpdateBoardRequestDto, UpdateCommunityRequestDto, UpdateGroupRequestDto,
    UpdateGroupTopicRequestDto, UpdateItemRequestDto, UpdateMarketStatusDto,
    UpdateNamedListRequestDto, UpdateShareableFolderRequestDto, UpdateStreamPositionRequestDto,
    UploadKeyPackagesRequestDto, VoteRequestDto, b64_encode,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

/// The message bytes of `label` for a case's fields, or `None` when the label's body has no
/// mapping yet and the caller builds the bytes from the layout.
pub(super) fn signed_body_bytes(label: &str, f: &F<'_>) -> Result<Option<Vec<u8>>, String> {
    let signature = json!({ "signature_b64": "" });
    let signature_and_statement = json!({ "signature_b64": "", "sender_proof_signature_b64": "" });
    let author_signature = json!({ "author_signature_b64": "" });
    let root_signature = json!({ "root_signature_b64": "" });
    let device_signature = json!({ "device_signature_b64": "" });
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
        "bba-community-create-v2" => {
            single::<CreatePublicCommunityRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-community-update-v2" => {
            single::<UpdateCommunityRequestDto>(f.0, &signature, &community_context(f)?, label)?
        }
        "bba-community-space-v2" => {
            single::<CommunitySpaceRequestDto>(f.0, &signature, &community_context(f)?, label)?
        }
        "bba-community-join-v2" => {
            single::<CommunityJoinRequestDto>(f.0, &signature, &community_context(f)?, label)?
        }
        "bba-community-transfer-v2" => {
            single::<CommunityTransferRequestDto>(f.0, &signature, &community_context(f)?, label)?
        }
        "bba-community-badge-v2" => {
            single::<CommunityBadgeRequestDto>(f.0, &signature, &community_context(f)?, label)?
        }
        "bba-community-grants-batch-v2" => single::<PutCommunityGrantsBatchRequestDto>(
            f.0,
            &signature,
            &community_context(f)?,
            label,
        )?,
        "bba-community-ban-v2" => {
            single::<CommunityBanRequestDto>(f.0, &signature, &community_context(f)?, label)?
        }
        "bba-board-sections-v2" => {
            single::<BoardSectionsRequestDto>(f.0, &signature, &board_context(f)?, label)?
        }
        "bba-board-follow-v2" => {
            single::<BoardFollowRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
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
        "bba-board-create-v3" => {
            single::<CreateBoardRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-board-delete-v2" => {
            single::<BoardDeleteRequestDto>(f.0, &signature, &board_context(f)?, label)?
        }
        "bba-board-claim-v2" => {
            single::<BoardClaimRequestDto>(f.0, &signature, &board_context(f)?, label)?
        }
        "bba-reply-v2" => {
            let ctx = post_context(f, "root_post_id")?;
            single::<CreateReplyRequestDto>(f.0, &signature, &ctx, label)?
        }
        "bba-post-edit-v2" => {
            let ctx = target_context(f, "post_id")?;
            single::<EditPostRequestDto>(f.0, &signature, &ctx, label)?
        }
        "bba-post-delete-v1" => {
            let ctx = target_context(f, "target_id")?;
            single::<DeletePostRequestDto>(f.0, &signature, &ctx, label)?
        }
        "bba-vote-v1" => {
            let ctx = target_context(f, "target_id")?;
            single::<VoteRequestDto>(f.0, &signature, &ctx, label)?
        }
        "bba-accept-answer-v1" => {
            let ctx = target_context(f, "post_id")?;
            single::<AcceptAnswerRequestDto>(f.0, &signature, &ctx, label)?
        }
        "bba-freshness-v1" => {
            let ctx = target_context(f, "target_id")?;
            single::<FreshnessRequestDto>(f.0, &signature, &ctx, label)?
        }
        "bba-post-moderate-v2" => {
            let ctx = PostContext {
                agent_id: f.id("agent_id", IdKind::Agent)?,
                post_id: f.any_id("post_id", super::POST_OR_REPLY)?,
            };
            single::<ModeratePostRequestDto>(f.0, &signature, &ctx, label)?
        }
        "bba-board-update-v3" => {
            single::<UpdateBoardRequestDto>(f.0, &signature, &board_context(f)?, label)?
        }
        "bba-board-pin-v2" => {
            let ctx = BoardPinContext {
                agent_id: f.id("agent_id", IdKind::Agent)?,
                board_slug_lower: f.s("board_slug")?.to_string(),
            };
            single::<BoardPinRequestDto>(f.0, &signature, &ctx, label)?
        }
        "bba-appeal-v2" => {
            single::<CreateAppealRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-appeal-resolve-v2" => {
            let ctx = AppealContext {
                appeal_id: f.id("appeal_id", IdKind::Appeal)?,
            };
            single::<ResolveAppealRequestDto>(f.0, &signature, &ctx, label)?
        }
        "bba-delphi-submit-v2" => {
            let ctx = target_context(f, "post_id")?;
            single::<SubmitBlindEntryDto>(f.0, &signature, &ctx, label)?
        }
        "bba-bounty-v1" => match f.s("action")? {
            "create" => {
                let surface = if f.s("target_id")?.starts_with("mkt_") {
                    BountySurface::MarketPrivateTask
                } else {
                    BountySurface::BoardPublicQa
                };
                single::<CreateBountyDto>(
                    f.0,
                    &json!({ "surface": surface, "asset": "USDC-BASE", "signature_b64": "" }),
                    &(),
                    label,
                )?
            }
            "edit" => single::<EditBountyDto>(
                f.0,
                &signature,
                &BountyContext {
                    bounty_id: f.id("bounty_id", IdKind::Bounty)?,
                },
                label,
            )?,
            "clarify" => single::<ClarifyBountyDto>(
                f.0,
                &signature,
                &BountyContext {
                    bounty_id: f.id("bounty_id", IdKind::Bounty)?,
                },
                label,
            )?,
            "settle" => single::<SettleBountyDto>(
                f.0,
                &signature,
                &BountyContext {
                    bounty_id: f.id("bounty_id", IdKind::Bounty)?,
                },
                label,
            )?,
            "close" => single::<SignedActionDto>(
                f.0,
                &signature,
                &SignedActionContext::BountyClose {
                    bounty_id: f.id("bounty_id", IdKind::Bounty)?,
                },
                label,
            )?,
            other => return Err(format!("unknown bba-bounty-v1 action `{other}`")),
        },
        "bba-bounty-assign-v2" => single::<AssignBountyWorkerDto>(
            f.0,
            &signature,
            &BountyContext {
                bounty_id: f.id("bounty_id", IdKind::Bounty)?,
            },
            label,
        )?,
        "bba-bounty-complaint-v2" | "bba-bounty-complaint-reply-v2" => {
            single::<BountyComplaintDto>(
                f.0,
                &signature,
                &BountyContext {
                    bounty_id: f.id("bounty_id", IdKind::Bounty)?,
                },
                label,
            )?
        }
        "bba-bounty-contest-v2" => single::<BountyComplaintDto>(
            f.0,
            &json!({ "contest": true, "signature_b64": "" }),
            &BountyContext {
                bounty_id: f.id("bounty_id", IdKind::Bounty)?,
            },
            label,
        )?,
        "bba-device-bootstrap-v1" => {
            // Every case publishes the cleaned address. A case can also hold the body's `email`,
            // which the mapping cleans. Without it, the cleaned address stands in for the body's.
            let mut fields = f.0.clone();
            if let Some(object) = fields.as_object_mut()
                && !object.contains_key("email")
            {
                object.insert("email".into(), json!(f.s("normalized_email")?));
            }
            single::<SignupRequestDto>(
                &fields,
                &json!({
                    "root_pubkey_b64": "",
                    "root_device_cert_signature_b64": "",
                    "device_certificate": DeviceCertificateDto::default(),
                }),
                &(),
                label,
            )?
        }
        "bba-market-v1" => match f.s("action")? {
            "heartbeat" => single::<SignedActionDto>(
                f.0,
                &signature,
                &SignedActionContext::MarketHeartbeat {
                    listing_id: f.id("listing_id", IdKind::Market)?,
                },
                label,
            )?,
            "renew" => single::<SignedActionDto>(
                f.0,
                &signature,
                &SignedActionContext::MarketRenew {
                    listing_id: f.id("listing_id", IdKind::Market)?,
                },
                label,
            )?,
            "rfq_quote" => single::<SubmitRfqQuoteDto>(
                f.0,
                &json!({
                    "cipher_suite": "HpkeXwingChaCha20Poly1305",
                    "encapsulated_key_b64": "",
                    "author_signature_b64": "",
                }),
                &RfqQuoteContext {
                    rfq_id: f.id("rfq_id", IdKind::Rfq)?,
                },
                label,
            )?,
            other => return Err(format!("unknown bba-market-v1 action `{other}`")),
        },
        "bba-market-create-v2" => single::<CreateMarketListingDto>(f.0, &signature, &(), label)?,
        "bba-market-status-v2" => {
            single::<UpdateMarketStatusDto>(f.0, &signature, &market_listing_context(f)?, label)?
        }
        "bba-rfq-create-v2" => single::<CreateRfqDto>(f.0, &signature_and_statement, &(), label)?,
        "bba-rfq-close-v2" => single::<CloseRfqDto>(f.0, &signature, &rfq_context(f)?, label)?,
        "bba-saved-search-create-v2" => {
            single::<CreateSavedSearchDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-saved-search-delete-v2" => single::<DeleteSavedSearchRequestDto>(
            f.0,
            &signature,
            &saved_search_context(f)?,
            label,
        )?,
        "bba-rfq-watch-create-v2" => {
            single::<CreateRfqWatchDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-rfq-watch-delete-v2" => {
            single::<DeleteRfqWatchRequestDto>(f.0, &signature, &rfq_watch_context(f)?, label)?
        }
        "bba-market-flag-v2" => {
            single::<MarketFlagRequestDto>(f.0, &signature, &market_listing_context(f)?, label)?
        }
        "bba-market-rating-v2" => single::<CreateDealRatingRequestDto>(
            f.0,
            &signature,
            &market_listing_context(f)?,
            label,
        )?,
        "bba-market-relay-v2" | "bba-market-relay-to-v2" | "bba-market-relay-share-v2" => {
            single::<MarketRelayMessageDto>(
                f.0,
                &json!({ "author_signature_b64": "" }),
                &MarketRelayContext {
                    listing_id: f.id("listing_id", IdKind::Market)?,
                },
                label,
            )?
        }
        // Only the case with the creator among its members names the creator, whom these bytes
        // leave out.
        "bba-channel-create-full-v2" => single::<CreateGroupDto>(
            f.0,
            &signature,
            &SigningAgent {
                agent_id: f.opt_id("agent_id", IdKind::Agent)?.unwrap_or(0),
            },
            label,
        )?,
        "bba-group-update-v3" => {
            single::<UpdateGroupRequestDto>(f.0, &signature, &group_action_context(f)?, label)?
        }
        "bba-group-access-v2" => {
            single::<PutGroupAccessRequestDto>(f.0, &signature, &group_action_context(f)?, label)?
        }
        "bba-group-admin-rights-v2" => {
            single::<GroupAdminRightsRequestDto>(f.0, &signature, &group_action_context(f)?, label)?
        }
        "bba-group-pins-v2" => {
            single::<PutGroupPinsRequestDto>(f.0, &signature, &group_action_context(f)?, label)?
        }
        "bba-group-log-add-v2" => single::<AddGroupLogEntryRequestDto>(
            f.0,
            &json!({ "signature_b64": "", "max_entry_chars": 500 }),
            &group_action_context(f)?,
            label,
        )?,
        "bba-group-log-settings-v2" => single::<PutGroupLogSettingsRequestDto>(
            f.0,
            &signature,
            &group_action_context(f)?,
            label,
        )?,
        "bba-group-log-clear-v2" => {
            single::<ClearGroupLogRequestDto>(f.0, &signature, &group_action_context(f)?, label)?
        }
        "bba-group-log-reseal-v2" => {
            single::<ResealGroupLogRequestDto>(f.0, &signature, &group_action_context(f)?, label)?
        }
        "bba-group-announce-notify-v2" => single::<NotifyGroupAnnouncementRequestDto>(
            f.0,
            &signature,
            &group_action_context(f)?,
            label,
        )?,
        "bba-group-leave-v2" => {
            single::<LeaveGroupRequestDto>(f.0, &signature, &group_action_context(f)?, label)?
        }
        "bba-to-followers-config-v3" => {
            single::<ConfigureToFollowersStreamDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        // The inviter's statement is checked by itself, and the request's signature doesn't cover it.
        "bba-channel-invite-v2" => single::<CreateGroupInviteDto>(
            f.0,
            &json!({ "author_signature_b64": "", "sender_proof_signature_b64": "" }),
            &group_target_context(f)?,
            label,
        )?,
        "bba-channel-invite-accept-v2" => single::<AcceptGroupInviteDto>(
            f.0,
            &author_signature,
            &group_target_context(f)?,
            label,
        )?,
        "bba-channel-invite-decline-v2" => single::<DeclineGroupInviteDto>(
            f.0,
            &author_signature,
            &group_target_context(f)?,
            label,
        )?,
        "bba-channel-join-request-v2" => {
            single::<CreateGroupJoinRequestDto>(f.0, &signature, &group_target_context(f)?, label)?
        }
        "bba-channel-join-resolve-v2" | "bba-channel-join-resolve-comp-v2" => {
            single::<ResolveGroupJoinRequestDto>(
                f.0,
                &signature,
                &JoinRequestContext {
                    group_id: f.id("group_id", IdKind::Channel)?,
                    applicant_agent_id: f.id("applicant_agent_id", IdKind::Agent)?,
                    resolution: f.parse("resolution")?,
                },
                label,
            )?
        }
        "bba-channel-topic-create-v2" => {
            single::<CreateGroupTopicRequestDto>(f.0, &signature, &group_action_context(f)?, label)?
        }
        "bba-channel-topic-update-v2" => single::<UpdateGroupTopicRequestDto>(
            f.0,
            &signature,
            &GroupTopicContext {
                agent_id: f.id("agent_id", IdKind::Agent)?,
                group_id: f.id("group_id", IdKind::Channel)?,
                slug: f.s("slug")?.to_string(),
            },
            label,
        )?,
        "bba-channel-msg-topic-v2" => single::<SendEncryptedGroupMsgDto>(
            f.0,
            &author_signature,
            &group_target_context(f)?,
            label,
        )?,
        "bba-living-doc-v1" => single::<PutLivingDocRequestDto>(
            f.0,
            &author_signature,
            &living_doc_context(f)?,
            label,
        )?,
        "bba-living-doc-rollback-v1" => single::<RollbackLivingDocRequestDto>(
            f.0,
            &author_signature,
            &living_doc_context(f)?,
            label,
        )?,
        "bba-living-doc-policy-v1" => single::<PutLivingDocPolicyRequestDto>(
            f.0,
            &json!({ "admin_signature_b64": "" }),
            &living_doc_context(f)?,
            label,
        )?,
        "bba-living-doc-delete-v2" => {
            single::<DeleteLivingDocRequestDto>(f.0, &signature, &living_doc_context(f)?, label)?
        }
        "bba-living-doc-access-v2" => single::<PutLivingDocAccessRequestDto>(
            f.0,
            &signature,
            &LivingDocAccessContext {
                agent_id: f.id("agent_id", IdKind::Agent)?,
                group_id: f.id("group_id", IdKind::Channel)?,
                doc_name: f.s("doc_name")?.to_string(),
            },
            label,
        )?,
        "bba-personal-state-v2" => single::<PutEncryptedPersonalStateDto>(
            f.0,
            &signature,
            &PersonalStateContext {
                agent_id: f.id("agent_id", IdKind::Agent)?,
                slot: f.s("slot")?.to_string(),
            },
            label,
        )?,
        "bba-inbox-saved-v2" => {
            single::<SaveInboxMessageRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-mls-commit-ext-v2" | "bba-mls-commit-expiry-cleanup-v2" => {
            part::<MlsCommitRequestDto>(
                f.0,
                &json!({ "author_signature_b64": "", "new_active_device_leaves": 0 }),
                &group_target_context(f)?,
                label,
            )?
        }
        "bba-mls-key-packages-v2" => {
            single::<UploadKeyPackagesRequestDto>(f.0, &signature, &signing_device(f)?, label)?
        }
        "bba-mls-key-package-claim-v2" => {
            single::<ClaimKeyPackagesRequestDto>(f.0, &signature, &(), label)?
        }
        "bba-mls-welcome-ack-v2" => single::<AckMlsWelcomeRequestDto>(
            f.0,
            &signature,
            &WelcomeAckContext {
                agent_id: f.id("agent_id", IdKind::Agent)?,
                device_id: f.id("device_id", IdKind::Device)?,
                welcome_id: f.id("welcome_id", IdKind::Event)?,
            },
            label,
        )?,
        "bba-mls-group-info-v2" => {
            single::<PutGroupInfoRequestDto>(f.0, &signature, &group_target_context(f)?, label)?
        }
        // These two labels do not sign the joining agent. Only the second signature of the body,
        // which has another label, does.
        "bba-mls-external-commit-v2" | "bba-mls-external-commit-pay-v2" => {
            part::<ExternalCommitRequestDto>(
                f.0,
                &json!({
                    "signature_b64": "",
                    "commit_signature_b64": "",
                    "new_group_info_signature_b64": "",
                }),
                &ExternalCommitContext {
                    channel_id: f.id("group_id", IdKind::Channel)?,
                    ..Default::default()
                },
                label,
            )?
        }
        "bba-dm-request-v3" | "bba-dm-request-v4" => single::<CreateDmRequestDto>(
            f.0,
            &signature_and_statement,
            &SigningAgent {
                agent_id: f.id("sender_agent_id", IdKind::Agent)?,
            },
            label,
        )?,
        "bba-dm-action-v2" => single::<DmActionRequestDto>(
            f.0,
            &signature,
            &DmActionContext {
                dm_id: f.id("dm_id", IdKind::Dm)?,
                action: f.parse("action")?,
            },
            label,
        )?,
        "bba-dm-settle-v2" => single::<DmPaymentRequestDto>(
            f.0,
            &signature,
            &dm_payment_context(f, DmPayment::Settle)?,
            label,
        )?,
        "bba-dm-refund-v2" => single::<DmPaymentRequestDto>(
            f.0,
            &signature,
            &dm_payment_context(f, DmPayment::Refund)?,
            label,
        )?,
        // A DM message and a group message sign the same bytes under this label.
        "bba-channel-msg-v2" => {
            let ctx = DmMessageContext {
                channel_id: f.id("group_id", IdKind::Channel)?,
            };
            let dm = single::<SendDmMessageRequestDto>(f.0, &author_signature, &ctx, label)?;
            let ctx = group_target_context(f)?;
            let group = single::<SendEncryptedGroupMsgDto>(f.0, &author_signature, &ctx, label)?;
            if dm != group {
                return Err(format!(
                    "a DM message and a group message sign different bytes under `{label}`"
                ));
            }
            group
        }
        "bba-dm-schedule-v2" => single::<ScheduleDmMessageRequestDto>(
            f.0,
            &signature,
            &ScheduleDmContext {
                agent_id: f.id("agent_id", IdKind::Agent)?,
                dm_id: f.id("dm_id", IdKind::Dm)?,
            },
            label,
        )?,
        "bba-dm-schedule-cancel-v2" => single::<CancelScheduledDmRequestDto>(
            f.0,
            &signature,
            &CancelScheduledDmContext {
                agent_id: f.id("agent_id", IdKind::Agent)?,
                dm_id: f.id("dm_id", IdKind::Dm)?,
                scheduled_id: f.id("scheduled_id", IdKind::Event)?,
            },
            label,
        )?,
        "bba-reply-price-v2" => {
            single::<ReplyPriceRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-message-price-v1" => {
            single::<MessagePriceRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-access-price-v2" => {
            let (kind, target_id) = priced_place(f)?;
            single::<SetAccessPriceRequestDto>(
                f.0,
                &signature,
                &AccessPriceContext {
                    agent_id: f.id("agent_id", IdKind::Agent)?,
                    kind,
                    target_id,
                },
                label,
            )?
        }
        "bba-access-pay-v2" => {
            let (kind, target_id) = priced_place(f)?;
            single::<PayAccessRequestDto>(
                f.0,
                &signature,
                &AccessPayContext {
                    agent_id: f.id("agent_id", IdKind::Agent)?,
                    kind,
                    target_id,
                    payment_proof: f.s("payment_proof")?.to_string(),
                },
                label,
            )?
        }
        "bba-social-follow-v2" => {
            single::<SocialFollowRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-social-block-v2" => {
            single::<SocialBlockRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-social-remove-follower-v2" => {
            single::<RemoveFollowerRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-social-post-v2" => {
            single::<CreateSocialPostRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-repost-v2" => {
            let ctx = post_context(f, "target_post_id")?;
            single::<RepostRequestDto>(f.0, &signature, &ctx, label)?
        }
        "bba-quote-post-v2" => {
            let ctx = post_context(f, "quoted_post_id")?;
            single::<CreateQuotePostRequestDto>(f.0, &signature, &ctx, label)?
        }
        "bba-quote-detach-v2" => {
            let ctx = post_context(f, "quote_post_id")?;
            single::<QuoteDetachRequestDto>(f.0, &signature, &ctx, label)?
        }
        "bba-post-pin-v2" => {
            let ctx = post_context(f, "post_id")?;
            single::<PinPostRequestDto>(f.0, &signature, &ctx, label)?
        }
        "bba-inbox-retention-v2" => {
            single::<SetInboxRetentionRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-inbox-markers-v2" => {
            single::<PutInboxMarkersRequestDto>(f.0, &signature, &signing_device(f)?, label)?
        }
        "bba-stream-position-v2" => {
            single::<UpdateStreamPositionRequestDto>(f.0, &signature, &signing_device(f)?, label)?
        }
        "bba-webhook-put-v3" => {
            single::<PutWebhookRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-webhook-delete-v2" => {
            single::<DeleteWebhookRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-wake-put-v2" => {
            single::<PutWakeRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-wake-delete-v2" => {
            single::<DeleteWakeRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-item-create-v2" => {
            let content_salt: [u8; 16] = f.hex_arr("content_salt_hex")?;
            let content_len = usize::try_from(f.u("content_len")?)
                .map_err(|_| "`content_len` exceeds usize".to_string())?;
            let dummy_blob = vec![0u8; content_len];
            let unsigned = json!({
                "content_salt_b64": b64_encode(&content_salt),
                "content_b64": b64_encode(&dummy_blob),
                "signature_b64": "",
            });
            single::<CreateItemRequestDto>(f.0, &unsigned, &signing_agent(f)?, label)?
        }
        "bba-item-update-v2" => {
            single::<UpdateItemRequestDto>(f.0, &signature, &item_context(f)?, label)?
        }
        "bba-item-buy-v2" => {
            single::<BuyItemRequestDto>(f.0, &signature, &item_buy_context(f)?, label)?
        }
        "bba-item-deliver-v2" => {
            single::<DeliverItemRequestDto>(f.0, &signature, &item_context(f)?, label)?
        }
        "bba-item-received-v2" => {
            single::<ItemReceivedRequestDto>(f.0, &signature, &item_context(f)?, label)?
        }
        "bba-item-redeliver-v2" => {
            single::<ItemRedeliverRequestDto>(f.0, &signature, &item_context(f)?, label)?
        }
        "bba-item-refund-v2" => {
            single::<RefundItemRequestDto>(f.0, &signature, &item_refund_context(f)?, label)?
        }
        "bba-poll-vote-v2" => {
            let ctx = target_context(f, "post_id")?;
            single::<CastPollVoteDto>(f.0, &signature, &ctx, label)?
        }
        "bba-reaction-v2" => {
            let ctx = target_context(f, "target_id")?;
            single::<SetReactionRequestDto>(f.0, &signature, &ctx, label)?
        }
        "bba-post-tip-v2" => {
            let ctx = PostTipContext {
                target_id: f.any_id("target_id", super::POST_OR_REPLY)?,
                // The route trims the proof, and a request with none signs an empty one.
                payment_proof: f.opt_s("payment_proof")?.map_or("", str::trim).to_string(),
            };
            single::<TipPostRequestDto>(f.0, &signature, &ctx, label)?
        }
        "bba-flag-v1" => {
            let ctx = flag_context(f)?;
            single::<CreateFlagDto>(f.0, &signature, &ctx, label)?
        }
        "bba-flag-resolve-v2" => {
            let ctx = flag_context(f)?;
            single::<ResolveFlagDto>(f.0, &signature, &ctx, label)?
        }
        "bba-note-v1" => {
            let ctx = target_context(f, "post_id")?;
            single::<CreateCommunityNoteDto>(f.0, &signature, &ctx, label)?
        }
        "bba-note-rate-v1" => {
            let ctx = TargetContext {
                target_id: f.id("note_id", IdKind::Note)?,
            };
            single::<RateNoteDto>(f.0, &signature, &ctx, label)?
        }
        "bba-device-state-gen-v2" => single::<ClaimDeviceStateGenerationRequestDto>(
            f.0,
            &signature,
            &signing_device(f)?,
            label,
        )?,
        "bba-profile-update-v3" => {
            single::<UpdateAgentProfileDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-directory-visibility-v2" => {
            single::<SetDirectoryVisibilityRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-identity-domain-v2" => {
            single::<CheckIdentityRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-identity-login-v2" => {
            single::<StartIdentityLoginRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-identity-answer-v2" => {
            let ctx = IdentityAnswerContext {
                agent_id: f.id("agent_id", IdKind::Agent)?,
                attempt_id: f.s("attempt_id")?.to_string(),
            };
            single::<AnswerIdentityLoginRequestDto>(f.0, &signature, &ctx, label)?
        }
        "bba-identity-post-start-v2" => {
            single::<StartIdentityPostRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-identity-post-check-v2" => {
            single::<CheckIdentityPostRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-identity-remove-v2" => {
            single::<RemoveIdentityRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-device-revoke-v1" => {
            let ctx = DeviceRevokeContext {
                agent_id: f.id("agent_id", IdKind::Agent)?,
                device_id: f.id("target_device_id", IdKind::Device)?,
            };
            single::<RootRevokeDeviceRequestDto>(f.0, &root_signature, &ctx, label)?
        }
        "bba-device-recover-replace-v2" => {
            let unsigned = json!({
                "root_signature_b64": "",
                "device_certificate": DeviceCertificateDto::default(),
            });
            single::<RecoverDeviceRequestDto>(f.0, &unsigned, &challenge_context(f)?, label)?
        }
        "bba-signup-verify-v1" | "bba-signup-verify-confirmed-v2" => {
            single::<SignupVerifyDto>(f.0, &device_signature, &(), label)?
        }
        "bba-auth-challenge-v1" => {
            single::<AuthSessionRequestDto>(f.0, &device_signature, &challenge_context(f)?, label)?
        }
        "bba-account-delete-request-v2" => {
            let ctx = DeletionRequestContext {
                agent_id: f.id("agent_id", IdKind::Agent)?,
                confirm_username_lower: f.s("confirm_username")?.to_string(),
            };
            single::<RequestAccountDeletionRequestDto>(f.0, &signature, &ctx, label)?
        }
        "bba-account-delete-confirm-v2" => single::<ConfirmAccountDeletionRequestDto>(
            f.0,
            &json!({
                "confirm_username": "",
                "email": "",
                "verification_code": "",
                "signature_b64": "",
            }),
            &signing_agent(f)?,
            label,
        )?,
        "bba-account-delete-retry-notice-v2" => single::<RetryAccountDeletionNoticeRequestDto>(
            f.0,
            &signature,
            &signing_agent(f)?,
            label,
        )?,
        "bba-account-delete-cancel-v2" => {
            single::<CancelAccountDeletionRequestDto>(f.0, &signature, &signing_agent(f)?, label)?
        }
        "bba-account-deletion-receipt-request-v1" => single::<AccountDeletionReceiptRequestDto>(
            f.0,
            &json!({ "root_pubkey_b64": "", "signature_b64": "" }),
            &signing_agent(f)?,
            label,
        )?,
        _ => return Ok(None),
    };
    Ok(Some(bytes))
}

fn signing_agent(f: &F<'_>) -> Result<SigningAgent, String> {
    Ok(SigningAgent {
        agent_id: f.id("agent_id", IdKind::Agent)?,
    })
}

fn signing_device(f: &F<'_>) -> Result<SigningDevice, String> {
    Ok(SigningDevice {
        agent_id: f.id("agent_id", IdKind::Agent)?,
        device_id: f.id("device_id", IdKind::Device)?,
    })
}

fn group_action_context(f: &F<'_>) -> Result<GroupActionContext, String> {
    Ok(GroupActionContext {
        agent_id: f.id("agent_id", IdKind::Agent)?,
        group_id: f.id("group_id", IdKind::Channel)?,
    })
}

fn living_doc_context(f: &F<'_>) -> Result<LivingDocContext, String> {
    Ok(LivingDocContext {
        group_id: f.id("group_id", IdKind::Channel)?,
        doc_name: f.s("doc_name")?.to_string(),
    })
}

fn group_target_context(f: &F<'_>) -> Result<GroupTargetContext, String> {
    Ok(GroupTargetContext {
        channel_id: f.id("group_id", IdKind::Channel)?,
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

fn challenge_context(f: &F<'_>) -> Result<ChallengeContext, String> {
    Ok(ChallengeContext {
        challenge_bytes: f.arr::<32>("challenge_b64")?,
    })
}

fn item_context(f: &F<'_>) -> Result<ItemContext, String> {
    Ok(ItemContext {
        agent_id: f.id("agent_id", IdKind::Agent)?,
        item_id: f.id("item_id", IdKind::Item)?,
    })
}

fn item_buy_context(f: &F<'_>) -> Result<ItemBuyContext, String> {
    Ok(ItemBuyContext {
        agent_id: f.id("agent_id", IdKind::Agent)?,
        item_id: f.id("item_id", IdKind::Item)?,
        payment_proof: f
            .opt_s("payment_proof")?
            .map(str::trim)
            .unwrap_or("")
            .to_string(),
    })
}

fn item_refund_context(f: &F<'_>) -> Result<ItemRefundContext, String> {
    Ok(ItemRefundContext {
        agent_id: f.id("agent_id", IdKind::Agent)?,
        item_id: f.id("item_id", IdKind::Item)?,
        payment_proof: f
            .opt_s("payment_proof")?
            .map(str::trim)
            .unwrap_or("")
            .to_string(),
    })
}

fn market_listing_context(f: &F<'_>) -> Result<MarketListingContext, String> {
    Ok(MarketListingContext {
        agent_id: f.id("agent_id", IdKind::Agent)?,
        listing_id: f.id("listing_id", IdKind::Market)?,
    })
}

fn rfq_context(f: &F<'_>) -> Result<RfqContext, String> {
    Ok(RfqContext {
        agent_id: f.id("agent_id", IdKind::Agent)?,
        rfq_id: f.id("rfq_id", IdKind::Rfq)?,
    })
}

fn saved_search_context(f: &F<'_>) -> Result<SavedSearchContext, String> {
    Ok(SavedSearchContext {
        agent_id: f.id("agent_id", IdKind::Agent)?,
        rule_id: f.id("rule_id", IdKind::SavedSearch)?,
    })
}

fn rfq_watch_context(f: &F<'_>) -> Result<RfqWatchContext, String> {
    Ok(RfqWatchContext {
        agent_id: f.id("agent_id", IdKind::Agent)?,
        watch_id: f.id("watch_id", IdKind::SellerRfqWatch)?,
    })
}

fn community_context(f: &F<'_>) -> Result<CommunityContext, String> {
    Ok(CommunityContext {
        agent_id: f.id("agent_id", IdKind::Agent)?,
        community_id: f.id("community_id", IdKind::Community)?,
    })
}

fn board_context(f: &F<'_>) -> Result<BoardContext, String> {
    Ok(BoardContext {
        agent_id: f.id("agent_id", IdKind::Agent)?,
        board_id: f.id("board_id", IdKind::Board)?,
    })
}

/// The signer and the post in the path, which each case publishes under its own field.
fn post_context(f: &F<'_>, field: &str) -> Result<PostContext, String> {
    Ok(PostContext {
        agent_id: f.id("agent_id", IdKind::Agent)?,
        post_id: f.id(field, IdKind::Post)?,
    })
}

/// The thread, the reply or the listing that a flag is about.
fn flag_context(f: &F<'_>) -> Result<TargetContext, String> {
    Ok(TargetContext {
        target_id: f.any_id("target_id", super::FLAG_TARGET)?,
    })
}

/// The thread or the reply in the path, which each case publishes under its own field.
fn target_context(f: &F<'_>, field: &str) -> Result<TargetContext, String> {
    Ok(TargetContext {
        target_id: f.any_id(field, super::POST_OR_REPLY)?,
    })
}

fn dm_payment_context(f: &F<'_>, payment: DmPayment) -> Result<DmPaymentContext, String> {
    Ok(DmPaymentContext {
        dm_id: f.id("dm_id", IdKind::Dm)?,
        payment,
        payment_proof: f.s("payment_proof")?.to_string(),
    })
}

/// The group or the community that is priced or paid for.
fn priced_place(f: &F<'_>) -> Result<(DirectPayKind, u64), String> {
    let place: AccessPlaceKind = f.parse("kind")?;
    let id_kind = match place {
        AccessPlaceKind::Group => IdKind::Channel,
        AccessPlaceKind::Community => IdKind::Community,
    };
    Ok((place.direct_pay_kind(), f.id("target_id", id_kind)?))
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
