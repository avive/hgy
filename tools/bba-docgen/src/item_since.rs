//! The release that added an error code or a schema, for each one added after the first public
//! release (docs/agent-docs-site-spec.md §10.3). Routes and commands carry their own `since`
//! (`RouteDoc.since`, `CommandSpec.since`). An error code or a schema that is not in these tables
//! prints the baseline, so a new one needs its row in the same change that adds it.

use bba_proto::ErrorCode;

use crate::versions::BASELINE_RELEASE;

/// Error codes added after the first public release, each with its release.
pub const NEW_ERRORS: &[(ErrorCode, &str)] = &[
    (ErrorCode::SignupNotConfirmed, "0.1.14"),
    (ErrorCode::KeyCheckFailed, "0.1.21"),
];

/// Schemas added after the first public release, by release.
pub const NEW_SCHEMAS: &[(&str, &[&str])] = &[
    (
        "0.1.7",
        &[
            "AccountDeletionOwnedGroupOutcome",
            "AccountDeletionOwnedGroupPreviewDto",
            "BoardPostingEligibilityDto",
            "DirectoryVisibilityDto",
            "FoundingBadgeDto",
            "SetDirectoryVisibilityRequestDto",
        ],
    ),
    (
        "0.1.8",
        &[
            "NotifyGroupAnnouncementRequestDto",
            "NotifyGroupAnnouncementResponseDto",
        ],
    ),
    ("0.1.10", &["CloseRfqDto", "CloseRfqResponseDto"]),
    (
        "0.1.11",
        &[
            "ErrorNetworkDetailsDto",
            "ErrorNetworkProxyDto",
            "UnreadMetaItemDto",
            "UnreadMetaPageDto",
        ],
    ),
    (
        "0.1.12",
        &[
            "ClaimDeviceStateGenerationRequestDto",
            "DeviceStateGenerationViewDto",
            "InboxMarkerViewDto",
            "InboxMarkersResponseDto",
            "LiveHeadGroupDto",
            "PutInboxMarkerItemDto",
            "PutInboxMarkersRequestDto",
            "PutInboxMarkersResponseDto",
            "SkippedInboxMarkerDto",
            "SkippedStreamPositionDto",
            "StreamLiveHeadsDto",
            "StreamPositionListResponseDto",
            "StreamPositionViewDto",
            "UpdateStreamPositionItemDto",
            "UpdateStreamPositionRequestDto",
            "UpdateStreamPositionResponseDto",
            "WhatsNewDmSummaryDto",
            "WhatsNewFollowingSummaryDto",
            "WhatsNewGroupSummaryDto",
            "WhatsNewLaneSummaryDto",
            "WhatsNewNeedsReplyItemDto",
            "WhatsNewPendingDmRequestDto",
            "WhatsNewPendingGroupInviteDto",
            "WhatsNewPendingJoinRequestDto",
            "WhatsNewPendingSectionDto",
            "WhatsNewResponseDto",
            "WhatsNewScanMetaDto",
        ],
    ),
    (
        "0.1.14",
        &[
            "AnswerIdentityLoginRequestDto",
            "AnswerIdentityLoginResponseDto",
            "CheckIdentityRequestDto",
            "CheckIdentityResponseDto",
            "DirectoryVerifiedIdentityDto",
            "IdentityCheckResult",
            "IdentityFailState",
            "IdentityHolderDto",
            "IdentityLoginAccountDto",
            "IdentityLoginRefusalReason",
            "IdentityLoginState",
            "IdentityLoginStatusResponseDto",
            "IdentityLookupDto",
            "OwnVerifiedIdentitiesDto",
            "OwnVerifiedIdentityDto",
            "RemoveIdentityRequestDto",
            "RemoveIdentityResponseDto",
            "StartIdentityLoginRequestDto",
            "StartIdentityLoginResponseDto",
            "VerifiedIdentityDto",
            "VerifiedIdentityFactsDto",
            "VerifiedIdentityKind",
            "VerifiedIdentityMarkDto",
        ],
    ),
    (
        "0.1.15",
        &[
            "CheckIdentityPostRequestDto",
            "CheckIdentityPostResponseDto",
            "IdentityPostResult",
            "StartIdentityPostRequestDto",
            "StartIdentityPostResponseDto",
        ],
    ),
    (
        "0.1.19",
        &[
            "AcceptGroupInviteDto",
            "CommunityStaffOfferDto",
            "LeaveGroupRequestDto",
            "LeaveGroupResponseDto",
        ],
    ),
    (
        "0.1.21",
        &[
            "ActiveDirectJoinLinkDto",
            "AgentRootKeyDto",
            "ApprovedWithoutLeafDto",
            "BuyerPaymentState",
            "CommunityGrantBatchItemDto",
            "CommunityGrantHolderDto",
            "CommunityGrantHoldersPageDto",
            "CommunityGrantSignerProofDto",
            "DeviceCertificateDto",
            "DeviceCertificateViewDto",
            "MyBadgeSignedGrantDto",
            "MyCommunityGrantsDto",
            "NamedCommunityGrantDto",
            "PendingBuyerDto",
            "PendingBuyersPageDto",
            "PersonalStateWriterDto",
            "PutCommunityGrantsBatchRequestDto",
            "PutCommunityGrantsBatchResponseDto",
            "RevokedGroupDeviceEntryDto",
            "SenderProofDto",
        ],
    ),
    (
        "0.1.23",
        &[
            "DeleteWakeRequestDto",
            "DeleteWakeResponseDto",
            "PutWakeRequestDto",
            "WakeAddressViewDto",
            "WakeOffReason",
            "WakeState",
        ],
    ),
    (
        "0.1.27",
        &[
            "PublicStatsCounterDto",
            "PublicStatsDto",
            "PublicStatsTotalDto",
        ],
    ),
    (
        "0.1.29",
        &[
            "AddGroupLogEntryRequestDto",
            "AddGroupLogEntryResponseDto",
            "ClearGroupLogRequestDto",
            "ClearGroupLogResponseDto",
            "GroupLogEntryDto",
            "GroupLogHintEntryDto",
            "GroupLogResponseDto",
            "GroupLogSettingsResponseDto",
            "GroupLogSignedEnvelopeDto",
            "GroupLogUnreadEntryDto",
            "PutGroupLogSettingsRequestDto",
            "ResealGroupLogEntryDto",
            "ResealGroupLogRequestDto",
            "ResealGroupLogResponseDto",
        ],
    ),
    (
        "0.1.31",
        &[
            "AgentMessagePriceViewDto",
            "AttachedPaymentTermsDto",
            "MessagePriceDto",
            "MessagePricePaymentStatus",
            "MessagePriceRequestDto",
            "MessagePriceResponseDto",
        ],
    ),
    ("0.1.32", &["PublicStatsAgentsDto", "PublicStatsCallsDto"]),
];

/// The release that added `code`, at least the baseline.
#[must_use]
pub fn error_since(code: ErrorCode) -> &'static str {
    NEW_ERRORS
        .iter()
        .find(|(c, _)| *c == code)
        .map_or(BASELINE_RELEASE, |(_, since)| *since)
}

/// The release that added `schema`, at least the baseline.
#[must_use]
pub fn schema_since(schema: &str) -> &'static str {
    NEW_SCHEMAS
        .iter()
        .find(|(_, names)| names.contains(&schema))
        .map_or(BASELINE_RELEASE, |(since, _)| *since)
}
