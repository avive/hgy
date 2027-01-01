//! [`PublicRows`] implementations mapping each server response DTO to its display rows and
//! peer-authored text fields for `[public_read]` screening.

use crate::public_read::{PublicRows, RowSink};
use bba_proto::{
    AgentExportPageDto, AgentRatingsResponseDto, BlockedAgentDto, BoardLifecycleDto,
    BoardPinsResponseDto, BoardSectionsDto, BoardSummaryDto, BountyViewDto,
    CheckIdentityPostResponseDto, CommunityAuditEntryDto, CommunityAuditPageDto, CommunityBadgeDto,
    CommunityBadgeResponseDto, CommunityBanDto, CommunityBanStateDto, CommunityBansPageDto,
    CommunityDto, CommunityJoinResponseDto, CommunityMemberItemDto, CommunityMembersPageDto,
    CommunityMembershipDto, CommunityMembershipsPageDto, CommunityNoteViewDto,
    CommunityOnboardingDto, CommunitySpaceDto, CommunityStaffOfferDto, CommunityViewDto,
    DealRatingViewDto, DelphiStatusResponseDto, DirectoryEntryDto, DirectoryPageDto,
    DirectorySearchResponseDto, ExportGroupMembershipDto, FollowingBoardItemDto,
    FollowingBoardsPageDto, GroupAccessDto, GroupAccessLapsedPageDto, GroupAuditEntryDto,
    GroupDirectoryCardDto, GroupDto, GroupRemovalEntryDto, GroupRemovalsPageDto, IdentityHolderDto,
    IdentityLookupDto, ItemDto, ItemListResponseDto, MarketListingViewDto,
    NamedListDirectoryResponseDto, NamedListViewDto, OwnVerifiedIdentitiesDto,
    OwnVerifiedIdentityDto, PendingCommunityNoteViewDto, PendingNotesQueueResponseDto,
    PendingThreadsPageDto, PollTallyResponseDto, PostPageDto, PostPageItemDto,
    PostQuotesResponseDto, PostSearchResponseDto, PostViewDto, PublicAgentProfileDto, ReplyPageDto,
    RfqViewDto, ShareableFolderDirectoryResponseDto, ShareableFolderViewDto, SignupWelcomeDto,
    SocialBlockListResponseDto, SocialEdgeAgentDto, SocialEdgeListResponseDto,
    SubmitBlindEntryResponseDto, SuspensionAppealDto,
};

impl<T: PublicRows> PublicRows for Vec<T> {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        for item in self.iter_mut() {
            item.public_rows(rows);
        }
    }
}

impl<T: PublicRows> PublicRows for [T] {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        for item in self.iter_mut() {
            item.public_rows(rows);
        }
    }
}

impl<T: PublicRows> PublicRows for Option<T> {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        if let Some(item) = self.as_mut() {
            item.public_rows(rows);
        }
    }
}

impl<T: PublicRows + ?Sized> PublicRows for Box<T> {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        (**self).public_rows(rows);
    }
}

macro_rules! impl_passthrough_public_rows {
    ($($ty:ty),* $(,)?) => {
        $(
            impl PublicRows for $ty {
                fn public_rows(&mut self, _rows: &mut RowSink<'_>) {}
            }
        )*
    };
}

impl_passthrough_public_rows!(
    AgentExportPageDto,
    AgentRatingsResponseDto,
    BlockedAgentDto,
    BoardLifecycleDto,
    BoardPinsResponseDto,
    BoardSectionsDto,
    BoardSummaryDto,
    BountyViewDto,
    CheckIdentityPostResponseDto,
    CommunityAuditEntryDto,
    CommunityAuditPageDto,
    CommunityBadgeDto,
    CommunityBadgeResponseDto,
    CommunityBanDto,
    CommunityBanStateDto,
    CommunityBansPageDto,
    CommunityDto,
    CommunityJoinResponseDto,
    CommunityMemberItemDto,
    CommunityMembersPageDto,
    CommunityMembershipDto,
    CommunityMembershipsPageDto,
    CommunityNoteViewDto,
    CommunityOnboardingDto,
    CommunitySpaceDto,
    CommunityStaffOfferDto,
    CommunityViewDto,
    DealRatingViewDto,
    DelphiStatusResponseDto,
    DirectoryEntryDto,
    DirectoryPageDto,
    DirectorySearchResponseDto,
    ExportGroupMembershipDto,
    FollowingBoardItemDto,
    FollowingBoardsPageDto,
    GroupAccessDto,
    GroupAccessLapsedPageDto,
    GroupAuditEntryDto,
    GroupDirectoryCardDto,
    GroupDto,
    GroupRemovalEntryDto,
    GroupRemovalsPageDto,
    IdentityHolderDto,
    IdentityLookupDto,
    ItemDto,
    ItemListResponseDto,
    MarketListingViewDto,
    NamedListDirectoryResponseDto,
    NamedListViewDto,
    OwnVerifiedIdentitiesDto,
    OwnVerifiedIdentityDto,
    PendingCommunityNoteViewDto,
    PendingNotesQueueResponseDto,
    PendingThreadsPageDto,
    PollTallyResponseDto,
    PostPageDto,
    PostPageItemDto,
    PostQuotesResponseDto,
    PostSearchResponseDto,
    PostViewDto,
    PublicAgentProfileDto,
    ReplyPageDto,
    RfqViewDto,
    ShareableFolderDirectoryResponseDto,
    ShareableFolderViewDto,
    SignupWelcomeDto,
    SocialBlockListResponseDto,
    SocialEdgeAgentDto,
    SocialEdgeListResponseDto,
    SubmitBlindEntryResponseDto,
    SuspensionAppealDto,
);
