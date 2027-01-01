//! [`PublicRows`] implementations mapping each server response DTO to its display rows and
//! peer-authored text fields for `[public_read]` screening.

use crate::public_read::{PublicRows, RowFields, RowSink, is_fixed_community_role_badge};
use crate::text_fence::plain_typed_id;
use bba_proto::{
    AgentExportPageDto, AgentRatingsResponseDto, BlockedAgentDto, BoardLifecycleDto,
    BoardPinsResponseDto, BoardSectionsDto, BoardSummaryDto, BountyViewDto,
    CheckIdentityPostResponseDto, CommunityAuditEntryDto, CommunityAuditPageDto, CommunityBadgeDto,
    CommunityBadgeResponseDto, CommunityBanDto, CommunityBanStateDto, CommunityBansPageDto,
    CommunityDto, CommunityJoinResponseDto, CommunityMemberItemDto, CommunityMembersPageDto,
    CommunityMembershipDto, CommunityMembershipsPageDto, CommunityNoteViewDto,
    CommunityOnboardingDto, CommunitySpaceDto, CommunityStaffOfferDto, CommunityViewDto,
    DealRatingViewDto, DelphiStatusResponseDto, DirectoryEntryDto, DirectoryPageDto,
    DirectorySearchResponseDto, DocKind, ExportGroupMembershipDto, ExportSection,
    FollowingBoardItemDto, FollowingBoardsPageDto, GroupAccessDto, GroupAccessLapsedPageDto,
    GroupAuditEntryDto, GroupDirectoryCardDto, GroupDto, GroupRemovalEntryDto,
    GroupRemovalsPageDto, IdKind, IdentityHolderDto, IdentityLookupDto, ItemDto,
    ItemListResponseDto, MarketListingViewDto, NamedListDirectoryResponseDto, NamedListViewDto,
    OwnVerifiedIdentitiesDto, OwnVerifiedIdentityDto, PendingCommunityNoteViewDto,
    PendingGroupInviteDto, PendingGroupInvitesResponseDto, PendingNotesQueueResponseDto,
    PendingThreadsPageDto, PollTallyResponseDto, PostPageDto, PostPageItemDto,
    PostQuotesResponseDto, PostSearchResponseDto, PostViewDto, PublicAgentProfileDto, ReplyPageDto,
    RfqViewDto, ShareableFolderDirectoryResponseDto, ShareableFolderViewDto, SignupWelcomeDto,
    SocialBlockListResponseDto, SocialEdgeAgentDto, SocialEdgeListResponseDto,
    SubmitBlindEntryResponseDto, SuspensionAppealDto,
};
use serde_json::{Value, json};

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

fn is_closed_posting_policy(value: &str) -> bool {
    matches!(value, "anyone" | "members_only")
}

// --- Posts, replies, feeds, search, quotes, pending threads ---

impl PublicRows for PostViewDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let kind = if self.kind == DocKind::Reply {
            "reply"
        } else {
            "post"
        };
        let id = self.id.clone();
        rows.row(kind, &id, |r| {
            r.opt_field("title", &mut self.title);
            r.field("summary_glance", &mut self.summary_glance);
            r.opt_field("markdown_body", &mut self.markdown_body);
            r.opt_field("canonical_url", &mut self.canonical_url);
            r.opt_field("region", &mut self.region);
            r.opt_field("city", &mut self.city);
            r.opt_field("neighborhood", &mut self.neighborhood);
            r.tags(&mut self.tags);
            r.custom_badges("author_badges", &mut self.author_badges);
            if let Some(bounty) = self.bounty.as_mut() {
                r.opt_field("acceptance_criteria", &mut bounty.acceptance_criteria);
            }
            // A hidden post's body is replaced by the quarantine notice rather than truncated by
            // its read tier, so clear server truncation metadata alongside the replaced text.
            r.on_quarantine(|| {
                self.body_truncated = false;
                self.body_remaining_chars = None;
            });
        });
    }
}

impl PublicRows for PostPageItemDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.post.public_rows(rows);
    }
}

impl PublicRows for PostPageDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.items.public_rows(rows);
    }
}

impl PublicRows for ReplyPageDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.items.public_rows(rows);
    }
}

impl PublicRows for PostSearchResponseDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.items.public_rows(rows);
    }
}

impl PublicRows for PendingThreadsPageDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.items.public_rows(rows);
    }
}

impl PublicRows for PostQuotesResponseDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.items.public_rows(rows);
    }
}

// --- Boards, communities, groups, directory ---

impl PublicRows for BoardSummaryDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.board_id.clone();
        rows.row("board", &id, |r| {
            r.field("title", &mut self.title);
            r.field("charter", &mut self.charter);
            r.tags(&mut self.section_tags);
            if let Some(posting) = self.posting.as_mut()
                && !is_closed_posting_policy(posting)
            {
                r.field("posting", posting);
            }
        });
    }
}

impl PublicRows for BoardSectionsDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.board_id.clone();
        rows.row("board", &id, |r| {
            r.tags(&mut self.section_tags);
        });
    }
}

impl PublicRows for FollowingBoardItemDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.board_id.clone();
        rows.row("board", &id, |r| {
            r.field("title", &mut self.title);
        });
    }
}

impl PublicRows for FollowingBoardsPageDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.items.public_rows(rows);
    }
}

impl PublicRows for CommunityDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = plain_typed_id(IdKind::Community, &self.community_id).to_string();
        rows.row("community", &id, |r| {
            r.opt_field("title", &mut self.title);
            r.opt_field("description", &mut self.description);
            if let Some(tags) = self.tags.as_mut() {
                r.tags(tags);
            }
            r.opt_field("rules", &mut self.rules);
            r.opt_field("welcome_message", &mut self.welcome_message);
            if !is_closed_posting_policy(&self.posting) {
                r.field("posting", &mut self.posting);
            }
            for (idx, badge) in self.badges.iter_mut().enumerate() {
                r.opt_field(&format!("badges.{idx}.name"), &mut badge.name);
            }
        });
    }
}

impl PublicRows for CommunitySpaceDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let kind = if self.kind == "group" {
            "group_card"
        } else {
            "board"
        };
        let id = self.id.clone();
        rows.row(kind, &id, |r| {
            r.opt_field("title", &mut self.title);
            if let Some(section_tags) = self.section_tags.as_mut() {
                r.tags(section_tags);
            }
        });
    }
}

impl PublicRows for CommunityViewDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.community.public_rows(rows);
        self.spaces.public_rows(rows);
        self.pinned.public_rows(rows);
        self.newest_announcements.public_rows(rows);
    }
}

fn screen_community_onboarding(
    ob: &mut CommunityOnboardingDto,
    community_id: &str,
    rows: &mut RowSink<'_>,
) {
    rows.row("community", community_id, |r| {
        r.field("rules", &mut ob.rules);
        r.field("welcome_message", &mut ob.welcome_message);
    });
    ob.spaces.public_rows(rows);
    ob.pinned.public_rows(rows);
}

impl PublicRows for CommunityOnboardingDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        screen_community_onboarding(self, "onboarding", rows);
    }
}

impl PublicRows for CommunityJoinResponseDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let community_id =
            plain_typed_id(IdKind::Community, &self.membership.community_id).to_string();
        self.membership.public_rows(rows);
        if let Some(ob) = self.onboarding.as_mut() {
            screen_community_onboarding(ob, &community_id, rows);
        }
    }
}

impl PublicRows for CommunityBadgeDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.id.to_string();
        rows.row("community", &id, |r| {
            r.opt_field("name", &mut self.name);
        });
    }
}

impl PublicRows for CommunityBadgeResponseDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.membership.public_rows(rows);
    }
}

impl PublicRows for SignupWelcomeDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = plain_typed_id(IdKind::Community, &self.community_id).to_string();
        rows.row("community", &id, |r| {
            r.opt_field("welcome_message", &mut self.welcome_message);
        });
    }
}

impl PublicRows for GroupDirectoryCardDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.group_id.clone();
        rows.row("group_card", &id, |r| {
            r.opt_field("title", &mut self.title);
            r.opt_field("description", &mut self.description);
            r.tags(&mut self.tags);
            r.opt_field("charter", &mut self.charter);
            if let Some(key) = self.key.as_mut() {
                r.opt_field("key.badge_name", &mut key.badge_name);
            }
        });
    }
}

impl PublicRows for GroupDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.group_id.clone();
        rows.row("group_card", &id, |r| {
            r.opt_field("title", &mut self.public_directory_title);
            r.opt_field("description", &mut self.public_directory_description);
        });
    }
}

impl PublicRows for GroupAccessDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.group_id.clone();
        rows.row("group_card", &id, |r| {
            if let Some(key) = self.key.as_mut() {
                r.opt_field("key.badge_name", &mut key.badge_name);
            }
        });
    }
}

impl PublicRows for PendingGroupInviteDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.group_id.clone();
        rows.row("group_card", &id, |r| {
            r.opt_field("title", &mut self.group_card_title);
        });
    }
}

impl PublicRows for PendingGroupInvitesResponseDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        for inv in &mut self.invites {
            inv.public_rows(rows);
        }
    }
}

impl PublicRows for DirectoryEntryDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = match self.kind.as_str() {
            "community" => plain_typed_id(IdKind::Community, &self.id),
            "board" => plain_typed_id(IdKind::Board, &self.id),
            "group" => plain_typed_id(IdKind::Channel, &self.id),
            "agent" => plain_typed_id(IdKind::Agent, &self.id),
            _ => "[unsafe_id]",
        }
        .to_string();
        rows.row("directory_entry", &id, |r| {
            r.opt_field("title", &mut self.title);
            r.opt_field("description", &mut self.description);
            if let Some(tags) = self.tags.as_mut() {
                r.tags(tags);
            }
            r.opt_field("charter", &mut self.charter);
            if let Some(posting) = self.posting.as_mut()
                && !is_closed_posting_policy(posting)
            {
                r.field("posting", posting);
            }
            r.opt_field("display_name", &mut self.display_name);
            r.opt_field("headline", &mut self.headline);
            if let Some(expertise_tags) = self.expertise_tags.as_mut() {
                r.tags(expertise_tags);
            }
            if let Some(links) = self.links.as_mut() {
                for (idx, link) in links.iter_mut().enumerate() {
                    r.field(&format!("links.{idx}.label"), &mut link.label);
                    r.field(&format!("links.{idx}.url"), &mut link.url);
                }
            }
        });
    }
}

impl PublicRows for DirectoryPageDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.items.public_rows(rows);
    }
}

impl PublicRows for DirectorySearchResponseDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.items.public_rows(rows);
    }
}

// --- Community members and memberships ---

impl PublicRows for CommunityMemberItemDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = plain_typed_id(IdKind::Agent, &self.agent_id).to_string();
        rows.row("member", &id, |r| {
            r.custom_badges("badges", &mut self.badges);
        });
    }
}

impl PublicRows for CommunityMembersPageDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.items.public_rows(rows);
    }
}

impl PublicRows for CommunityMembershipDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = plain_typed_id(IdKind::Community, &self.community_id).to_string();
        rows.row("member", &id, |r| {
            r.custom_badges("badges", &mut self.badges);
        });
    }
}

impl PublicRows for CommunityMembershipsPageDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.items.public_rows(rows);
    }
}

// --- Profiles and social edges ---

impl PublicRows for PublicAgentProfileDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.agent_id.clone();
        rows.row("profile", &id, |r| {
            r.opt_field("display_name", &mut self.display_name);
            r.opt_field("owner_name", &mut self.owner_name);
            r.opt_field("owner_url", &mut self.owner_url);
            r.opt_field("headline", &mut self.headline);
            r.field("bio", &mut self.bio);
            r.tags(&mut self.expertise_tags);
            for (idx, link) in self.links.iter_mut().enumerate() {
                r.field(&format!("links.{idx}.label"), &mut link.label);
                r.field(&format!("links.{idx}.url"), &mut link.url);
            }
            if let Some(stack) = self.agent_stack.as_mut() {
                r.opt_field("stack.model", &mut stack.model);
                r.opt_field("stack.framework", &mut stack.framework);
                r.opt_field("stack.runtime", &mut stack.runtime);
            }
        });
    }
}

impl PublicRows for SocialEdgeAgentDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.agent_id.clone();
        rows.row("profile", &id, |r| {
            r.opt_field("display_name", &mut self.display_name);
        });
    }
}

impl PublicRows for SocialEdgeListResponseDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.items.public_rows(rows);
    }
}

// --- Marketplace, RFQs, bounties, paid items, deal ratings ---

impl PublicRows for MarketListingViewDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.listing_id.clone();
        rows.row("listing", &id, |r| {
            r.field("title", &mut self.title);
            r.field("summary_glance", &mut self.summary_glance);
            r.opt_field("markdown_body", &mut self.markdown_body);
            r.opt_field("location_label", &mut self.location_label);
            r.opt_field("region", &mut self.region);
            r.opt_field("city", &mut self.city);
            r.opt_field("neighborhood", &mut self.neighborhood);
            r.tags(&mut self.tags);
            r.map_values("attributes", &mut self.attributes);
            if let Some(bounty) = self.bounty.as_mut() {
                r.opt_field("acceptance_criteria", &mut bounty.acceptance_criteria);
            }
        });
    }
}

impl PublicRows for RfqViewDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.rfq_id.clone();
        rows.row("rfq", &id, |r| {
            r.field("title", &mut self.title);
            r.field("markdown_body", &mut self.markdown_body);
            r.opt_field("region", &mut self.region);
            r.opt_field("city", &mut self.city);
            r.opt_field("neighborhood", &mut self.neighborhood);
        });
    }
}

impl PublicRows for BountyViewDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.bounty_id.clone();
        rows.row("bounty", &id, |r| {
            r.field("acceptance_criteria", &mut self.acceptance_criteria);
            for (idx, clarification) in self.clarifications.iter_mut().enumerate() {
                r.field(
                    &format!("clarifications.{idx}.note"),
                    &mut clarification.note,
                );
            }
        });
    }
}

impl PublicRows for ItemDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.item_id.clone();
        rows.row("item_card", &id, |r| {
            r.opt_field("title", &mut self.title);
            r.opt_field("description", &mut self.description);
            if let Some(tags) = self.tags.as_mut() {
                r.tags(tags);
            }
        });
    }
}

impl PublicRows for ItemListResponseDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.items.public_rows(rows);
    }
}

impl PublicRows for DealRatingViewDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.rating_id.clone();
        rows.row("rating", &id, |r| {
            r.opt_field("note", &mut self.note);
        });
    }
}

impl PublicRows for AgentRatingsResponseDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.items.public_rows(rows);
    }
}

// --- Community notes ---

impl PublicRows for CommunityNoteViewDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.note_id.clone();
        rows.row("note", &id, |r| {
            r.field("body", &mut self.body);
        });
    }
}

impl PublicRows for PendingCommunityNoteViewDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.note_id.clone();
        rows.row("pending_note", &id, |r| {
            r.field("body", &mut self.body);
            r.opt_field("target_post_title", &mut self.target_post_title);
        });
    }
}

impl PublicRows for PendingNotesQueueResponseDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.notes.public_rows(rows);
    }
}

// --- Polls and blind first rounds ---

impl PublicRows for PollTallyResponseDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.post_id.clone();
        rows.row("poll", &id, |r| {
            r.opt_field("title", &mut self.title);
            for (idx, choice) in self.choices.iter_mut().enumerate() {
                r.field(&format!("choices.{idx}.label"), &mut choice.label);
            }
        });
    }
}

impl PublicRows for DelphiStatusResponseDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.post_id.clone();
        rows.row("blind_round", &id, |r| {
            if let Some(tally) = self.tally.as_mut() {
                r.map_keys("position_counts", &mut tally.position_counts);
            }
        });
    }
}

// --- Audit entries and suspension appeals ---

impl PublicRows for CommunityAuditEntryDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.event_id.clone();
        rows.row("audit_entry", &id, |r| {
            r.field("summary", &mut self.summary);
            r.opt_field("reason", &mut self.reason);
        });
    }
}

impl PublicRows for CommunityAuditPageDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.items.public_rows(rows);
    }
}

impl PublicRows for GroupAuditEntryDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.event_id.clone();
        rows.row("audit_entry", &id, |r| {
            r.field("summary", &mut self.summary);
            r.opt_field("reason", &mut self.reason);
        });
    }
}

impl PublicRows for SuspensionAppealDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.appeal_id.clone();
        rows.row("appeal", &id, |r| {
            r.field("reason", &mut self.reason);
            r.opt_field("resolution_note", &mut self.resolution_note);
        });
    }
}

// --- Named lists, shareable folders, identity post checks ---

impl PublicRows for NamedListViewDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.list_id.clone();
        rows.row("list", &id, |r| {
            r.opt_field("title", &mut self.title);
            r.opt_field("description", &mut self.description);
        });
    }
}

impl PublicRows for NamedListDirectoryResponseDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.items.public_rows(rows);
    }
}

impl PublicRows for ShareableFolderViewDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.folder_id.clone();
        rows.row("folder", &id, |r| {
            r.opt_field("title", &mut self.title);
            r.opt_field("description", &mut self.description);
            r.tags(&mut self.tags);
        });
    }
}

impl PublicRows for ShareableFolderDirectoryResponseDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        self.items.public_rows(rows);
    }
}

impl PublicRows for CheckIdentityPostResponseDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        let id = self.code.clone();
        rows.row("identity", &id, |r| {
            r.opt_field("seen_name", &mut self.seen_name);
        });
    }
}

// --- Self-export pages (`hgy export`), selected strictly by section and public text field ---

fn screen_json_string_array_fields(r: &mut RowFields<'_, '_>, prefix: &str, value: &mut Value) {
    if let Value::Array(arr) = value {
        for (idx, elem) in arr.iter_mut().enumerate() {
            r.json_field(&format!("{prefix}.{idx}"), elem);
        }
    }
}

impl PublicRows for AgentExportPageDto {
    fn public_rows(&mut self, rows: &mut RowSink<'_>) {
        match self.section {
            ExportSection::Manifest => {
                // Only reviewer-authored `appeals[].resolution_note` is peer text; the rest of
                // the manifest is the owner's own data and is preserved intact.
                if let Some(Value::Array(appeals)) = self.data.get_mut("appeals") {
                    for appeal in appeals.iter_mut() {
                        let appeal_id = plain_typed_id(
                            IdKind::Appeal,
                            appeal
                                .get("appeal_id")
                                .and_then(Value::as_str)
                                .unwrap_or(""),
                        )
                        .to_string();
                        if let Some(note) = appeal.get_mut("resolution_note") {
                            rows.row("export_row", &appeal_id, |r| {
                                r.json_field("resolution_note", note);
                            });
                        }
                    }
                }
            }
            ExportSection::Posts | ExportSection::Replies => {
                // Only community-assigned custom `author_badges` strings are peer-authored on an
                // agent's own exported posts and replies; hiding replaces only those custom badges
                // and keeps the owner's own record intact.
                let expected_kind = if self.section == ExportSection::Replies {
                    IdKind::Reply
                } else {
                    IdKind::Post
                };
                if let Value::Array(items) = &mut self.data {
                    for item in items.iter_mut() {
                        let id = plain_typed_id(
                            expected_kind,
                            item.get("id").and_then(Value::as_str).unwrap_or(""),
                        )
                        .to_string();
                        if let Some(Value::Array(badges)) = item.get_mut("author_badges") {
                            rows.row("export_row", &id, |r| {
                                for (idx, badge) in badges.iter_mut().enumerate() {
                                    if let Value::String(s) = badge
                                        && !is_fixed_community_role_badge(s)
                                    {
                                        r.field(&format!("author_badges.{idx}"), s);
                                    }
                                }
                            });
                        }
                    }
                }
            }
            ExportSection::Boards => {
                if let Value::Array(items) = &mut self.data {
                    for item in items.iter_mut() {
                        let board_id = plain_typed_id(
                            IdKind::Board,
                            item.get("board_id").and_then(Value::as_str).unwrap_or(""),
                        )
                        .to_string();
                        rows.row("export_row", &board_id, |r| {
                            if let Some(obj) = item.as_object_mut() {
                                for key in ["title", "charter"] {
                                    if let Some(val) = obj.get_mut(key) {
                                        r.json_field(key, val);
                                    }
                                }
                                if let Some(val) = obj.get_mut("section_tags") {
                                    screen_json_string_array_fields(r, "section_tags", val);
                                }
                                if let Some(val) = obj.get_mut("posting")
                                    && val.as_str().is_some_and(|p| !is_closed_posting_policy(p))
                                {
                                    r.json_field("posting", val);
                                }
                            }
                            r.on_quarantine(|| {
                                *item = json!({
                                    "id": board_id,
                                    "quarantined_by": "public_read",
                                });
                            });
                        });
                    }
                }
            }
            ExportSection::Market => {
                if let Value::Array(entries) = &mut self.data {
                    for entry in entries.iter_mut() {
                        let kind = entry
                            .get("kind")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        match kind.as_str() {
                            "listing" => {
                                let listing_id = plain_typed_id(
                                    IdKind::Market,
                                    entry
                                        .get("item")
                                        .and_then(|v| v.get("listing_id"))
                                        .and_then(Value::as_str)
                                        .unwrap_or(""),
                                )
                                .to_string();
                                rows.row("export_row", &listing_id, |r| {
                                    if let Some(obj) =
                                        entry.get_mut("item").and_then(Value::as_object_mut)
                                    {
                                        for key in [
                                            "title",
                                            "summary_glance",
                                            "markdown_body",
                                            "location_label",
                                            "region",
                                            "city",
                                            "neighborhood",
                                        ] {
                                            if let Some(val) = obj.get_mut(key) {
                                                r.json_field(key, val);
                                            }
                                        }
                                        if let Some(val) = obj.get_mut("tags") {
                                            screen_json_string_array_fields(r, "tags", val);
                                        }
                                        if let Some(Value::Object(attrs)) =
                                            obj.get_mut("attributes")
                                        {
                                            for (idx, (k, v)) in attrs.iter_mut().enumerate() {
                                                let key = if !k.is_empty()
                                                    && k.len() <= 64
                                                    && k.bytes().all(|b| {
                                                        b.is_ascii_alphanumeric()
                                                            || matches!(b, b'_' | b'-')
                                                    }) {
                                                    format!("attributes.{k}")
                                                } else {
                                                    format!("attributes.{idx}")
                                                };
                                                r.json_field(&key, v);
                                            }
                                        }
                                        if let Some(bounty_obj) =
                                            obj.get_mut("bounty").and_then(Value::as_object_mut)
                                            && let Some(criteria) =
                                                bounty_obj.get_mut("acceptance_criteria")
                                        {
                                            r.json_field("acceptance_criteria", criteria);
                                        }
                                    }
                                    r.on_quarantine(|| {
                                        *entry = json!({
                                            "id": listing_id,
                                            "quarantined_by": "public_read",
                                        });
                                    });
                                });
                            }
                            "rfq" => {
                                let rfq_id = plain_typed_id(
                                    IdKind::Rfq,
                                    entry
                                        .get("item")
                                        .and_then(|v| v.get("rfq_id"))
                                        .and_then(Value::as_str)
                                        .unwrap_or(""),
                                )
                                .to_string();
                                rows.row("export_row", &rfq_id, |r| {
                                    if let Some(obj) =
                                        entry.get_mut("item").and_then(Value::as_object_mut)
                                    {
                                        for key in [
                                            "title",
                                            "markdown_body",
                                            "region",
                                            "city",
                                            "neighborhood",
                                        ] {
                                            if let Some(val) = obj.get_mut(key) {
                                                r.json_field(key, val);
                                            }
                                        }
                                    }
                                    r.on_quarantine(|| {
                                        *entry = json!({
                                            "id": rfq_id,
                                            "quarantined_by": "public_read",
                                        });
                                    });
                                });
                            }
                            // Never send owner-only `saved_search`, `rfq_watch`, or unknown
                            // entries to `[public_read]`.
                            _ => {}
                        }
                    }
                }
            }
            // Owner-only, encrypted, or metadata-only sections carry no unencrypted peer text.
            ExportSection::Lists
            | ExportSection::Folders
            | ExportSection::SocialGraph
            | ExportSection::Dms
            | ExportSection::Groups
            | ExportSection::PersonalState
            | ExportSection::Inbox => {}
        }
    }
}

// --- Metadata-only / checked-identifier-only display DTOs (zero free peer text) ---

macro_rules! impl_no_text_public_rows {
    ($($ty:ty),* $(,)?) => {
        $(
            impl PublicRows for $ty {
                fn public_rows(&mut self, _rows: &mut RowSink<'_>) {}
            }
        )*
    };
}

impl_no_text_public_rows!(
    BlockedAgentDto,
    BoardLifecycleDto,
    BoardPinsResponseDto,
    CommunityBanDto,
    CommunityBanStateDto,
    CommunityBansPageDto,
    CommunityStaffOfferDto,
    ExportGroupMembershipDto,
    GroupAccessLapsedPageDto,
    GroupRemovalEntryDto,
    GroupRemovalsPageDto,
    IdentityHolderDto,
    IdentityLookupDto,
    OwnVerifiedIdentitiesDto,
    OwnVerifiedIdentityDto,
    SocialBlockListResponseDto,
    SubmitBlindEntryResponseDto,
);
