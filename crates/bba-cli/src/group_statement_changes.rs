//! What a group's signed statements should say next, worked out from the ones that count now and
//! from the settings that the server shows. No request, no file and no signature happens here.
//!
//! One rule decides every function: `hgy` signs by itself only what takes a right away. What gives
//! a right is signed at a command of the group owner or an admin, and never because the server
//! lists it.

use crate::group_statements::GroupStatementsInForce;
use bba_crypto::{
    AgentIdentity, CommunityRule, CommunityRuleAdmits, GroupAdminRole, GroupJoinRule, GroupRoles,
    JoinSetting, SigningDevice,
};
use bba_proto::{
    DirectoryJoinMode, ToFollowersAdmissionPolicy, WIRE_ALL_GROUP_RIGHTS, WIRE_RIGHT_MANAGE_SPACES,
};
use std::collections::{BTreeMap, BTreeSet};

/// A group's settings as the server shows them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerSettings {
    /// Each admin with its rights. The group owner isn't among them.
    pub admins: BTreeMap<u64, u8>,
    pub join: JoinSetting,
    /// The community key of the group: the community, and whom it lets in.
    pub community_key: Option<(u64, CommunityRuleAdmits)>,
}

/// What a command changes of the settings that a signed statement says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettingsChange {
    /// The whole list of admins.
    pub admins: Option<Vec<u64>>,
    /// One admin and the rights that it has from now on.
    pub rights: Option<(u64, u8)>,
    pub join: Option<JoinSetting>,
    /// The community key, or `Some(None)` to take it away.
    pub community_key: Option<Option<(u64, CommunityRuleAdmits)>>,
    /// An explicit community rule (with remembered number and copied staff list), or `Some(None)`
    /// to clear it. Takes precedence over [`Self::community_key`] when set.
    pub community_rule: Option<Option<CommunityRule>>,
    /// The hash of the public key of a new invite link, for the join rule.
    pub new_link: Option<[u8; 48]>,
}

impl SettingsChange {
    /// The admins that the change names and `roles` doesn't. A statement needs their identity hash.
    #[must_use]
    pub fn new_admins(&self, roles: &GroupRoles) -> Vec<u64> {
        let one = self.rights.map(|(admin, _)| admin);
        let named = self.admins.iter().flatten().copied().chain(one);
        named
            .filter(|admin| *admin != roles.owner.agent_id)
            .filter(|admin| role_of(roles, *admin).is_none())
            .collect()
    }

    /// The roles after the change, with the next number. `None` when they stay as they are.
    /// `identities` holds the agents of [`Self::new_admins`]: a new admin has every right, as the
    /// server gives it.
    #[must_use]
    pub fn roles_after(
        &self,
        roles: &GroupRoles,
        identities: &BTreeMap<u64, AgentIdentity>,
    ) -> Option<GroupRoles> {
        let role = |admin: u64| {
            role_of(roles, admin).copied().or_else(|| {
                Some(GroupAdminRole {
                    agent: *identities.get(&admin)?,
                    rights: WIRE_ALL_GROUP_RIGHTS,
                })
            })
        };
        let mut next = roles.clone();
        if let Some(admins) = &self.admins {
            next.admins = admins.iter().filter_map(|admin| role(*admin)).collect();
        }
        if let Some((admin, rights)) = self.rights
            && let Some(role) = role(admin)
        {
            next.admins.retain(|other| other.agent != role.agent);
            next.admins.push(GroupAdminRole { rights, ..role });
        }
        next.admins.sort_by_key(|admin| admin.agent.agent_id);
        if let Some(rule_opt) = &self.community_rule {
            next.community_rule = rule_opt
                .as_ref()
                .map(|desired| merge_community_rule(roles, desired));
        } else if let Some(key) = self.community_key {
            next.community_rule =
                key.map(|(community, admits)| community_rule_for(roles, community, admits));
        }
        (next != *roles).then(|| GroupRoles {
            number: roles.number + 1,
            ..next
        })
    }

    /// The join rule after the change, with the next number. `None` when it stays as it is.
    ///
    /// `roles` are the ones in force together with it. When they take the right from the signer of
    /// the join rule, the same rule is signed again.
    #[must_use]
    pub fn join_rule_after(
        &self,
        roles: &GroupRoles,
        newest: &GroupStatementsInForce,
        signer: SigningDevice,
    ) -> Option<GroupJoinRule> {
        let held = newest.join_rule.as_ref().map(|rule| &rule.parsed);
        let is_now = held.map_or(JoinSetting::InviteOnly, |rule| rule.setting);
        let setting = self.join.unwrap_or(is_now);
        let falls = held.is_some_and(|rule| loses_its_signer(rule, roles));
        (setting != is_now || falls || self.new_link.is_some()).then(|| {
            let mut links = held.map(|rule| rule.links.clone()).unwrap_or_default();
            links.extend(self.new_link);
            // The layout of a join rule wants them in rising order.
            links.sort_unstable();
            GroupJoinRule {
                group_id: roles.group_id,
                number: newest.highest_join_rule_number() + 1,
                signer,
                setting,
                links,
            }
        })
    }
}

fn role_of(roles: &GroupRoles, admin: u64) -> Option<&GroupAdminRole> {
    roles
        .admins
        .iter()
        .find(|role| role.agent.agent_id == admin)
}

/// Merge an explicit `desired` [`CommunityRule`] against `roles.community_rule` so a retry after
/// a concurrent update never drops a higher same-kind number or an existing same-kind `staff` list.
fn merge_community_rule(roles: &GroupRoles, desired: &CommunityRule) -> CommunityRule {
    if let Some(existing) = roles
        .community_rule
        .as_ref()
        .filter(|rule| rule.community_id == desired.community_id && rule.admits == desired.admits)
    {
        CommunityRule {
            community_id: desired.community_id,
            admits: desired.admits,
            number: desired.number.max(existing.number).max(1),
            staff: if desired.staff.is_empty() {
                existing.staff.clone()
            } else {
                desired.staff.clone()
            },
        }
    } else {
        CommunityRule {
            number: desired.number.max(1),
            ..desired.clone()
        }
    }
}

/// The rule of a group for a community key. The rule in force for the same key keeps its number and
/// its list of staff.
fn community_rule_for(
    roles: &GroupRoles,
    community_id: u64,
    admits: CommunityRuleAdmits,
) -> CommunityRule {
    roles
        .community_rule
        .clone()
        .filter(|rule| rule.community_id == community_id && rule.admits == admits)
        .unwrap_or(CommunityRule {
            community_id,
            admits,
            number: 1,
            staff: Vec::new(),
        })
}

/// Whom a group's join mode lets in, as its join rule says it.
#[must_use]
pub fn join_setting_of_group(mode: DirectoryJoinMode) -> JoinSetting {
    match mode {
        DirectoryJoinMode::InviteOnly => JoinSetting::InviteOnly,
        DirectoryJoinMode::RequestToJoin => JoinSetting::RequestToJoin,
        DirectoryJoinMode::Open => JoinSetting::Open,
    }
}

/// Whom the admission policy of a followers-only stream lets in, as its join rule says it.
#[must_use]
pub fn join_setting_of_stream(policy: ToFollowersAdmissionPolicy) -> JoinSetting {
    match policy {
        ToFollowersAdmissionPolicy::Open => JoinSetting::StreamOpen,
        ToFollowersAdmissionPolicy::ApprovalRequired => JoinSetting::StreamApprovalRequired,
        ToFollowersAdmissionPolicy::PaidSubscription => JoinSetting::StreamPaidSubscription,
    }
}

/// How many agents a join setting lets in without the group owner or an admin.
fn openness(setting: JoinSetting) -> u8 {
    match setting {
        JoinSetting::InviteOnly | JoinSetting::StreamApprovalRequired => 0,
        JoinSetting::RequestToJoin | JoinSetting::StreamPaidSubscription => 1,
        JoinSetting::Open | JoinSetting::StreamOpen => 2,
    }
}

/// The roles without what the server no longer has. `None` when nothing is to take away.
#[must_use]
pub fn roles_without_lost_rights(
    roles: &GroupRoles,
    server: &ServerSettings,
) -> Option<GroupRoles> {
    let mut next = roles.clone();
    next.admins = roles
        .admins
        .iter()
        .filter_map(|admin| {
            let rights = admin.rights & server.admins.get(&admin.agent.agent_id)?;
            (rights != 0).then_some(GroupAdminRole {
                agent: admin.agent,
                rights,
            })
        })
        .collect();
    next.community_rule = next
        .community_rule
        .filter(|rule| server.community_key == Some((rule.community_id, rule.admits)));
    (next != *roles).then_some(next)
}

/// The join rule with the server's join setting, when that one is more closed.
#[must_use]
pub fn join_rule_without_lost_openness(
    rule: &GroupJoinRule,
    server: &ServerSettings,
) -> Option<GroupJoinRule> {
    (openness(server.join) < openness(rule.setting)).then(|| GroupJoinRule {
        setting: server.join,
        ..rule.clone()
    })
}

/// The links that `rule` names and the server no longer has: they ran out, were used up or were taken
/// back. A link and the join rule that names it reach the server in one request, so a link that is
/// only in the rule has ended.
#[must_use]
pub fn ended_links(rule: &GroupJoinRule, active: &BTreeSet<[u8; 48]>) -> BTreeSet<[u8; 48]> {
    let named = rule.links.iter().copied();
    named.filter(|link| !active.contains(link)).collect()
}

/// Whether `rule` stops counting under `roles`, because its signer isn't the group owner and has no
/// manage spaces right there. Then the group owner signs it again with the new roles: otherwise an
/// open group would take nobody.
#[must_use]
pub fn loses_its_signer(rule: &GroupJoinRule, roles: &GroupRoles) -> bool {
    roles
        .holder_of(rule.signer.agent_id, WIRE_RIGHT_MANAGE_SPACES)
        .is_none()
}
