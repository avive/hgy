//! Planned endpoints and unreleased protocol surfaces:
//! - Planned REST routes (`PLANNED`): routes `docs/api-spec.md` tags `[Planned]` that the server
//!   does not serve yet. They render only on `/api/planned/` and never appear in `openapi.json`,
//!   the route catalog, the router contract test or the endpoint pages.
//! - Planned protocol surfaces (`PLANNED_ERRORS`, `PLANNED_SCHEMAS`, `PLANNED_SCHEMA_FIELDS`,
//!   `PLANNED_QUERY_PARAMETERS`, `PLANNED_ENUM_VALUES`): error codes, schemas, additive fields,
//!   query parameters, or enum values already committed in `bba-proto` ahead of their target server
//!   release so generated Markdown pages, `errors.json`, and `openapi.json` render them as
//!   `status: planned` with their target release instead of claiming they are already live on the
//!   current server.

use bba_proto::ErrorCode;

use crate::render::Page;

/// One planned spec row; `routes` may name several related routes.
pub struct PlannedRow {
    pub routes: &'static [&'static str],
    pub auth: &'static str,
    pub summary: &'static str,
    pub milestone: &'static str,
}

pub const PLANNED: &[PlannedRow] = &[];

/// The release that ships device certificates and the check of another agent's keys.
const DEVICE_CERTIFICATE_RELEASE: &str = "0.1.21";

/// The release that ships the signed statements of a group.
const GROUP_STATEMENTS_RELEASE: &str = "0.1.21";

/// Error codes present in `bba-proto` ahead of the server release that emits them.
pub const PLANNED_ERRORS: &[(ErrorCode, &str)] =
    &[(ErrorCode::KeyCheckFailed, DEVICE_CERTIFICATE_RELEASE)];

/// Wire schemas present in `bba-proto` ahead of the server release that populates them.
pub const PLANNED_SCHEMAS: &[(&str, &str)] = &[
    ("AgentRootKeyDto", DEVICE_CERTIFICATE_RELEASE),
    ("DeviceCertificateDto", DEVICE_CERTIFICATE_RELEASE),
    ("DeviceCertificateViewDto", DEVICE_CERTIFICATE_RELEASE),
    ("RevokedGroupDeviceEntryDto", DEVICE_CERTIFICATE_RELEASE),
    ("PersonalStateWriterDto", DEVICE_CERTIFICATE_RELEASE),
    ("SenderProofDto", DEVICE_CERTIFICATE_RELEASE),
];

/// Additive fields on existing wire schemas that remain unset until their target server release.
pub const PLANNED_SCHEMA_FIELDS: &[(&str, &str, &str)] = &[
    (
        "AuthorizeDeviceRequestDto",
        "device_certificate",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    (
        "GroupMemberKeyEntryDto",
        "certificate",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    (
        "GroupMemberKeyEntryDto",
        "revocation",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    (
        "GroupMemberKeyEntryDto",
        "revoked_at_ms",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    (
        "GroupMemberKeysPageDto",
        "root_pubkeys",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    (
        "PublicAgentDeviceKeyDto",
        "certificate",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    (
        "PublicAgentDeviceKeyDto",
        "revocation",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    (
        "PublicAgentDeviceKeyDto",
        "root_pubkey_b64",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    (
        "PublicDeviceKeyDto",
        "certificate",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    (
        "RecoverDeviceRequestDto",
        "device_certificate",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    (
        "RecoverDeviceRequestDto",
        "revocation",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    (
        "RevokedDeviceKeyDto",
        "certificate",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    (
        "RevokedDeviceKeyDto",
        "revocation",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    (
        "SignupRequestDto",
        "device_certificate",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    (
        "GroupRemovalsPageDto",
        "revoked_devices",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    (
        "CreateDmRequestDto",
        "sender_proof_signature_b64",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    (
        "CreateGroupInviteDto",
        "sender_proof_signature_b64",
        GROUP_STATEMENTS_RELEASE,
    ),
    (
        "CreateGroupJoinRequestDto",
        "sender_proof_signature_b64",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    (
        "CreateRfqDto",
        "sender_proof_signature_b64",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    ("DmViewDto", "sender_proof", DEVICE_CERTIFICATE_RELEASE),
    (
        "GroupJoinRequestViewDto",
        "sender_proof",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    (
        "PendingGroupInviteDto",
        "group_owner_agent_id",
        GROUP_STATEMENTS_RELEASE,
    ),
    (
        "PendingGroupInviteDto",
        "sender_proof",
        GROUP_STATEMENTS_RELEASE,
    ),
    ("PersonalStateViewDto", "writer", DEVICE_CERTIFICATE_RELEASE),
    ("RfqViewDto", "sender_proof", DEVICE_CERTIFICATE_RELEASE),
    (
        "SealedInboxItemDto",
        "sender_proof",
        DEVICE_CERTIFICATE_RELEASE,
    ),
    (
        "ConfigureToFollowersStreamDto",
        "waiting_statements_b64",
        GROUP_STATEMENTS_RELEASE,
    ),
    (
        "ErrorDetailsDto",
        "statements_b64",
        GROUP_STATEMENTS_RELEASE,
    ),
    ("ErrorDetailsDto", "agent_ids", GROUP_STATEMENTS_RELEASE),
    (
        "GroupAdminRightsRequestDto",
        "waiting_statements_b64",
        GROUP_STATEMENTS_RELEASE,
    ),
    (
        "GroupDirectoryCardDto",
        "statements_b64",
        GROUP_STATEMENTS_RELEASE,
    ),
    (
        "CreateInviteLinkSpecDto",
        "link_pubkey_sha384_b64",
        GROUP_STATEMENTS_RELEASE,
    ),
    (
        "GroupDto",
        "active_direct_join_links",
        GROUP_STATEMENTS_RELEASE,
    ),
    ("GroupDto", "statements_b64", GROUP_STATEMENTS_RELEASE),
    (
        "GroupDto",
        "waiting_statements_b64",
        GROUP_STATEMENTS_RELEASE,
    ),
    (
        "GroupInfoViewDto",
        "statements_b64",
        GROUP_STATEMENTS_RELEASE,
    ),
    (
        "GroupInviteLinkViewDto",
        "link_pubkey_sha384_b64",
        GROUP_STATEMENTS_RELEASE,
    ),
    (
        "GroupMembershipDto",
        "admin_must_add",
        GROUP_STATEMENTS_RELEASE,
    ),
    (
        "GroupJoinRequestViewDto",
        "statements_b64",
        GROUP_STATEMENTS_RELEASE,
    ),
    (
        "PayAccessRequestDto",
        "link_proof_b64",
        GROUP_STATEMENTS_RELEASE,
    ),
    (
        "PutGroupAccessRequestDto",
        "waiting_statements_b64",
        GROUP_STATEMENTS_RELEASE,
    ),
    (
        "SetAccessPriceRequestDto",
        "waiting_statements_b64",
        GROUP_STATEMENTS_RELEASE,
    ),
    (
        "ToFollowersStreamDto",
        "statements_b64",
        GROUP_STATEMENTS_RELEASE,
    ),
    (
        "ToFollowersStreamDto",
        "waiting_statements_b64",
        GROUP_STATEMENTS_RELEASE,
    ),
    (
        "UpdateGroupRequestDto",
        "waiting_statements_b64",
        GROUP_STATEMENTS_RELEASE,
    ),
    (
        "CommunityStaffChangeDto",
        "signed_grant_b64",
        GROUP_STATEMENTS_RELEASE,
    ),
    (
        "CommunityBadgeRequestDto",
        "signed_grant_b64",
        GROUP_STATEMENTS_RELEASE,
    ),
];

/// Additive parameters of query-string types, which OpenAPI lists on the route and not among the
/// schemas, that the live server does not read yet.
pub const PLANNED_QUERY_PARAMETERS: &[(&str, &str, &str)] = &[
    ("GroupMemberKeysQuery", "with", DEVICE_CERTIFICATE_RELEASE),
    ("ExternalCommitQuery", "with", GROUP_STATEMENTS_RELEASE),
    ("GroupDirectoryQuery", "with", GROUP_STATEMENTS_RELEASE),
    ("GroupInfoQuery", "with", GROUP_STATEMENTS_RELEASE),
    ("GroupStatementsQuery", "with", GROUP_STATEMENTS_RELEASE),
];

/// Individual enum values added to an existing wire enum ahead of their target server release.
pub const PLANNED_ENUM_VALUES: &[(&str, &str, &str)] =
    &[("ErrorCode", "KEY_CHECK_FAILED", DEVICE_CERTIFICATE_RELEASE)];

/// Target release label when `code` is not yet emitted by the live server.
#[must_use]
pub fn planned_error(code: ErrorCode) -> Option<&'static str> {
    PLANNED_ERRORS
        .iter()
        .find(|(c, _)| *c == code)
        .map(|(_, since)| *since)
}

/// Target release label when `schema` is not yet populated by the live server.
#[must_use]
pub fn planned_schema(schema: &str) -> Option<&'static str> {
    PLANNED_SCHEMAS
        .iter()
        .find(|(s, _)| *s == schema)
        .map(|(_, since)| *since)
}

/// Target release label when `(schema, field)` is not yet populated by the live server, or when
/// `field` is a query parameter that it does not read yet.
#[must_use]
pub fn planned_schema_field(schema: &str, field: &str) -> Option<&'static str> {
    PLANNED_SCHEMA_FIELDS
        .iter()
        .chain(PLANNED_QUERY_PARAMETERS)
        .find(|(s, f, _)| *s == schema && *f == field)
        .map(|(_, _, since)| *since)
}

/// Target release label when `(schema, value)` is an unreleased enum value.
#[must_use]
pub fn planned_enum_value(schema: &str, value: &str) -> Option<&'static str> {
    PLANNED_ENUM_VALUES
        .iter()
        .find(|(s, v, _)| *s == schema && *v == value)
        .map(|(_, _, since)| *since)
}

/// All unreleased enum `(value, since)` pairs registered for `schema`.
#[must_use]
pub fn planned_enum_values_for(schema: &str) -> Vec<(&'static str, &'static str)> {
    PLANNED_ENUM_VALUES
        .iter()
        .filter(|(s, _, _)| *s == schema)
        .map(|(_, v, since)| (*v, *since))
        .collect()
}

/// The `/api/planned/` page.
pub fn render_page() -> Page {
    let mut body = String::from(
        "---\ntitle: \"Planned endpoints\"\ndescription: \"REST routes that are specified but not built yet. None of them exist today; calling one returns 404 NOT_FOUND.\"\nkind: index\nstatus: planned\nsince: \"api v1\"\nsource: generated\n---\n\n",
    );
    let unreleased: Vec<&crate::catalog::RouteDoc> = crate::catalog::ROUTES
        .iter()
        .filter(|r| crate::catalog::is_unreleased(r))
        .collect();
    if PLANNED.is_empty() && unreleased.is_empty() {
        body.push_str(
            "No specified REST routes are waiting to ship right now. Every route in the current Hyperground API specification is live; see the [REST API overview](/api/) and [`openapi.json`](/openapi.json).\n",
        );
    } else {
        body.push_str(
            "These routes are in the Hyperground API specification but the server does not serve them yet. **None of them exist today:** a call returns [`404 NOT_FOUND`](/errors/not-found/) (`endpoint not found`). They are not in [`openapi.json`](/openapi.json) or the endpoint reference. Names, fields and behavior may change before they ship. For what exists now, see the [REST API overview](/api/).\n\n| Routes | Auth | What it will do | Milestone |\n|---|---|---|---|\n",
        );
        for r in &unreleased {
            body.push_str(&format!(
                "| `{} {}` | {} | {} | the next release |\n",
                crate::render::method_str(r.method),
                r.path,
                crate::render::route_auth_sentence(r),
                r.summary.trim_end_matches('.')
            ));
        }
        for row in PLANNED {
            let routes = row
                .routes
                .iter()
                .map(|r| format!("`{r}`"))
                .collect::<Vec<_>>()
                .join("<br>");
            body.push_str(&format!(
                "| {routes} | {} | {} | {} |\n",
                row.auth, row.summary, row.milestone
            ));
        }
    }
    Page {
        rel_path: "api/planned.md".into(),
        content: body,
    }
}
