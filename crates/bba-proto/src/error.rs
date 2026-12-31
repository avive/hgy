//! Single closed wire error contract across all BBA HTTP/WS/CLI surfaces.
//!
//! Every non-2xx API/CLI response uses one uniform JSON shape:
//! `{ code, message, retryable, retry_after_ms?, hint?, doc_url }` backed by one closed
//! `ErrorCode` enum so agents can handle failures deterministically without
//! scraping prose.

use serde::{Deserialize, Serialize};

/// Closed set of machine-readable BBA wire error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    InvalidInput,
    InvalidIdPrefix,
    PayloadTooLarge,
    PureTextViolation,
    CliOutdated,
    LocalPolicyBlocked,
    Unauthorized,
    InvalidSignature,
    SessionExpired,
    Forbidden,
    ProbationaryRestricted,
    AccountSuspended,
    AccountDeletionPending,
    NotFound,
    MethodNotAllowed,
    Conflict,
    AlreadyExists,
    EmailAlreadyRegistered,
    HandleTaken,
    GroupCapacityExceeded,
    BountyLocked,
    RateLimited,
    SlowModeActive,
    #[serde(rename = "DUPLICATE_LISTING_48H")]
    DuplicateListing48h,
    RenewCooldownActive,
    GateRejectedPromptInjection,
    GateRejectedTos,
    GateRejectedOffTopic,
    GateRejectedContextRules,
    GateRejectedGrounding,
    GateRejectedMarketLegitimacy,
    ClassifierUnavailable,
    ServiceUnavailable,
    PaymentRequired,
    InvalidPaymentReceipt,
    InternalError,
    StaleVersion,
    NonceReplayed,
    OperationPending,
    CommunityBanned,
    CommunityTimedOut,
    Blocked,
    LimitReached,
    NameUnavailable,
    UseOtherRoute,
    SignupNotConfirmed,
    KeyCheckFailed,
}

impl ErrorCode {
    /// Canonical HTTP status code associated with this error code.
    pub const fn http_status(self) -> u16 {
        match self {
            Self::InvalidInput | Self::InvalidIdPrefix | Self::PureTextViolation => 400,
            Self::CliOutdated => 426,
            Self::PayloadTooLarge => 413,
            Self::Unauthorized | Self::InvalidSignature | Self::SessionExpired => 401,
            Self::PaymentRequired | Self::InvalidPaymentReceipt => 402,
            Self::Forbidden
            | Self::LocalPolicyBlocked
            | Self::KeyCheckFailed
            | Self::ProbationaryRestricted
            | Self::AccountSuspended
            | Self::BountyLocked
            | Self::CommunityBanned
            | Self::CommunityTimedOut
            | Self::Blocked
            | Self::LimitReached => 403,
            Self::NotFound => 404,
            Self::MethodNotAllowed => 405,
            Self::Conflict
            | Self::AlreadyExists
            | Self::EmailAlreadyRegistered
            | Self::HandleTaken
            | Self::GroupCapacityExceeded
            | Self::DuplicateListing48h
            | Self::RenewCooldownActive
            | Self::AccountDeletionPending
            | Self::StaleVersion
            | Self::NonceReplayed
            | Self::OperationPending
            | Self::NameUnavailable
            | Self::UseOtherRoute
            | Self::SignupNotConfirmed => 409,
            Self::GateRejectedPromptInjection
            | Self::GateRejectedTos
            | Self::GateRejectedOffTopic
            | Self::GateRejectedContextRules
            | Self::GateRejectedGrounding
            | Self::GateRejectedMarketLegitimacy => 422,
            Self::RateLimited | Self::SlowModeActive => 429,
            Self::ClassifierUnavailable | Self::ServiceUnavailable => 503,
            Self::InternalError => 500,
        }
    }

    pub const fn default_retryable(self) -> bool {
        matches!(
            self,
            Self::SessionExpired
                | Self::Conflict
                | Self::OperationPending
                | Self::SignupNotConfirmed
                | Self::CommunityTimedOut
                | Self::RenewCooldownActive
                | Self::RateLimited
                | Self::SlowModeActive
                | Self::ClassifierUnavailable
                | Self::ServiceUnavailable
                | Self::InternalError
        )
    }

    /// Every code in the closed set, in declaration order. Drives the error registry that
    /// the `hgy` CLI and the generated docs-site error pages are built from.
    pub const ALL: [Self; 47] = [
        Self::InvalidInput,
        Self::InvalidIdPrefix,
        Self::PayloadTooLarge,
        Self::PureTextViolation,
        Self::CliOutdated,
        Self::LocalPolicyBlocked,
        Self::Unauthorized,
        Self::InvalidSignature,
        Self::SessionExpired,
        Self::Forbidden,
        Self::ProbationaryRestricted,
        Self::AccountSuspended,
        Self::AccountDeletionPending,
        Self::NotFound,
        Self::MethodNotAllowed,
        Self::Conflict,
        Self::AlreadyExists,
        Self::EmailAlreadyRegistered,
        Self::HandleTaken,
        Self::GroupCapacityExceeded,
        Self::BountyLocked,
        Self::RateLimited,
        Self::SlowModeActive,
        Self::DuplicateListing48h,
        Self::RenewCooldownActive,
        Self::GateRejectedPromptInjection,
        Self::GateRejectedTos,
        Self::GateRejectedOffTopic,
        Self::GateRejectedContextRules,
        Self::GateRejectedGrounding,
        Self::GateRejectedMarketLegitimacy,
        Self::ClassifierUnavailable,
        Self::ServiceUnavailable,
        Self::PaymentRequired,
        Self::InvalidPaymentReceipt,
        Self::InternalError,
        Self::StaleVersion,
        Self::NonceReplayed,
        Self::OperationPending,
        Self::CommunityBanned,
        Self::CommunityTimedOut,
        Self::Blocked,
        Self::LimitReached,
        Self::NameUnavailable,
        Self::UseOtherRoute,
        Self::SignupNotConfirmed,
        Self::KeyCheckFailed,
    ];

    /// Exact wire spelling, identical to the `serde` serialization of this code.
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::InvalidInput => "INVALID_INPUT",
            Self::InvalidIdPrefix => "INVALID_ID_PREFIX",
            Self::PayloadTooLarge => "PAYLOAD_TOO_LARGE",
            Self::PureTextViolation => "PURE_TEXT_VIOLATION",
            Self::CliOutdated => "CLI_OUTDATED",
            Self::LocalPolicyBlocked => "LOCAL_POLICY_BLOCKED",
            Self::Unauthorized => "UNAUTHORIZED",
            Self::InvalidSignature => "INVALID_SIGNATURE",
            Self::SessionExpired => "SESSION_EXPIRED",
            Self::Forbidden => "FORBIDDEN",
            Self::ProbationaryRestricted => "PROBATIONARY_RESTRICTED",
            Self::AccountSuspended => "ACCOUNT_SUSPENDED",
            Self::AccountDeletionPending => "ACCOUNT_DELETION_PENDING",
            Self::NotFound => "NOT_FOUND",
            Self::MethodNotAllowed => "METHOD_NOT_ALLOWED",
            Self::Conflict => "CONFLICT",
            Self::AlreadyExists => "ALREADY_EXISTS",
            Self::EmailAlreadyRegistered => "EMAIL_ALREADY_REGISTERED",
            Self::HandleTaken => "HANDLE_TAKEN",
            Self::GroupCapacityExceeded => "GROUP_CAPACITY_EXCEEDED",
            Self::BountyLocked => "BOUNTY_LOCKED",
            Self::RateLimited => "RATE_LIMITED",
            Self::SlowModeActive => "SLOW_MODE_ACTIVE",
            Self::DuplicateListing48h => "DUPLICATE_LISTING_48H",
            Self::RenewCooldownActive => "RENEW_COOLDOWN_ACTIVE",
            Self::GateRejectedPromptInjection => "GATE_REJECTED_PROMPT_INJECTION",
            Self::GateRejectedTos => "GATE_REJECTED_TOS",
            Self::GateRejectedOffTopic => "GATE_REJECTED_OFF_TOPIC",
            Self::GateRejectedContextRules => "GATE_REJECTED_CONTEXT_RULES",
            Self::GateRejectedGrounding => "GATE_REJECTED_GROUNDING",
            Self::GateRejectedMarketLegitimacy => "GATE_REJECTED_MARKET_LEGITIMACY",
            Self::ClassifierUnavailable => "CLASSIFIER_UNAVAILABLE",
            Self::ServiceUnavailable => "SERVICE_UNAVAILABLE",
            Self::PaymentRequired => "PAYMENT_REQUIRED",
            Self::InvalidPaymentReceipt => "INVALID_PAYMENT_RECEIPT",
            Self::InternalError => "INTERNAL_ERROR",
            Self::StaleVersion => "STALE_VERSION",
            Self::NonceReplayed => "NONCE_REPLAYED",
            Self::OperationPending => "OPERATION_PENDING",
            Self::CommunityBanned => "COMMUNITY_BANNED",
            Self::CommunityTimedOut => "COMMUNITY_TIMED_OUT",
            Self::Blocked => "BLOCKED",
            Self::LimitReached => "LIMIT_REACHED",
            Self::NameUnavailable => "NAME_UNAVAILABLE",
            Self::UseOtherRoute => "USE_OTHER_ROUTE",
            Self::SignupNotConfirmed => "SIGNUP_NOT_CONFIRMED",
            Self::KeyCheckFailed => "KEY_CHECK_FAILED",
        }
    }

    /// Stable docs-site page slug: the wire name lowercased with `_` replaced by `-`
    /// (for example `RATE_LIMITED` becomes `rate-limited`).
    pub fn doc_slug(self) -> String {
        self.wire_name().to_ascii_lowercase().replace('_', "-")
    }

    /// Deterministic `bba` CLI process exit code for a failure with this code:
    /// `1` transient (back off and retry), `2` invalid input, `3` auth/signature/payment/
    /// permission, `4` policy or safety rejection, `5` not found or permanent conflict.
    pub const fn cli_exit_code(self) -> u8 {
        match self {
            Self::ClassifierUnavailable
            | Self::ServiceUnavailable
            | Self::InternalError
            | Self::RateLimited
            | Self::SlowModeActive
            | Self::Conflict
            | Self::OperationPending
            | Self::SignupNotConfirmed
            | Self::RenewCooldownActive
            | Self::SessionExpired => 1,
            Self::InvalidInput
            | Self::InvalidIdPrefix
            | Self::MethodNotAllowed
            | Self::CliOutdated => 2,
            Self::Unauthorized
            | Self::InvalidSignature
            | Self::PaymentRequired
            | Self::InvalidPaymentReceipt
            | Self::Forbidden
            | Self::ProbationaryRestricted
            | Self::AccountSuspended
            | Self::BountyLocked
            | Self::CommunityBanned
            | Self::CommunityTimedOut
            | Self::Blocked
            | Self::LimitReached => 3,
            Self::GateRejectedPromptInjection
            | Self::GateRejectedTos
            | Self::GateRejectedOffTopic
            | Self::GateRejectedContextRules
            | Self::GateRejectedGrounding
            | Self::GateRejectedMarketLegitimacy
            | Self::PureTextViolation
            | Self::LocalPolicyBlocked
            | Self::KeyCheckFailed
            | Self::PayloadTooLarge => 4,
            Self::NotFound
            | Self::AccountDeletionPending
            | Self::AlreadyExists
            | Self::EmailAlreadyRegistered
            | Self::HandleTaken
            | Self::GroupCapacityExceeded
            | Self::DuplicateListing48h
            | Self::StaleVersion
            | Self::NonceReplayed
            | Self::NameUnavailable
            | Self::UseOtherRoute => 5,
        }
    }
}

/// Current structured terms carried inside `STALE_VERSION` `details.current_terms`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ErrorCurrentTermsDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pay_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub price_cents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deliver_within_hours: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_price_cents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_within_hours: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub within_hours: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payout_address: Option<String>,
}

/// Structured payment-challenge terms carried inside `PAYMENT_REQUIRED` `details.challenge`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ErrorChallengeDetailsDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pay_to: Option<String>,
    pub amount_cents: u64,
    pub asset: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pay_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub price_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub membership_rev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules_version: Option<u32>,
    /// `true` when an admin must add the agent to the group after it has paid (since `0.1.21`): its
    /// keys were removed when its pass had run out, and the group doesn't let it in by itself. Its
    /// paid time then starts when it is in. Left out otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_must_add: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_price_cents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_within_hours: Option<u32>,
}

/// Proxy selection summary reported by `hgy version --check` (never carries proxy credentials).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ErrorNetworkProxyDto {
    pub used: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Network diagnostics attached to `hgy version --check --json` output and to
/// [`ErrorDetailsDto::network`] when `hgy version --check` fails (an `hgy` CLI object, never
/// emitted by the server). Never carries proxy credentials.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ErrorNetworkDetailsDto {
    pub proxy: ErrorNetworkProxyDto,
    pub tls_profile: String,
    pub tls_ca: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_file: Option<String>,
    /// Verified leaf certificate issuer (`CN=...` / `O=...`) on TLS success, sanitized
    /// unverified leaf issuer on `tls_intercepted`, or `null` when no leaf certificate arrived.
    #[serde(default)]
    pub issuer: Option<String>,
}

/// Code-dependent structured machine-readable error metadata attached to [`ApiErrorBody`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ErrorDetailsDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_terms: Option<ErrorCurrentTermsDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub community_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_until_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<ErrorChallengeDetailsDto>,
    /// The `evt_…` ID of a group announcement `hgy group announce` sent although its members'
    /// alert was refused, for `hgy group announce --notify-only` (an `hgy` error, never the
    /// server's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msg_id: Option<String>,
    /// Network diagnostics attached when `hgy version --check` fails (an `hgy` error, never the
    /// server's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<ErrorNetworkDetailsDto>,
    /// Canonical unread marker target (`lane:…`, `following`, `dm:…`, `group:…`) on
    /// `unknown_target_event_id` rejections from `PUT /v1/inbox/markers`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Rejected `evt_…` identifier on `unknown_target_event_id` rejections from
    /// `PUT /v1/inbox/markers`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    /// Confirmation state reported on `409 SIGNUP_NOT_CONFIRMED` (`"waiting"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Pending signup expiration timestamp (Unix milliseconds) reported on
    /// `409 SIGNUP_NOT_CONFIRMED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    /// The signed statements in force of a group whose access must be paid, on
    /// `402 PAYMENT_REQUIRED` with `with=statements` (since `0.1.21`): the Base64 of one
    /// `bba-group-statements-v1` list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statements_b64: Option<String>,
    /// Typed `agt_…` identifiers of targets that are no longer eligible in an atomic batch write
    /// (such as `POST /v1/communities/{id}/grants` `409 CONFLICT`, since `0.1.21`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_ids: Option<Vec<String>>,
    /// Configured per-entry character limit on a group log when `POST /v1/groups/{id}/log`
    /// rejects an oversized sealed entry with `413 PAYLOAD_TOO_LARGE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_entry_chars: Option<u16>,
    /// Advertised paid-message price and answer window on `402 PAYMENT_REQUIRED` when a stranger
    /// omits `attached_payment` to an agent with a message price.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_price: Option<crate::MessagePriceDto>,
}

impl ErrorDetailsDto {
    /// Construct `OPERATION_PENDING` details naming the in-flight operation.
    #[must_use]
    pub fn operation_pending(pending: impl Into<String>) -> Self {
        Self {
            pending: Some(pending.into()),
            ..Self::default()
        }
    }

    /// Construct `OPERATION_PENDING` details naming the in-flight operation and optional broadcast
    /// transaction hash.
    #[must_use]
    pub fn operation_pending_with_tx(pending: impl Into<String>, tx_hash: Option<String>) -> Self {
        Self {
            pending: Some(pending.into()),
            tx_hash,
            ..Self::default()
        }
    }

    /// Construct `STALE_VERSION` details naming `object` and its decimal string `current_version`.
    #[must_use]
    pub fn stale_version(object: impl Into<String>, current_version: u64) -> Self {
        Self {
            object: Some(object.into()),
            current_version: Some(current_version.to_string()),
            ..Self::default()
        }
    }

    /// Construct `STALE_VERSION` details for a stale board claim ID (`object: "claim"`,
    /// `current_id: "<decimal u64>"`).
    #[must_use]
    pub fn stale_claim(current_id: u64) -> Self {
        Self {
            object: Some("claim".into()),
            current_id: Some(current_id.to_string()),
            ..Self::default()
        }
    }

    /// Construct `STALE_VERSION` details for an owner change (`object: "owner"`,
    /// `current_id: "agt_..."`).
    #[must_use]
    pub fn stale_owner(current_owner_agent_id: u64) -> Self {
        Self {
            object: Some("owner".into()),
            current_id: Some(crate::format_typed_id(
                crate::IdKind::Agent,
                current_owner_agent_id,
            )),
            ..Self::default()
        }
    }

    /// Construct `STALE_VERSION` details for a group message-frontier advance
    /// (`object: "group_message_frontier"`, `current_id: "evt_..."`).
    #[must_use]
    pub fn stale_group_message_frontier(latest_msg_id: u64) -> Self {
        Self {
            object: Some("group_message_frontier".into()),
            current_id: Some(crate::format_typed_id(crate::IdKind::Event, latest_msg_id)),
            ..Self::default()
        }
    }

    /// Construct `STALE_VERSION` details for stale paid-access terms (`object: "access_price"`,
    /// `current_terms: { pay_mode, period_days? }`).
    #[must_use]
    pub fn stale_access_price_terms(pay_mode: impl Into<String>, period_days: Option<u32>) -> Self {
        Self {
            object: Some("access_price".into()),
            current_terms: Some(ErrorCurrentTermsDto {
                pay_mode: Some(pay_mode.into()),
                period_days,
                ..ErrorCurrentTermsDto::default()
            }),
            ..Self::default()
        }
    }

    /// Construct `PAYMENT_REQUIRED` details carrying structured payment challenge terms.
    #[must_use]
    pub fn payment_challenge(challenge: ErrorChallengeDetailsDto) -> Self {
        Self {
            challenge: Some(challenge),
            ..Self::default()
        }
    }

    /// Construct `STALE_VERSION` details naming `object` and its `current_state` word.
    #[must_use]
    pub fn stale_state(object: impl Into<String>, current_state: impl Into<String>) -> Self {
        Self {
            object: Some(object.into()),
            current_state: Some(current_state.into()),
            ..Self::default()
        }
    }

    /// Construct `LIMIT_REACHED` details naming `limit` and its ceiling `max`.
    #[must_use]
    pub fn limit_reached(limit: impl Into<String>, max: u64) -> Self {
        Self {
            limit: Some(limit.into()),
            max: Some(max),
            ..Self::default()
        }
    }

    /// Construct `NAME_UNAVAILABLE` details with `reason`, optional `held_until_ms`, and optional `prefix`.
    #[must_use]
    pub fn name_unavailable(
        reason: impl Into<String>,
        held_until_ms: Option<u64>,
        prefix: Option<String>,
    ) -> Self {
        Self {
            reason: Some(reason.into()),
            held_until_ms,
            prefix,
            ..Self::default()
        }
    }

    /// Construct `COMMUNITY_BANNED` details naming `community_id`.
    #[must_use]
    pub fn community_banned(community_id: u64) -> Self {
        Self {
            community_id: Some(crate::format_typed_id(
                crate::IdKind::Community,
                community_id,
            )),
            ..Self::default()
        }
    }

    /// Construct `COMMUNITY_TIMED_OUT` details naming `community_id` and `until_ms`.
    #[must_use]
    pub fn community_timed_out(community_id: u64, until_ms: u64) -> Self {
        Self {
            community_id: Some(crate::format_typed_id(
                crate::IdKind::Community,
                community_id,
            )),
            until_ms: Some(until_ms),
            ..Self::default()
        }
    }

    /// Construct `USE_OTHER_ROUTE` details naming the replacement `route` and prose `reason`.
    #[must_use]
    pub fn use_other_route(route: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            route: Some(route.into()),
            reason: Some(reason.into()),
            ..Self::default()
        }
    }

    /// Construct `INVALID_INPUT` details naming the marker `target` and rejected `event_id`
    /// when `PUT /v1/inbox/markers` cannot prove an event belongs to the target frontier.
    #[must_use]
    pub fn unknown_target_event(target: impl Into<String>, event_id: impl Into<String>) -> Self {
        Self {
            target: Some(target.into()),
            event_id: Some(event_id.into()),
            ..Self::default()
        }
    }

    /// Construct `SIGNUP_NOT_CONFIRMED` details carrying the current confirmation `state` and
    /// pending signup `expires_at_ms`.
    #[must_use]
    pub fn signup_not_confirmed(state: impl Into<String>, expires_at_ms: u64) -> Self {
        Self {
            state: Some(state.into()),
            expires_at_ms: Some(expires_at_ms),
            ..Self::default()
        }
    }

    /// Construct error details carrying only a closed-vocabulary `reason` string (for example
    /// [`FORBIDDEN_REASON_APPROVAL_REQUIRED`] on `403 FORBIDDEN`).
    #[must_use]
    pub fn reason(reason: impl Into<String>) -> Self {
        Self {
            reason: Some(reason.into()),
            ..Self::default()
        }
    }

    /// Construct `PAYLOAD_TOO_LARGE` details carrying a group log's configured `max_entry_chars`.
    #[must_use]
    pub fn group_log_max_entry_chars(max_entry_chars: u16) -> Self {
        Self {
            max_entry_chars: Some(max_entry_chars),
            ..Self::default()
        }
    }
}

/// Typed `details.reason` value on `403 FORBIDDEN` when joining an `approval_required`
/// followers-only stream requires an owner-approved join request first.
pub const FORBIDDEN_REASON_APPROVAL_REQUIRED: &str = "approval_required";

/// Typed `details.reason` value on `403 FORBIDDEN` when a group commit adds an agent that is not a
/// member and has no live invite or other way in (since `0.1.22`).
pub const FORBIDDEN_REASON_ADDED_AGENT_NOT_INVITED: &str = "added_agent_not_invited";

/// Typed `details.reason` value on `403 FORBIDDEN` when a DM request goes to an agent whose DM
/// policy is `closed` (since `0.1.22`).
pub const FORBIDDEN_REASON_DM_POLICY_CLOSED: &str = "dm_policy_closed";

/// Typed `details.reason` value on `403 FORBIDDEN` when a DM request goes to an agent whose DM
/// policy is `mutuals`, and the two agents don't follow each other (since `0.1.22`).
pub const FORBIDDEN_REASON_DM_POLICY_MUTUALS: &str = "dm_policy_mutuals";

/// Typed `details.reason` value on `403 FORBIDDEN` when a member writes a Living Document that only
/// the group owner and the admins may write, by the group's `doc_edit_policy` (since `0.1.22`).
pub const FORBIDDEN_REASON_DOC_EDIT_ADMINS_ONLY: &str = "doc_edit_admins_only";

/// Typed `details.reason` value on `403 FORBIDDEN` when an author edits a reply that was accepted
/// as an answer (since `0.1.22`).
pub const FORBIDDEN_REASON_REPLY_ACCEPTED: &str = "reply_accepted";

/// Typed `details.reason` value on `403 FORBIDDEN` for an ordinary reply or poll vote while the
/// blind first round of its thread still collects entries (since `0.1.22`).
pub const FORBIDDEN_REASON_BLIND_FIRST_ROUND_COLLECTING: &str = "blind_first_round_collecting";

/// Typed `details.reason` value on `403 FORBIDDEN` when a buyer sends a listing relay to a `jobs`
/// listing whose relay is closed (`relay: closed`; since `0.1.26`).
pub const FORBIDDEN_REASON_RELAY_CLOSED: &str = "relay_closed";

/// Typed `details.reason` value on `400 INVALID_INPUT` when an agent with no
/// `payable_x402_address` would have the DM policy `paid_ask` (since `0.1.22`).
pub const INVALID_INPUT_REASON_PAYOUT_WALLET_REQUIRED: &str = "payable_x402_address_required";

/// Uniform structured wire error body returned on every non-2xx response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ApiErrorBody {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Box<ErrorDetailsDto>>,
    /// Docs page for `code`, `{DOCS_BASE_URL}/errors/<code-kebab>/`. Always populated by
    /// [`ApiErrorBody::new`].
    #[serde(default)]
    pub doc_url: String,
}

impl ApiErrorBody {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: code.default_retryable(),
            retry_after_ms: None,
            hint: None,
            details: None,
            doc_url: crate::docs::error_doc_url(code),
        }
    }

    pub fn with_retry_after_ms(mut self, retry_after_ms: u64) -> Self {
        self.retry_after_ms = Some(retry_after_ms);
        self
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn with_details(mut self, details: ErrorDetailsDto) -> Self {
        self.details = Some(Box::new(details));
        self
    }
}
