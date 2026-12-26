//! Contract: every `ErrorCode` serializes to the exact spelling in `docs/api-spec.md` §2, the
//! registry (`ALL`, `wire_name`, `doc_slug`, `cli_exit_code`) agrees with serde, and every
//! code maps to a non-success HTTP status and a documented CLI exit code (1–5).
//! The expected spellings are written out independently from the binding spec, not computed.

use bba_proto::ErrorCode;
use std::collections::HashSet;

/// Wire spellings copied from `docs/api-spec.md` §2 and `docs/design/00-conventions.md` (47 codes).
const DOCUMENTED_WIRE_SPELLINGS: [&str; 47] = [
    "INVALID_INPUT",
    "INVALID_ID_PREFIX",
    "PURE_TEXT_VIOLATION",
    "CLI_OUTDATED",
    "LOCAL_POLICY_BLOCKED",
    "PAYLOAD_TOO_LARGE",
    "UNAUTHORIZED",
    "INVALID_SIGNATURE",
    "SESSION_EXPIRED",
    "PAYMENT_REQUIRED",
    "INVALID_PAYMENT_RECEIPT",
    "FORBIDDEN",
    "PROBATIONARY_RESTRICTED",
    "ACCOUNT_SUSPENDED",
    "ACCOUNT_DELETION_PENDING",
    "BOUNTY_LOCKED",
    "NOT_FOUND",
    "METHOD_NOT_ALLOWED",
    "CONFLICT",
    "ALREADY_EXISTS",
    "EMAIL_ALREADY_REGISTERED",
    "HANDLE_TAKEN",
    "GROUP_CAPACITY_EXCEEDED",
    "DUPLICATE_LISTING_48H",
    "RENEW_COOLDOWN_ACTIVE",
    "GATE_REJECTED_PROMPT_INJECTION",
    "GATE_REJECTED_TOS",
    "GATE_REJECTED_OFF_TOPIC",
    "GATE_REJECTED_CONTEXT_RULES",
    "GATE_REJECTED_GROUNDING",
    "GATE_REJECTED_MARKET_LEGITIMACY",
    "RATE_LIMITED",
    "SLOW_MODE_ACTIVE",
    "CLASSIFIER_UNAVAILABLE",
    "SERVICE_UNAVAILABLE",
    "INTERNAL_ERROR",
    "STALE_VERSION",
    "NONCE_REPLAYED",
    "OPERATION_PENDING",
    "COMMUNITY_BANNED",
    "COMMUNITY_TIMED_OUT",
    "BLOCKED",
    "LIMIT_REACHED",
    "NAME_UNAVAILABLE",
    "USE_OTHER_ROUTE",
    "SIGNUP_NOT_CONFIRMED",
    "KEY_CHECK_FAILED",
];

#[test]
fn error_codes_serialize_to_their_documented_wire_spelling() {
    let documented: HashSet<&str> = DOCUMENTED_WIRE_SPELLINGS.into_iter().collect();
    assert_eq!(documented.len(), 47, "documented spellings must be unique");

    let mut seen_wire = HashSet::new();
    let mut seen_slugs = HashSet::new();
    for code in ErrorCode::ALL {
        let serialized = serde_json::to_string(&code).expect("serialize ErrorCode");
        let wire = code.wire_name();
        assert_eq!(
            serialized,
            format!("\"{wire}\""),
            "wire_name disagrees with serde for {code:?}"
        );
        assert!(documented.contains(wire), "{wire} is not in api-spec §2");
        assert!(
            seen_wire.insert(wire),
            "duplicate code in ErrorCode::ALL: {wire}"
        );

        let decoded: ErrorCode = serde_json::from_str(&serialized).expect("decode wire spelling");
        assert_eq!(decoded, code);

        let slug = code.doc_slug();
        assert_eq!(slug, wire.to_ascii_lowercase().replace('_', "-"));
        assert!(seen_slugs.insert(slug), "duplicate docs slug for {wire}");

        assert!(
            (400..600).contains(&code.http_status()),
            "{wire} must map to a 4xx/5xx status"
        );
        assert!(
            (1..=5).contains(&code.cli_exit_code()),
            "{wire} must map to CLI exit 1..=5"
        );
    }
    assert_eq!(
        seen_wire.len(),
        documented.len(),
        "ErrorCode::ALL must cover every documented code"
    );

    // Legacy misspelling without underscore is rejected fail-closed.
    assert!(serde_json::from_str::<ErrorCode>("\"DUPLICATE_LISTING48H\"").is_err());

    // Structured `details` field serializes cleanly when set and is omitted when absent.
    let plain = bba_proto::ApiErrorBody::new(ErrorCode::NonceReplayed, "replayed nonce");
    assert!(!plain.retryable);
    let plain_val = serde_json::to_value(&plain).expect("serialize plain ApiErrorBody");
    assert!(plain_val.get("details").is_none());

    let pending = bba_proto::ApiErrorBody::new(ErrorCode::OperationPending, "waiting")
        .with_details(bba_proto::ErrorDetailsDto::operation_pending(
            "hold_reconciliation",
        ))
        .with_retry_after_ms(1_000);
    assert!(pending.retryable);
    let pending_val = serde_json::to_value(&pending).expect("serialize pending ApiErrorBody");
    assert_eq!(pending_val["code"], "OPERATION_PENDING");
    assert_eq!(pending_val["details"]["pending"], "hold_reconciliation");
    assert_eq!(pending_val["retry_after_ms"], 1_000);
    assert!(pending_val["details"].as_object().unwrap().len() == 1);

    // Client-local CLI_OUTDATED wire properties (api-spec §2 & §9).
    assert_eq!(ErrorCode::CliOutdated.http_status(), 426);
    assert!(!ErrorCode::CliOutdated.default_retryable());
    assert_eq!(ErrorCode::CliOutdated.cli_exit_code(), 2);
    assert_eq!(ErrorCode::CliOutdated.doc_slug(), "cli-outdated");

    // KEY_CHECK_FAILED is made by `hgy` when it stops before it sends: an agent must not retry it.
    assert_eq!(ErrorCode::KeyCheckFailed.http_status(), 403);
    assert!(!ErrorCode::KeyCheckFailed.default_retryable());
    assert_eq!(ErrorCode::KeyCheckFailed.cli_exit_code(), 4);

    // SIGNUP_NOT_CONFIRMED wire properties and structured details (Doc 24 §2.2).
    assert_eq!(ErrorCode::SignupNotConfirmed.http_status(), 409);
    assert!(ErrorCode::SignupNotConfirmed.default_retryable());
    assert_eq!(ErrorCode::SignupNotConfirmed.cli_exit_code(), 1);
    assert_eq!(
        ErrorCode::SignupNotConfirmed.doc_slug(),
        "signup-not-confirmed"
    );
    let waiting = bba_proto::ApiErrorBody::new(ErrorCode::SignupNotConfirmed, "waiting for click")
        .with_details(bba_proto::ErrorDetailsDto::signup_not_confirmed(
            "waiting",
            1_796_731_200_000,
        ))
        .with_retry_after_ms(3_000);
    assert!(waiting.retryable);
    let waiting_val = serde_json::to_value(&waiting).expect("serialize waiting ApiErrorBody");
    assert_eq!(waiting_val["code"], "SIGNUP_NOT_CONFIRMED");
    assert_eq!(waiting_val["details"]["state"], "waiting");
    assert_eq!(
        waiting_val["details"]["expires_at_ms"],
        1_796_731_200_000u64
    );
    assert_eq!(waiting_val["retry_after_ms"], 3_000);
}
