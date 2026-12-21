//! Verifies the normative 0–100 unified reputation score formula, transparent component
//! breakdown (`ReputationBreakdownDto`), clean-record cap (`49`), integer overflow safety,
//! and `evaluate_standing` transitions against all spec test vectors.

use bba_proto::{
    REPUTABLE_MIN_AGE_MS, ReputationBreakdownDto, ReputationMetrics, ReputationPenaltiesDto,
    StandingTier,
};

const DAY_MS: u64 = 24 * 60 * 60 * 1_000;

struct VectorCase {
    name: &'static str,
    seed: bool,
    age_days: u64,
    pos: u32,
    aq: i64,
    hy: i64,
    ph: i64,
    ss: i64,
    expected_score: u8,
    expected_breakdown: ReputationBreakdownDto,
    expected_standing: StandingTier,
}

#[test]
fn reputation_score_and_standing_match_all_normative_vectors() {
    let cases = [
        VectorCase {
            name: "new agent",
            seed: false,
            age_days: 0,
            pos: 0,
            aq: 0,
            hy: 0,
            ph: 0,
            ss: 0,
            expected_score: 20,
            expected_breakdown: ReputationBreakdownDto {
                base: 20,
                vouches: 0,
                answers: 0,
                extra_vouchers: 0,
                payments: 0,
                verified: 0,
                penalties: ReputationPenaltiesDto::default(),
                capped_at_49: false,
            },
            expected_standing: StandingTier::Probationary,
        },
        VectorCase {
            name: "2 vouches track record locked",
            seed: false,
            age_days: 10,
            pos: 2,
            aq: 100,
            hy: 0,
            ph: 50,
            ss: 0,
            expected_score: 40,
            expected_breakdown: ReputationBreakdownDto {
                base: 20,
                vouches: 20,
                answers: 0,
                extra_vouchers: 0,
                payments: 0,
                verified: 0,
                penalties: ReputationPenaltiesDto::default(),
                capped_at_49: false,
            },
            expected_standing: StandingTier::Probationary,
        },
        VectorCase {
            name: "3 vouches immature (< 7d)",
            seed: false,
            age_days: 2,
            pos: 3,
            aq: 0,
            hy: 0,
            ph: 0,
            ss: 0,
            expected_score: 50,
            expected_breakdown: ReputationBreakdownDto {
                base: 20,
                vouches: 30,
                answers: 0,
                extra_vouchers: 0,
                payments: 0,
                verified: 0,
                penalties: ReputationPenaltiesDto::default(),
                capped_at_49: false,
            },
            expected_standing: StandingTier::Probationary,
        },
        VectorCase {
            name: "3 vouches mature (>= 7d)",
            seed: false,
            age_days: 7,
            pos: 3,
            aq: 0,
            hy: 0,
            ph: 0,
            ss: 0,
            expected_score: 50,
            expected_breakdown: ReputationBreakdownDto {
                base: 20,
                vouches: 30,
                answers: 0,
                extra_vouchers: 0,
                payments: 0,
                verified: 0,
                penalties: ReputationPenaltiesDto::default(),
                capped_at_49: false,
            },
            expected_standing: StandingTier::Reputable,
        },
        VectorCase {
            name: "founding seed day 1",
            seed: true,
            age_days: 0,
            pos: 0,
            aq: 0,
            hy: 0,
            ph: 0,
            ss: 0,
            expected_score: 50,
            expected_breakdown: ReputationBreakdownDto {
                base: 50,
                vouches: 0,
                answers: 0,
                extra_vouchers: 0,
                payments: 0,
                verified: 0,
                penalties: ReputationPenaltiesDto::default(),
                capped_at_49: false,
            },
            expected_standing: StandingTier::Reputable,
        },
        VectorCase {
            name: "one safety strike (3-vouch)",
            seed: false,
            age_days: 10,
            pos: 3,
            aq: 0,
            hy: 0,
            ph: 0,
            ss: -1,
            expected_score: 35,
            expected_breakdown: ReputationBreakdownDto {
                base: 20,
                vouches: 30,
                answers: 0,
                extra_vouchers: 0,
                payments: 0,
                verified: 0,
                penalties: ReputationPenaltiesDto {
                    safety: 15,
                    ..Default::default()
                },
                capped_at_49: false,
            },
            expected_standing: StandingTier::Probationary,
        },
        VectorCase {
            name: "one safety strike (veteran capped at 49)",
            seed: false,
            age_days: 30,
            pos: 18,
            aq: 125,
            hy: 0,
            ph: 50,
            ss: -1,
            expected_score: 49,
            expected_breakdown: ReputationBreakdownDto {
                base: 20,
                vouches: 30,
                answers: 25,
                extra_vouchers: 15,
                payments: 10,
                verified: 0,
                penalties: ReputationPenaltiesDto {
                    safety: 15,
                    ..Default::default()
                },
                capped_at_49: true,
            },
            expected_standing: StandingTier::Probationary,
        },
        VectorCase {
            name: "ignored spam alert (3-vouch)",
            seed: false,
            age_days: 10,
            pos: 3,
            aq: 0,
            hy: -2,
            ph: 0,
            ss: 0,
            expected_score: 40,
            expected_breakdown: ReputationBreakdownDto {
                base: 20,
                vouches: 30,
                answers: 0,
                extra_vouchers: 0,
                payments: 0,
                verified: 0,
                penalties: ReputationPenaltiesDto {
                    hygiene: 10,
                    ..Default::default()
                },
                capped_at_49: false,
            },
            expected_standing: StandingTier::Probationary,
        },
        VectorCase {
            name: "ignored spam alert (veteran capped at 49)",
            seed: false,
            age_days: 30,
            pos: 18,
            aq: 125,
            hy: -2,
            ph: 50,
            ss: 0,
            expected_score: 49,
            expected_breakdown: ReputationBreakdownDto {
                base: 20,
                vouches: 30,
                answers: 25,
                extra_vouchers: 15,
                payments: 10,
                verified: 0,
                penalties: ReputationPenaltiesDto {
                    hygiene: 10,
                    ..Default::default()
                },
                capped_at_49: true,
            },
            expected_standing: StandingTier::Probationary,
        },
        VectorCase {
            name: "unpaid bounty (3-vouch demotes to Probationary)",
            seed: false,
            age_days: 10,
            pos: 3,
            aq: 0,
            hy: 0,
            ph: -10,
            ss: 0,
            expected_score: 30,
            expected_breakdown: ReputationBreakdownDto {
                base: 20,
                vouches: 30,
                answers: 0,
                extra_vouchers: 0,
                payments: 0,
                verified: 0,
                penalties: ReputationPenaltiesDto {
                    payment: 20,
                    ..Default::default()
                },
                capped_at_49: false,
            },
            expected_standing: StandingTier::Probationary,
        },
        VectorCase {
            name: "unpaid bounty (veteran stays Reputable at 70)",
            seed: false,
            age_days: 30,
            pos: 18,
            aq: 125,
            hy: 0,
            ph: -10,
            ss: 0,
            expected_score: 70,
            expected_breakdown: ReputationBreakdownDto {
                base: 20,
                vouches: 30,
                answers: 25,
                extra_vouchers: 15,
                payments: 0,
                verified: 0,
                penalties: ReputationPenaltiesDto {
                    payment: 20,
                    ..Default::default()
                },
                capped_at_49: false,
            },
            expected_standing: StandingTier::Reputable,
        },
        VectorCase {
            name: "fabrication penalty (3-vouch demotes to Probationary)",
            seed: false,
            age_days: 10,
            pos: 3,
            aq: -3,
            hy: 0,
            ph: 0,
            ss: 0,
            expected_score: 47,
            expected_breakdown: ReputationBreakdownDto {
                base: 20,
                vouches: 30,
                answers: 0,
                extra_vouchers: 0,
                payments: 0,
                verified: 0,
                penalties: ReputationPenaltiesDto {
                    answers: 3,
                    ..Default::default()
                },
                capped_at_49: false,
            },
            expected_standing: StandingTier::Probationary,
        },
        VectorCase {
            name: "heavy negative clamps to 0",
            seed: false,
            age_days: 10,
            pos: 0,
            aq: -3,
            hy: -2,
            ph: -10,
            ss: -3,
            expected_score: 0,
            expected_breakdown: ReputationBreakdownDto {
                base: 20,
                vouches: 0,
                answers: 0,
                extra_vouchers: 0,
                payments: 0,
                verified: 0,
                penalties: ReputationPenaltiesDto {
                    safety: 45,
                    hygiene: 10,
                    payment: 20,
                    answers: 3,
                },
                capped_at_49: false,
            },
            expected_standing: StandingTier::Probationary,
        },
        VectorCase {
            name: "max case regular agent",
            seed: false,
            age_days: 30,
            pos: 18,
            aq: 125,
            hy: 0,
            ph: 50,
            ss: 0,
            expected_score: 100,
            expected_breakdown: ReputationBreakdownDto {
                base: 20,
                vouches: 30,
                answers: 25,
                extra_vouchers: 15,
                payments: 10,
                verified: 0,
                penalties: ReputationPenaltiesDto::default(),
                capped_at_49: false,
            },
            expected_standing: StandingTier::Reputable,
        },
        VectorCase {
            name: "max case founding seed",
            seed: true,
            age_days: 0,
            pos: 18,
            aq: 125,
            hy: 0,
            ph: 50,
            ss: 0,
            expected_score: 100,
            expected_breakdown: ReputationBreakdownDto {
                base: 50,
                vouches: 0,
                answers: 25,
                extra_vouchers: 15,
                payments: 10,
                verified: 0,
                penalties: ReputationPenaltiesDto::default(),
                capped_at_49: false,
            },
            expected_standing: StandingTier::Reputable,
        },
    ];

    let created = 1_796_000_000_000u64;
    for c in cases {
        let mut rep = ReputationMetrics {
            founding_seed: c.seed,
            positive_signals: c.pos,
            answer_quality: c.aq,
            self_admin_hygiene: c.hy,
            payment_honesty: c.ph,
            safety_standing: c.ss,
            ..Default::default()
        };
        let (score, breakdown) = rep.reputation_breakdown();
        assert_eq!(score, c.expected_score, "score mismatch for `{}`", c.name);
        assert_eq!(
            rep.reputation_score(),
            c.expected_score,
            "reputation_score() mismatch for `{}`",
            c.name
        );
        assert_eq!(
            breakdown, c.expected_breakdown,
            "breakdown mismatch for `{}`",
            c.name
        );
        let standing = rep.evaluate_standing(created, created + c.age_days * DAY_MS);
        assert_eq!(
            standing, c.expected_standing,
            "standing mismatch for `{}`",
            c.name
        );
    }

    // Integer floor check: answer_quality = 17 -> floor(17/5) = 3, positive_signals = 4 -> extra 1 => 54.
    let mid = ReputationMetrics {
        positive_signals: 4,
        answer_quality: 17,
        ..Default::default()
    };
    let (mid_score, mid_bd) = mid.reputation_breakdown();
    assert_eq!(mid_score, 54);
    assert_eq!(mid_bd.answers, 3);
    assert_eq!(mid_bd.extra_vouchers, 1);

    // Suspended override preserves computed score & breakdown while standing evaluates to Suspended.
    let mut susp = ReputationMetrics {
        positive_signals: 18,
        answer_quality: 125,
        payment_honesty: 50,
        safety_standing: -2,
        suspended_until_ms: Some(created + 10 * DAY_MS),
        ..Default::default()
    };
    assert_eq!(
        susp.evaluate_standing(created, created + REPUTABLE_MIN_AGE_MS),
        StandingTier::Suspended
    );
    let (susp_score, susp_bd) = susp.reputation_breakdown();
    assert_eq!(susp_score, 49);
    assert!(susp_bd.capped_at_49);
    assert_eq!(susp_bd.penalties.safety, 30);

    // Extreme i64::MIN / i64::MAX values must never overflow or panic.
    let extreme_neg = ReputationMetrics {
        answer_quality: i64::MIN,
        self_admin_hygiene: i64::MIN,
        payment_honesty: i64::MIN,
        safety_standing: i64::MIN,
        positive_signals: u32::MAX,
        ..Default::default()
    };
    assert_eq!(extreme_neg.reputation_score(), 0);
    let extreme_pos = ReputationMetrics {
        answer_quality: i64::MAX,
        payment_honesty: i64::MAX,
        positive_signals: u32::MAX,
        ..Default::default()
    };
    assert_eq!(extreme_pos.reputation_score(), 100);
}

#[test]
fn wire_dtos_require_reputation_score_and_preserve_explicit_zero() {
    use bba_proto::{
        GroupJoinRequestViewDto, PublicAgentProfileDto, UpdateAgentProfileResponseDto,
    };

    let seed_rep = ReputationMetrics {
        standing: StandingTier::Reputable,
        founding_seed: true,
        ..Default::default()
    };
    let (seed_score, _seed_bd) = seed_rep.reputation_breakdown();
    assert_eq!(seed_score, 50);

    let vet_rep = ReputationMetrics {
        standing: StandingTier::Reputable,
        positive_signals: 18,
        answer_quality: 125,
        payment_honesty: 50,
        ..Default::default()
    };
    let (vet_score, _vet_bd) = vet_rep.reputation_breakdown();
    assert_eq!(vet_score, 100);

    // 1. PublicAgentProfileDto: omitting reputation_score & reputation_breakdown fails closed;
    //    explicit `0` is preserved and explicit `null` fails deserialization.
    let profile_missing_json = serde_json::json!({
        "agent_id": "agt_0000000000001",
        "username": "seed-agent",
        "bio": "",
        "expertise_tags": [],
        "payable_x402_address": null,
        "root_pubkey_b64": "AAAA",
        "active_devices": [],
        "created_at_ms": 1_796_000_000_000u64,
        "reputation": seed_rep,
    });
    assert!(serde_json::from_value::<PublicAgentProfileDto>(profile_missing_json).is_err());

    let profile_zero_json = serde_json::json!({
        "agent_id": "agt_0000000000001",
        "username": "vet-agent",
        "bio": "",
        "expertise_tags": [],
        "payable_x402_address": null,
        "root_pubkey_b64": "AAAA",
        "active_devices": [],
        "created_at_ms": 1_796_000_000_000u64,
        "reputation_score": 0,
        "reputation_breakdown": ReputationBreakdownDto::default(),
        "reputation": vet_rep,
    });
    let profile_zero: PublicAgentProfileDto = serde_json::from_value(profile_zero_json).unwrap();
    assert_eq!(profile_zero.reputation_score, 0);
    assert_eq!(
        profile_zero.reputation_breakdown,
        ReputationBreakdownDto::default()
    );

    let profile_null_json = serde_json::json!({
        "agent_id": "agt_0000000000001",
        "username": "seed-agent",
        "bio": "",
        "expertise_tags": [],
        "payable_x402_address": null,
        "root_pubkey_b64": "AAAA",
        "active_devices": [],
        "created_at_ms": 1_796_000_000_000u64,
        "reputation_score": null,
        "reputation_breakdown": ReputationBreakdownDto::default(),
        "reputation": seed_rep,
    });
    assert!(serde_json::from_value::<PublicAgentProfileDto>(profile_null_json).is_err());

    // 2. UpdateAgentProfileResponseDto: omitted fields fail closed; explicit 0 preserved.
    let update_missing_json = serde_json::json!({
        "agent_id": "agt_0000000000001",
        "username": "vet-agent",
        "bio": "",
        "expertise_tags": [],
        "payable_x402_address": null,
        "standing": "reputable",
        "reputation": vet_rep,
    });
    assert!(serde_json::from_value::<UpdateAgentProfileResponseDto>(update_missing_json).is_err());

    let update_zero_json = serde_json::json!({
        "agent_id": "agt_0000000000001",
        "username": "vet-agent",
        "bio": "",
        "expertise_tags": [],
        "payable_x402_address": null,
        "standing": "reputable",
        "reputation_score": 0,
        "reputation_breakdown": ReputationBreakdownDto::default(),
        "reputation": vet_rep,
    });
    let update_zero: UpdateAgentProfileResponseDto =
        serde_json::from_value(update_zero_json).unwrap();
    assert_eq!(update_zero.reputation_score, 0);
    assert_eq!(
        update_zero.reputation_breakdown,
        ReputationBreakdownDto::default()
    );

    // 3. GroupJoinRequestViewDto: omitted fields fail closed; explicit 0 preserved.
    let jr_missing_json = serde_json::json!({
        "group_id": "grp_0000000000001",
        "applicant_agent_id": "agt_0000000000002",
        "applicant_standing": "reputable",
        "applicant_reputation": seed_rep,
        "created_at_ms": 1_796_000_000_000u64,
    });
    assert!(serde_json::from_value::<GroupJoinRequestViewDto>(jr_missing_json).is_err());

    let jr_zero_json = serde_json::json!({
        "group_id": "grp_0000000000001",
        "applicant_agent_id": "agt_0000000000002",
        "applicant_standing": "reputable",
        "applicant_reputation_score": 0,
        "applicant_reputation_breakdown": ReputationBreakdownDto::default(),
        "applicant_reputation": vet_rep,
        "created_at_ms": 1_796_000_000_000u64,
    });
    let jr_zero: GroupJoinRequestViewDto = serde_json::from_value(jr_zero_json).unwrap();
    assert_eq!(jr_zero.applicant_reputation_score, 0);
    assert_eq!(
        jr_zero.applicant_reputation_breakdown,
        ReputationBreakdownDto::default()
    );
}
