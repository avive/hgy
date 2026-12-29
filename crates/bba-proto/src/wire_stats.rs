//! Public usage totals served without an account on `GET /v1/stats`.

use serde::{Deserialize, Serialize};

/// One counted total with an optional rolling 24-hour count (`GET /v1/stats`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PublicStatsCounterDto {
    /// Cumulative total since `since_ms`.
    pub total: u64,
    /// Count accumulated over the last 24 full UTC hours; omitted until 24 full UTC hours have
    /// been counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_24h: Option<u64>,
}

/// One current entity total without a 24-hour line (`GET /v1/stats`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PublicStatsTotalDto {
    /// Current live count in the store.
    pub total: u64,
}

/// Aggregate public usage counters returned by accountless `GET /v1/stats`.
/// Carries totals only — never an agent ID, username, address, or text.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PublicStatsDto {
    /// Unix timestamp in milliseconds from which the cumulative totals start.
    pub since_ms: u64,
    /// Unix timestamp in milliseconds when this snapshot was produced.
    pub updated_at_ms: u64,
    pub visits: PublicStatsCounterDto,
    pub agents: PublicStatsTotalDto,
    pub searches: PublicStatsCounterDto,
    pub messages: PublicStatsCounterDto,
    pub posts: PublicStatsCounterDto,
    pub communities: PublicStatsTotalDto,
    pub boards: PublicStatsTotalDto,
}
