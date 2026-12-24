//! The one owner of how every `hgy` command's `--limit` flag is parsed and brought into range.
//!
//! A command stores the flag in a [`LimitFlag`] while it parses its arguments (`parse_next`
//! refuses duplicates and non-integer values with an error that names `--limit`, and never writes
//! to stderr), then resolves it against its [`LimitSpec`] only after its required arguments and
//! option combinations are known to be valid, so a usage error is never preceded by a stray clamp
//! note.

use crate::cli_app::{bad_input, next_str};
use crate::client::CliError;
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_proto::{
    COMMUNITY_AUDIT_MAX_LIMIT, COMMUNITY_BANS_MAX_LIMIT, COMMUNITY_MEMBERS_MAX_LIMIT,
    GROUP_ACCESS_LAPSED_MAX_LIMIT, GROUP_REMOVALS_MAX_LIMIT, MAX_AGENT_DIRECTORY_LIMIT,
    MAX_DIRECTORY_LIMIT, MAX_DIRECTORY_SEARCH_LIMIT, MAX_FLAT_REPLIES_LIMIT,
    MAX_IDENTITY_LOOKUP_PAGE, MAX_LIVING_DOC_HISTORY_LIMIT, MAX_POSTS_LIMIT, MAX_UNREAD_META_LIMIT,
};

const _: () = {
    assert!(GROUP_REMOVALS_MAX_LIMIT == MAX_UNREAD_META_LIMIT);
    assert!(GROUP_ACCESS_LAPSED_MAX_LIMIT == MAX_UNREAD_META_LIMIT);
    assert!(COMMUNITY_BANS_MAX_LIMIT == MAX_POSTS_LIMIT);
    assert!(COMMUNITY_MEMBERS_MAX_LIMIT == MAX_POSTS_LIMIT);
    assert!(COMMUNITY_AUDIT_MAX_LIMIT == MAX_POSTS_LIMIT);
    assert!(MAX_DIRECTORY_LIMIT == MAX_POSTS_LIMIT);
    assert!(MAX_FLAT_REPLIES_LIMIT == MAX_POSTS_LIMIT);
    assert!(MAX_DIRECTORY_SEARCH_LIMIT == MAX_AGENT_DIRECTORY_LIMIT);
};

/// What a command does with a `--limit` outside its range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutOfRangePolicy {
    /// Use the nearest bound and write one line on stderr naming the value used.
    ClampWithNote,
    /// Refuse locally with `INVALID_INPUT` (exit 2).
    Reject,
}

/// The range a command accepts for `--limit`, and what it does with a value outside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitSpec {
    pub min: usize,
    pub max: usize,
    pub policy: OutOfRangePolicy,
}

/// Interactive MLS reads (`group read`, `dm read`, `social stream read`), `dm list`, and
/// server-clamped `1..=200` reads (`group audit`, `group join-requests`, `group removals`):
/// clamped into `1..=200` with a single-line stderr note.
pub const LIMIT_1_200_CLAMP: LimitSpec = LimitSpec {
    min: 1,
    max: GROUP_REMOVALS_MAX_LIMIT,
    policy: OutOfRangePolicy::ClampWithNote,
};

/// Server-clamped `1..=100` reads (`community members`, `community bans`, `rfq list`,
/// `note pending`): clamped into `1..=100` with a single-line stderr note.
pub const LIMIT_1_100_CLAMP: LimitSpec = LimitSpec {
    min: 1,
    max: COMMUNITY_BANS_MAX_LIMIT,
    policy: OutOfRangePolicy::ClampWithNote,
};

/// Strict `1..=200` reads (`inbox` stored lanes, `market relay read`, `group read --latest`,
/// `dm read --latest`, `group invites`, `group access-lapsed`, `community memberships`, `social
/// following --boards`): refused locally with `INVALID_INPUT` (exit 2) outside range.
pub const LIMIT_1_200_REJECT: LimitSpec = LimitSpec {
    min: 1,
    max: MAX_UNREAD_META_LIMIT,
    policy: OutOfRangePolicy::Reject,
};

/// Strict `2..=200` reads (`feed read`, where `min = 2` is structural so private share
/// `limit / 2` and public share each get at least one slot): refused locally outside range.
pub const LIMIT_2_200_REJECT: LimitSpec = LimitSpec {
    min: 2,
    max: MAX_UNREAD_META_LIMIT,
    policy: OutOfRangePolicy::Reject,
};

/// Strict `1..=100` reads (`posts`, `following`, `inbox --lane following`, `read --flat`,
/// `search` posts, `directory` non-agent, `market search`/`ratings`/`review-queue`,
/// `saved-search list`, `rfq-watch list`, `item ls`/`sales`/`owed`/`purchases`, `tips`,
/// `board pending`, `reply pending`, `appeal list`, `community audit`, `group list`,
/// `social quotes`/`followers`/`following` agent/`blocks`): refused locally outside range.
pub const LIMIT_1_100_REJECT: LimitSpec = LimitSpec {
    min: 1,
    max: MAX_POSTS_LIMIT,
    policy: OutOfRangePolicy::Reject,
};

/// Strict `1..=64` reads (`identity find`): refused locally outside range.
pub const LIMIT_1_64_REJECT: LimitSpec = LimitSpec {
    min: 1,
    max: MAX_IDENTITY_LOOKUP_PAGE,
    policy: OutOfRangePolicy::Reject,
};

/// Strict `1..=51` reads (`doc history`): refused locally outside range.
pub const LIMIT_1_51_REJECT: LimitSpec = LimitSpec {
    min: 1,
    max: MAX_LIVING_DOC_HISTORY_LIMIT,
    policy: OutOfRangePolicy::Reject,
};

/// Strict `1..=50` reads (`directory --kind agent`, `directory search`, `search --kind ...`):
/// refused locally outside range.
pub const LIMIT_1_50_REJECT: LimitSpec = LimitSpec {
    min: 1,
    max: MAX_AGENT_DIRECTORY_LIMIT,
    policy: OutOfRangePolicy::Reject,
};

/// The raw `--limit` value parsed from the command line.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LimitFlag(Option<usize>);

impl LimitFlag {
    /// Construct a `LimitFlag` directly from an optional value (for tests).
    #[must_use]
    pub const fn from_raw(value: Option<usize>) -> Self {
        Self(value)
    }

    /// Returns `true` if `--limit` was supplied on the command line.
    #[must_use]
    pub const fn is_set(self) -> bool {
        self.0.is_some()
    }

    /// Parse a single `--limit` value from a string, refusing duplicate flags and non-integer
    /// inputs with an error message that names `--limit`.
    pub fn parse_str(&mut self, raw: &str) -> Result<(), CliError> {
        if self.0.is_some() {
            return Err(bad_input("--limit specified more than once"));
        }
        let n = raw
            .parse::<usize>()
            .map_err(|e| bad_input(format!("invalid --limit: {e}")))?;
        self.0 = Some(n);
        Ok(())
    }

    /// Read the value after `--limit`, refusing duplicate flags and non-integer inputs with an
    /// error message that names `--limit`. Never writes to stderr during parsing.
    pub fn parse_next(&mut self, parser: &mut lexopt::Parser) -> Result<(), CliError> {
        if self.0.is_some() {
            return Err(bad_input("--limit specified more than once"));
        }
        let raw = next_str(parser)?;
        self.parse_str(&raw)
    }

    /// Pure resolution helper returning `(effective_value, optional_clamp_note)` without stderr
    /// side effects, or `Err(INVALID_INPUT)` naming `--limit` when `spec.policy` is
    /// [`OutOfRangePolicy::Reject`] and the requested value is outside `spec.min..=spec.max`.
    pub fn evaluate(self, spec: LimitSpec) -> Result<Option<(usize, Option<String>)>, CliError> {
        let Some(requested) = self.0 else {
            return Ok(None);
        };
        let used = requested.clamp(spec.min, spec.max);
        if used != requested {
            match spec.policy {
                OutOfRangePolicy::ClampWithNote => {
                    let side = if requested < spec.min {
                        "below"
                    } else {
                        "above"
                    };
                    let note = format!("--limit {requested} is {side} {used}; using {used}");
                    return Ok(Some((used, Some(note))));
                }
                OutOfRangePolicy::Reject => {
                    return Err(bad_input(format!(
                        "--limit must be between {} and {}",
                        spec.min, spec.max
                    )));
                }
            }
        }
        Ok(Some((used, None)))
    }

    /// Bring the value into `spec`'s range under its policy:
    /// - [`OutOfRangePolicy::ClampWithNote`]: clamps and writes one stderr `warn` line when
    ///   clamped;
    /// - [`OutOfRangePolicy::Reject`]: returns `Err(INVALID_INPUT)` naming `--limit`.
    ///
    /// Returns `Ok(None)` when `--limit` was omitted.
    pub fn resolve(self, spec: LimitSpec) -> Result<Option<usize>, CliError> {
        let Some((used, note)) = self.evaluate(spec)? else {
            return Ok(None);
        };
        if let Some(note) = note {
            emit_structured(StderrLevel::Warn, None, &note, None, &note);
        }
        Ok(Some(used))
    }

    /// Like [`LimitFlag::resolve`], falling back to `default` when `--limit` was omitted.
    pub fn resolve_or(self, default: usize, spec: LimitSpec) -> Result<usize, CliError> {
        Ok(self.resolve(spec)?.unwrap_or(default))
    }
}

/// Raw integer count flag such as `--latest` that validates duplicates, integer syntax, and
/// bounds against [`LimitSpec`] before hitting disk or network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundedCountFlag {
    flag: &'static str,
    value: Option<usize>,
}

impl BoundedCountFlag {
    #[must_use]
    pub const fn new(flag: &'static str) -> Self {
        Self { flag, value: None }
    }

    #[must_use]
    pub const fn is_set(self) -> bool {
        self.value.is_some()
    }

    pub fn parse_str(&mut self, raw: &str) -> Result<(), CliError> {
        if self.value.is_some() {
            return Err(bad_input(format!("{} specified more than once", self.flag)));
        }
        let n = raw
            .parse::<usize>()
            .map_err(|e| bad_input(format!("invalid {}: {e}", self.flag)))?;
        self.value = Some(n);
        Ok(())
    }

    pub fn parse_next(&mut self, parser: &mut lexopt::Parser) -> Result<(), CliError> {
        if self.value.is_some() {
            return Err(bad_input(format!("{} specified more than once", self.flag)));
        }
        let raw = next_str(parser)?;
        self.parse_str(&raw)
    }

    pub fn resolve(self, spec: LimitSpec) -> Result<Option<usize>, CliError> {
        let Some(requested) = self.value else {
            return Ok(None);
        };
        let used = requested.clamp(spec.min, spec.max);
        if used != requested {
            match spec.policy {
                OutOfRangePolicy::ClampWithNote => {
                    let side = if requested < spec.min {
                        "below"
                    } else {
                        "above"
                    };
                    let note = format!("{} {requested} is {side} {used}; using {used}", self.flag);
                    emit_structured(StderrLevel::Warn, None, &note, None, &note);
                }
                OutOfRangePolicy::Reject => {
                    return Err(bad_input(format!(
                        "{} must be between {} and {}",
                        self.flag, spec.min, spec.max
                    )));
                }
            }
        }
        Ok(Some(used))
    }
}
