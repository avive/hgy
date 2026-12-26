//! Single source of truth for `hgy` CLI compatibility versions, HTTP version-skew response
//! headers, and strict SemVer 2.0 comparison (`docs/agent-docs-site-spec.md` §10.7,
//! `docs/api-spec.md` §1 item 7 and §9).

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// Latest released `hgy` CLI version advertised by `bba-server` (`Hgy-Latest-Version`) and
/// written to `generated/versions.json` (`cli.latest`).
///
/// Inherited directly from `open/Cargo.toml` (`[workspace.package].version`, shared with `hgy`
/// via `version.workspace = true`) and enforced equal to root `Cargo.toml` at compile time in
/// `bba-server`.
pub const HGY_LATEST: &str = env!("CARGO_PKG_VERSION");

/// What `open/SKILL.md` writes where an install command needs the release tag. The file is also read
/// as it stands on GitHub, so it can't name a release itself and the words must make sense there.
pub const RELEASE_TAG_PLACEHOLDER: &str = "<latest release tag>";

/// Fills the current release tag, `v` and [`HGY_LATEST`], into the text of `open/SKILL.md`. Every
/// place that prints or serves the playbook calls this; `open/docs-site/scripts/agent-layer.mjs`
/// does the same for the site's copy, which must have the same bytes as the server's.
#[must_use]
pub fn fill_release_tag(playbook: &str) -> String {
    playbook.replace(RELEASE_TAG_PLACEHOLDER, &format!("v{HGY_LATEST}"))
}

/// Minimum `hgy` CLI version compatible with API v1, advertised by `bba-server`
/// (`Hgy-Min-Version`) and written to `generated/versions.json` (`cli.min_compatible_with_api_v1`).
pub const HGY_MIN_COMPATIBLE: &str = "0.1.5";

/// The day from which an `hgy` refuses a device without a certificate that it doesn't know yet, as
/// the notice on such a device names it. The release that first shows the notice sets it to 90 days
/// after its own date.
pub const DEVICE_CERTIFICATES_REQUIRED_FROM: &str = "2027-03-31";

/// HTTP response header carrying the running `bba-server` semver (`env!("CARGO_PKG_VERSION")`).
pub const HEADER_SERVER_VERSION: &str = "hg-server-version";

/// HTTP response header carrying [`HGY_LATEST`].
pub const HEADER_HGY_LATEST: &str = "hgy-latest-version";

/// HTTP response header carrying [`HGY_MIN_COMPATIBLE`].
pub const HEADER_HGY_MIN: &str = "hgy-min-version";

/// Header names exposed via `Access-Control-Expose-Headers` whenever CORS applies.
pub const CORS_EXPOSE_VERSION_HEADERS: &str =
    "Hg-Server-Version, Hgy-Latest-Version, Hgy-Min-Version";

/// Maximum accepted length of a version header string before SemVer parsing.
const MAX_VERSION_STR_LEN: usize = 64;

/// A single dot-separated SemVer 2.0 pre-release identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrereleaseIdent {
    Numeric(u64),
    AlphaNumeric(String),
}

impl Ord for PrereleaseIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        // SemVer 2.0.0 §11.4: numeric identifiers compare as integers, alphanumeric compare in
        // ASCII sort order, and numeric identifiers always have lower precedence than
        // non-numeric identifiers.
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::AlphaNumeric(_)) => Ordering::Less,
            (Self::AlphaNumeric(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNumeric(a), Self::AlphaNumeric(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PrereleaseIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Parsed SemVer 2.0.0 version (build metadata validated and discarded for precedence per §10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Vec<PrereleaseIdent>,
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => Ordering::Equal,
                    // A normal version has higher precedence than a pre-release version (§11.3).
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => self.prerelease.cmp(&other.prerelease),
                },
            )
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_numeric_no_leading_zero(part: &str) -> Option<u64> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if part.len() > 1 && part.starts_with('0') {
        return None;
    }
    part.parse::<u64>().ok()
}

fn is_valid_ident_chars(part: &str) -> bool {
    !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Parse a strict SemVer 2.0.0 string (`MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]`).
/// Returns `None` on empty, overlong, malformed, or non-ASCII inputs.
#[must_use]
pub fn parse_semver(raw: &str) -> Option<SemVer> {
    if raw.is_empty() || raw.len() > MAX_VERSION_STR_LEN || !raw.is_ascii() {
        return None;
    }
    let (without_build, build) = match raw.split_once('+') {
        Some((head, b)) => (head, Some(b)),
        None => (raw, None),
    };
    if let Some(b) = build
        && (b.is_empty() || !b.split('.').all(is_valid_ident_chars))
    {
        return None;
    }
    let (core, pre) = match without_build.split_once('-') {
        Some((head, p)) => (head, Some(p)),
        None => (without_build, None),
    };
    let mut nums = core.split('.');
    let major = parse_numeric_no_leading_zero(nums.next()?)?;
    let minor = parse_numeric_no_leading_zero(nums.next()?)?;
    let patch = parse_numeric_no_leading_zero(nums.next()?)?;
    if nums.next().is_some() {
        return None;
    }
    let mut prerelease = Vec::new();
    if let Some(p) = pre {
        if p.is_empty() {
            return None;
        }
        for ident in p.split('.') {
            if !is_valid_ident_chars(ident) {
                return None;
            }
            if ident.bytes().all(|b| b.is_ascii_digit()) {
                prerelease.push(PrereleaseIdent::Numeric(parse_numeric_no_leading_zero(
                    ident,
                )?));
            } else {
                prerelease.push(PrereleaseIdent::AlphaNumeric(ident.to_string()));
            }
        }
    }
    Some(SemVer {
        major,
        minor,
        patch,
        prerelease,
    })
}

/// Compare two strict SemVer 2.0.0 strings, returning `None` if either is malformed.
#[must_use]
pub fn compare_semver(a: &str, b: &str) -> Option<Ordering> {
    Some(parse_semver(a)?.cmp(&parse_semver(b)?))
}

/// Compatibility classification reported by `hgy version --json` (`server.status`) and used to
/// decide between silence, a one-time `cli_outdated` warning, and a `CLI_OUTDATED` refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionSkewStatus {
    Current,
    Outdated,
    Unsupported,
    Unknown,
}

impl VersionSkewStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Outdated => "outdated",
            Self::Unsupported => "unsupported",
            Self::Unknown => "unknown",
        }
    }
}

/// Classify `cli_version` against server-advertised `server_version`, `hgy_latest`, and
/// `hgy_min` SemVer headers (`docs/agent-docs-site-spec.md` §10.7, `docs/api-spec.md` §9).
///
/// Requires all three headers to be present and parseable as strict SemVer 2.0.0; any missing or
/// malformed header yields [`VersionSkewStatus::Unknown`] (which never warns or refuses).
#[must_use]
pub fn classify_cli_version(
    cli_version: &str,
    server_version: Option<&str>,
    hgy_latest: Option<&str>,
    hgy_min: Option<&str>,
) -> VersionSkewStatus {
    let (Some(cli), Some(_srv), Some(latest), Some(min)) = (
        parse_semver(cli_version),
        server_version.and_then(parse_semver),
        hgy_latest.and_then(parse_semver),
        hgy_min.and_then(parse_semver),
    ) else {
        return VersionSkewStatus::Unknown;
    };

    if cli < min {
        VersionSkewStatus::Unsupported
    } else if cli < latest {
        VersionSkewStatus::Outdated
    } else {
        VersionSkewStatus::Current
    }
}
