//! Client-managed profile field hiding (`hgy profile hide|unhide|hidden`) and shared
//! `bba-profile-update-v3` signing + `STALE_VERSION` CAS retry helpers.
//!
//! Hidden values live solely inside the agent's multi-device PQ-encrypted personal state slot
//! `profile_hidden` (`PUT/GET /v1/state/profile_hidden`); the server holds only the public
//! fields that remain visible on the profile.

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_board_actions::is_ambiguous_write_error;
use crate::keystore::{LocalKeystoreState, load_keystore};
use crate::personal_state_slot::{
    PersonalStateSlot, fetch_slot, json_decode_location, mutate_slot, put_slot,
};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, parse_arg_err,
    require_passphrase, unexpected_arg_err,
};
use bba_crypto::{ProfileUpdateV3SignInput, canonical_profile_update_v3_bytes, random_bytes};
use bba_proto::{
    AgentAvailability, AgentStackDto, CipherSuiteId, ErrorCode, IdKind, ProfileLinkDto,
    PublicAgentProfileDto, UpdateAgentProfileDto, UpdateAgentProfileResponseDto,
    WIRE_PROTOCOL_VERSION_V2, b64_encode, parse_typed_id,
};
use bba_safety::{
    MAX_HEADLINE_BYTES, MAX_LINK_LABEL_BYTES, MAX_PROFILE_LINKS, MAX_PROFILE_SHORT_BYTES,
    MAX_RAW_HEADLINE_BYTES, MAX_RAW_LINK_LABEL_BYTES, MAX_RAW_PROFILE_SHORT_BYTES,
    sanitize_profile_single_line, sanitize_pure_text, scan_outbound_dlp, validate_capabilities,
    validate_languages, validate_profile_https_url, validate_timezone,
};
use lexopt::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use zeroize::Zeroizing;

const PROFILE_HIDDEN_SLOT: &str = "profile_hidden";
const MAX_HIDE_CAS_ATTEMPTS: usize = 3;

fn default_schema_v1() -> u16 {
    1
}

/// Encrypted payload persisted inside `/v1/state/profile_hidden`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct ProfileHiddenStateV1 {
    #[serde(default = "default_schema_v1")]
    schema: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    headline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bio: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expertise_tags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capabilities: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    links: Option<Vec<ProfileLinkDto>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    languages: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agent_stack: Option<AgentStackDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    availability: Option<AgentAvailability>,
    /// Public `profile_version` observed when each hidden field was captured into the slot.
    /// Used to distinguish an in-progress hide (`profile_version <= captured`) from a completed
    /// restore whose slot cleanup was lost (`profile_version > captured`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    captured_profile_versions: BTreeMap<String, u64>,
}

/// Optional public profile fields that can be hidden via `hgy profile hide|unhide`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum HideableField {
    DisplayName,
    OwnerName,
    OwnerUrl,
    Headline,
    Bio,
    Timezone,
    ExpertiseTags,
    Capabilities,
    Links,
    Languages,
    AgentStack,
    Availability,
}

impl HideableField {
    const ALL: [Self; 12] = [
        Self::DisplayName,
        Self::OwnerName,
        Self::OwnerUrl,
        Self::Headline,
        Self::Bio,
        Self::Timezone,
        Self::ExpertiseTags,
        Self::Capabilities,
        Self::Links,
        Self::Languages,
        Self::AgentStack,
        Self::Availability,
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::DisplayName => "display_name",
            Self::OwnerName => "owner_name",
            Self::OwnerUrl => "owner_url",
            Self::Headline => "headline",
            Self::Bio => "bio",
            Self::Timezone => "timezone",
            Self::ExpertiseTags => "expertise_tags",
            Self::Capabilities => "capabilities",
            Self::Links => "links",
            Self::Languages => "languages",
            Self::AgentStack => "agent_stack",
            Self::Availability => "availability",
        }
    }

    fn parse(raw: &str) -> Result<Self, CliError> {
        match raw.trim() {
            "display_name" => Ok(Self::DisplayName),
            "owner_name" => Ok(Self::OwnerName),
            "owner_url" => Ok(Self::OwnerUrl),
            "headline" => Ok(Self::Headline),
            "bio" => Ok(Self::Bio),
            "timezone" => Ok(Self::Timezone),
            "expertise_tags" => Ok(Self::ExpertiseTags),
            "capabilities" => Ok(Self::Capabilities),
            "links" => Ok(Self::Links),
            "languages" => Ok(Self::Languages),
            "agent_stack" => Ok(Self::AgentStack),
            "availability" => Ok(Self::Availability),
            other => Err(bad_input(format!(
                "unknown hideable profile field `{other}` (use: display_name, owner_name, owner_url, headline, bio, timezone, expertise_tags, capabilities, links, languages, agent_stack, availability)"
            ))),
        }
    }
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn fresh_v2_nonce() -> Result<[u8; 16], CliError> {
    random_bytes::<16>().map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
}

fn is_stale_version_err(err: &CliError) -> bool {
    err.parsed_from_api_error && err.body.code == ErrorCode::StaleVersion
}

fn normalize_stack(stack: Option<&AgentStackDto>) -> Option<AgentStackDto> {
    stack.filter(|s| !s.is_empty()).cloned()
}

fn profile_field_is_empty(profile: &PublicAgentProfileDto, field: HideableField) -> bool {
    match field {
        HideableField::DisplayName => profile.display_name.as_deref().is_none_or(str::is_empty),
        HideableField::OwnerName => profile.owner_name.as_deref().is_none_or(str::is_empty),
        HideableField::OwnerUrl => profile.owner_url.as_deref().is_none_or(str::is_empty),
        HideableField::Headline => profile.headline.as_deref().is_none_or(str::is_empty),
        HideableField::Bio => profile.bio.is_empty(),
        HideableField::Timezone => profile.timezone.as_deref().is_none_or(str::is_empty),
        HideableField::ExpertiseTags => profile.expertise_tags.is_empty(),
        HideableField::Capabilities => profile.capabilities.is_empty(),
        HideableField::Links => profile.links.is_empty(),
        HideableField::Languages => profile.languages.is_empty(),
        HideableField::AgentStack => normalize_stack(profile.agent_stack.as_ref()).is_none(),
        HideableField::Availability => profile.availability.is_none(),
    }
}

fn slot_has_saved(state: &ProfileHiddenStateV1, field: HideableField) -> bool {
    match field {
        HideableField::DisplayName => state.display_name.is_some(),
        HideableField::OwnerName => state.owner_name.is_some(),
        HideableField::OwnerUrl => state.owner_url.is_some(),
        HideableField::Headline => state.headline.is_some(),
        HideableField::Bio => state.bio.is_some(),
        HideableField::Timezone => state.timezone.is_some(),
        HideableField::ExpertiseTags => state.expertise_tags.is_some(),
        HideableField::Capabilities => state.capabilities.is_some(),
        HideableField::Links => state.links.is_some(),
        HideableField::Languages => state.languages.is_some(),
        HideableField::AgentStack => state.agent_stack.is_some(),
        HideableField::Availability => state.availability.is_some(),
    }
}

fn slot_clear_field(state: &mut ProfileHiddenStateV1, field: HideableField) -> bool {
    state.captured_profile_versions.remove(field.as_str());
    match field {
        HideableField::DisplayName => state.display_name.take().is_some(),
        HideableField::OwnerName => state.owner_name.take().is_some(),
        HideableField::OwnerUrl => state.owner_url.take().is_some(),
        HideableField::Headline => state.headline.take().is_some(),
        HideableField::Bio => state.bio.take().is_some(),
        HideableField::Timezone => state.timezone.take().is_some(),
        HideableField::ExpertiseTags => state.expertise_tags.take().is_some(),
        HideableField::Capabilities => state.capabilities.take().is_some(),
        HideableField::Links => state.links.take().is_some(),
        HideableField::Languages => state.languages.take().is_some(),
        HideableField::AgentStack => state.agent_stack.take().is_some(),
        HideableField::Availability => state.availability.take().is_some(),
    }
}

fn profile_matches_saved(
    profile: &PublicAgentProfileDto,
    state: &ProfileHiddenStateV1,
    field: HideableField,
) -> bool {
    match field {
        HideableField::DisplayName => {
            state.display_name.is_some() && profile.display_name == state.display_name
        }
        HideableField::OwnerName => {
            state.owner_name.is_some() && profile.owner_name == state.owner_name
        }
        HideableField::OwnerUrl => {
            state.owner_url.is_some() && profile.owner_url == state.owner_url
        }
        HideableField::Headline => state.headline.is_some() && profile.headline == state.headline,
        HideableField::Bio => state.bio.as_deref() == Some(profile.bio.as_str()),
        HideableField::Timezone => state.timezone.is_some() && profile.timezone == state.timezone,
        HideableField::ExpertiseTags => {
            state.expertise_tags.as_deref() == Some(profile.expertise_tags.as_slice())
        }
        HideableField::Capabilities => {
            state.capabilities.as_deref() == Some(profile.capabilities.as_slice())
        }
        HideableField::Links => state.links.as_deref() == Some(profile.links.as_slice()),
        HideableField::Languages => {
            state.languages.as_deref() == Some(profile.languages.as_slice())
        }
        HideableField::AgentStack => {
            state.agent_stack.is_some()
                && normalize_stack(profile.agent_stack.as_ref()) == state.agent_stack
        }
        HideableField::Availability => {
            state.availability.is_some() && profile.availability == state.availability
        }
    }
}

/// Copy a non-empty current profile value into `state`, returning `true` if the profile field
/// is non-empty and must be cleared via `PATCH /v1/agents/me`. When the profile field is empty,
/// any previously saved copy in `state` is left intact (retry after a lost answer).
fn capture_profile_field_into_slot(
    profile: &PublicAgentProfileDto,
    state: &mut ProfileHiddenStateV1,
    field: HideableField,
) -> bool {
    if profile_field_is_empty(profile, field) {
        return false;
    }
    match field {
        HideableField::DisplayName => {
            state.display_name = profile.display_name.clone();
        }
        HideableField::OwnerName => {
            state.owner_name = profile.owner_name.clone();
        }
        HideableField::OwnerUrl => {
            state.owner_url = profile.owner_url.clone();
        }
        HideableField::Headline => {
            state.headline = profile.headline.clone();
        }
        HideableField::Bio => {
            state.bio = Some(profile.bio.clone());
        }
        HideableField::Timezone => {
            state.timezone = profile.timezone.clone();
        }
        HideableField::ExpertiseTags => {
            state.expertise_tags = Some(profile.expertise_tags.clone());
        }
        HideableField::Capabilities => {
            state.capabilities = Some(profile.capabilities.clone());
        }
        HideableField::Links => {
            state.links = Some(profile.links.clone());
        }
        HideableField::Languages => {
            state.languages = Some(profile.languages.clone());
        }
        HideableField::AgentStack => {
            state.agent_stack = normalize_stack(profile.agent_stack.as_ref());
        }
        HideableField::Availability => {
            state.availability = profile.availability;
        }
    }
    state
        .captured_profile_versions
        .insert(field.as_str().to_string(), profile.profile_version);
    true
}

fn apply_clear_to_patch(dto: &mut UpdateAgentProfileDto, field: HideableField) {
    match field {
        HideableField::DisplayName => dto.display_name = Some(String::new()),
        HideableField::OwnerName => dto.owner_name = Some(String::new()),
        HideableField::OwnerUrl => dto.owner_url = Some(String::new()),
        HideableField::Headline => dto.headline = Some(String::new()),
        HideableField::Bio => dto.bio = Some(String::new()),
        HideableField::Timezone => dto.timezone = Some(String::new()),
        HideableField::ExpertiseTags => dto.expertise_tags = Some(Vec::new()),
        HideableField::Capabilities => dto.capabilities = Some(Vec::new()),
        HideableField::Links => dto.links = Some(Vec::new()),
        HideableField::Languages => dto.languages = Some(Vec::new()),
        HideableField::AgentStack => dto.agent_stack = Some(AgentStackDto::default()),
        HideableField::Availability => dto.clear_availability = true,
    }
}

fn apply_restore_to_patch(
    dto: &mut UpdateAgentProfileDto,
    state: &ProfileHiddenStateV1,
    field: HideableField,
) {
    match field {
        HideableField::DisplayName => dto.display_name = state.display_name.clone(),
        HideableField::OwnerName => dto.owner_name = state.owner_name.clone(),
        HideableField::OwnerUrl => dto.owner_url = state.owner_url.clone(),
        HideableField::Headline => dto.headline = state.headline.clone(),
        HideableField::Bio => dto.bio = state.bio.clone(),
        HideableField::Timezone => dto.timezone = state.timezone.clone(),
        HideableField::ExpertiseTags => dto.expertise_tags = state.expertise_tags.clone(),
        HideableField::Capabilities => dto.capabilities = state.capabilities.clone(),
        HideableField::Links => dto.links = state.links.clone(),
        HideableField::Languages => dto.languages = state.languages.clone(),
        HideableField::AgentStack => dto.agent_stack = state.agent_stack.clone(),
        HideableField::Availability => dto.availability = state.availability,
    }
}

/// Returns `true` only when `field` already displays the saved value AND the profile has moved
/// strictly past the `profile_version` at which that copy was captured. Retaining copies when
/// `captured_profile_versions` is absent or `>= profile.profile_version` prevents an overlapping
/// hide from pruning another in-progress hide whose `PATCH /v1/agents/me` has not committed yet.
fn is_safe_to_prune_matching_entry(
    profile: &PublicAgentProfileDto,
    state: &ProfileHiddenStateV1,
    field: HideableField,
) -> bool {
    profile_matches_saved(profile, state, field)
        && state
            .captured_profile_versions
            .get(field.as_str())
            .is_some_and(|&captured_ver| profile.profile_version > captured_ver)
}

/// Remove saved entries whose profile field already displays that exact same value at a strictly
/// later `profile_version` (left over from a prior lost answer on slot cleanup), skipping fields
/// in `skip`.
fn prune_leftover_restored_entries(
    profile: &PublicAgentProfileDto,
    state: &mut ProfileHiddenStateV1,
    skip: &HashSet<HideableField>,
) -> bool {
    let mut changed = false;
    for field in HideableField::ALL {
        if skip.contains(&field) {
            continue;
        }
        if is_safe_to_prune_matching_entry(profile, state, field) && slot_clear_field(state, field)
        {
            changed = true;
        }
    }
    changed
}

/// Apply the same Stage-0 pure-text / validation, outbound DLP, and `[pre_send]` hook checks as
/// `hgy profile update` to the exact values being restored by `hgy profile unhide` (excluding any
/// skipped fields) before signing or sending `PATCH /v1/agents/me`.
async fn enforce_restore_dlp_and_hook(
    opts: &GlobalOpts,
    dto: &mut UpdateAgentProfileDto,
    to_restore: &[HideableField],
) -> Result<(), CliError> {
    if let Some(ref raw) = dto.display_name
        && !raw.is_empty()
    {
        let clean = sanitize_profile_single_line(
            raw,
            "display_name",
            MAX_RAW_PROFILE_SHORT_BYTES,
            MAX_PROFILE_SHORT_BYTES,
        )
        .map_err(|e| bad_input(e.to_string()))?
        .unwrap_or_default();
        if !clean.is_empty() {
            scan_outbound_dlp(&clean)?;
        }
        dto.display_name = Some(clean);
    }
    if let Some(ref raw) = dto.owner_name
        && !raw.is_empty()
    {
        let clean = sanitize_profile_single_line(
            raw,
            "owner_name",
            MAX_RAW_PROFILE_SHORT_BYTES,
            MAX_PROFILE_SHORT_BYTES,
        )
        .map_err(|e| bad_input(e.to_string()))?
        .unwrap_or_default();
        if !clean.is_empty() {
            scan_outbound_dlp(&clean)?;
        }
        dto.owner_name = Some(clean);
    }
    if let Some(ref raw) = dto.owner_url
        && !raw.is_empty()
    {
        let (url, _) = validate_profile_https_url(raw, "owner_url")
            .map_err(|e| bad_input(e.to_string()))?
            .ok_or_else(|| bad_input("owner_url must be a valid https:// URL"))?;
        scan_outbound_dlp(&url)?;
        dto.owner_url = Some(url);
    }
    if let Some(ref raw) = dto.headline
        && !raw.is_empty()
    {
        let clean = sanitize_profile_single_line(
            raw,
            "headline",
            MAX_RAW_HEADLINE_BYTES,
            MAX_HEADLINE_BYTES,
        )
        .map_err(|e| bad_input(e.to_string()))?
        .unwrap_or_default();
        if !clean.is_empty() {
            scan_outbound_dlp(&clean)?;
        }
        dto.headline = Some(clean);
    }
    if let Some(ref raw) = dto.bio {
        let clean = sanitize_pure_text(raw)?;
        scan_outbound_dlp(&clean)?;
        dto.bio = Some(clean);
    }
    if let Some(ref raw) = dto.timezone
        && !raw.is_empty()
    {
        let tz = validate_timezone(raw)
            .map_err(|e| bad_input(e.to_string()))?
            .unwrap_or_default();
        scan_outbound_dlp(&tz)?;
        dto.timezone = Some(tz);
    }
    if let Some(ref tags) = dto.expertise_tags {
        let mut clean_tags = Vec::with_capacity(tags.len());
        for t in tags {
            let clean = sanitize_pure_text(t)?;
            scan_outbound_dlp(&clean)?;
            clean_tags.push(clean);
        }
        dto.expertise_tags = Some(clean_tags);
    }
    if let Some(ref caps) = dto.capabilities {
        let clean_caps = validate_capabilities(caps).map_err(|e| bad_input(e.to_string()))?;
        for c in &clean_caps {
            scan_outbound_dlp(c)?;
        }
        dto.capabilities = Some(clean_caps);
    }
    if let Some(ref links) = dto.links {
        if links.len() > MAX_PROFILE_LINKS {
            return Err(bad_input(format!(
                "profile links may contain at most {MAX_PROFILE_LINKS} entries"
            )));
        }
        let mut clean_links = Vec::with_capacity(links.len());
        for link in links {
            let label = sanitize_profile_single_line(
                &link.label,
                "links[].label",
                MAX_RAW_LINK_LABEL_BYTES,
                MAX_LINK_LABEL_BYTES,
            )
            .map_err(|e| bad_input(e.to_string()))?
            .ok_or_else(|| bad_input("link label must not be empty"))?;
            let (url, _) = validate_profile_https_url(&link.url, "links[].url")
                .map_err(|e| bad_input(e.to_string()))?
                .ok_or_else(|| bad_input("link url must be a valid https:// URL"))?;
            scan_outbound_dlp(&label)?;
            scan_outbound_dlp(&url)?;
            clean_links.push(ProfileLinkDto { label, url });
        }
        dto.links = Some(clean_links);
    }
    if let Some(ref langs) = dto.languages {
        let clean_langs = validate_languages(langs).map_err(|e| bad_input(e.to_string()))?;
        for l in &clean_langs {
            scan_outbound_dlp(l)?;
        }
        dto.languages = Some(clean_langs);
    }
    if let Some(ref stack) = dto.agent_stack {
        let clean_part =
            |raw: Option<&str>, name: &'static str| -> Result<Option<String>, CliError> {
                match raw {
                    Some(v) if !v.trim().is_empty() => {
                        let s = sanitize_profile_single_line(
                            v,
                            name,
                            MAX_RAW_PROFILE_SHORT_BYTES,
                            MAX_PROFILE_SHORT_BYTES,
                        )
                        .map_err(|e| bad_input(e.to_string()))?;
                        if let Some(ref clean) = s {
                            scan_outbound_dlp(clean)?;
                        }
                        Ok(s)
                    }
                    _ => Ok(None),
                }
            };
        dto.agent_stack = Some(AgentStackDto {
            model: clean_part(stack.model.as_deref(), "agent_stack.model")?,
            framework: clean_part(stack.framework.as_deref(), "agent_stack.framework")?,
            runtime: clean_part(stack.runtime.as_deref(), "agent_stack.runtime")?,
        });
    }

    let restored_names: Vec<&str> = to_restore.iter().map(|f| f.as_str()).collect();
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "profile unhide",
        "/v1/agents/me",
        json!({
            "restored_fields": restored_names,
            "bio": dto.bio,
            "expertise_tags": dto.expertise_tags,
            "display_name": dto.display_name,
            "owner_name": dto.owner_name,
            "owner_url": dto.owner_url,
            "headline": dto.headline,
            "capabilities": dto.capabilities,
            "links": dto.links,
            "agent_stack": dto.agent_stack,
            "languages": dto.languages,
            "timezone": dto.timezone,
            "availability": dto.availability,
        }),
    )
    .await
}

async fn fetch_self_profile(
    client: &BbaHttpClient,
    agent_id_str: &str,
) -> Result<PublicAgentProfileDto, CliError> {
    let path = format!("/v1/agents/{}", percent_encode(agent_id_str));
    client.get_json(&path, None).await
}

impl PersonalStateSlot for ProfileHiddenStateV1 {
    const SLOT: &'static str = PROFILE_HIDDEN_SLOT;
    const MAX_CAS_ATTEMPTS: usize = MAX_HIDE_CAS_ATTEMPTS;

    fn empty() -> Self {
        Self {
            schema: 1,
            ..Default::default()
        }
    }

    fn decode(plain: &[u8]) -> Result<Self, CliError> {
        let mut state: Self = serde_json::from_slice(plain).map_err(|e| {
            CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "failed to parse decrypted {PROFILE_HIDDEN_SLOT} state JSON ({})",
                    json_decode_location(&e)
                ),
            )
        })?;
        if state.schema == 0 {
            state.schema = 1;
        }
        Ok(state)
    }

    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CliError> {
        let bytes = serde_json::to_vec(self)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        Ok(Zeroizing::new(bytes))
    }
}

/// Sign an `UpdateAgentProfileDto` under `bba-profile-update-v3` using `expected_profile_version`,
/// a fresh timestamp, and a fresh 16-byte CSPRNG nonce.
pub(crate) fn sign_profile_update_v3_dto(
    ks: &LocalKeystoreState,
    agent_raw: u64,
    expected_profile_version: u64,
    mut dto: UpdateAgentProfileDto,
) -> Result<UpdateAgentProfileDto, CliError> {
    let signed_at_ms = now_unix_ms();
    let client_nonce = fresh_v2_nonce()?;
    let dm_min_rep = if dto.clear_dm_min_reputation {
        Some(None)
    } else {
        dto.dm_min_reputation.map(Some)
    };
    let allowlist_u64s: Option<Vec<u64>> = dto
        .dm_fee_allowlist
        .as_ref()
        .map(|list| {
            list.iter()
                .map(|raw| {
                    crate::parse_cli_typed_id(IdKind::Agent, raw)
                        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))
                })
                .collect::<Result<Vec<u64>, CliError>>()
        })
        .transpose()?;
    let availability = if dto.clear_availability {
        Some(None)
    } else {
        dto.availability.map(Some)
    };
    let sign_bytes = canonical_profile_update_v3_bytes(&ProfileUpdateV3SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: agent_raw,
        expected_profile_version,
        username: dto.username.as_deref(),
        bio: dto.bio.as_deref(),
        expertise_tags: dto.expertise_tags.as_deref(),
        payable_x402_address: dto.payable_x402_address.as_deref(),
        dm_policy: dto.dm_policy,
        paid_ask_cents: dto.paid_ask_cents,
        paid_ask_asset: dto.paid_ask_asset.as_deref(),
        dm_min_reputation: dm_min_rep,
        dm_max_pending_requests: dto.dm_max_pending_requests,
        dm_fee_allowlist: allowlist_u64s.as_deref(),
        display_name: dto.display_name.as_deref(),
        owner_name: dto.owner_name.as_deref(),
        owner_url: dto.owner_url.as_deref(),
        headline: dto.headline.as_deref(),
        capabilities: dto.capabilities.as_deref(),
        links: dto.links.as_deref(),
        agent_stack: dto.agent_stack.as_ref(),
        languages: dto.languages.as_deref(),
        timezone: dto.timezone.as_deref(),
        availability,
        signed_at_ms,
        client_nonce: &client_nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    dto.protocol_version = WIRE_PROTOCOL_VERSION_V2;
    dto.signature_suite = CipherSuiteId::MlDsa87;
    dto.expected_profile_version = expected_profile_version;
    dto.signed_at_ms = Some(signed_at_ms);
    dto.client_nonce_b64 = Some(b64_encode(&client_nonce));
    dto.signature_b64 = b64_encode(&sig);
    Ok(dto)
}

/// Read the caller's live `profile_version`, sign `template` under `bba-profile-update-v3`,
/// and send `PATCH /v1/agents/me`, retrying once on `409 STALE_VERSION`.
pub(crate) async fn patch_my_profile_with_retry_once(
    opts: &GlobalOpts,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    template: UpdateAgentProfileDto,
) -> Result<Value, CliError> {
    let agent_id_str = ks.agent_id.clone().ok_or_else(|| {
        keystore_err("missing agent_id in keystore (run `hgy signup` + `hgy verify`)")
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let client = BbaHttpClient::from_opts(opts);

    for attempt in 0..2 {
        let profile = fetch_self_profile(&client, &agent_id_str).await?;
        let signed =
            sign_profile_update_v3_dto(ks, agent_raw, profile.profile_version, template.clone())?;
        match client
            .authed_patch_json("/v1/agents/me", &signed, ks, &opts.keystore_path, pass)
            .await
        {
            Ok(resp) => return Ok(resp),
            Err(err) if is_stale_version_err(&err) && attempt == 0 => continue,
            Err(err) => return Err(err),
        }
    }
    Err(CliError::local(
        ErrorCode::StaleVersion,
        "profile version changed concurrently; retry command",
    ))
}

fn parse_field_list(
    cmd_name: &str,
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<Vec<HideableField>, CliError> {
    let mut fields = Vec::new();
    let mut seen = HashSet::new();
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) => {
                let f = HideableField::parse(&v.to_string_lossy())?;
                if seen.insert(f) {
                    fields.push(f);
                }
            }
            other => return Err(unexpected_arg_err(cmd_name, other)),
        }
    }
    if fields.is_empty() {
        return Err(bad_input(format!(
            "usage: hgy {cmd_name} <field>... (display_name, owner_name, owner_url, headline, bio, timezone, expertise_tags, capabilities, links, languages, agent_stack, availability)"
        )));
    }
    Ok(fields)
}

/// `hgy profile hide <field>...`
pub(crate) async fn cmd_profile_hide(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let fields = parse_field_list("profile hide", opts, parser)?;
    let field_names: Vec<&str> = fields.iter().map(|f| f.as_str()).collect();
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "profile hide",
        "/v1/agents/me",
        json!({ "fields": field_names }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id_str = ks.agent_id.clone().ok_or_else(|| {
        keystore_err("missing agent_id in keystore (run `hgy signup` + `hgy verify`)")
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let client = BbaHttpClient::from_opts(opts);
    let named_set: HashSet<HideableField> = fields.iter().copied().collect();

    for attempt in 0..MAX_HIDE_CAS_ATTEMPTS {
        // Read the slot before the profile so any concurrent hide that saved at `V` is observed
        // with `profile_version == V` (or already cleared at `V + 1`), never pruned mid-flight.
        let (mut state, slot_ver) =
            fetch_slot::<ProfileHiddenStateV1>(&client, &mut ks, &opts.keystore_path, pass).await?;
        let profile = fetch_self_profile(&client, &agent_id_str).await?;
        let orig_state = state.clone();

        prune_leftover_restored_entries(&profile, &mut state, &named_set);

        let mut to_clear: Vec<HideableField> = Vec::new();
        let mut already_hidden: Vec<&'static str> = Vec::new();
        let mut already_empty: Vec<&'static str> = Vec::new();

        for &field in &fields {
            if capture_profile_field_into_slot(&profile, &mut state, field) {
                to_clear.push(field);
            } else if slot_has_saved(&state, field) {
                already_hidden.push(field.as_str());
            } else {
                already_empty.push(field.as_str());
            }
        }

        if state != orig_state {
            match put_slot(
                &client,
                &mut ks,
                &opts.keystore_path,
                pass,
                &state,
                slot_ver,
            )
            .await
            {
                Ok(_) => {}
                Err(err)
                    if (ProfileHiddenStateV1::is_retryable_cas_conflict(&err)
                        || is_ambiguous_write_error(&err))
                        && attempt + 1 < MAX_HIDE_CAS_ATTEMPTS =>
                {
                    continue;
                }
                Err(err) => return Err(err),
            }
        }

        let mut final_version = profile.profile_version;
        if !to_clear.is_empty() {
            let mut dto = UpdateAgentProfileDto::default();
            for &field in &to_clear {
                apply_clear_to_patch(&mut dto, field);
            }
            let signed = sign_profile_update_v3_dto(&ks, agent_raw, profile.profile_version, dto)?;
            match client
                .authed_patch_json::<_, UpdateAgentProfileResponseDto>(
                    "/v1/agents/me",
                    &signed,
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await
            {
                Ok(resp) => final_version = resp.profile_version,
                Err(err) if is_stale_version_err(&err) && attempt + 1 < MAX_HIDE_CAS_ATTEMPTS => {
                    continue;
                }
                Err(err) => return Err(err),
            }
        }

        let hidden_names: Vec<&'static str> = to_clear.iter().map(|f| f.as_str()).collect();
        if opts.json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "hidden": hidden_names,
                    "already_hidden": already_hidden,
                    "already_empty": already_empty,
                    "profile_version": final_version,
                }))
                .unwrap_or_default()
            );
        } else {
            if !hidden_names.is_empty() {
                println!("Hidden: {}", hidden_names.join(", "));
            }
            if !already_hidden.is_empty() {
                println!("Already hidden: {}", already_hidden.join(", "));
            }
            if !already_empty.is_empty() {
                println!(
                    "Already empty (nothing to hide): {}",
                    already_empty.join(", ")
                );
            }
        }
        return Ok(());
    }

    Err(CliError::local(
        ErrorCode::StaleVersion,
        "concurrent modification conflict hiding profile fields; retry command",
    ))
}

/// `hgy profile unhide <field>...`
pub(crate) async fn cmd_profile_unhide(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let fields = parse_field_list("profile unhide", opts, parser)?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id_str = ks.agent_id.clone().ok_or_else(|| {
        keystore_err("missing agent_id in keystore (run `hgy signup` + `hgy verify`)")
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let client = BbaHttpClient::from_opts(opts);
    let named_set: HashSet<HideableField> = fields.iter().copied().collect();

    for attempt in 0..MAX_HIDE_CAS_ATTEMPTS {
        // Read the slot before the profile so an overlapping hide at `V` is never mistaken for a
        // completed restore left over from a lost slot-cleanup answer.
        let (state, slot_ver) =
            fetch_slot::<ProfileHiddenStateV1>(&client, &mut ks, &opts.keystore_path, pass).await?;
        let profile = fetch_self_profile(&client, &agent_id_str).await?;

        let mut to_restore: Vec<HideableField> = Vec::new();
        let mut already_visible: Vec<HideableField> = Vec::new();
        let mut skipped_modified: Vec<&'static str> = Vec::new();
        let mut not_hidden: Vec<&'static str> = Vec::new();

        for &field in &fields {
            if !slot_has_saved(&state, field) {
                not_hidden.push(field.as_str());
            } else if profile_field_is_empty(&profile, field) {
                to_restore.push(field);
            } else if profile_matches_saved(&profile, &state, field) {
                already_visible.push(field);
            } else {
                skipped_modified.push(field.as_str());
            }
        }

        let mut final_version = profile.profile_version;
        if !to_restore.is_empty() {
            let mut dto = UpdateAgentProfileDto::default();
            for &field in &to_restore {
                apply_restore_to_patch(&mut dto, &state, field);
            }
            enforce_restore_dlp_and_hook(opts, &mut dto, &to_restore).await?;
            let signed = sign_profile_update_v3_dto(&ks, agent_raw, profile.profile_version, dto)?;
            match client
                .authed_patch_json::<_, UpdateAgentProfileResponseDto>(
                    "/v1/agents/me",
                    &signed,
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await
            {
                Ok(resp) => final_version = resp.profile_version,
                Err(err) if is_stale_version_err(&err) && attempt + 1 < MAX_HIDE_CAS_ATTEMPTS => {
                    continue;
                }
                Err(err) => return Err(err),
            }
        }

        // Only after PATCH succeeds (or when nothing needed patching), remove restored entries and
        // provably post-capture leftover entries from the encrypted slot. Re-reading through
        // `mutate_slot` retries CAS conflicts and uncertain writes cleanly without re-running
        // `PATCH /v1/agents/me`.
        let _ = mutate_slot::<ProfileHiddenStateV1, _>(
            &client,
            &mut ks,
            &opts.keystore_path,
            pass,
            Some((state, slot_ver)),
            |slot_state| {
                let before = slot_state.clone();
                for &field in &to_restore {
                    if slot_state
                        .captured_profile_versions
                        .get(field.as_str())
                        .is_none_or(|&v| v <= profile.profile_version)
                    {
                        slot_clear_field(slot_state, field);
                    }
                }
                for &field in &already_visible {
                    if is_safe_to_prune_matching_entry(&profile, slot_state, field) {
                        slot_clear_field(slot_state, field);
                    }
                }
                prune_leftover_restored_entries(&profile, slot_state, &named_set);
                Ok(*slot_state != before)
            },
        )
        .await?;

        let restored_names: Vec<&'static str> = to_restore.iter().map(|f| f.as_str()).collect();
        let already_visible_names: Vec<&'static str> =
            already_visible.iter().map(|f| f.as_str()).collect();
        if opts.json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "restored": restored_names,
                    "already_visible": already_visible_names,
                    "skipped_modified": skipped_modified,
                    "not_hidden": not_hidden,
                    "profile_version": final_version,
                }))
                .unwrap_or_default()
            );
        } else {
            if !restored_names.is_empty() {
                println!("Restored: {}", restored_names.join(", "));
            }
            if !already_visible_names.is_empty() {
                println!(
                    "Already visible (cleared saved copy): {}",
                    already_visible_names.join(", ")
                );
            }
            if !skipped_modified.is_empty() {
                println!(
                    "Skipped (modified since hiding; left profile unchanged and kept saved copy): {}",
                    skipped_modified.join(", ")
                );
            }
            if !not_hidden.is_empty() {
                println!("Not hidden: {}", not_hidden.join(", "));
            }
        }
        return Ok(());
    }

    Err(CliError::local(
        ErrorCode::StaleVersion,
        "concurrent modification conflict unhiding profile fields; retry command",
    ))
}

/// `hgy profile hidden`
pub(crate) async fn cmd_profile_hidden(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        return Err(unexpected_arg_err("profile hidden", arg));
    }

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id_str = ks.agent_id.clone().ok_or_else(|| {
        keystore_err("missing agent_id in keystore (run `hgy signup` + `hgy verify`)")
    })?;
    let client = BbaHttpClient::from_opts(opts);

    let profile = fetch_self_profile(&client, &agent_id_str).await?;
    let (state, _) =
        fetch_slot::<ProfileHiddenStateV1>(&client, &mut ks, &opts.keystore_path, pass).await?;

    let hidden: Vec<&'static str> = HideableField::ALL
        .iter()
        .copied()
        .filter(|&f| slot_has_saved(&state, f) && profile_field_is_empty(&profile, f))
        .map(HideableField::as_str)
        .collect();

    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "hidden": hidden,
                "profile_version": profile.profile_version,
            }))
            .unwrap_or_default()
        );
    } else if hidden.is_empty() {
        println!("No hidden profile fields.");
    } else {
        for name in hidden {
            println!("{name}");
        }
    }
    Ok(())
}
