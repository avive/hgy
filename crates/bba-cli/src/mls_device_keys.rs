//! The device keys of an open MLS session: where they come from, and what this device makes of each.
//!
//! MLS needs the signing key of every leaf to apply a commit, also of a leaf that this device
//! doesn't accept. So the session keeps the key bytes of all of them, with a verdict beside each
//! ([`LeafVerdict`]). Only the keys that count are cached in `mls-state.enc`.

use crate::blocking_io::run_blocking;
use crate::client::{ApiRequest, CliError, percent_encode};
use crate::ctx::Ctx;
use crate::key_check::judge::{AcceptedAs, KeysAnswer, LeafVerdict, OwnDevice};
use crate::key_check::recipients::{left_out_entry, print_left_out};
use crate::key_check::{
    answer_of_agent, answer_of_device, answers_of_members, judge_and_remember, own_devices, refusal,
};
use crate::mls_state::{KeyHash, LeftOutReason};
use crate::mls_sync::MlsSession;
use bba_crypto::{AgentIdentity, SignedDeviceRevocation};
use bba_proto::{
    AgentDeviceKeysDto, ErrorCode, GroupMemberKeysPageDto, IdKind, PublicAgentDeviceKeyDto,
    b64_decode, format_typed_id, parse_typed_id,
};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

/// Maximum pages scanned from `GET /v1/groups/{id}/mls/member-keys?limit=200`
/// (`32` pages comfortably covers the 2,000-leaf channel cap plus recently revoked devices and
/// any intermediate empty gap pages returned while scanning sparse revoked ranges).
const MAX_MEMBER_KEYS_PAGES: usize = 32;
/// Maximum response body accepted for one `GET /v1/groups/{id}/mls/member-keys` page. 200 entries
/// with a certificate, a revocation and a Root key each have just under 4 MB.
const MAX_MEMBER_KEYS_PAGE_BYTES: usize = 4 * 1024 * 1024;

impl MlsSession {
    pub(crate) fn own_device(&self) -> OwnDevice {
        OwnDevice {
            agent_id: self.self_agent_raw,
            device_id: self.self_device_raw,
        }
    }

    /// Put the file of remembered keys on disk when this session made it. A command that opens the file
    /// while this session holds the lock of the state would wait for that lock otherwise.
    pub(crate) fn ensure_remembered_keys_file(
        &mut self,
        passphrase: &[u8],
    ) -> Result<(), CliError> {
        if self.new_remembered_keys.is_some() {
            self.save_core_only(passphrase)?;
        }
        Ok(())
    }

    /// [`Self::ensure_remembered_keys_file`] with the core save offloaded to a blocking worker.
    pub(crate) async fn ensure_remembered_keys_file_async(
        &mut self,
        passphrase: &[u8],
    ) -> Result<(), CliError> {
        if self.new_remembered_keys.is_some() {
            self.save_core_only_async(passphrase).await?;
        }
        Ok(())
    }

    /// Give the command this session's file of remembered keys, before a check that opens it.
    pub(crate) fn lend_remembered_keys(&mut self, ctx: &mut Ctx<'_>) -> Result<(), CliError> {
        self.ensure_remembered_keys_file(ctx.passphrase)?;
        ctx.use_remembered_keys(self.remembered_keys.clone());
        Ok(())
    }

    /// [`Self::lend_remembered_keys`] with the core save offloaded to a blocking worker.
    pub(crate) async fn lend_remembered_keys_async(
        &mut self,
        ctx: &mut Ctx<'_>,
    ) -> Result<(), CliError> {
        self.ensure_remembered_keys_file_async(ctx.passphrase)
            .await?;
        ctx.use_remembered_keys(self.remembered_keys.clone());
        Ok(())
    }

    /// Look once in each command at the other devices of the own agent. See [`own_devices`].
    pub(crate) async fn look_at_own_devices(&mut self, ctx: &mut Ctx<'_>) {
        if ctx.own_devices_checked {
            return;
        }
        ctx.own_devices_checked = true;
        if self
            .ensure_remembered_keys_file_async(ctx.passphrase)
            .await
            .is_ok()
        {
            own_devices::check(ctx, &self.remembered_keys, self.own_device()).await;
        }
    }

    /// Check what the server answered about device keys, and take the keys into this session. Says
    /// whether one of them is new to it.
    ///
    /// An agent whose Root key changed doesn't stop a group: its keys are taken with that verdict,
    /// and the ones that this device had accepted before stay.
    async fn take_answers(
        &mut self,
        ctx: &mut Ctx<'_>,
        answers: Vec<KeysAnswer>,
        route: &str,
    ) -> Result<bool, CliError> {
        self.ensure_remembered_keys_file_async(ctx.passphrase)
            .await?;
        let own = self.own_device();
        let judged = judge_and_remember(&self.remembered_keys, own, answers).await?;
        let mut any_new = false;
        for (answer, judged) in judged {
            match (&judged, &answer.root_pubkey) {
                (Err(changed), _) => {
                    self.root_changed.insert(answer.agent_id, *changed);
                }
                (Ok(_), Some(root)) => {
                    let key = KeyHash::of_identity(answer.agent_id, root);
                    self.remembered_identities.insert(answer.agent_id, key);
                }
                (Ok(_), None) => {}
            }
            for device in answer.devices {
                let leaf = (answer.agent_id, device.device_id);
                let verdict = match &judged {
                    Ok(agent) => agent.devices.get(&device.device_id).copied(),
                    Err(changed) => Some(LeafVerdict::RootChanged(*changed)),
                };
                // This device's own key comes from its keystore, and has no verdict here.
                let Some(verdict) = verdict else { continue };
                self.answered_devices.insert(leaf);
                let had = self.device_keys.get(&leaf);
                any_new |= had.is_none();
                let counted = self
                    .leaf_verdicts
                    .get(&leaf)
                    .is_some_and(LeafVerdict::counts);
                if let Some(had) = had.filter(|_| counted) {
                    if judged.is_err() {
                        continue;
                    }
                    if *had != device.signing_pubkey {
                        return Err(CliError::local(
                            ErrorCode::InvalidSignature,
                            format!(
                                "conflicting ML-DSA-87 signing key returned by {route} for agent {} device {}",
                                format_typed_id(IdKind::Agent, leaf.0),
                                format_typed_id(IdKind::Device, leaf.1)
                            ),
                        ));
                    }
                }
                if verdict.counts() {
                    self.state
                        .record_device_key(leaf.0, leaf.1, device.signing_pubkey.clone());
                }
                self.leaf_verdicts.insert(leaf, verdict);
                self.device_keys.insert(leaf, device.signing_pubkey);
            }
        }
        Ok(any_new)
    }

    /// Batch-prefetch ML-DSA-87 device signing public keys for current members of `channel_id` via
    /// `GET /v1/groups/{id}/mls/member-keys?limit=200` (forwarding `X-BBA-Invite-Token` when
    /// present).
    ///
    /// Returns `Ok(true)` if at least one new device key was added, `Ok(false)` if this channel
    /// was already prefetched in this session or if a page failed with an HTTP error: the caller
    /// then goes on with per-agent and per-device lookups. The answers count only when all pages
    /// were read: the devices of one agent can lie on two of them, and a revocation on one page
    /// counts for a key on the other.
    pub(crate) async fn prefetch_channel_member_keys(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        invite_token: Option<&str>,
        explicit_join: bool,
    ) -> Result<bool, CliError> {
        if self.asked_member_keys.contains_key(channel_id) {
            return Ok(false);
        }
        let mut hdrs: Vec<(&str, &str)> = Vec::new();
        if let Some(tok) = invite_token {
            hdrs.push(("x-bba-invite-token", tok));
        }
        let mut after: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut pages: Vec<GroupMemberKeysPageDto> = Vec::new();
        for _ in 0..MAX_MEMBER_KEYS_PAGES {
            let mut path = format!(
                "/v1/groups/{}/mls/member-keys?limit=200&with=certificates",
                percent_encode(channel_id)
            );
            if let Some(ref cur) = after {
                path.push_str(&format!("&after={}", percent_encode(cur)));
            }
            if explicit_join {
                path.push_str("&intent=join");
            }
            let mut page: GroupMemberKeysPageDto = match ctx
                .send(
                    &ApiRequest::get(&path)
                        .headers(&hdrs)
                        .cap(MAX_MEMBER_KEYS_PAGE_BYTES),
                )
                .await
                .and_then(|res| res.decode_json())
            {
                Ok(p) => p,
                Err(err) if err.server_http_status.is_some() => {
                    // `/mls/member-keys` is a batch prefetch optimization. Any server HTTP error
                    // (e.g. 404 on older servers, 429 rate-limit, 403 policy divergence, 402
                    // before inline payment, or 5xx) must not block join or catch-up: mark this
                    // channel attempted for this run and fall back cleanly to per-agent/per-device
                    // verification lookups.
                    self.asked_member_keys
                        .insert(channel_id.to_string(), Some(err));
                    return Ok(false);
                }
                Err(err) => return Err(err),
            };
            let page_chn_matches = parse_typed_id(IdKind::Channel, &page.group_id)
                .ok()
                .zip(parse_typed_id(IdKind::Channel, channel_id).ok())
                .is_some_and(|(a, b)| a == b);
            if !page_chn_matches {
                return Err(CliError::local(
                    ErrorCode::InvalidSignature,
                    format!(
                        "member-keys response channel_id {} does not match requested channel {channel_id}",
                        page.group_id
                    ),
                ));
            }
            let next_cursor = page.next_cursor.take();
            pages.push(page);
            match next_cursor {
                // Continue whenever `next_cursor` advances even if `page.keys` is empty
                // (e.g., server skipped a sparse revoked-device scan window).
                Some(next) if !next.is_empty() && seen_cursors.insert(next.clone()) => {
                    after = Some(next);
                }
                _ => break,
            }
        }
        let any_new = self
            .take_answers(ctx, answers_of_members(&pages), "member-keys")
            .await?;
        self.asked_member_keys.insert(channel_id.to_string(), None);
        Ok(any_new)
    }

    /// Prefetch active & recently revoked ML-DSA-87 device signing keys for `agent_id`.
    /// Marks `agent_raw` as fetched ONLY after the HTTP lookup succeeds so transient `429`/`503`
    /// errors are never masked as empty key sets.
    pub async fn prefetch_agent_keys(
        &mut self,
        ctx: &mut Ctx<'_>,
        agent_raw: u64,
    ) -> Result<(), CliError> {
        if self.fetched_agents.contains(&agent_raw) {
            return Ok(());
        }
        let agent_id = format_typed_id(IdKind::Agent, agent_raw);
        let keys: AgentDeviceKeysDto = ctx
            .get_json(&format!("/v1/agents/{}/keys", percent_encode(&agent_id)))
            .await?;
        self.take_answers(ctx, vec![answer_of_agent(agent_raw, &keys)], "/keys")
            .await?;
        let mut active_ids = Vec::with_capacity(keys.active_devices.len());
        for dev in &keys.active_devices {
            if let Ok(did) = parse_typed_id(IdKind::Device, &dev.device_id)
                && !active_ids.contains(&did)
            {
                active_ids.push(did);
            }
        }
        self.active_device_ids_by_agent
            .insert(agent_raw, active_ids);
        self.fetched_agents.insert(agent_raw);
        Ok(())
    }

    /// [`Self::prefetch_agent_keys`]. `/v1/agents/{id}/keys` has its own rate limit, which a channel
    /// of more than 120 members uses up: the caller then goes on with the lookup of one device.
    async fn prefetch_agent_keys_unless_limited(
        &mut self,
        ctx: &mut Ctx<'_>,
        agent_raw: u64,
    ) -> Result<(), CliError> {
        match self.prefetch_agent_keys(ctx, agent_raw).await {
            Err(err) if err.body.code == ErrorCode::RateLimited => Ok(()),
            other => other,
        }
    }

    /// Ask for one device, active or revoked, and return its signing key.
    async fn fetch_device(
        &mut self,
        ctx: &mut Ctx<'_>,
        agent_raw: u64,
        device_raw: u64,
    ) -> Result<Vec<u8>, CliError> {
        let (pk, _) = self.look_up_device(ctx, agent_raw, device_raw).await?;
        Ok(pk)
    }

    /// [`Self::fetch_device`], with the server's whole answer.
    async fn look_up_device(
        &mut self,
        ctx: &mut Ctx<'_>,
        agent_raw: u64,
        device_raw: u64,
    ) -> Result<(Vec<u8>, PublicAgentDeviceKeyDto), CliError> {
        let agent_id = format_typed_id(IdKind::Agent, agent_raw);
        let dev_id = format_typed_id(IdKind::Device, device_raw);
        let lookup: PublicAgentDeviceKeyDto = ctx
            .get_json(&format!(
                "/v1/agents/{}/devices/{}",
                percent_encode(&agent_id),
                percent_encode(&dev_id)
            ))
            .await?;
        let pk = b64_decode(&lookup.signing_pubkey_b64).map_err(|_| {
            CliError::local(
                ErrorCode::InvalidSignature,
                "malformed device signing_pubkey_b64",
            )
        })?;
        let answer = answer_of_device(agent_raw, device_raw, pk.clone(), &lookup);
        self.take_answers(ctx, vec![answer], "/devices").await?;
        Ok((pk, lookup))
    }

    /// The Root key's signed revocation of a device, for the commit that removes its leaf. `None` when
    /// the server's answer has none that this device accepts, and an error when no answer came.
    pub(crate) async fn signed_revocation(
        &mut self,
        ctx: &mut Ctx<'_>,
        (agent_raw, device_raw): (u64, u64),
    ) -> Result<Option<SignedDeviceRevocation>, CliError> {
        let answer = match self.look_up_device(ctx, agent_raw, device_raw).await {
            Ok((_, answer)) => answer,
            // The answer's own key can't be used.
            Err(err) if err.body.code == ErrorCode::InvalidSignature => return Ok(None),
            Err(err) => return Err(err),
        };
        // The verdict says that the answer has the remembered Root key. It can rest on a revocation
        // that this device remembers, so the one in the answer is verified too.
        let verdict = self.leaf_verdicts.get(&(agent_raw, device_raw));
        if !matches!(verdict, Some(LeafVerdict::Revoked { signed: true, .. })) {
            return Ok(None);
        }
        let (Some(shown), Some(root)) = (answer.revocation, answer.root_pubkey_b64) else {
            return Ok(None);
        };
        run_blocking("check a device's revocation", move || {
            let (Ok(root_pubkey), Ok(signature)) =
                (b64_decode(&root), b64_decode(&shown.root_signature_b64))
            else {
                return Ok(None);
            };
            let agent = AgentIdentity::of(agent_raw, &root_pubkey);
            let revocation = SignedDeviceRevocation {
                agent_id: agent_raw,
                device_id: device_raw,
                signed_at_ms: shown.revoked_at_ms,
                protocol_version: shown.protocol_version,
                signature_suite: shown.signature_suite,
                root_pubkey,
                signature,
            };
            Ok(revocation.verify(&agent).is_ok().then_some(revocation))
        })
        .await
    }

    /// Resolve a specific `(agent_raw, device_raw)` ML-DSA-87 signing public key, checking the
    /// persisted cache first, then `GET /v1/agents/{id}/keys`, and falling back to the per-device
    /// endpoint `GET /v1/agents/{id}/devices/{dev_id}` for historical revoked devices beyond 32 or
    /// when `/keys` hits its per-minute rate limit (`429`).
    pub async fn resolve_device_pubkey(
        &mut self,
        ctx: &mut Ctx<'_>,
        agent_raw: u64,
        device_raw: u64,
    ) -> Result<Vec<u8>, CliError> {
        let leaf = (agent_raw, device_raw);
        if !self.device_keys.contains_key(&leaf) {
            self.prefetch_agent_keys_unless_limited(ctx, agent_raw)
                .await?;
        }
        match self.device_keys.get(&leaf) {
            Some(pk) => Ok(pk.clone()),
            None => self.fetch_device(ctx, agent_raw, device_raw).await,
        }
    }

    /// The signing key of a device that a commit in the group names. `None` when the server says that
    /// the key is gone.
    ///
    /// The group's own list comes first: it has the key of a deleted account for as long as the
    /// account's leaf is in the group, and the lookups by agent answer `404` for it. While the server
    /// refuses the list only for now, their `404` doesn't settle it, and that refusal is the error.
    pub(crate) async fn key_named_in_commit(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        (agent_raw, device_raw): (u64, u64),
    ) -> Result<Option<Vec<u8>>, CliError> {
        if !self.device_keys.contains_key(&(agent_raw, device_raw)) {
            self.prefetch_channel_member_keys(ctx, channel_id, None, false)
                .await?;
        }
        match self.resolve_device_pubkey(ctx, agent_raw, device_raw).await {
            Ok(key) => Ok(Some(key)),
            Err(err) if err.parsed_from_api_error && err.server_http_status == Some(404) => {
                match self.asked_member_keys.get(channel_id) {
                    Some(Some(refusal))
                        if refusal.body.retryable || !refusal.parsed_from_api_error =>
                    {
                        Err(refusal.clone())
                    }
                    _ => Ok(None),
                }
            }
            Err(err) => Err(err),
        }
    }

    /// An error when an answer of this run showed another Root key for the agent than the remembered
    /// one. The verdicts on its devices don't tell: a device that was accepted before stays accepted,
    /// so that its group goes on.
    fn require_same_root(&self, agent_raw: u64) -> Result<(), CliError> {
        match self.root_changed.get(&agent_raw) {
            Some(changed) => Err(refusal::root_changed(*changed)),
            None => Ok(()),
        }
    }

    /// The active devices of an agent that may be added to a group, read before any single-use
    /// KeyPackage is claimed. Each one that is left out is reported once. When the agent has devices
    /// and none is accepted, or its Root key changed, that is an error.
    pub(crate) async fn devices_to_add(
        &mut self,
        ctx: &mut Ctx<'_>,
        agent_raw: u64,
    ) -> Result<Vec<u64>, CliError> {
        self.prefetch_agent_keys(ctx, agent_raw).await?;
        self.require_same_root(agent_raw)?;
        let active = self
            .active_device_ids_by_agent
            .get(&agent_raw)
            .cloned()
            .unwrap_or_default();
        let has_devices = !active.is_empty();
        let accepted: Vec<u64> = active
            .into_iter()
            .filter(|device| self.may_add(agent_raw, *device))
            .collect();
        if has_devices && accepted.is_empty() {
            let agent_id = format_typed_id(IdKind::Agent, agent_raw);
            return Err(refusal::no_certified_device(&agent_id));
        }
        Ok(accepted)
    }

    /// Whether this device accepts the device, whose key an answer of this run or the memory has. If
    /// not, one line says so, once.
    pub(crate) fn may_add(&mut self, agent_raw: u64, device_raw: u64) -> bool {
        let reason = match self.leaf_verdicts.get(&(agent_raw, device_raw)) {
            Some(LeafVerdict::Accepted(_)) => return true,
            Some(LeafVerdict::Refused(reason)) => *reason,
            Some(LeafVerdict::Revoked { .. }) => LeftOutReason::Revoked,
            Some(LeafVerdict::RootChanged(_)) | None => LeftOutReason::NoCertificate,
        };
        let left_out = self.left_out_of_adds.entry(agent_raw).or_default();
        if left_out.insert(device_raw, reason).is_none() {
            print_left_out(
                &format_typed_id(IdKind::Agent, agent_raw),
                device_raw,
                reason,
            );
        }
        false
    }

    /// The devices that this run left out of an add, as in `key_check.left_out`.
    pub(crate) fn left_out_of_adds_json(&self) -> Vec<Value> {
        self.left_out_of_adds
            .iter()
            .flat_map(|(agent, devices)| {
                let agent_id = format_typed_id(IdKind::Agent, *agent);
                devices
                    .iter()
                    .map(move |(device, reason)| left_out_entry(&agent_id, *device, *reason))
            })
            .collect()
    }

    /// Make the next check of a DM of these two agents ask the server again. The keys and the verdicts
    /// stay until then: a commit that is read in between needs them.
    pub(crate) fn ask_again_about(&mut self, agents: [u64; 2]) {
        for agent in agents {
            self.fetched_agents.remove(&agent);
        }
        self.answered_devices
            .retain(|leaf| !agents.contains(&leaf.0));
    }

    /// The verdict on each leaf of a DM of these two agents, before a send into it. It rests on an
    /// answer from this run, so a device that has got its certificate meanwhile is accepted. Another
    /// Root key than the remembered one is an error.
    pub(crate) async fn check_dm_leaves(
        &mut self,
        ctx: &mut Ctx<'_>,
        agents: [u64; 2],
        leaves: &[(u64, u64)],
    ) -> Result<HashMap<(u64, u64), LeafVerdict>, CliError> {
        for agent in agents {
            self.prefetch_agent_keys_unless_limited(ctx, agent).await?;
            self.require_same_root(agent)?;
        }
        let own = (self.self_agent_raw, self.self_device_raw);
        let mut verdicts = HashMap::with_capacity(leaves.len());
        for leaf in leaves {
            if *leaf != own && !self.answered_devices.contains(leaf) {
                self.fetch_device(ctx, leaf.0, leaf.1).await?;
                self.require_same_root(leaf.0)?;
            }
            if let Some(verdict) = self.leaf_verdicts.get(leaf) {
                verdicts.insert(*leaf, *verdict);
            }
        }
        Ok(verdicts)
    }

    /// This device's own entry among the keys and the verdicts, from its keystore.
    pub(crate) fn insert_own_key(
        own: OwnDevice,
        signing_pubkey: Vec<u8>,
        device_keys: &mut HashMap<(u64, u64), Vec<u8>>,
        leaf_verdicts: &mut HashMap<(u64, u64), LeafVerdict>,
    ) {
        let leaf = (own.agent_id, own.device_id);
        device_keys.insert(leaf, signing_pubkey);
        leaf_verdicts.insert(leaf, LeafVerdict::Accepted(AcceptedAs::Own));
    }
}
