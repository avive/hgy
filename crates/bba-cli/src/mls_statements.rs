//! A group's signed statements in a session: what this device holds, and what the GroupInfo that it
//! makes carries.

use crate::blocking_io::run_blocking;
use crate::client::{ApiRequest, CliError, percent_encode};
use crate::ctx::Ctx;
use crate::group_owner_change::{NewestStatements, print_owner_changed, remember_new_owner};
use crate::group_statement_signing::{SignedStatements, StatementSigner};
use crate::group_statements::{
    ApplyStatementsOutcome, GroupStatementsInForce, apply_group_statements, with_own_device_proof,
};
use crate::keystore::LocalKeystoreState;
use crate::mls_doc_rewrap::HookPassBreaker;
use crate::mls_state::{GroupStatementsRecord, GroupStatementsStore};
use crate::mls_sync::{
    CatchUpOptions, MAX_GROUP_INFO_RESPONSE_BYTES, MAX_MLS_CONFLICT_RETRIES, MlsSession,
    PendingCommitReconcileMode,
};
use crate::mls_sync_commits::GROUP_INFO_UNATTESTED_HINT;
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_crypto::{
    AgentIdentity, DeviceProof, MlsPart, MlsParts, SignedGroupStatement, SignedOwnerDeletion,
    decode_group_statements,
};
use bba_proto::{
    ActiveDirectJoinLinkDto, ErrorCode, GroupDto, IdKind, ToFollowersAdmissionPolicy,
    ToFollowersStreamDto, b64_decode, parse_typed_id,
};
use std::collections::BTreeSet;

/// Where the server shows a group's statements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShownIn {
    Group,
    /// The followers-only stream of this device's own agent.
    OwnStream,
}

impl ShownIn {
    /// The command that reads the group's unread messages.
    pub(crate) fn read_command(
        self,
        channel_id: &str,
        cmd_globals: &crate::cmd_doctor::ResolvedCommandGlobals,
    ) -> String {
        match self {
            Self::Group => cmd_globals.format_cmd(&format!("group read {channel_id} --unread")),
            Self::OwnStream => cmd_globals.format_cmd("social stream read"),
        }
    }
}

/// What the server shows of a group's statements. Nothing in it is checked yet.
#[derive(Debug, Clone)]
pub(crate) struct ShownStatements {
    pub(crate) channel_raw: u64,
    pub(crate) owner_raw: u64,
    pub(crate) mls_epoch: u64,
    /// The group's members. `None` for a followers-only stream: the server doesn't list them.
    pub(crate) members: Option<BTreeSet<u64>>,
    /// Only for a followers-only stream.
    pub(crate) stream_policy: Option<ToFollowersAdmissionPolicy>,
    pub(crate) in_force: MlsParts,
    pub(crate) waiting: MlsParts,
    /// The signed account deletion of the group owner before. The server shows it to the new one only,
    /// until the roles in force name it.
    pub(crate) owner_deletion: Option<SignedOwnerDeletion>,
    /// The key hashes of the invite links that let their holder join directly and have not ended. The
    /// server shows them to the group owner and the admins only.
    pub(crate) active_links: BTreeSet<[u8; 48]>,
    /// The members and the agents with an open invite. `None` for a followers-only stream, where the
    /// server doesn't list them.
    pub(crate) let_in: Option<BTreeSet<u64>>,
    /// Approved or invited members without a device in the group, each with the admin that let it in.
    pub(crate) approved_without_leaf: Vec<(u64, u64)>,
}

impl ShownStatements {
    /// The statements that the group's commits brought into force, and the newest ones, which may still
    /// wait at the server. Each is `held`, what this device has, where the server shows nothing newer. In
    /// a group of this device's own agent, `own`, a device that holds none takes only those under its own
    /// Root key. It checks signatures, so it runs in a blocking worker.
    ///
    /// Roles that wait from a group owner before this one are left out: the server takes only roles of
    /// the present one.
    pub(crate) fn newest_after(
        &self,
        held: &GroupStatementsInForce,
        own: Option<&AgentIdentity>,
    ) -> (GroupStatementsInForce, GroupStatementsInForce) {
        let known_owner = own.filter(|own| own.agent_id == self.owner_raw);
        let with = |held: &GroupStatementsInForce, shown: &MlsParts| {
            apply_group_statements(self.channel_raw, held, known_owner, shown).in_force
        };
        let is_of_owner = |statement: &SignedGroupStatement| {
            let signer = statement.roles_signer();
            signer.is_ok_and(|signer| signer.agent_id == self.owner_raw)
        };
        let mut waiting = self.waiting.clone();
        waiting
            .0
            .retain(|part| !matches!(part, MlsPart::Roles(roles) if !is_of_owner(roles)));
        let committed = with(held, &self.in_force);
        let newest = with(&committed, &waiting);
        (committed, newest)
    }
}

/// The line for a change that is saved and that no commit has brought to the members yet. `next`
/// says what does it.
pub(crate) fn print_change_waits(channel_id: &str, next: &str) {
    let line = format!(
        "The change to {channel_id} is saved, and has not reached the group's members yet. {next}"
    );
    emit_structured(
        StderrLevel::Warn,
        Some("change_not_in_group_yet"),
        &line,
        None,
        &format!("warning: {line}"),
    );
}

fn parts_in(field: Option<&str>) -> MlsParts {
    field
        .and_then(|text| b64_decode(text).ok())
        .map(|bytes| decode_group_statements(&bytes))
        .unwrap_or_default()
}

fn agent_ids(ids: &[String]) -> Result<BTreeSet<u64>, CliError> {
    ids.iter()
        .map(|id| Ok(parse_typed_id(IdKind::Agent, id)?))
        .collect()
}

/// A hash that can't be read is an error: a link that is only missing here would count as ended.
fn active_links_in(group: &GroupDto) -> Result<BTreeSet<[u8; 48]>, CliError> {
    let hash_of = |link: &ActiveDirectJoinLinkDto| {
        let bytes = b64_decode(&link.link_pubkey_sha384_b64).ok()?;
        <[u8; 48]>::try_from(bytes.as_slice()).ok()
    };
    group
        .active_direct_join_links
        .iter()
        .map(|link| {
            hash_of(link).ok_or_else(|| {
                CliError::local(
                    ErrorCode::InvalidInput,
                    "the server's list of the group's invite links can't be read",
                )
            })
        })
        .collect()
}

/// What came of [`MlsSession::commit_statements`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StatementsCommit {
    /// They are in force, by our commit or by another one.
    InForce,
    /// A commit would make unread messages unreadable.
    LeftForUnread,
}

/// Empty when there is no file for the group.
fn record_in(
    store: &GroupStatementsStore,
    channel_id: &str,
) -> Result<GroupStatementsRecord, CliError> {
    let file = store.read(channel_id)?;
    Ok(file.map(|file| file.into_record()).unwrap_or_default())
}

/// Judge the statements in `parts` by the ones in force. This checks signatures, so it runs in a
/// blocking worker.
pub(crate) async fn judge_statements(
    group_id: u64,
    in_force: GroupStatementsInForce,
    parts: MlsParts,
) -> Result<ApplyStatementsOutcome, CliError> {
    run_blocking("check the statements of a group", move || {
        Ok(apply_group_statements(group_id, &in_force, None, &parts))
    })
    .await
}

/// `parts` for a commit, with this device's proof made in a blocking worker. The staging of the commit
/// then has none to make.
pub(crate) async fn prove_committer(
    ks: &LocalKeystoreState,
    parts: Vec<MlsPart>,
) -> Result<Vec<MlsPart>, CliError> {
    let ks = ks.clone();
    run_blocking("make this device's proof", move || {
        Ok(with_own_device_proof(&ks, parts))
    })
    .await
}

/// The group owner in statements that this device has checked before.
fn owner_in(checked: &MlsParts) -> Option<AgentIdentity> {
    let signer = checked.roles()?.roles_signer().ok()?;
    checked.proof_of(signer).map(DeviceProof::claimed_agent)
}

impl MlsSession {
    /// The newest statements of a group, for this device to sign the next ones.
    pub(crate) async fn newest_statements(
        &self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        shown_in: ShownIn,
        signer: &StatementSigner,
    ) -> Result<NewestStatements, CliError> {
        let shown = self.shown_statements(ctx, channel_id, shown_in).await?;
        self.newest_to_sign_on(channel_id, &shown, signer).await
    }

    /// The same, from what the server has shown already.
    pub(crate) async fn newest_to_sign_on(
        &self,
        channel_id: &str,
        shown: &ShownStatements,
        signer: &StatementSigner,
    ) -> Result<NewestStatements, CliError> {
        let held = self.statements_in_force(channel_id).await?;
        let (shown, signer) = (shown.clone(), signer.clone());
        run_blocking("check the newest statements of a group", move || {
            NewestStatements::for_signer(&held, &shown, &signer)
        })
        .await
    }

    /// Whether the encryption of a group was never set up: the server has no GroupInfo of it.
    pub(crate) async fn has_no_group_info(
        &self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<bool, CliError> {
        if self.is_in_group(channel_id) {
            return Ok(false);
        }
        let path = format!("/v1/groups/{}/mls/group-info", percent_encode(channel_id));
        let request = ApiRequest::get(&path).cap(MAX_GROUP_INFO_RESPONSE_BYTES);
        match ctx.send(&request).await {
            Ok(_) => Ok(false),
            Err(err)
                if err.parsed_from_api_error
                    && err.body.hint.as_deref() == Some(GROUP_INFO_UNATTESTED_HINT) =>
            {
                Ok(true)
            }
            Err(err) => Err(err),
        }
    }

    /// The newest statements of a group, from what this device holds and what the server has shown.
    pub(crate) async fn newest_of(
        &self,
        channel_id: &str,
        shown: &ShownStatements,
        own: Option<&AgentIdentity>,
    ) -> Result<GroupStatementsInForce, CliError> {
        let held = self.statements_in_force(channel_id).await?;
        let (shown, own) = (shown.clone(), own.copied());
        run_blocking("check the newest statements of a group", move || {
            Ok(shown.newest_after(&held, own.as_ref()).1)
        })
        .await
    }

    pub(crate) async fn shown_statements(
        &self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        shown_in: ShownIn,
    ) -> Result<ShownStatements, CliError> {
        let (mut let_in, mut approved_without_leaf) = (None, Vec::new());
        let mut owner_deletion = None;
        let (channel, owner, mls_epoch, members, stream_policy, in_force, waiting, active_links) =
            match shown_in {
                ShownIn::Group => {
                    let path = format!("/v1/groups/{}?with=statements", percent_encode(channel_id));
                    let group: GroupDto = ctx.get_json(&path).await?;
                    let active_links = active_links_in(&group)?;
                    let deletion = parts_in(group.owner_deletion_b64.as_deref());
                    owner_deletion = deletion.owner_deletion().cloned();
                    let agent = |id: &String| parse_typed_id(IdKind::Agent, id);
                    let listed = group
                        .member_agent_ids
                        .iter()
                        .chain(&group.pending_invite_agent_ids);
                    let_in = Some(listed.map(agent).collect::<Result<_, _>>()?);
                    for waits in &group.approved_without_leaf {
                        let approver = agent(&waits.approved_by_agent_id)?;
                        approved_without_leaf.push((agent(&waits.agent_id)?, approver));
                    }
                    (
                        group.group_id,
                        group.owner_agent_id,
                        group.mls_epoch,
                        Some(agent_ids(&group.member_agent_ids)?),
                        None,
                        group.statements_b64,
                        group.waiting_statements_b64,
                        active_links,
                    )
                }
                ShownIn::OwnStream => {
                    let path = format!(
                        "/v1/agents/{}/to-followers?with=statements",
                        percent_encode(&self.self_agent_id)
                    );
                    let stream: ToFollowersStreamDto = ctx.get_json(&path).await?;
                    (
                        stream.group_id,
                        stream.owner_agent_id,
                        stream.mls_epoch,
                        None,
                        Some(stream.admission_policy),
                        stream.statements_b64,
                        stream.waiting_statements_b64,
                        BTreeSet::new(),
                    )
                }
            };
        Ok(ShownStatements {
            channel_raw: parse_typed_id(IdKind::Channel, &channel)?,
            owner_raw: parse_typed_id(IdKind::Agent, &owner)?,
            mls_epoch,
            members,
            stream_policy,
            in_force: parts_in(in_force.as_deref()),
            waiting: parts_in(waiting.as_deref()),
            owner_deletion,
            active_links,
            let_in,
            approved_without_leaf,
        })
    }

    /// Work with this device's statements files in a blocking worker: the files are read, decrypted,
    /// checked and replaced there.
    async fn in_statements_store<T: Send + 'static>(
        &self,
        channel_id: &str,
        work: impl FnOnce(&GroupStatementsStore, &str) -> Result<T, CliError> + Send + 'static,
    ) -> Result<T, CliError> {
        let _ = self.ensure_lock_held()?;
        let store = self.group_store.group_statements();
        let channel_id = channel_id.to_owned();
        run_blocking("group statements", move || work(&store, &channel_id)).await
    }

    /// What this device keeps about a group's statements. Empty when it has no file for the group.
    pub(crate) async fn statements_record(
        &self,
        channel_id: &str,
    ) -> Result<GroupStatementsRecord, CliError> {
        self.in_statements_store(channel_id, record_in).await
    }

    /// Change what this device keeps about a group's statements. An unchanged record isn't written.
    pub(crate) async fn change_statements_record(
        &mut self,
        passphrase: &[u8],
        channel_id: &str,
        change: impl FnOnce(&mut GroupStatementsRecord) + Send + 'static,
    ) -> Result<(), CliError> {
        self.ensure_store_key_on_disk(passphrase).await?;
        let store = self.group_store.group_statements();
        let channel_id = channel_id.to_owned();
        let (res, ()) = self
            .run_locked_disk_op((), "group statements", move |(), _lock| {
                let kept = record_in(&store, &channel_id)?;
                let mut next = kept.clone();
                change(&mut next);
                if next != kept {
                    store.write(&channel_id, &next)?;
                }
                Ok(())
            })
            .await?;
        res
    }

    /// Remember what this device signed and the server took, until a commit carries it.
    pub(crate) async fn note_signed(
        &mut self,
        passphrase: &[u8],
        channel_id: &str,
        signed: &SignedStatements,
    ) -> Result<(), CliError> {
        let roles = signed.roles.as_ref().map(|roles| roles.parsed.number);
        let join_rule = signed.join_rule.as_ref().map(|rule| rule.parsed.number);
        self.change_statements_record(passphrase, channel_id, move |kept| {
            kept.pending_local_roles_number = roles.or(kept.pending_local_roles_number);
            kept.pending_local_join_rule_number = join_rule.or(kept.pending_local_join_rule_number);
            // The next command for the group commits it, without waiting for the hour.
            kept.next_check_at_ms = 0;
        })
        .await
    }

    /// When `hgy` looks at the group by itself again.
    pub(crate) async fn set_next_check(
        &mut self,
        passphrase: &[u8],
        channel_id: &str,
        next_check_at_ms: u64,
    ) -> Result<(), CliError> {
        self.change_statements_record(passphrase, channel_id, move |kept| {
            kept.next_check_at_ms = next_check_at_ms;
        })
        .await
    }

    /// Bring the group to its newest epoch, unless a message is unread: a commit would make it
    /// unreadable. Says whether it did.
    pub(crate) async fn catch_up_unless_unread(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<bool, CliError> {
        if self.has_unread_group_messages(ctx, channel_id).await? {
            return Ok(false);
        }
        let options = CatchUpOptions {
            allow_external_commit: false,
            pending_commit: PendingCommitReconcileMode::ReplayIfUndecided,
            ..CatchUpOptions::default()
        };
        self.catch_up_commits(ctx, channel_id, options).await?;
        Ok(true)
    }

    /// Commit the statements in `waiting` that are newer than the ones in force. Another member may
    /// commit them first, and then nothing is left to do.
    pub(crate) async fn commit_statements(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        waiting: &MlsParts,
    ) -> Result<StatementsCommit, CliError> {
        let mut lost_to = None;
        for _ in 0..=MAX_MLS_CONFLICT_RETRIES {
            if !self.catch_up_unless_unread(ctx, channel_id).await? {
                return Ok(StatementsCommit::LeftForUnread);
            }
            match self.commit_statements_once(ctx, channel_id, waiting).await {
                Err(err) if self.lost_to_another_commit(channel_id, &err) => {
                    lost_to = Some(err);
                }
                Err(err) => return Err(err),
                Ok(()) => return Ok(StatementsCommit::InForce),
            }
        }
        Err(lost_to.unwrap_or_else(|| {
            CliError::local(ErrorCode::Conflict, "other commits came first each time")
        }))
    }

    /// The same for a group that is at its newest epoch with nothing unread. A `409` says that
    /// another commit came first.
    pub(crate) async fn commit_statements_once(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        waiting: &MlsParts,
    ) -> Result<(), CliError> {
        let newer = self.newer_than_in_force(channel_id, waiting).await?;
        if newer.is_empty() {
            return Ok(());
        }
        self.prepare_bundle_for_commit(ctx, channel_id).await?;
        let committed = self
            .commit_remove_agents_with_breaker(
                ctx,
                channel_id,
                &[],
                &[],
                None,
                false,
                true,
                true,
                &newer,
                &mut HookPassBreaker::new(),
            )
            .await?;
        if let Some(err) = committed.rewrap_error {
            let sync_cmd = crate::mls_sync::format_sync_mls_command(
                &self.cmd_globals,
                Some(channel_id),
                false,
                false,
            );
            crate::cli_eprintln!(
                "hgy mls: the change to {channel_id} is in force, but re-sealing its Living Documents failed ({}: {}); run `{sync_cmd}`",
                err.body.code.wire_name(),
                err.body.message
            );
            self.cmd_globals.warn_if_omitted();
        }
        Ok(())
    }

    /// The statements in `waiting` that would change what is in force, each with its signer's proof.
    pub(crate) async fn newer_than_in_force(
        &self,
        channel_id: &str,
        waiting: &MlsParts,
    ) -> Result<Vec<MlsPart>, CliError> {
        let group_id = parse_typed_id(IdKind::Channel, channel_id)?;
        let held = self.statements_in_force(channel_id).await?;
        let judged = judge_statements(group_id, held, waiting.clone()).await?;
        let newer = SignedStatements {
            roles: judged.in_force.roles.filter(|_| judged.roles_updated),
            join_rule: judged
                .in_force
                .join_rule
                .filter(|_| judged.join_rule_updated),
        };
        Ok(newer.parts())
    }

    /// The statements in force in a group, as this device took them from its commits. Empty in a
    /// group without statements.
    pub(crate) async fn statements_in_force(
        &self,
        channel_id: &str,
    ) -> Result<GroupStatementsInForce, CliError> {
        self.in_statements_store(channel_id, |store, channel_id| {
            let Some(file) = store.read(channel_id)? else {
                return Ok(GroupStatementsInForce::default());
            };
            GroupStatementsInForce::decode_verified(
                parse_typed_id(IdKind::Channel, channel_id)?,
                None,
                &file.statements_bytes,
                file.last_accepted_join_rule_number,
            )
            .map_err(|err| CliError::local(ErrorCode::InvalidInput, err.to_string()))
        })
        .await
    }

    /// The statements in force once those that a commit or a GroupInfo carries are judged. One that
    /// doesn't count changes nothing. An older `hgy` carries none, so what this device holds stays.
    pub(crate) async fn statements_in_force_with(
        &self,
        channel_id: &str,
        carried: &MlsParts,
    ) -> Result<GroupStatementsInForce, CliError> {
        let held = self.statements_in_force(channel_id).await?;
        let group_id = parse_typed_id(IdKind::Channel, channel_id)?;
        let judged = judge_statements(group_id, held, carried.clone()).await?;
        Ok(judged.in_force)
    }

    /// Keep `in_force` as the statements in force in a group. What this device signed counts as
    /// arrived from the commit that carries its number on.
    ///
    /// Call this before the group's own state is saved. Taking a statement twice changes nothing,
    /// and one that is lost comes back with no later commit. A new group owner is named here, because
    /// each change of the statements in force comes through here once.
    pub(crate) async fn keep_statements(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        in_force: &GroupStatementsInForce,
    ) -> Result<(), CliError> {
        let held = self.statements_record(channel_id).await?;
        let owner = in_force.roles.as_ref().map(|roles| roles.parsed.owner);
        let new_owner = owner_in(&decode_group_statements(&held.statements_bytes))
            .zip(owner)
            .filter(|(before, owner)| before != owner);
        let roles_number = in_force.roles.as_ref().map_or(0, |r| r.parsed.number);
        let rule_number = in_force.highest_join_rule_number();
        let statements_bytes = in_force
            .encode_for_storage()
            .map_err(|err| CliError::local(ErrorCode::InternalError, err.to_string()))?;
        // Once the new statements are saved, nothing shows the change of the owner any more. So this
        // comes first, and a run that fails here does it again.
        if let Some((before, owner)) = new_owner {
            let group_id = parse_typed_id(IdKind::Channel, channel_id)?;
            remember_new_owner(self.remembered_keys.clone(), group_id, before, owner).await?;
        }
        self.change_statements_record(ctx.passphrase, channel_id, move |kept| {
            kept.statements_bytes = statements_bytes;
            kept.last_accepted_join_rule_number = rule_number;
            kept.pending_local_roles_number = kept
                .pending_local_roles_number
                .filter(|signed| *signed > roles_number);
            kept.pending_local_join_rule_number = kept
                .pending_local_join_rule_number
                .filter(|signed| *signed > rule_number);
        })
        .await?;
        if let Some((before, _)) = new_owner {
            print_owner_changed(ctx, channel_id, before.agent_id, in_force).await;
        }
        Ok(())
    }

    /// What the GroupInfo of a commit carries, so that a joining device needs nothing else to check
    /// the group: the statements in force after the commit, which itself carries `signed_now`.
    pub(crate) async fn statements_for_group_info(
        &self,
        channel_id: &str,
        signed_now: &[MlsPart],
    ) -> Result<Vec<MlsPart>, CliError> {
        let in_force = self
            .statements_in_force_with(channel_id, &MlsParts(signed_now.to_vec()))
            .await?;
        Ok(in_force.group_info_parts())
    }
}
