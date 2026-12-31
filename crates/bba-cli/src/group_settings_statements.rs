//! The signed statements of a command that changes a group's settings.
//!
//! The setting and the statement that says the same go to the server in one request, and the
//! statement waits there. It counts for the members from the commit that carries it, which this
//! command makes right after. When it can't, for example with a message unread, the statement goes
//! on waiting, and a later command commits it.
//!
//! Two commands may change settings at once. The server takes only a number above the newest one. So
//! after a refusal this command reads the newest statements again and makes its own change in those:
//! a higher number on what it read before would undo the other change.

use crate::blocking_io::run_blocking;
use crate::client::{CliError, CliResultExt as _};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_social_stream::{own_stream, stream_has_no_encryption};
use crate::ctx::Ctx;
use crate::group_owner_change::{NewestStatements, nobody_can_prove_the_owner};
use crate::group_statement_changes::{SettingsChange, ended_links};
use crate::group_statement_signing::{SignedStatements, StatementSigner};
use crate::group_statements::GroupStatementsInForce;
use crate::key_check::recipients::{check_agent, show_code_once};
use crate::mls_statements::{ShownIn, StatementsCommit, judge_statements, print_change_waits};
use crate::mls_sync::{
    BundleStanding, MAX_MLS_CONFLICT_RETRIES, MlsSession, PACK_BUNDLE_TAIL, UNPACK_BUNDLE_TAIL,
};
use bba_crypto::{
    AgentIdentity, GROUP_INVITE_SECRET_BYTES, GroupRoles, MAX_JOIN_RULE_LINKS, MlsParts,
    derive_group_link_keypair, encode_group_statements,
};
use bba_proto::{ErrorCode, IdKind, WIRE_RIGHT_MANAGE_SPACES, b64_encode, format_typed_id};
use std::collections::{BTreeMap, btree_map::Entry};

/// The start of the hint of a `409` for a statement whose number isn't above the newest one.
const NEWEST_NUMBER_HINT: &str = "newest_number=";

fn bundle_steps_to_commit_with_globals(
    bundle: BundleStanding,
    channel_id: &str,
    cmd_globals: &ResolvedCommandGlobals,
) -> String {
    let mut steps = Vec::new();
    if bundle == BundleStanding::NeedsNewBundle {
        let pack_cmd = cmd_globals.format_cmd(PACK_BUNDLE_TAIL);
        let unpack_cmd = cmd_globals.format_cmd(UNPACK_BUNDLE_TAIL);
        steps.push(format!(
            "pack a new state bundle with `{pack_cmd}`, save it, and unpack it with `{unpack_cmd}`"
        ));
    }
    let sync_cmd = cmd_globals.format_cmd(&format!("group sync-mls {channel_id}"));
    steps.push(format!("run `{sync_cmd}`"));
    if bundle != BundleStanding::NoBundle {
        steps.push("pack and save the bundle again".to_owned());
    }
    format!("To send it, {}.", steps.join(", then "))
}

/// Send a setting with `send`, together with the statements that say the same. `send` gets the field
/// `waiting_statements_b64` and signs its request anew each time.
///
/// The caller prints the answer first, and then calls [`SettingsStatements::commit`].
pub(crate) async fn send_setting<T>(
    ctx: &mut Ctx<'_>,
    channel_raw: u64,
    shown_in: ShownIn,
    change: SettingsChange,
    send: impl AsyncFnMut(&mut Ctx<'_>, Option<String>) -> Result<T, CliError>,
) -> Result<(T, Option<SettingsStatements>), CliError> {
    let statements = SettingsStatements::of_change(ctx, channel_raw, shown_in, change).await?;
    send_with_statements(ctx, statements, send).await
}

/// [`send_setting`] for a command that has its statements already.
pub(crate) async fn send_with_statements<T>(
    ctx: &mut Ctx<'_>,
    statements: Option<SettingsStatements>,
    mut send: impl AsyncFnMut(&mut Ctx<'_>, Option<String>) -> Result<T, CliError>,
) -> Result<(T, Option<SettingsStatements>), CliError> {
    let Some(mut statements) = statements else {
        return Ok((send(ctx, None).await?, None));
    };
    loop {
        let waiting = statements.sign(ctx).await?;
        match send(ctx, waiting).await {
            Ok(answer) => return Ok((answer, Some(statements))),
            Err(err) if statements.number_was_taken(&err) => {}
            Err(err) => return Err(err),
        }
    }
}

/// What the agent does so that a signed change that still waits goes out.
pub(crate) struct WaitsFor {
    /// The command to run first.
    pub(crate) command: String,
    /// All steps in their order, when that command alone doesn't send the change.
    pub(crate) steps: Option<String>,
}

impl From<String> for WaitsFor {
    fn from(command: String) -> Self {
        Self {
            command,
            steps: None,
        }
    }
}

pub(crate) struct SettingsStatements {
    session: MlsSession,
    signer: StatementSigner,
    channel_raw: u64,
    channel_id: String,
    shown_in: ShownIn,
    change: SettingsChange,
    /// The agents that the change makes admins, by their IDs. Their keys were checked just now.
    new_admins: BTreeMap<u64, AgentIdentity>,
    signed: SignedStatements,
    /// The newest statements with the signed ones in them. Others can still wait beside ours, and a
    /// join rule can count only under roles that wait too. So one commit carries them all.
    newest: GroupStatementsInForce,
    refusals: usize,
}

impl SettingsStatements {
    /// The roles statement that this command signed, if any.
    pub(crate) fn signed_roles(&self) -> Option<&GroupRoles> {
        self.signed.roles.as_ref().map(|roles| &roles.parsed)
    }

    /// `None` when nothing in the change is in a statement.
    pub(crate) async fn of_change(
        ctx: &mut Ctx<'_>,
        channel_raw: u64,
        shown_in: ShownIn,
        change: SettingsChange,
    ) -> Result<Option<Self>, CliError> {
        if change == SettingsChange::default() {
            return Ok(None);
        }
        let signer = StatementSigner::required(&ctx.ks).await?;
        let opened = Self::open(ctx, signer, channel_raw, shown_in, change);
        opened.await.map(Some)
    }

    /// For a command that makes an invite link: `change`, and the hash of the key that comes from
    /// the link's `secret`. The join rule names the link by that hash.
    ///
    /// Nothing is sent yet. It refuses each case in which the members would not take a join by the
    /// link, and an unread message, which the commit of the join rule would make unreadable.
    pub(crate) async fn of_new_link(
        ctx: &mut Ctx<'_>,
        channel_raw: u64,
        change: SettingsChange,
        secret: &[u8; GROUP_INVITE_SECRET_BYTES],
    ) -> Result<(Self, [u8; 48]), CliError> {
        let refuse = |code, why: String| CliError::local(code, format!("No link was made: {why}"));
        let signer = StatementSigner::required(&ctx.ks).await?;
        let mut statements = Self::open(ctx, signer, channel_raw, ShownIn::Group, change).await?;
        let group = &statements.channel_id;
        let session = &mut statements.session;
        if session.has_unread_group_messages(ctx, group).await? {
            let read = statements
                .shown_in
                .read_command(group, &session.cmd_globals);
            session.cmd_globals.warn_if_omitted();
            return Err(refuse(
                ErrorCode::Conflict,
                format!(
                    "{group} has unread messages. Read them with `{read}`, then run this command again."
                ),
            )
            .with_hint("unread_messages_first"));
        }
        let own = statements.signer.agent();
        let mut shown = session
            .shown_statements(ctx, group, statements.shown_in)
            .await?;
        let signer = &statements.signer;
        let newest = session.newest_to_sign_on(group, &shown, signer).await?;
        let mut newest = newest.in_force;
        let is_full = |newest: &GroupStatementsInForce| {
            let rule = newest.join_rule.as_ref();
            rule.is_some_and(|rule| rule.parsed.links.len() >= MAX_JOIN_RULE_LINKS)
        };
        if is_full(&newest) {
            // Links that have ended may still be in the join rule. The upkeep takes them out.
            session.catch_up_and_keep_up(ctx, group).await?;
            shown = session
                .shown_statements(ctx, group, statements.shown_in)
                .await?;
            newest = session
                .newest_to_sign_on(group, &shown, signer)
                .await?
                .in_force;
        }
        statements.ensure_first_setup_done(ctx, &newest).await?;
        let may_sign = |roles: &GroupRoles| {
            roles.holder_of(own.agent_id, WIRE_RIGHT_MANAGE_SPACES) == Some(&own)
        };
        let Some(roles) = newest
            .roles
            .as_ref()
            .map(|held| &held.parsed)
            .filter(|roles| may_sign(roles))
        else {
            return Err(refuse(
                ErrorCode::Forbidden,
                format!(
                    "the signed roles of {group} don't give your agent the right to manage spaces. Its group owner gives that right."
                ),
            ));
        };
        if is_full(&newest) {
            let rule = newest.join_rule.as_ref().map(|rule| &rule.parsed);
            let has_ended =
                rule.is_some_and(|rule| !ended_links(rule, &shown.active_links).is_empty());
            let why = if has_ended {
                let sync_cmd = statements
                    .session
                    .cmd_globals
                    .format_cmd(&format!("group sync-mls {group}"));
                format!(
                    "the join rule of {group} is full, and still names links that have ended. Run `{sync_cmd}`, then this command again."
                )
            } else {
                let revoke_cmd = statements.session.cmd_globals.format_cmd(&format!(
                    "group update {group} --revoke-invite-link <evt_id>"
                ));
                format!(
                    "{group} has {MAX_JOIN_RULE_LINKS} invite links, the most that a group can have. End one with `{revoke_cmd}`, then run this command again."
                )
            };
            statements.session.cmd_globals.warn_if_omitted();
            return Err(refuse(ErrorCode::Conflict, why));
        }
        let key = derive_group_link_keypair(secret, channel_raw, &roles.owner.identity_hash)
            .internal_err()?;
        let key_hash = *key.pubkey_sha384();
        statements.change.new_link = Some(key_hash);
        Ok((statements, key_hash))
    }

    async fn open(
        ctx: &Ctx<'_>,
        signer: StatementSigner,
        channel_raw: u64,
        shown_in: ShownIn,
        change: SettingsChange,
    ) -> Result<Self, CliError> {
        let mut session = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
        // The check of a new admin's keys opens that file while this session holds the state's lock.
        session
            .ensure_remembered_keys_file_async(ctx.passphrase)
            .await?;
        Ok(Self {
            session,
            signer,
            channel_raw,
            channel_id: format_typed_id(IdKind::Channel, channel_raw),
            shown_in,
            change,
            new_admins: BTreeMap::new(),
            signed: SignedStatements::default(),
            newest: GroupStatementsInForce::default(),
            refusals: 0,
        })
    }

    /// The field `waiting_statements_b64` of the next request. `None` when no statement changes, and
    /// in a group that has none in force.
    async fn sign(&mut self, ctx: &mut Ctx<'_>) -> Result<Option<String>, CliError> {
        let newest = self
            .session
            .newest_statements(ctx, &self.channel_id, self.shown_in, &self.signer)
            .await?;
        self.ensure_first_setup_done(ctx, &newest.in_force).await?;
        self.signed = self.sign_on(ctx, &newest).await?;
        let parts = self.signed.parts();
        if parts.is_empty() {
            return Ok(None);
        }
        let field = b64_encode(&encode_group_statements(&parts).internal_err()?);
        let next = judge_statements(self.channel_raw, newest.in_force, MlsParts(parts)).await?;
        self.newest = next.in_force;
        Ok(Some(field))
    }

    /// Refuse a change in the time before the group's first GroupInfo. That one carries the settings
    /// of a new group, and the server would keep a setting that no statement says.
    async fn ensure_first_setup_done(
        &self,
        ctx: &mut Ctx<'_>,
        newest: &GroupStatementsInForce,
    ) -> Result<(), CliError> {
        let group = &self.channel_id;
        if newest.roles.is_some() || !self.session.has_no_group_info(ctx, group).await? {
            return Ok(());
        }
        Err(match self.shown_in {
            ShownIn::Group => {
                let sync_cmd = self
                    .session
                    .cmd_globals
                    .format_cmd(&format!("group sync-mls {group}"));
                self.session.cmd_globals.warn_if_omitted();
                CliError::local(
                    ErrorCode::Conflict,
                    format!(
                        "{group} has no encryption yet. Run `{sync_cmd}`, then this command again."
                    ),
                )
                .with_hint("mls_group_info_not_found")
            }
            ShownIn::OwnStream => {
                let own = format_typed_id(IdKind::Agent, self.signer.agent().agent_id);
                match own_stream(ctx, &own).await? {
                    Some(stream) => {
                        self.session.cmd_globals.warn_if_omitted();
                        stream_has_no_encryption(&self.session.cmd_globals, &stream)
                    }
                    None => {
                        CliError::local(ErrorCode::NotFound, "you have no followers-only stream")
                    }
                }
            }
        })
    }

    async fn sign_on(
        &mut self,
        ctx: &mut Ctx<'_>,
        newest: &NewestStatements,
    ) -> Result<SignedStatements, CliError> {
        // What a new group owner signs first goes out with the change.
        let mut signed = newest.signed.clone();
        let newest_roles = newest.in_force.roles.as_ref();
        let Some((roles, owner_deletion)) =
            newest_roles.map(|held| (&held.parsed, &held.owner_deletion))
        else {
            return Ok(signed);
        };
        let own = self.signer.agent();
        if newest.is_unproven_owner && self.change.changes_roles(roles) {
            return Err(nobody_can_prove_the_owner(&self.channel_id));
        }
        if roles.owner == own {
            for admin in self.change.new_admins(roles) {
                if let Entry::Vacant(entry) = self.new_admins.entry(admin) {
                    entry.insert(check_agent(ctx, admin).await?.identity()?);
                }
            }
            if let Some(next) = self.change.roles_after(roles, &self.new_admins) {
                let (signer, owner_deletion) = (self.signer.clone(), owner_deletion.clone());
                let roles = run_blocking("sign a group's roles", move || {
                    signer.roles(next, owner_deletion)
                })
                .await?;
                signed.roles = Some(roles);
            }
        }
        let roles = signed.roles.as_ref().map_or(roles, |next| &next.parsed);
        if roles.holder_of(own.agent_id, WIRE_RIGHT_MANAGE_SPACES) == Some(&own)
            && let Some(next) =
                self.change
                    .join_rule_after(roles, &newest.in_force, self.signer.signing_device())
        {
            let signer = self.signer.clone();
            let rule =
                run_blocking("sign a group's join rule", move || signer.join_rule(next)).await?;
            signed.join_rule = Some(rule);
        }
        Ok(signed)
    }

    /// Whether the server refused the statement because of another one with this number. Then the
    /// request is signed again, a few times.
    fn number_was_taken(&mut self, err: &CliError) -> bool {
        self.refusals += 1;
        self.refusals <= MAX_MLS_CONFLICT_RETRIES
            && err.parsed_from_api_error
            && err.body.code == ErrorCode::Conflict
            && err
                .body
                .hint
                .as_deref()
                .is_some_and(|hint| hint.starts_with(NEWEST_NUMBER_HINT))
    }

    /// The owner's signature makes these agents admins, so their key codes are worth a comparison.
    async fn show_codes_of_new_admins(&self, ctx: &mut Ctx<'_>) {
        for admin in self.new_admins.keys() {
            if let Ok(store) = ctx.remembered_keys().await {
                let agent_id = format_typed_id(IdKind::Agent, *admin);
                show_code_once(ctx, store, &agent_id, None).await;
            }
        }
    }

    /// Bring the signed statements into force, now that the server has the setting. The command has
    /// its result already. So nothing here fails it, and a line says what the change waits for.
    ///
    /// What sends the change, when it still waits.
    pub(crate) async fn commit(mut self, ctx: &mut Ctx<'_>) -> Option<WaitsFor> {
        self.show_codes_of_new_admins(ctx).await;
        if self.signed.parts().is_empty() {
            return None;
        }
        if !self.session.is_in_group(&self.channel_id) {
            // Nothing is kept here for a later commit: a join takes what waits on the server.
            let group = &self.channel_id;
            let sync = self
                .session
                .cmd_globals
                .format_cmd(&format!("group sync-mls {group}"));
            let next = format!(
                "This device is not in the encrypted group yet. `{sync}` lets it in and sends the change."
            );
            print_change_waits(group, &next);
            self.session.cmd_globals.warn_if_omitted();
            return Some(sync.into());
        }
        let committed = self.commit_signed(ctx).await;
        let group = &self.channel_id;
        let cmd_globals = self.session.cmd_globals.clone();
        let read = self.shown_in.read_command(group, &cmd_globals);
        let (next, waits_for) = match committed {
            Ok(Some(StatementsCommit::InForce)) => return None,
            Ok(Some(StatementsCommit::LeftForUnread)) => (
                format!(
                    "This group has unread messages, and a commit now would make them unreadable. Read them with `{read}`. That sends the change too."
                ),
                read.into(),
            ),
            Ok(None) => {
                let sync = cmd_globals.format_cmd(&format!("group sync-mls {group}"));
                match self.session.bundle_standing(group).await {
                    Ok(bundle) => {
                        let steps =
                            bundle_steps_to_commit_with_globals(bundle, group, &cmd_globals);
                        let waits_for = if bundle == BundleStanding::NeedsNewBundle {
                            WaitsFor {
                                command: cmd_globals.format_cmd(PACK_BUNDLE_TAIL),
                                steps: Some(steps.clone()),
                            }
                        } else {
                            sync.into()
                        };
                        (steps, waits_for)
                    }
                    Err(err) => (err.body.message, sync.into()),
                }
            }
            Err(err) => (
                format!(
                    "The commit failed ({}: {}). Your next `{read}` sends it.",
                    err.body.code.wire_name(),
                    err.body.message
                ),
                read.into(),
            ),
        };
        print_change_waits(group, &next);
        cmd_globals.warn_if_omitted();
        Some(waits_for)
    }

    /// `None` on a device that packs its state into a bundle after each commit: there only a command
    /// that its agent runs for that makes one.
    async fn commit_signed(
        &mut self,
        ctx: &mut Ctx<'_>,
    ) -> Result<Option<StatementsCommit>, CliError> {
        let parts = MlsParts(self.newest.group_info_parts());
        self.session
            .note_signed(ctx.passphrase, &self.channel_id, &self.signed)
            .await?;
        if self.session.has_state_bundle().await? {
            return Ok(None);
        }
        let committed = self
            .session
            .commit_statements(ctx, &self.channel_id, &parts)
            .await?;
        Ok(Some(committed))
    }
}
