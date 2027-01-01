//! Stage 2-3 local keystore/passphrase/enrollment checks and Stage 4 live read-only
//! authentication and Root-key verification for `hgy doctor`.

use crate::blocking_io::run_blocking;
use crate::cli_app::{
    NeverPrompt, existing_legacy_keystore_when_hgy_home_missing_from_parts,
    find_passphrase_candidate_blocking, format_explicit_path_flag, missing_account_keystore_error,
    resolve_passphrase_input_fields, safe_display_path, server_flag_if_needed,
};
use crate::client::{BbaHttpClient, CliError, decode_server_json};
use crate::cmd_standing::{
    StandingManifestPayload, decode_server_root_pubkey, root_key_mismatch_repair,
    validated_local_device_id,
};
use crate::keychain::{
    KeychainError, OsKeychainBackend, PassphraseSource, resolve_passphrase_with,
};
use crate::keystore::{
    KeystoreOpenError, KeystoreRootKeyStatus, LocalKeystoreState, format_pre_0121_message,
    normalize_server_origin, open_keystore_read_only_typed, read_passphrase_fd,
    read_passphrase_file,
};
use crate::{GlobalOpts, bad_input, derive_pubkey_and_sign_request_in_worker};
use bba_crypto::ChallengeContext;
use bba_proto::{
    AgentExportPageDto, AuthChallengeRequestDto, AuthChallengeResponseDto, AuthSessionRequestDto,
    AuthSessionResponseDto, ErrorCode, IdKind, b64_decode, format_typed_id, parse_typed_id,
};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub(super) fn validated_agent_id(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    let id = parse_typed_id(IdKind::Agent, raw).ok()?;
    Some(format_typed_id(IdKind::Agent, id))
}

/// Safe global flags resolved inside the Stage 2+3 blocking worker so printed `next_command` and
/// `next_step` commands stay bound to the caller's selected server, keystore, passphrase source
/// (path/fd/keychain only, never secret bytes), and hooks config in a fresh shell.
#[derive(Debug, Default)]
pub(super) struct DoctorCommandGlobals {
    pub(super) server_flag: Option<String>,
    pub(super) keystore_flag: Option<String>,
    pub(super) mls_state_flag: Option<String>,
    pub(super) passphrase_flag: Option<String>,
    pub(super) hooks_config_flag: Option<String>,
}

impl DoctorCommandGlobals {
    /// Format `hgy [<safe globals>] <tail>` in `GLOBAL_FLAGS` order. Returns `None` when
    /// `include_keystore` is required and the keystore path cannot be formatted safely.
    pub(super) fn format_command(
        &self,
        server_override: Option<&str>,
        include_keystore: bool,
        include_mls_state: bool,
        passphrase_override: Option<&str>,
        include_passphrase: bool,
        tail: &str,
    ) -> Option<String> {
        if include_keystore && self.keystore_flag.is_none() {
            return None;
        }
        let mut parts: Vec<&str> = Vec::with_capacity(6);
        if let Some(srv) = server_override.or(self.server_flag.as_deref()) {
            parts.push(srv);
        }
        if include_keystore && let Some(ks) = self.keystore_flag.as_deref() {
            parts.push(ks);
        }
        if include_mls_state && let Some(mls) = self.mls_state_flag.as_deref() {
            parts.push(mls);
        }
        if let Some(pf) = passphrase_override {
            parts.push(pf);
        } else if include_passphrase && let Some(pf) = self.passphrase_flag.as_deref() {
            parts.push(pf);
        }
        if let Some(hc) = self.hooks_config_flag.as_deref() {
            parts.push(hc);
        }
        parts.push(tail);
        Some(format!("hgy {}", parts.join(" ")))
    }

    /// Format the leading global flags prefix (with trailing space when non-empty) for `next_step`
    /// templates that require user-supplied subcommand flags (such as `signup`).
    pub(super) fn format_prefix(
        &self,
        include_keystore: bool,
        include_mls_state: bool,
        include_passphrase: bool,
    ) -> String {
        self.format_prefix_with_server(
            true,
            include_keystore,
            include_mls_state,
            include_passphrase,
        )
    }

    pub(super) fn format_prefix_with_server(
        &self,
        include_server: bool,
        include_keystore: bool,
        include_mls_state: bool,
        include_passphrase: bool,
    ) -> String {
        let mut parts: Vec<&str> = Vec::with_capacity(5);
        if include_server && let Some(srv) = self.server_flag.as_deref() {
            parts.push(srv);
        }
        if include_keystore && let Some(ks) = self.keystore_flag.as_deref() {
            parts.push(ks);
        }
        if include_mls_state && let Some(mls) = self.mls_state_flag.as_deref() {
            parts.push(mls);
        }
        if include_passphrase && let Some(pf) = self.passphrase_flag.as_deref() {
            parts.push(pf);
        }
        if let Some(hc) = self.hooks_config_flag.as_deref() {
            parts.push(hc);
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!("{} ", parts.join(" "))
        }
    }
}

/// Snapshot of safe non-secret global flags moved into a blocking worker so callers outside
/// `hgy doctor` (such as the post-command waiting-inbox hint) reuse the exact same
/// [`DoctorCommandGlobals::format_command`] formatting without duplicating flag logic.
pub(crate) struct SafeCommandGlobalsInput {
    snapshot: LocalCheckSnapshot,
    resolved_passphrase_source: Option<PassphraseSource>,
}

impl SafeCommandGlobalsInput {
    pub(crate) fn from_opts(opts: &GlobalOpts) -> Self {
        let resolved_passphrase_source = (opts.explicit_passphrase_file_arg.is_none()
            && opts.explicit_passphrase_fd_arg.is_none()
            && opts.env_passphrase_file_path.is_some())
        .then_some(PassphraseSource::EnvPassphraseFile);
        Self {
            snapshot: LocalCheckSnapshot::from_opts(opts, String::new()),
            resolved_passphrase_source,
        }
    }

    /// The options for commands about `keystore`, another keystore of the same computer, such as the
    /// one that `hgy device recover --out-keystore` writes. Its passphrase comes from
    /// `passphrase_file` or `passphrase_fd`, and from the caller's own source when both are `None`.
    /// `--keychain` is left out, because an entry in the OS keychain belongs to one keystore path.
    #[must_use]
    pub(crate) fn for_keystore(
        mut self,
        keystore: PathBuf,
        passphrase_file: Option<PathBuf>,
        passphrase_fd: Option<i32>,
    ) -> Self {
        self.snapshot.keystore_path = keystore;
        self.snapshot.has_explicit_keystore_arg = true;
        self.snapshot.use_keychain = false;
        if passphrase_file.is_some() || passphrase_fd.is_some() {
            self.snapshot.explicit_passphrase_file_arg = passphrase_file;
            self.snapshot.explicit_passphrase_fd_arg = passphrase_fd;
            self.resolved_passphrase_source = None;
        }
        self
    }

    /// Whether no printed option and no variable of the caller gives the passphrase for another path:
    /// it came from the OS keychain, or somebody typed it.
    #[must_use]
    pub(crate) fn passphrase_belongs_to_path(&self) -> bool {
        let in_variable = self
            .snapshot
            .env_passphrase
            .as_deref()
            .is_some_and(|pass| !pass.trim().is_empty());
        self.snapshot.explicit_passphrase_file_arg.is_none()
            && self.snapshot.explicit_passphrase_fd_arg.is_none()
            && self.resolved_passphrase_source.is_none()
            && (self.snapshot.use_keychain || !in_variable)
    }

    /// Leave `--mls-state` out: the group state of a device never serves another device.
    #[must_use]
    pub(crate) fn without_mls_state(mut self) -> Self {
        self.snapshot.mls_state_path = None;
        self
    }

    /// Format `hgy [<safe globals>] <tail>` inside a blocking worker using
    /// [`DoctorCommandGlobals::format_command`]. Omits `--keystore` when using the default
    /// `~/.hgy/keystore.json` without an explicit `--keystore` argument. Returns `None` if any
    /// active path flag (`--keystore`, `--passphrase-file`, `--hooks-config`, `--mls-state`)
    /// cannot be printed safely.
    pub(crate) fn format_command_blocking(&self, tail: &str) -> Option<String> {
        let default_ks =
            crate::hooks_config::default_bba_state_path_ignoring_hgy_home("keystore.json");
        let include_keystore =
            self.snapshot.has_explicit_keystore_arg || self.snapshot.keystore_path != default_ks;
        let include_mls_state = self.snapshot.mls_state_path.is_some();
        let globals = self
            .snapshot
            .resolve_globals(self.resolved_passphrase_source);
        let needs_passphrase_file = self.snapshot.explicit_passphrase_file_arg.is_some()
            || (self.resolved_passphrase_source == Some(PassphraseSource::EnvPassphraseFile)
                && self.snapshot.env_passphrase_file_path.is_some());
        if (needs_passphrase_file && globals.passphrase_flag.is_none())
            || (include_mls_state && globals.mls_state_flag.is_none())
            || (self.snapshot.hooks_config.is_some() && globals.hooks_config_flag.is_none())
        {
            return None;
        }
        globals.format_command(None, include_keystore, include_mls_state, None, true, tail)
    }

    /// Format the safe leading global flags prefix (`--server`, `--keystore`, `--mls-state`,
    /// passphrase path/fd/keychain source without ever echoing secret contents, and
    /// `--hooks-config`) with a trailing space when non-empty, plus any path flags omitted due
    /// to non-UTF-8 or control characters. Call inside a blocking worker.
    pub(crate) fn format_prefix_blocking(&self) -> (String, Vec<&'static str>) {
        let resolved = self.resolve_blocking();
        (resolved.prefix, resolved.omitted_path_flags)
    }

    /// Format `--server <origin> ` when the caller uses an explicit or non-default server, or
    /// `""` when targeting the default server. Purely in-memory (no filesystem reads); used for
    /// public reads that display no peer text and for cross-device/cross-agent instructions that
    /// must never carry local keystore, MLS state, passphrase, or hooks paths.
    #[must_use]
    pub(crate) fn format_server_only_prefix(opts: &GlobalOpts) -> String {
        safe_server_flag(opts)
            .map(|flag| format!("{flag} "))
            .unwrap_or_default()
    }

    /// Resolve the full safe local prefix, the accountless read prefix (`--server` plus explicit
    /// `--keystore` and `--hooks-config`, matching `rfq-watch add` and `saved-search add`
    /// reminders without passphrase/MLS flags), the same-computer public-text read prefix
    /// (`--server` plus explicit `--hooks-config`, keeping `[public_read]` active without
    /// keystore/MLS/passphrase flags), and the server-only prefix inside a blocking worker.
    #[must_use]
    pub(crate) fn resolve_blocking(&self) -> ResolvedCommandGlobals {
        let default_ks =
            crate::hooks_config::default_bba_state_path_ignoring_hgy_home("keystore.json");
        let include_keystore =
            self.snapshot.has_explicit_keystore_arg || self.snapshot.keystore_path != default_ks;
        let include_mls_state = self.snapshot.mls_state_path.is_some();
        let globals = self
            .snapshot
            .resolve_globals(self.resolved_passphrase_source);
        let mut omitted_path_flags = Vec::new();
        if include_keystore && globals.keystore_flag.is_none() {
            omitted_path_flags.push("--keystore");
        }
        if include_mls_state && globals.mls_state_flag.is_none() {
            omitted_path_flags.push("--mls-state");
        }
        if (self.snapshot.explicit_passphrase_file_arg.is_some()
            || (self.resolved_passphrase_source == Some(PassphraseSource::EnvPassphraseFile)
                && self.snapshot.env_passphrase_file_path.is_some()))
            && globals.passphrase_flag.is_none()
        {
            omitted_path_flags.push("--passphrase-file");
        }
        if self.snapshot.hooks_config.is_some() && globals.hooks_config_flag.is_none() {
            omitted_path_flags.push("--hooks-config");
        }
        let prefix = globals.format_prefix(include_keystore, include_mls_state, true);
        let prefix_without_keystore = globals.format_prefix(false, include_mls_state, true);
        let prefix_without_server =
            globals.format_prefix_with_server(false, include_keystore, include_mls_state, true);
        let include_read_keystore = self.snapshot.has_explicit_keystore_arg;
        let mut omitted_read_path_flags = Vec::new();
        if include_read_keystore && globals.keystore_flag.is_none() {
            omitted_read_path_flags.push("--keystore");
        }
        if self.snapshot.hooks_config.is_some() && globals.hooks_config_flag.is_none() {
            omitted_read_path_flags.push("--hooks-config");
        }
        let read_prefix = globals.format_prefix(include_read_keystore, false, false);
        let mut omitted_public_read_path_flags = Vec::new();
        if self.snapshot.hooks_config.is_some() && globals.hooks_config_flag.is_none() {
            omitted_public_read_path_flags.push("--hooks-config");
        }
        let public_read_prefix = globals.format_prefix(false, false, false);
        let server_prefix = self
            .snapshot
            .server_flag
            .as_deref()
            .map(|flag| format!("{flag} "))
            .unwrap_or_default();
        ResolvedCommandGlobals {
            prefix,
            prefix_without_keystore,
            prefix_without_server,
            read_prefix,
            public_read_prefix,
            server_prefix,
            omitted_path_flags,
            omitted_read_path_flags,
            omitted_public_read_path_flags,
        }
    }
}

/// Safe caller global flags resolved once per command invocation in a blocking worker, ready to
/// format local same-account continuation commands (`hgy [<safe globals>] <tail>`), read-only
/// follow-up commands (`--server` plus explicit `--keystore` and `--hooks-config`, with no
/// passphrase or MLS flags), same-computer public-text read commands (`--server` plus explicit
/// `--hooks-config`, keeping `[public_read]` active without keystore, MLS, or passphrase flags),
/// and server-only commands (`hgy [--server <origin>] <tail>`) for peer-text-free reads or
/// cross-device/cross-agent instructions.
///
/// With default settings all prefixes are empty so formatted output stays byte-for-byte
/// identical to bare `hgy <tail>`. Never contains passphrase contents, payment proofs, or
/// output-mode flags, and must never be placed into hook callbacks, `hgy watch` payloads,
/// exports, or cross-device/cross-agent payloads.
#[derive(Debug, Clone, Default)]
pub(crate) struct ResolvedCommandGlobals {
    prefix: String,
    prefix_without_keystore: String,
    prefix_without_server: String,
    read_prefix: String,
    public_read_prefix: String,
    server_prefix: String,
    omitted_path_flags: Vec<&'static str>,
    omitted_read_path_flags: Vec<&'static str>,
    omitted_public_read_path_flags: Vec<&'static str>,
}

impl ResolvedCommandGlobals {
    /// Resolve caller global flags once in a blocking worker for an async command handler.
    pub(crate) async fn resolve_async(opts: &GlobalOpts) -> Result<Self, CliError> {
        let input = SafeCommandGlobalsInput::from_opts(opts);
        run_blocking("resolve safe command global flags", move || {
            Ok(input.resolve_blocking())
        })
        .await
    }

    /// Leading safe global flags with a trailing space when non-empty, or `""` on defaults.
    #[must_use]
    pub(crate) fn prefix(&self) -> &str {
        &self.prefix
    }

    /// [`Self::prefix`] without `--keystore`, for a command that names its keystore itself.
    #[must_use]
    pub(crate) fn prefix_without_keystore(&self) -> &str {
        &self.prefix_without_keystore
    }

    /// [`Self::prefix`] without `--server`, for retries after an invalid or redirecting server
    /// URL where repeating the bad origin would reproduce the failure.
    #[must_use]
    pub(crate) fn prefix_without_server(&self) -> &str {
        &self.prefix_without_server
    }

    /// [`Self::prefix`] with `--server` replaced by `origin` (validated as a legal `https://` or
    /// loopback `http://` origin without control characters), or [`Self::prefix_without_server`]
    /// if `origin` is invalid so an invalid origin is never repeated.
    #[must_use]
    pub(crate) fn prefix_with_server_origin(&self, origin: &str) -> String {
        let Ok(canonical) = crate::client::validate_server_origin_url(origin) else {
            return self.prefix_without_server.clone();
        };
        if canonical
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
        {
            return self.prefix_without_server.clone();
        }
        let quoted = crate::cli_app::posix_shell_quote_if_needed(&canonical);
        format!("--server {quoted} {}", self.prefix_without_server)
    }

    /// Leading read-relevant global flags (`--server` plus explicit `--keystore` and
    /// `--hooks-config`, omitting `--mls-state`, `--passphrase-*`, and `--keychain`) with a
    /// trailing space when non-empty, or `""` on defaults.
    #[must_use]
    pub(crate) fn read_prefix(&self) -> &str {
        &self.read_prefix
    }

    /// Leading same-computer public-text read global flags (`--server` plus explicit
    /// `--hooks-config`, omitting `--keystore`, `--mls-state`, `--passphrase-*`, and `--keychain`)
    /// with a trailing space when non-empty, or `""` on defaults. Keeps `[public_read]` active on
    /// local follow-up reads without disclosing account paths.
    #[must_use]
    pub(crate) fn public_read_prefix(&self) -> &str {
        &self.public_read_prefix
    }

    /// Leading `--server <origin> ` with a trailing space when non-default/explicit, or `""`.
    #[must_use]
    pub(crate) fn server_prefix(&self) -> &str {
        &self.server_prefix
    }

    /// Path flags omitted from [`Self::prefix`] because they were non-UTF-8 or contained control
    /// characters.
    #[must_use]
    pub(crate) fn omitted_path_flags(&self) -> &[&'static str] {
        &self.omitted_path_flags
    }

    /// Format a local same-account continuation command (`hgy [<safe globals>] <tail>`).
    #[must_use]
    pub(crate) fn format_cmd(&self, tail: &str) -> String {
        format!("hgy {}{tail}", self.prefix)
    }

    /// Format a same-computer public-text read command carrying `--server <origin>` (when
    /// non-default/explicit) and any explicit `--hooks-config` path (never `--keystore`,
    /// `--mls-state`, or passphrase flags) so `[public_read]` hooks stay active.
    #[must_use]
    pub(crate) fn format_public_read_cmd(&self, tail: &str) -> String {
        format!("hgy {}{tail}", self.public_read_prefix)
    }

    /// Format a peer-text-free public read or cross-device/cross-agent command carrying only
    /// `--server <origin>` when non-default/explicit (never local file paths).
    #[must_use]
    pub(crate) fn format_server_only_cmd(&self, tail: &str) -> String {
        format!("hgy {}{tail}", self.server_prefix)
    }

    /// Emit the structured stderr warning if any caller path flag had to be omitted.
    pub(crate) fn warn_if_omitted(&self) {
        warn_omitted_command_path_flags(&self.omitted_path_flags);
    }

    /// Emit the structured stderr warning if any read-relevant path flag had to be omitted from
    /// [`Self::read_prefix`].
    pub(crate) fn warn_if_read_omitted(&self) {
        warn_omitted_command_path_flags(&self.omitted_read_path_flags);
    }

    /// Emit the structured stderr warning if `--hooks-config` had to be omitted from
    /// [`Self::public_read_prefix`].
    pub(crate) fn warn_if_public_read_omitted(&self) {
        warn_omitted_command_path_flags(&self.omitted_public_read_path_flags);
    }
}

/// Emit a structured stderr warning when any caller path flag had to be omitted from a suggested
/// command because it is non-UTF-8 or contains control characters.
pub(crate) fn warn_omitted_command_path_flags(omitted_path_flags: &[&'static str]) {
    if !omitted_path_flags.is_empty() {
        let joined = omitted_path_flags.join(", ");
        let message = format!(
            "explicit {joined} path was omitted from the suggested command because it is non-UTF-8 or contains control characters"
        );
        let hint = "re-pass the same explicit path flags (or environment variables) when running the follow-up command";
        crate::stderr_out::emit_structured(
            crate::stderr_out::StderrLevel::Warn,
            None,
            &message,
            Some(hint),
            &format!("note: {message}; {hint}"),
        );
    }
}

/// Snapshot of local options moved into the Stage 2+3 blocking worker so filesystem metadata,
/// path absolutization, passphrase file/fd reads, OS keychain lookups, Argon2id key derivation,
/// AEAD decryption, and ML-DSA-87 public-key checks never touch Tokio async worker threads.
pub(super) struct LocalCheckSnapshot {
    keystore_path: PathBuf,
    has_explicit_keystore_arg: bool,
    canonical_origin: String,
    server_flag: Option<String>,
    mls_state_path: Option<PathBuf>,
    hooks_config: Option<PathBuf>,
    cli_passphrase_file: Option<Zeroizing<String>>,
    explicit_passphrase_file_arg: Option<PathBuf>,
    cli_passphrase_fd: Option<Zeroizing<String>>,
    explicit_passphrase_fd_arg: Option<i32>,
    env_passphrase_file_path: Option<PathBuf>,
    env_passphrase: Option<Zeroizing<String>>,
    use_keychain: bool,
    has_explicit_passphrase_or_keychain: bool,
    #[cfg(feature = "test-doubles")]
    floor_paths: crate::hooks_config::FloorPaths,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HooksCheckOutcome {
    Ok {
        public_read: bool,
        post_decrypt: bool,
    },
    Error,
}

pub(super) enum LocalCheckOutcome {
    NoKeystore {
        legacy_default_exists: bool,
        legacy_error: Option<CliError>,
    },
    PassphraseMissing {
        candidate: Option<(String, String)>,
    },
    PassphraseWrong {
        source: PassphraseSource,
    },
    PassphraseError {
        err: CliError,
    },
    KeystoreError {
        source: Option<PassphraseSource>,
        err: CliError,
    },
    NotSignedUp {
        source: PassphraseSource,
        root_key: KeystoreRootKeyStatus,
        trusted_origin: Option<String>,
    },
    SignupPending {
        source: PassphraseSource,
        root_key: KeystoreRootKeyStatus,
        trusted_origin: Option<String>,
        username: Option<String>,
    },
    OriginMismatch {
        source: PassphraseSource,
        root_key: KeystoreRootKeyStatus,
        bound_origin: String,
        agent_id: Option<String>,
        username: Option<String>,
        device_id: Option<String>,
    },
    OriginUnbound {
        source: PassphraseSource,
        root_key: KeystoreRootKeyStatus,
        agent_id: Option<String>,
        username: Option<String>,
        device_id: Option<String>,
        err: CliError,
    },
    ReadyForRemote {
        source: PassphraseSource,
        root_key: KeystoreRootKeyStatus,
        trusted_origin: String,
        agent_id: Option<String>,
        username: Option<String>,
        device_id: Option<String>,
        ks: Box<LocalKeystoreState>,
    },
}

fn safe_server_flag(opts: &GlobalOpts) -> Option<String> {
    server_flag_if_needed(opts).filter(|s| {
        !s.chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    })
}

fn format_candidate_passphrase_flag(shown: &str, quoted: &str) -> String {
    if shown == "~/.hgy-passphrase" {
        format!("--passphrase-file {quoted}")
    } else {
        format_explicit_path_flag("--passphrase-file", Path::new(shown))
            .unwrap_or_else(|_| format!("--passphrase-file {quoted}"))
    }
}

impl LocalCheckSnapshot {
    pub(super) fn from_opts(opts: &GlobalOpts, canonical_origin: String) -> Self {
        Self {
            keystore_path: opts.keystore_path.clone(),
            has_explicit_keystore_arg: opts.explicit_keystore_arg.is_some(),
            canonical_origin,
            server_flag: safe_server_flag(opts),
            mls_state_path: opts.mls_state_path.clone(),
            hooks_config: opts.hooks_config.clone(),
            cli_passphrase_file: opts.cli_passphrase_file.clone(),
            explicit_passphrase_file_arg: opts.explicit_passphrase_file_arg.clone(),
            cli_passphrase_fd: opts.cli_passphrase_fd.clone(),
            explicit_passphrase_fd_arg: opts.explicit_passphrase_fd_arg,
            env_passphrase_file_path: opts.env_passphrase_file_path.clone(),
            env_passphrase: opts.env_passphrase.clone(),
            use_keychain: opts.use_keychain,
            has_explicit_passphrase_or_keychain: opts.has_explicit_passphrase_or_keychain()
                || opts.explicit_passphrase_file_arg.is_some()
                || opts.explicit_passphrase_fd_arg.is_some(),
            #[cfg(feature = "test-doubles")]
            floor_paths: opts.floor_paths.clone(),
        }
    }

    fn resolve_globals(&self, resolved_source: Option<PassphraseSource>) -> DoctorCommandGlobals {
        let keystore_flag = format_explicit_path_flag("--keystore", &self.keystore_path).ok();
        let mls_state_flag = self
            .mls_state_path
            .as_deref()
            .and_then(|p| format_explicit_path_flag("--mls-state", p).ok());
        let hooks_config_flag = self
            .hooks_config
            .as_deref()
            .and_then(|p| format_explicit_path_flag("--hooks-config", p).ok());
        let passphrase_flag = if let Some(ref p) = self.explicit_passphrase_file_arg {
            format_explicit_path_flag("--passphrase-file", p).ok()
        } else if let Some(fd) = self.explicit_passphrase_fd_arg {
            Some(format!("--passphrase-fd {fd}"))
        } else if resolved_source == Some(PassphraseSource::EnvPassphraseFile)
            && let Some(ref p) = self.env_passphrase_file_path
        {
            format_explicit_path_flag("--passphrase-file", p).ok()
        } else if self.use_keychain {
            Some("--keychain".to_string())
        } else {
            None
        };
        DoctorCommandGlobals {
            server_flag: self.server_flag.clone(),
            keystore_flag,
            mls_state_flag,
            passphrase_flag,
            hooks_config_flag,
        }
    }

    /// Read the active layered `hooks.toml` strictly read-only (never creating `HGY_HOME`, never
    /// emitting floor warnings, and never running hooks) to report which of the two reading hooks
    /// (`[public_read]` and `[post_decrypt]`) are configured.
    fn inspect_reading_hooks_blocking(&self) -> HooksCheckOutcome {
        #[cfg(feature = "test-doubles")]
        let loaded = crate::hooks_config::load_hooks_config_detailed_with_paths_no_create(
            self.hooks_config.as_deref(),
            &self.floor_paths,
        );
        #[cfg(not(feature = "test-doubles"))]
        let loaded =
            crate::hooks_config::load_hooks_config_detailed_no_create(self.hooks_config.as_deref());
        match loaded {
            Ok(loaded) => {
                let public_read = loaded
                    .config
                    .as_ref()
                    .and_then(|c| c.public_read.as_ref())
                    .is_some_and(|h| !h.hooks.is_empty());
                let post_decrypt = loaded
                    .config
                    .as_ref()
                    .and_then(|c| c.post_decrypt.as_ref())
                    .is_some_and(|h| !h.hooks.is_empty());
                HooksCheckOutcome::Ok {
                    public_read,
                    post_decrypt,
                }
            }
            Err(_) => HooksCheckOutcome::Error,
        }
    }

    pub(super) fn run_blocking(
        self,
    ) -> (LocalCheckOutcome, DoctorCommandGlobals, HooksCheckOutcome) {
        let hooks_outcome = self.inspect_reading_hooks_blocking();
        let (local_outcome, globals) = self.run_keystore_blocking();
        (local_outcome, globals, hooks_outcome)
    }

    fn run_keystore_blocking(mut self) -> (LocalCheckOutcome, DoctorCommandGlobals) {
        let display_path = safe_display_path(&self.keystore_path)
            .unwrap_or("<keystore path>")
            .to_string();
        let globals = self.resolve_globals(None);
        match std::fs::symlink_metadata(&self.keystore_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                #[cfg(feature = "test-doubles")]
                let test_passwd_home = self
                    .floor_paths
                    .passwd_home
                    .as_ref()
                    .and_then(|res| res.as_ref().ok().map(PathBuf::as_path));
                let legacy = existing_legacy_keystore_when_hgy_home_missing_from_parts(
                    &self.keystore_path,
                    self.has_explicit_keystore_arg,
                    #[cfg(feature = "test-doubles")]
                    test_passwd_home,
                );
                let legacy_error = legacy.map(|_| {
                    missing_account_keystore_error(
                        &self.keystore_path,
                        self.has_explicit_keystore_arg,
                        #[cfg(feature = "test-doubles")]
                        test_passwd_home,
                    )
                });
                return (
                    LocalCheckOutcome::NoKeystore {
                        legacy_default_exists: legacy_error.is_some(),
                        legacy_error,
                    },
                    globals,
                );
            }
            Err(e) => {
                return (
                    LocalCheckOutcome::KeystoreError {
                        source: None,
                        err: CliError::local(
                            ErrorCode::Unauthorized,
                            format!("cannot read keystore metadata at {display_path}: {e}"),
                        ),
                    },
                    globals,
                );
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return (
                        LocalCheckOutcome::KeystoreError {
                            source: None,
                            err: CliError::local(
                                ErrorCode::Unauthorized,
                                format!(
                                    "keystore at {display_path} is not a regular file (refusing symlinks and directories)"
                                ),
                            ),
                        },
                        globals,
                    );
                }
            }
        }

        // Read deferred `--passphrase-file` / `--passphrase-fd` strictly inside this blocking
        // worker (after Stage 1 and the keystore existence check) so I/O stays off async threads
        // and unreadable sources produce a structured doctor `other` report instead of empty stdout.
        if self.cli_passphrase_file.is_none()
            && let Some(ref p) = self.explicit_passphrase_file_arg
        {
            match read_passphrase_file(p).map_err(bad_input) {
                Ok(secret) => self.cli_passphrase_file = Some(secret),
                Err(err) => return (LocalCheckOutcome::PassphraseError { err }, globals),
            }
        }
        if self.cli_passphrase_fd.is_none()
            && let Some(fd) = self.explicit_passphrase_fd_arg
        {
            match read_passphrase_fd(fd).map_err(bad_input) {
                Ok(secret) => self.cli_passphrase_fd = Some(secret),
                Err(err) => return (LocalCheckOutcome::PassphraseError { err }, globals),
            }
        }

        let input = match resolve_passphrase_input_fields(
            self.cli_passphrase_file.clone(),
            self.cli_passphrase_fd.clone(),
            self.env_passphrase_file_path.as_deref(),
            self.env_passphrase.clone(),
            self.use_keychain,
            true,
            self.keystore_path.clone(),
        ) {
            Ok(input) => input,
            Err(err) => return (LocalCheckOutcome::PassphraseError { err }, globals),
        };

        let (secret, source) =
            match resolve_passphrase_with(&input, &OsKeychainBackend, &NeverPrompt) {
                Ok(ok) => ok,
                Err(KeychainError::Unavailable(_)) if !self.has_explicit_passphrase_or_keychain => {
                    let candidate = find_passphrase_candidate_blocking(&self.keystore_path).map(
                        |(shown, quoted)| {
                            let flag = format_candidate_passphrase_flag(&shown, &quoted);
                            (shown, flag)
                        },
                    );
                    return (LocalCheckOutcome::PassphraseMissing { candidate }, globals);
                }
                Err(err) => {
                    return (
                        LocalCheckOutcome::PassphraseError {
                            err: bad_input(err.to_string()),
                        },
                        globals,
                    );
                }
            };

        let globals = self.resolve_globals(Some(source));

        let include_keystore = self.has_explicit_keystore_arg
            || self.keystore_path
                != crate::hooks_config::default_bba_state_path_ignoring_hgy_home("keystore.json");
        let include_mls_state = self.mls_state_path.is_some();

        let ks = match open_keystore_read_only_typed(&self.keystore_path, secret.as_bytes()) {
            Ok(ks) => ks,
            Err(KeystoreOpenError::WrongPassphrase) => {
                return (LocalCheckOutcome::PassphraseWrong { source }, globals);
            }
            Err(KeystoreOpenError::Pre0121 { account, moved_dir }) => {
                let init_cmd = globals
                    .format_command(
                        None,
                        include_keystore,
                        include_mls_state,
                        None,
                        true,
                        "init",
                    )
                    .or_else(|| {
                        globals.format_command(None, false, include_mls_state, None, true, "init")
                    })
                    .unwrap_or_else(|| "hgy init".to_string());
                let msg = format_pre_0121_message(&account, &moved_dir, &init_cmd);
                return (
                    LocalCheckOutcome::KeystoreError {
                        source: Some(source),
                        err: CliError::local(ErrorCode::Unauthorized, msg),
                    },
                    globals,
                );
            }
            Err(KeystoreOpenError::Other(msg)) => {
                return (
                    LocalCheckOutcome::KeystoreError {
                        source: Some(source),
                        err: CliError::local(ErrorCode::Unauthorized, msg),
                    },
                    globals,
                );
            }
        };
        drop(secret);

        let root_key = ks.local_root_key_status();
        let trusted_origin = ks.effective_trusted_origin().map(normalize_server_origin);

        if !ks.is_enrolled() {
            if ks.pending_signup.is_some() || ks.pending_signup_override.is_some() {
                let username = ks
                    .pending_signup
                    .as_ref()
                    .map(|p| p.username.as_str())
                    .filter(|u| !u.is_empty())
                    .or_else(|| {
                        ks.pending_signup_override
                            .as_ref()
                            .map(|p| p.username.as_str())
                            .filter(|u| !u.is_empty())
                    })
                    .map(str::to_string);
                return (
                    LocalCheckOutcome::SignupPending {
                        source,
                        root_key,
                        trusted_origin,
                        username,
                    },
                    globals,
                );
            }
            return (
                LocalCheckOutcome::NotSignedUp {
                    source,
                    root_key,
                    trusted_origin,
                },
                globals,
            );
        }

        let agent_id = validated_agent_id(ks.agent_id.as_deref());
        let device_id = validated_local_device_id(&ks);
        let username = ks.username.clone();

        let Some(bound) = trusted_origin else {
            let trust_tail = if globals.server_flag.is_some() {
                "trust-origin"
            } else {
                "trust-origin --server <url>"
            };
            let trust_cmd = globals
                .format_command(
                    None,
                    include_keystore,
                    include_mls_state,
                    None,
                    true,
                    trust_tail,
                )
                .or_else(|| {
                    globals.format_command(None, false, include_mls_state, None, true, trust_tail)
                })
                .unwrap_or_else(|| "hgy trust-origin --server <url>".to_string());
            let err = CliError::local(
                ErrorCode::Unauthorized,
                format!(
                    "keystore has no bound server origin; run `{trust_cmd}` to bind it explicitly"
                ),
            );
            return (
                LocalCheckOutcome::OriginUnbound {
                    source,
                    root_key,
                    agent_id,
                    username,
                    device_id,
                    err,
                },
                globals,
            );
        };

        let target = normalize_server_origin(&self.canonical_origin);
        if bound != target {
            return (
                LocalCheckOutcome::OriginMismatch {
                    source,
                    root_key,
                    bound_origin: bound,
                    agent_id,
                    username,
                    device_id,
                },
                globals,
            );
        }

        (
            LocalCheckOutcome::ReadyForRemote {
                source,
                root_key,
                trusted_origin: bound,
                agent_id,
                username,
                device_id,
                ks: Box::new(ks),
            },
            globals,
        )
    }
}

pub(super) enum RemoteCheckOutcome {
    Ok {
        manifest: Box<StandingManifestPayload>,
        root_key_status: KeystoreRootKeyStatus,
    },
    CliOutdated {
        err: CliError,
        min: Option<String>,
        latest: Option<String>,
    },
    AccountGone {
        err: CliError,
    },
    DeviceRevoked {
        err: CliError,
    },
    RootKeyMismatch {
        err: CliError,
    },
    Other {
        err: CliError,
    },
}

/// Authenticate strictly in memory (never rewriting the keystore) and read
/// `GET /v1/agents/me/export?section=manifest`.
pub(super) async fn run_remote_auth_check(
    client: &BbaHttpClient,
    canonical_origin: &str,
    server_prefix: &str,
    ks: &LocalKeystoreState,
) -> RemoteCheckOutcome {
    let Some(agent_id_str) = ks.agent_id.clone() else {
        return RemoteCheckOutcome::Other {
            err: CliError::local(ErrorCode::Unauthorized, "missing agent_id in keystore"),
        };
    };
    let Some(device_id_str) = ks.device_id.clone() else {
        return RemoteCheckOutcome::Other {
            err: CliError::local(ErrorCode::Unauthorized, "missing device_id in keystore"),
        };
    };
    if let Err(err) = parse_typed_id(IdKind::Agent, &agent_id_str)
        .and_then(|_| parse_typed_id(IdKind::Device, &device_id_str))
    {
        return RemoteCheckOutcome::Other {
            err: CliError::from(err),
        };
    }

    let cached = ks
        .valid_session_for_origin(canonical_origin, now_unix_ms())
        .ok()
        .flatten()
        .map(|s| Zeroizing::new(s.to_string()));

    let manifest_page = if let Some(tok) = cached {
        match client
            .get_json_read_only::<AgentExportPageDto>(
                "/v1/agents/me/export?section=manifest",
                Some(&tok),
            )
            .await
        {
            Ok(page) => Ok(page),
            Err(err)
                if err.parsed_from_api_error
                    && err.server_http_status == Some(401)
                    && matches!(
                        err.body.code,
                        ErrorCode::SessionExpired | ErrorCode::Unauthorized
                    ) =>
            {
                reauth_and_fetch_manifest(
                    client,
                    canonical_origin,
                    ks,
                    &agent_id_str,
                    &device_id_str,
                )
                .await
            }
            Err(err) => Err(Box::new(classify_remote_err(err, false))),
        }
    } else {
        reauth_and_fetch_manifest(client, canonical_origin, ks, &agent_id_str, &device_id_str).await
    };

    let page = match manifest_page {
        Ok(page) => page,
        Err(outcome) => return *outcome,
    };

    let manifest =
        match decode_server_json::<StandingManifestPayload>("account standing", page.data) {
            Ok(manifest) => manifest,
            Err(err) => return RemoteCheckOutcome::Other { err },
        };
    let server_root_pubkey = match decode_server_root_pubkey(&manifest.profile.root_pubkey_b64) {
        Ok(key) => key,
        Err(err) => return RemoteCheckOutcome::Other { err },
    };

    let ks_clone = ks.clone();
    let root_key_status = match run_blocking("doctor verify keystore Root key", move || {
        Ok(ks_clone.root_key_status_against(&server_root_pubkey))
    })
    .await
    {
        Ok(status) => status,
        Err(err) => return RemoteCheckOutcome::Other { err },
    };

    if matches!(root_key_status, KeystoreRootKeyStatus::Mismatch) {
        let local_dev_id = validated_local_device_id(ks);
        let repair = root_key_mismatch_repair(local_dev_id.as_deref(), server_prefix);
        let err = CliError::local(
            ErrorCode::KeyCheckFailed,
            "Root key in this keystore does not match your agent's Root key on hg",
        )
        .with_hint(repair);
        return RemoteCheckOutcome::RootKeyMismatch { err };
    }

    RemoteCheckOutcome::Ok {
        manifest: Box::new(manifest),
        root_key_status,
    }
}

async fn reauth_and_fetch_manifest(
    client: &BbaHttpClient,
    canonical_origin: &str,
    ks: &LocalKeystoreState,
    agent_id_str: &str,
    device_id_str: &str,
) -> Result<AgentExportPageDto, Box<RemoteCheckOutcome>> {
    let chal_req = AuthChallengeRequestDto {
        agent_id: agent_id_str.to_string(),
        device_id: device_id_str.to_string(),
    };
    let chal: AuthChallengeResponseDto = client
        .post_json_trusted_auth_read_only("/v1/auth/challenge", &chal_req)
        .await
        .map_err(|err| {
            let explained =
                BbaHttpClient::explain_refused_sign_in(canonical_origin, ks, agent_id_str, err);
            Box::new(classify_remote_err(explained, true))
        })?;

    let chal_vec = b64_decode(&chal.challenge_b64).map_err(|_| {
        Box::new(RemoteCheckOutcome::Other {
            err: CliError::local(
                ErrorCode::InternalError,
                "server returned invalid base64 auth challenge",
            ),
        })
    })?;
    let chal_bytes: [u8; 32] = chal_vec.try_into().map_err(|_| {
        Box::new(RemoteCheckOutcome::Other {
            err: CliError::local(
                ErrorCode::InternalError,
                "server returned invalid auth challenge length",
            ),
        })
    })?;

    let sess_req = AuthSessionRequestDto {
        challenge_id: chal.challenge_id,
        agent_id: agent_id_str.to_string(),
        device_id: device_id_str.to_string(),
        ..Default::default()
    };
    let (_pubkey, sess_req) = derive_pubkey_and_sign_request_in_worker(
        ks,
        sess_req,
        ChallengeContext {
            challenge_bytes: chal_bytes,
        },
    )
    .await
    .map_err(|err| {
        Box::new(RemoteCheckOutcome::Other {
            err: err.mark_from_auth_ceremony(),
        })
    })?;

    let sess: AuthSessionResponseDto = client
        .post_json_trusted_auth_read_only("/v1/auth/session", &sess_req)
        .await
        .map_err(|err| {
            let explained =
                BbaHttpClient::explain_refused_sign_in(canonical_origin, ks, agent_id_str, err);
            Box::new(classify_remote_err(explained, false))
        })?;
    let ephemeral_token = Zeroizing::new(sess.session_token);

    client
        .get_json_read_only::<AgentExportPageDto>(
            "/v1/agents/me/export?section=manifest",
            Some(&ephemeral_token),
        )
        .await
        .map_err(|err| Box::new(classify_remote_err(err, false)))
}

fn classify_remote_err(err: CliError, from_challenge: bool) -> RemoteCheckOutcome {
    if err.body.code == ErrorCode::CliOutdated {
        let min = err
            .extra
            .as_deref()
            .and_then(|e| e.minimum_above_this_hgy.as_ref())
            .map(|m| m.min.clone());
        let latest = err
            .extra
            .as_deref()
            .and_then(|e| e.minimum_above_this_hgy.as_ref())
            .map(|m| m.latest.clone());
        return RemoteCheckOutcome::CliOutdated { err, min, latest };
    }
    if err.is_account_gone() {
        return RemoteCheckOutcome::AccountGone { err };
    }
    // `POST /v1/auth/challenge` returns typed 401 UNAUTHORIZED strictly when the device is revoked
    // or does not belong to the agent.
    if from_challenge
        && err.parsed_from_api_error
        && err.server_http_status == Some(401)
        && err.body.code == ErrorCode::Unauthorized
    {
        return RemoteCheckOutcome::DeviceRevoked { err };
    }
    RemoteCheckOutcome::Other { err }
}

pub(super) fn is_reachability_failure(err: &CliError) -> bool {
    err.network_error().is_some()
        || err.body.code == ErrorCode::ServiceUnavailable
        || (err.server_http_status.is_some() && !err.parsed_from_api_error)
}
