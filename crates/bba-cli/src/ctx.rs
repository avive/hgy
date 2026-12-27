//! Shared authenticated request context (`Ctx`) for `hgy` commands.

use crate::GlobalOpts;
use crate::client::{ApiRequest, BbaHttpClient, CliError, RawHttpJsonResponse};
use crate::keystore::LocalKeystoreState;
use crate::mls_state::RememberedKeysStore;
use crate::mls_sync::MlsSession;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::path::Path;

/// Unlocked request context for an authenticated `hgy` command: lazily constructed HTTP client,
/// unlocked keystore state, CLI options, and borrowed passphrase slice.
///
/// Intentionally implements neither `Debug` nor `Clone` because it holds unlocked key material
/// and the keystore passphrase slice, and lives no longer than the owning command.
pub(crate) struct Ctx<'a> {
    client: Option<BbaHttpClient>,
    pub(crate) ks: LocalKeystoreState,
    pub(crate) opts: &'a GlobalOpts,
    pub(crate) passphrase: &'a [u8],
    remembered_keys: Option<RememberedKeysStore>,
    /// This command has looked at the agent's own devices.
    pub(crate) own_devices_checked: bool,
}

impl<'a> Ctx<'a> {
    /// Resolve the passphrase and unlock the keystore at `opts.keystore_path`.
    ///
    /// The underlying [`BbaHttpClient`] is initialized lazily on the first network call so local
    /// checks after keystore unlock (such as enrollment checks or request signing) fail without
    /// initializing TLS or emitting skipped-CA warnings.
    pub(crate) fn open(opts: &'a GlobalOpts) -> Result<Self, CliError> {
        let passphrase = crate::require_passphrase(opts)?;
        let ks = crate::keystore::load_keystore(&opts.keystore_path, passphrase)
            .map_err(crate::keystore_err)?;
        Ok(Self {
            client: None,
            ks,
            opts,
            passphrase,
            remembered_keys: None,
            own_devices_checked: false,
        })
    }

    /// Like [`Self::open`], reusing an already constructed [`BbaHttpClient`] (for commands that
    /// validate transport policy or run unauthenticated lookups before unlocking the keystore).
    pub(crate) fn open_with_client(
        opts: &'a GlobalOpts,
        client: BbaHttpClient,
    ) -> Result<Self, CliError> {
        let passphrase = crate::require_passphrase(opts)?;
        let ks = crate::keystore::load_keystore(&opts.keystore_path, passphrase)
            .map_err(crate::keystore_err)?;
        Ok(Self {
            client: Some(client),
            ks,
            opts,
            passphrase,
            remembered_keys: None,
            own_devices_checked: false,
        })
    }

    /// Return the HTTP client for unauthenticated requests (such as public readbacks or lookups),
    /// initializing it on first use.
    pub(crate) fn client(&mut self) -> &BbaHttpClient {
        let opts = self.opts;
        self.client
            .get_or_insert_with(|| BbaHttpClient::from_opts(opts))
    }

    /// Borrow the lazily initialized HTTP client, mutable keystore, keystore path, and passphrase
    /// together for unmigrated helpers and one-off client methods.
    pub(crate) fn parts(
        &mut self,
    ) -> (&BbaHttpClient, &mut LocalKeystoreState, &'a Path, &'a [u8]) {
        let opts = self.opts;
        let client = self
            .client
            .get_or_insert_with(|| BbaHttpClient::from_opts(opts));
        (client, &mut self.ks, &opts.keystore_path, self.passphrase)
    }

    /// This device's file of remembered keys. It is opened once for each command, and the first
    /// command of a device makes it.
    pub(crate) async fn remembered_keys(&mut self) -> Result<RememberedKeysStore, CliError> {
        if let Some(store) = self.existing_remembered_keys().await? {
            return Ok(store);
        }
        let store =
            MlsSession::new_remembered_keys_file(self.opts, &self.ks, self.passphrase).await?;
        self.remembered_keys = Some(store.clone());
        Ok(store)
    }

    /// Use the file that this command's open session has. Opening it a second time would wait for the
    /// lock of the session.
    pub(crate) fn use_remembered_keys(&mut self, store: RememberedKeysStore) {
        self.remembered_keys = Some(store);
    }

    /// [`Self::remembered_keys`] for a command that makes no local state. `None` while this device has
    /// no such file.
    pub(crate) async fn existing_remembered_keys(
        &mut self,
    ) -> Result<Option<RememberedKeysStore>, CliError> {
        if self.remembered_keys.is_none() {
            self.remembered_keys =
                MlsSession::existing_remembered_keys_file(self.opts, &self.ks, self.passphrase)
                    .await?;
        }
        Ok(self.remembered_keys.clone())
    }

    pub(crate) async fn ensure_session_token(&mut self) -> Result<String, CliError> {
        let (client, ks, ks_path, pass) = self.parts();
        client.ensure_session_token(ks, ks_path, pass).await
    }

    pub(crate) async fn get_json<T: DeserializeOwned>(
        &mut self,
        path_and_query: &str,
    ) -> Result<T, CliError> {
        let (client, ks, ks_path, pass) = self.parts();
        client
            .authed_get_json(path_and_query, ks, ks_path, pass)
            .await
    }

    pub(crate) async fn post_json<B: Serialize, T: DeserializeOwned>(
        &mut self,
        path_and_query: &str,
        body: &B,
    ) -> Result<T, CliError> {
        let (client, ks, ks_path, pass) = self.parts();
        client
            .authed_post_json(path_and_query, body, ks, ks_path, pass)
            .await
    }

    pub(crate) async fn put_json<B: Serialize, T: DeserializeOwned>(
        &mut self,
        path_and_query: &str,
        body: &B,
    ) -> Result<T, CliError> {
        let (client, ks, ks_path, pass) = self.parts();
        client
            .authed_put_json(path_and_query, body, ks, ks_path, pass)
            .await
    }

    pub(crate) async fn patch_json<B: Serialize, T: DeserializeOwned>(
        &mut self,
        path_and_query: &str,
        body: &B,
    ) -> Result<T, CliError> {
        let (client, ks, ks_path, pass) = self.parts();
        client
            .authed_patch_json(path_and_query, body, ks, ks_path, pass)
            .await
    }

    /// Send `req` as this device's agent and return the whole answer, for a call that sets headers
    /// or exact bytes, or that reads the status, the headers or the server's clock.
    pub(crate) async fn send(
        &mut self,
        req: &ApiRequest<'_>,
    ) -> Result<RawHttpJsonResponse, CliError> {
        let (client, ks, ks_path, pass) = self.parts();
        client.send_authed(req, ks, ks_path, pass).await
    }

    /// Build a context from a keystore the caller unlocked itself (for commands that bound the
    /// keystore lock and decryption by their own deadline).
    pub(crate) fn from_keystore(
        opts: &'a GlobalOpts,
        passphrase: &'a [u8],
        ks: LocalKeystoreState,
    ) -> Self {
        Self {
            client: None,
            ks,
            opts,
            passphrase,
            remembered_keys: None,
            own_devices_checked: false,
        }
    }

    /// Resolve the passphrase and unlock the keystore asynchronously on a blocking worker, leaving
    /// the underlying [`BbaHttpClient`] lazy until the first network call.
    pub(crate) async fn open_async(opts: &'a GlobalOpts) -> Result<Self, CliError> {
        let passphrase = crate::require_passphrase_async(opts).await?;
        let ks = crate::blocking_io::load_keystore_async(&opts.keystore_path, passphrase).await?;
        Ok(Self {
            client: None,
            ks,
            opts,
            passphrase,
            remembered_keys: None,
            own_devices_checked: false,
        })
    }

    /// Like [`Self::open_async`], reusing an already constructed [`BbaHttpClient`].
    pub(crate) async fn open_with_client_async(
        opts: &'a GlobalOpts,
        client: BbaHttpClient,
    ) -> Result<Self, CliError> {
        let passphrase = crate::require_passphrase_async(opts).await?;
        let ks = crate::blocking_io::load_keystore_async(&opts.keystore_path, passphrase).await?;
        Ok(Self {
            client: Some(client),
            ks,
            opts,
            passphrase,
            remembered_keys: None,
            own_devices_checked: false,
        })
    }

    /// Build a context from an already constructed [`BbaHttpClient`] and an already unlocked
    /// keystore.
    pub(crate) fn from_parts(
        opts: &'a GlobalOpts,
        passphrase: &'a [u8],
        client: BbaHttpClient,
        ks: LocalKeystoreState,
    ) -> Self {
        Self {
            client: Some(client),
            ks,
            opts,
            passphrase,
            remembered_keys: None,
            own_devices_checked: false,
        }
    }

    /// Give up the client and the keystore, for an owner that outlives the options.
    pub(crate) fn into_parts(self) -> (BbaHttpClient, LocalKeystoreState) {
        let opts = self.opts;
        let client = self
            .client
            .unwrap_or_else(|| BbaHttpClient::from_opts(opts));
        (client, self.ks)
    }
}
