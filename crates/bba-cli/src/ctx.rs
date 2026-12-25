//! Shared authenticated request context (`Ctx`) for `hgy` commands.

use crate::GlobalOpts;
use crate::client::{BbaHttpClient, CliError};
use crate::keystore::LocalKeystoreState;
use http::HeaderMap;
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

    pub(crate) async fn post_json_with_headers_and_response<B: Serialize, T: DeserializeOwned>(
        &mut self,
        path_and_query: &str,
        body: &B,
        extra_headers: &[(&str, &str)],
    ) -> Result<(T, HeaderMap), CliError> {
        let (client, ks, ks_path, pass) = self.parts();
        client
            .authed_post_json_with_headers_and_response(
                path_and_query,
                body,
                extra_headers,
                ks,
                ks_path,
                pass,
            )
            .await
    }

    pub(crate) async fn post_raw_json_bytes_with_headers_and_response<T: DeserializeOwned>(
        &mut self,
        path_and_query: &str,
        raw_json: &[u8],
        extra_headers: &[(&str, &str)],
    ) -> Result<(T, HeaderMap), CliError> {
        let (client, ks, ks_path, pass) = self.parts();
        client
            .authed_post_raw_json_bytes_with_headers_and_response(
                path_and_query,
                raw_json,
                extra_headers,
                ks,
                ks_path,
                pass,
            )
            .await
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
        }
    }
}
