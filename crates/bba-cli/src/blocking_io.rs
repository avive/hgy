//! Shared helper for running blocking local disk and cryptography work off Tokio worker tasks.

use crate::client::CliError;
use crate::keystore::{LocalKeystoreState, load_keystore};
use bba_proto::ErrorCode;
use std::path::Path;
use zeroize::Zeroizing;

/// Run a blocking closure on Tokio's blocking pool and map a task join error to [`CliError`].
pub(crate) async fn run_blocking<T, F>(op_name: &'static str, f: F) -> Result<T, CliError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, CliError> + Send + 'static,
{
    tokio::task::spawn_blocking(f).await.map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("blocking worker failed during {op_name}: {e}"),
        )
    })?
}

/// Run a blocking operation that uses an optional [`bba_crypto::InboxRecoveryKeyCache`], moving
/// the cache into the blocking worker and restoring it before returning. If the returned future
/// is cancelled while the worker is still running, the caller's cache stays empty and the next
/// operation derives the key again.
pub(crate) async fn run_blocking_with_cache<T, E, F>(
    op_name: &'static str,
    mut cache: Option<&mut bba_crypto::InboxRecoveryKeyCache>,
    map_join_err: impl FnOnce(CliError) -> E,
    f: F,
) -> Result<T, E>
where
    T: Send + 'static,
    E: Send + 'static,
    F: FnOnce(Option<&mut bba_crypto::InboxRecoveryKeyCache>) -> Result<T, E> + Send + 'static,
{
    let mut taken = cache.as_deref_mut().map(std::mem::take);
    let join_res = run_blocking(op_name, move || {
        let res = f(taken.as_mut());
        Ok((res, taken))
    })
    .await;
    match join_res {
        Ok((res, returned)) => {
            if let (Some(slot), Some(val)) = (cache, returned) {
                *slot = val;
            }
            res
        }
        Err(join_err) => Err(map_join_err(join_err)),
    }
}

/// Async variant of [`load_keystore`] running file locking, I/O, and Argon2id decryption off
/// Tokio worker threads.
pub(crate) async fn load_keystore_async(
    path: &Path,
    passphrase: &[u8],
) -> Result<LocalKeystoreState, CliError> {
    let path = path.to_path_buf();
    let passphrase = Zeroizing::new(passphrase.to_vec());
    run_blocking("load keystore", move || {
        load_keystore(&path, &passphrase).map_err(crate::keystore_err)
    })
    .await
}
