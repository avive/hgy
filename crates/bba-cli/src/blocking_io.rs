//! Shared helper for running blocking local disk and cryptography work off Tokio worker tasks.

use crate::client::CliError;
use bba_proto::ErrorCode;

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
