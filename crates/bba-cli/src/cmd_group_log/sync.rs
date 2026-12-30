//! Local verified log cache async I/O helpers on [`crate::mls_sync::MlsSession`] and bounded
//! `GET /v1/groups/{id}/log` page fetching.

use crate::blocking_io::run_blocking;
use crate::client::{ApiRequest, CliError, percent_encode};
use crate::ctx::Ctx;
use crate::mls_state::GroupLogCacheFileV1;
use crate::mls_sync::MlsSession;
use bba_proto::{GROUP_LOG_MAX_PAGE_BYTES, GroupLogResponseDto};

/// Maximum pages scanned from `GET /v1/groups/{id}/log` in one read.
pub(crate) const MAX_LOG_READ_PAGES: usize = 16;

/// Maximum response body accepted for one `GET /v1/groups/{id}/log` page (3 MiB + JSON framing
/// headroom).
pub(crate) const MAX_LOG_RESPONSE_BYTES: usize = GROUP_LOG_MAX_PAGE_BYTES + 256 * 1024;

/// Fetch one page from `GET /v1/groups/{id}/log` with the bounded 3 MiB + framing headroom cap.
pub(crate) async fn fetch_group_log_page(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    last: Option<usize>,
    before_number: Option<u64>,
) -> Result<GroupLogResponseDto, CliError> {
    let mut path = format!("/v1/groups/{}/log", percent_encode(channel_id));
    let mut sep = '?';
    if let Some(n) = last {
        path.push(sep);
        path.push_str(&format!("last={n}"));
        sep = '&';
    }
    if let Some(before) = before_number {
        path.push(sep);
        path.push_str(&format!("before_number={before}"));
    }
    let raw = ctx
        .send(&ApiRequest::get(&path).cap(MAX_LOG_RESPONSE_BYTES))
        .await?;
    run_blocking("decode group log page", move || raw.decode_json()).await
}

impl MlsSession {
    /// Read `<grp_id>.log-cache.enc` inside a blocking worker.
    pub(crate) async fn read_group_log_cache_async(
        &self,
        channel_id: &str,
    ) -> Result<Option<GroupLogCacheFileV1>, CliError> {
        let store = self.group_store.for_worker();
        let grp = channel_id.to_string();
        run_blocking("read group log cache", move || {
            store.read_group_log_cache(&grp).map_err(CliError::from)
        })
        .await
    }

    /// Atomically write `<grp_id>.log-cache.enc` inside a blocking worker.
    pub(crate) async fn write_group_log_cache_async(
        &self,
        channel_id: &str,
        cache: GroupLogCacheFileV1,
    ) -> Result<(), CliError> {
        let store = self.group_store.for_worker();
        let grp = channel_id.to_string();
        run_blocking("write group log cache", move || {
            store
                .write_group_log_cache(&grp, &cache)
                .map_err(CliError::from)
        })
        .await
    }
}
