//! The Welcomes that wait on the server for conversations this device has not joined yet. `hgy`
//! takes them just before it opens the MLS state for the owner's hook, so that the hook gets the
//! text of the first messages of a new DM or group.

use crate::GlobalOpts;
use crate::blocking_io::run_blocking;
use crate::client::BbaHttpClient;
use crate::keystore::LocalKeystoreState;
use crate::mls_state::{device_groups_dir, resolve_mls_state_path};
use crate::mls_sync::MlsSession;
use bba_proto::{IdKind, parse_typed_id};
use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

/// A conversation without a Welcome is asked for once in this time, not once for each message.
const TRY_AGAIN_AFTER: Duration = Duration::from_secs(60);
/// For all conversations of one call together: another `hgy` may wait for the MLS state meanwhile.
const TIME_LIMIT: Duration = Duration::from_secs(5);
const MAX_REMEMBERED: usize = 256;

#[derive(Default)]
pub(crate) struct WaitingWelcomes {
    tried: HashMap<String, Instant>,
}

impl WaitingWelcomes {
    /// Join each of `groups` that this device holds no keys for, if a Welcome waits for it. Nothing
    /// is taken while another `hgy` holds the MLS state, and a failure is only printed: the hook
    /// then gets the notice with the command to read the message.
    pub(crate) async fn take(
        &mut self,
        command: &str,
        opts: &GlobalOpts,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        pass: &[u8],
        groups: &[String],
    ) {
        let state_path =
            resolve_mls_state_path(opts.mls_state_path.as_deref(), &opts.keystore_path);
        let Some(joined) = ks
            .device_id
            .as_deref()
            .and_then(|id| device_groups_dir(&state_path, id).ok())
        else {
            return;
        };
        self.tried.retain(|_, at| at.elapsed() < TRY_AGAIN_AFTER);
        let new: BTreeSet<String> = groups
            .iter()
            .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok())
            .filter(|g| !self.tried.contains_key(*g))
            .take(MAX_REMEMBERED.saturating_sub(self.tried.len()))
            .cloned()
            .collect();
        if new.is_empty() {
            return;
        }
        let missing = run_blocking("find conversations to join", move || {
            let has_no_keys =
                |g: &String| std::fs::symlink_metadata(joined.join(format!("{g}.enc"))).is_err();
            Ok(new.into_iter().filter(has_no_keys).collect::<Vec<_>>())
        })
        .await
        .unwrap_or_default();
        if missing.is_empty() {
            return;
        }
        let Ok(Some(mut session)) =
            MlsSession::open_if_exists_async(opts, ks, pass, Some(Duration::ZERO)).await
        else {
            return;
        };
        let work = async {
            for group in missing {
                self.tried.insert(group.clone(), Instant::now());
                if let Err(err) = session
                    .sync_welcomes(client, ks, opts, pass, Some(&group))
                    .await
                {
                    crate::cli_eprintln!(
                        "{command}: could not join {group} for its first message: {}",
                        err.body.message
                    );
                }
            }
        };
        if tokio::time::timeout(TIME_LIMIT, work).await.is_err() {
            crate::cli_eprintln!(
                "{command}: joining a new conversation took too long; trying again in a minute"
            );
        }
    }
}
