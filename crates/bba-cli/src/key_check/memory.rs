//! Opening the memory: what happens at the first command of a device, and when the file is gone or
//! damaged.

use super::judge::{LeafVerdict, OwnDevice, remembered_verdict};
use crate::keystore::LocalKeystoreState;
use crate::mls_state::{
    KeyHash, LoadedMlsState, MlsStateError, RememberedKeysFileV1, RememberedKeysStore, StoredKeys,
};
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_proto::{ErrorCode, IdKind, parse_typed_id};
use std::collections::{BTreeMap, HashMap};

/// Open the file of remembered keys beside a loaded MLS state, under the lock of that state.
/// `mls-state.enc` must be on disk, because it holds the key of the file.
///
/// - No file beside a state that was there before: somebody removed it, because this device writes it
///   with its first state. An empty one starts, and the devices in its groups don't fill it: to
///   remove it is the repair for a device that remembers a wrong key, and its groups can hold the
///   device with that key. A device whose state this command made had nothing to lose, and says
///   nothing.
/// - A damaged file, or one of another store key: it is moved aside and an empty one starts.
pub(crate) fn open(
    loaded: &LoadedMlsState,
    ks: &LocalKeystoreState,
    now_ms: u64,
) -> Result<(RememberedKeysStore, RememberedKeysFileV1), MlsStateError> {
    let store = loaded.group_store.remembered_keys();
    let own = own_device(loaded)?;
    if let StoredKeys::Ours(mut file) = store.read()?
        && !take_own_root(&mut file, own, ks)
    {
        return Ok((store, *file));
    }
    let lock = store.lock()?;
    let (mut file, started_again) = match store.read()? {
        StoredKeys::Ours(file) => (*file, false),
        StoredKeys::Missing => (store.empty_file(), loaded.existed),
        StoredKeys::Unusable => {
            store.move_aside(now_ms, &lock)?;
            (store.empty_file(), true)
        }
    };
    take_own_root(&mut file, own, ks);
    store.write(&file, &lock)?;
    if started_again {
        print_started_again();
    }
    Ok((store, file))
}

/// The first content of the file of a device whose `mls-state.enc` isn't on disk yet.
pub(crate) fn start(
    store: &RememberedKeysStore,
    own: OwnDevice,
    ks: &LocalKeystoreState,
) -> RememberedKeysFileV1 {
    let mut file = store.empty_file();
    take_own_root(&mut file, own, ks);
    file
}

/// Tell the agent that agents it knew before are a first contact again.
fn print_started_again() {
    let message = "This device remembers no Root keys of its own.";
    emit_structured(
        StderrLevel::Warn,
        Some("remembered_keys_started_again"),
        message,
        None,
        &format!("warning: {message}"),
    );
}

fn own_device(loaded: &LoadedMlsState) -> Result<OwnDevice, MlsStateError> {
    let parse = |kind, id: &str| {
        parse_typed_id(kind, id)
            .map_err(|e| MlsStateError::new(ErrorCode::InvalidIdPrefix, e.to_string()))
    };
    Ok(OwnDevice {
        agent_id: parse(IdKind::Agent, &loaded.state.agent_id)?,
        device_id: parse(IdKind::Device, &loaded.state.device_id)?,
    })
}

/// Take the agent's Root key from the keystore, and say whether the file changed.
fn take_own_root(file: &mut RememberedKeysFileV1, own: OwnDevice, ks: &LocalKeystoreState) -> bool {
    let Some(root) = ks.root_pubkey() else {
        return false;
    };
    if file.own.root_pubkey.as_ref() == Some(&root) {
        return false;
    }
    // What the server showed for the own agent under another Root key counts no longer.
    let identity = KeyHash::of_identity(own.agent_id, &root);
    let contradicts = file
        .agents
        .get(&own.agent_id)
        .and_then(|agent| agent.identity_hash)
        .is_some_and(|remembered| remembered != identity);
    if contradicts {
        file.agents.remove(&own.agent_id);
    }
    file.own.root_pubkey = Some(root);
    true
}

/// The verdict on each remembered device, by agent and device ID.
pub(crate) fn remembered_verdicts(file: &RememberedKeysFileV1) -> HashMap<(u64, u64), LeafVerdict> {
    file.agents
        .iter()
        .flat_map(|(agent_id, agent)| {
            agent
                .devices
                .iter()
                .map(|(device_id, device)| ((*agent_id, *device_id), remembered_verdict(device)))
        })
        .collect()
}

/// The Root key of each agent, as its identity hash. The own one comes from the keystore.
pub(crate) fn remembered_identities(
    file: &RememberedKeysFileV1,
    own: OwnDevice,
) -> HashMap<u64, KeyHash> {
    let own_root = file.own.root_pubkey.as_deref();
    let own = own_root.map(|root| (own.agent_id, KeyHash::of_identity(own.agent_id, root)));
    file.agents
        .iter()
        .filter_map(|(agent_id, agent)| Some((*agent_id, agent.identity_hash?)))
        .chain(own)
        .collect()
}

/// The cached device keys that count: those whose hash the file has for that device.
pub(crate) fn usable_cached_keys(
    file: &RememberedKeysFileV1,
    cached: &BTreeMap<(u64, u64), Vec<u8>>,
) -> HashMap<(u64, u64), Vec<u8>> {
    cached
        .iter()
        .filter(|((agent_id, device_id), key)| {
            file.agents
                .get(agent_id)
                .and_then(|agent| agent.devices.get(device_id))
                .and_then(|device| device.signing_sha384)
                .is_some_and(|remembered| remembered == KeyHash::of(key))
        })
        .map(|(device, key)| (*device, key.clone()))
        .collect()
}
