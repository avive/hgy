//! Opening the memory: what happens at the first command of a device, after an update from an
//! older `hgy`, and when the file is gone or damaged.

use super::judge::{LeafVerdict, OwnDevice, remember_known, remembered_verdict};
use crate::device_certificate::{kept_certificate, own_key_hashes};
use crate::keystore::{KeptDeviceCertificate, LocalKeystoreState};
use crate::mls_state::{
    KeyHash, LoadedMlsState, MlsStateError, OwnCertificate, RememberedKeysFileV1,
    RememberedKeysStore, StoredKeys,
};
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_crypto::{MlsDeviceBindingCredential, RootIdentity, verify_bound_mls_credential};
use bba_proto::{DeviceCertificateDto, ErrorCode, IdKind, b64_decode, b64_encode, parse_typed_id};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Open the file of remembered keys beside a loaded MLS state, under the lock of that state.
/// `mls-state.enc` must be on disk, because it holds the key of the file.
///
/// - No file, and none before: the state comes from an `hgy` before 0.1.21. The devices in its groups
///   become known keys, see [`known_keys_of_groups`].
/// - The file was removed: an empty one starts. To remove it is the repair for a device that remembers
///   a wrong key, and its groups can hold the device with that key.
/// - A damaged file, or one of another store key: it is moved aside and an empty one starts.
pub(crate) fn open(
    loaded: &LoadedMlsState,
    device_signer: &RootIdentity,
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
        StoredKeys::Missing if store.had_a_file(&lock)? => (store.empty_file(), true),
        StoredKeys::Missing => {
            let known = known_keys_of_groups(&store, loaded, device_signer, own, now_ms);
            (known, false)
        }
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
pub(crate) fn print_started_again() {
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

/// Take the agent's Root key from the keystore, and say whether the file changed. A keystore that
/// an older `hgy` saved has lost it: the file keeps its copy.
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

/// The devices in the groups, DMs and streams of an MLS state from before 0.1.21, as known keys.
///
/// A leaf carries a signature of its device's signing key. So a key that the older `hgy` cached
/// counts only when it verifies the leaf that this device holds. No request is made. A group that
/// can't be opened is skipped: its members are met again with the next answer of the server.
fn known_keys_of_groups(
    store: &RememberedKeysStore,
    loaded: &LoadedMlsState,
    device_signer: &RootIdentity,
    own: OwnDevice,
    now_ms: u64,
) -> RememberedKeysFileV1 {
    let mut file = store.empty_file();
    let mut index = loaded.group_index.clone();
    let mut proven: HashSet<(u64, u64)> = HashSet::new();
    let Ok(mut client) = loaded.state.build_client(device_signer) else {
        return file;
    };
    for (group_id, entry) in &loaded.group_index.groups {
        let Ok((Some(group), _)) =
            loaded
                .group_store
                .load_group_lazy(&mut index, &mut client, group_id)
        else {
            continue;
        };
        for member in group.members() {
            let credential = member.credential.serialized_content();
            let Ok(leaf) = MlsDeviceBindingCredential::from_bytes(credential) else {
                continue;
            };
            let device = (leaf.agent_id, leaf.device_id);
            if device == (own.agent_id, own.device_id) || proven.contains(&device) {
                continue;
            }
            let Some(key) = loaded.state.cached_device_keys.get(&device) else {
                continue;
            };
            let proves = verify_bound_mls_credential(
                credential,
                device.0,
                device.1,
                key,
                &member.signature_key,
            );
            if proves.is_ok() {
                proven.insert(device);
                remember_known(&mut file, own, device.0, device.1, KeyHash::of(key), now_ms);
            }
        }
        client.remove_group_provider(&entry.group_id);
    }
    file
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

/// The cached device keys that count: those whose hash the file has for that device. The keys that
/// an `hgy` before 0.1.21 cached were never checked.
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

/// Copy the own certificate from the keystore into the file, for a state bundle: the bundle leaves
/// the keystore out. Says whether the file changed.
pub(crate) fn take_own_certificate(
    file: &mut RememberedKeysFileV1,
    ks: &LocalKeystoreState,
) -> bool {
    let certificate = own_key_hashes(ks)
        .ok()
        .and_then(|keys| kept_certificate(ks, &keys))
        .and_then(|kept| {
            Some(OwnCertificate {
                protocol_version: kept.certificate.protocol_version,
                signature_suite: kept.certificate.signature_suite,
                signature: b64_decode(&kept.certificate.signature_b64).ok()?,
                on_server: kept.on_server,
            })
        });
    if certificate.is_none() || file.own.certificate == certificate {
        return false;
    }
    file.own.certificate = certificate;
    true
}

/// Write the agent's Root key and the device's certificate from an unpacked file into a keystore
/// that lacks them. Says whether the keystore changed.
///
/// The keystore's own certificate stays, unless only the file knows that the server has shown it
/// back. An agent app that restores the first copy of its keystore at each start would otherwise
/// send the certificate at each start.
pub(crate) fn give_back_to_keystore(
    file: &RememberedKeysFileV1,
    ks: &mut LocalKeystoreState,
) -> bool {
    if ks.agent_id.as_deref() != Some(file.agent_id.as_str())
        || ks.device_id.as_deref() != Some(file.device_id.as_str())
    {
        return false;
    }
    let mut changed = false;
    if ks.root_pubkey().is_none()
        && let Some(root) = &file.own.root_pubkey
    {
        ks.set_root_pubkey(Some(root));
        changed = true;
    }
    let (Some(certificate), Ok(keys)) = (&file.own.certificate, own_key_hashes(ks)) else {
        return changed;
    };
    let is_needed =
        kept_certificate(ks, &keys).is_none_or(|kept| !kept.on_server && certificate.on_server);
    if !is_needed {
        return changed;
    }
    let mut with_certificate = ks.clone();
    with_certificate.set_device_certificate(KeptDeviceCertificate {
        certificate: DeviceCertificateDto {
            protocol_version: certificate.protocol_version,
            signature_suite: certificate.signature_suite,
            signature_b64: b64_encode(&certificate.signature),
        },
        on_server: certificate.on_server,
    });
    if kept_certificate(&with_certificate, &keys).is_some() {
        *ks = with_certificate;
        changed = true;
    }
    changed
}
