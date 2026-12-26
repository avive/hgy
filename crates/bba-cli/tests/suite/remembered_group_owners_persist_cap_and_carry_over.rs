//! Tests for `RememberedKeysFileV1::group_owners` (`remembered-keys.enc`):
//! - round-trip persistence via `RememberedKeysStore::update` and `read` across all
//!   `GroupOwnerSource` variants
//! - owner-pinning conflict refusal on both different agent ID and different Root key hash
//! - trust-source upgrade (`ServerWord` -> `Invite`) without downgrade and idempotent repeat
//! - bounded `MAX_REMEMBERED_GROUP_OWNERS` eviction preferring weaker (`ServerWord`) and older
//!   entries while keeping the newly inserted group
//! - carry-over across in-place device recovery (`rotate_mls_state_for_device_recovery`).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test assertions"
)]

use bba_cli::mls_state::{
    GroupOwnerSource, KeyHash, MAX_REMEMBERED_GROUP_OWNERS, MlsStateRotationOutcome,
    RememberedGroupOwner, StoredKeys, acquire_mls_state_lock, load_or_init_mls_state,
    rotate_mls_state_for_device_recovery, save_mls_state_locked,
};
use bba_crypto::{RootIdentity, random_bytes};
use bba_proto::{IdKind, format_typed_id};
use std::fs;
use std::path::{Path, PathBuf};

const ORIGIN: &str = "http://127.0.0.1:19451";

struct TestDir(PathBuf);

impl TestDir {
    fn new(prefix: &str) -> Self {
        let salt = random_bytes::<8>().expect("random salt");
        let mut hex = String::with_capacity(16);
        for b in salt {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let path = std::env::temp_dir().join(format!("bba-{prefix}-{hex}"));
        fs::create_dir_all(&path).expect("create test tempdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
        }
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn remembered_group_owners_pin_upgrade_cap_and_carry_over_on_recovery() {
    let dir = TestDir::new("remembered-group-owners");
    let old_pass = b"group-owners-old-pass-11";
    let new_pass = b"group-owners-new-pass-22";
    let agent_id = format_typed_id(IdKind::Agent, 4001);
    let old_dev_id = format_typed_id(IdKind::Device, 5001);
    let new_dev_id = format_typed_id(IdKind::Device, 5002);
    let old_signer = RootIdentity::generate().unwrap();
    let new_signer = RootIdentity::generate().unwrap();
    let mls_path = dir.path().join("mls-state.enc");

    let lock = acquire_mls_state_lock(&mls_path).expect("lock");
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        old_pass,
        &agent_id,
        &old_dev_id,
        ORIGIN,
        &old_signer,
        100_000,
        &lock,
    )
    .expect("init mls state");
    save_mls_state_locked(&mls_path, old_pass, &mut loaded.state, &lock).expect("save mls state");
    drop(lock);

    let rky = loaded.group_store.remembered_keys();
    {
        let rlock = rky.lock().expect("rky lock");
        rky.write(&rky.empty_file(), &rlock)
            .expect("seed empty remembered keys");
    }

    let owner_a_root = RootIdentity::generate().unwrap();
    let owner_a_other_root = RootIdentity::generate().unwrap();
    let owner_b_root = RootIdentity::generate().unwrap();
    let hash_a = KeyHash::of_identity(7001, owner_a_root.public_key_bytes());
    let hash_a_other = KeyHash::of_identity(7001, owner_a_other_root.public_key_bytes());
    let hash_b = KeyHash::of_identity(7002, owner_b_root.public_key_bytes());

    // 1. Source strength ordering (`ServerWord < Invite < Link < FollowedAgent`):
    //    - Group 101: Invite then Link -> upgrades to Link; later Invite must never downgrade it.
    //    - Group 102: Link then Invite -> Link survives (even with a newer day, only seen_day moves).
    //    - Group 103: ServerWord -> Invite -> FollowedAgent; later Invite/Link never downgrade it.
    //    - Group 104: Invite only (carried over to test post-recovery upgrade to Link).
    let changed = rky
        .update(|file| {
            let res =
                file.remember_group_owner(101, 7001, hash_a, GroupOwnerSource::ServerWord, 10);
            let changed = res.unwrap();
            (changed, changed)
        })
        .expect("insert group owner");
    assert!(changed);

    let repeat = rky
        .update(|file| {
            let res =
                file.remember_group_owner(101, 7001, hash_a, GroupOwnerSource::ServerWord, 10);
            let changed = res.unwrap();
            (changed, changed)
        })
        .expect("repeat group owner");
    assert!(!repeat);

    let upgraded_to_invite = rky
        .update(|file| {
            let res = file.remember_group_owner(101, 7001, hash_a, GroupOwnerSource::Invite, 11);
            let changed = res.unwrap();
            (changed, changed)
        })
        .expect("upgrade ServerWord to Invite");
    assert!(upgraded_to_invite);

    let upgraded_to_link = rky
        .update(|file| {
            let res = file.remember_group_owner(101, 7001, hash_a, GroupOwnerSource::Link, 12);
            let changed = res.unwrap();
            (changed, changed)
        })
        .expect("upgrade Invite to Link");
    assert!(upgraded_to_link);

    let no_downgrade_to_invite = rky
        .update(|file| {
            let res = file.remember_group_owner(101, 7001, hash_a, GroupOwnerSource::Invite, 12);
            let changed = res.unwrap();
            (changed, changed)
        })
        .expect("Invite must not downgrade Link");
    assert!(!no_downgrade_to_invite);

    // Opposite order on group 102: Link first, then Invite on a later day -> Link stays, only
    // seen_day advances.
    rky.update(|file| {
        assert!(
            file.remember_group_owner(102, 7002, hash_b, GroupOwnerSource::Link, 15)
                .unwrap()
        );
        assert!(
            !file
                .remember_group_owner(102, 7002, hash_b, GroupOwnerSource::Invite, 14)
                .unwrap()
        );
        assert!(
            file.remember_group_owner(102, 7002, hash_b, GroupOwnerSource::Invite, 18)
                .unwrap()
        );
        // Group 103: FollowedAgent resists both Invite and Link.
        assert!(
            file.remember_group_owner(103, 7002, hash_b, GroupOwnerSource::FollowedAgent, 16)
                .unwrap()
        );
        assert!(
            !file
                .remember_group_owner(103, 7002, hash_b, GroupOwnerSource::Link, 16)
                .unwrap()
        );
        assert!(
            !file
                .remember_group_owner(103, 7002, hash_b, GroupOwnerSource::Invite, 16)
                .unwrap()
        );
        // Group 104: Invite kept for post-recovery Invite -> Link upgrade check.
        assert!(
            file.remember_group_owner(104, 7001, hash_a, GroupOwnerSource::Invite, 13)
                .unwrap()
        );
        ((), true)
    })
    .expect("store additional variants");

    // 2. Pinning: different agent ID OR same agent ID with different Root key hash is refused
    //    without changing the stored entry.
    let diff_agent_err = rky
        .update(|file| {
            match file.remember_group_owner(101, 7002, hash_b, GroupOwnerSource::FollowedAgent, 20)
            {
                Ok(c) => (Ok(c), c),
                Err(conflict) => (Err(conflict), false),
            }
        })
        .expect("update lock")
        .expect_err("different owner agent must conflict");
    assert_eq!(diff_agent_err.group_id, 101);
    assert_eq!(diff_agent_err.known.agent_id, 7001);
    assert_eq!(diff_agent_err.shown_agent_id, 7002);

    let diff_key_err = rky
        .update(|file| {
            match file.remember_group_owner(
                101,
                7001,
                hash_a_other,
                GroupOwnerSource::FollowedAgent,
                20,
            ) {
                Ok(c) => (Ok(c), c),
                Err(conflict) => (Err(conflict), false),
            }
        })
        .expect("update lock")
        .expect_err("different Root key hash for same agent must conflict");
    assert_eq!(diff_key_err.known.identity_hash, hash_a);
    assert_eq!(diff_key_err.shown_identity_hash, hash_a_other);

    let StoredKeys::Ours(read_back) = rky.read().expect("read back") else {
        panic!("expected StoredKeys::Ours");
    };
    assert_eq!(
        read_back.group_owners.get(&101),
        Some(&RememberedGroupOwner {
            agent_id: 7001,
            identity_hash: hash_a,
            learned_via: GroupOwnerSource::Link,
            seen_day: 12,
        })
    );
    assert_eq!(
        read_back.group_owners.get(&102),
        Some(&RememberedGroupOwner {
            agent_id: 7002,
            identity_hash: hash_b,
            learned_via: GroupOwnerSource::Link,
            seen_day: 18,
        })
    );
    assert_eq!(
        read_back.group_owners.get(&103).map(|o| o.learned_via),
        Some(GroupOwnerSource::FollowedAgent)
    );
    assert_eq!(
        read_back.group_owners.get(&104).map(|o| o.learned_via),
        Some(GroupOwnerSource::Invite)
    );

    // 3. In-place device recovery carries `group_owners` over intact to the replacement device,
    //    and both orders (Link then Invite, Invite then Link) hold after recovery too.
    let outcome = rotate_mls_state_for_device_recovery(
        &mls_path,
        old_pass,
        &agent_id,
        &old_dev_id,
        ORIGIN,
        new_pass,
        &agent_id,
        &new_dev_id,
        &new_signer,
        200_000,
    )
    .expect("rotate mls state");
    assert!(matches!(outcome, MlsStateRotationOutcome::Rotated { .. }));

    let new_lock = acquire_mls_state_lock(&mls_path).expect("new lock");
    let loaded_new = load_or_init_mls_state(
        &mls_path,
        new_pass,
        &agent_id,
        &new_dev_id,
        ORIGIN,
        &new_signer,
        201_000,
        &new_lock,
    )
    .expect("load rotated state");
    drop(new_lock);

    let new_rky = loaded_new.group_store.remembered_keys();
    let StoredKeys::Ours(carried_before_update) =
        new_rky.read().expect("read carried remembered keys")
    else {
        panic!("expected StoredKeys::Ours after recovery");
    };
    assert_eq!(carried_before_update.group_owners, read_back.group_owners);

    new_rky
        .update(|file| {
            // Link then Invite on group 101 after recovery: Link stays.
            assert!(
                !file
                    .remember_group_owner(101, 7001, hash_a, GroupOwnerSource::Invite, 12)
                    .unwrap()
            );
            // Invite then Link on group 104 after recovery: upgrades to Link.
            assert!(
                file.remember_group_owner(104, 7001, hash_a, GroupOwnerSource::Link, 19)
                    .unwrap()
            );
            ((), true)
        })
        .expect("post-recovery source checks");

    let StoredKeys::Ours(mut carried) = new_rky.read().expect("read after post-recovery update")
    else {
        panic!("expected StoredKeys::Ours after post-recovery update");
    };
    assert_eq!(
        carried.group_owners.get(&101).map(|o| o.learned_via),
        Some(GroupOwnerSource::Link)
    );
    assert_eq!(
        carried.group_owners.get(&104),
        Some(&RememberedGroupOwner {
            agent_id: 7001,
            identity_hash: hash_a,
            learned_via: GroupOwnerSource::Link,
            seen_day: 19,
        })
    );

    // 4. Cap enforcement follows the new strength order (`ServerWord < Invite < Link < FollowedAgent`):
    //    fill past MAX_REMEMBERED_GROUP_OWNERS with a ServerWord victim (day 1) and an Invite
    //    victim (day 2) beside Link entries (days 5..14); both weaker entries are evicted before
    //    Link entries and the newest entry is never evicted.
    carried
        .remember_group_owner(900_000, 7001, hash_a, GroupOwnerSource::ServerWord, 1)
        .unwrap();
    carried
        .remember_group_owner(900_001, 7001, hash_a, GroupOwnerSource::Invite, 2)
        .unwrap();
    for i in 0..MAX_REMEMBERED_GROUP_OWNERS {
        let gid = 1_000_000 + i as u64;
        carried
            .remember_group_owner(
                gid,
                7002,
                hash_b,
                GroupOwnerSource::Link,
                5 + (i as u32 % 10),
            )
            .unwrap();
    }
    assert_eq!(carried.group_owners.len(), MAX_REMEMBERED_GROUP_OWNERS);
    assert!(
        !carried.group_owners.contains_key(&900_000),
        "weakest ServerWord entry must be evicted before stronger Link entries"
    );
    assert!(
        !carried.group_owners.contains_key(&900_001),
        "Invite entry must be evicted before stronger Link entries"
    );
    let newest_gid = 1_000_000 + (MAX_REMEMBERED_GROUP_OWNERS as u64 - 1);
    assert!(
        carried.group_owners.contains_key(&newest_gid),
        "newly inserted group owner must not be evicted"
    );
}
