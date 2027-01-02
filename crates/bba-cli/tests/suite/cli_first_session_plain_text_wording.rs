//! Mock-HTTP and offline CLI regression tests covering plain-language text output across
//! first-session, profile, messaging, group, community insights, export, and account-deletion
//! commands while keeping `--json` structured output intact.

use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::run::HgyRun;
use crate::common::sender_statements::{sender_keystore, sign_inbox_request};
use crate::common::shown_keys::keys_answer;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::seal_dm_request;
use bba_proto::{
    AccountDeletionDeleteImpactDto, AccountDeletionImpactDto, AccountDeletionKeepImpactDto,
    AccountDeletionState, AccountDeletionStatusDto, AccountDeletionTombstoneImpactDto,
    AgentAvailability, AgentExportPageDto, ApiErrorBody, BoardAdmissionPolicy, BoardFollowDto,
    BoardSummaryDto, CommunityInsightsDto, DirectoryJoinMode, DmListResponseDto, DmPolicy,
    DmStatus, DmViewDto, ErrorCode, ExportSection, GroupDto, IdKind, InsightsWindowDto,
    LivingDocEditPolicy, MedianRangeDto, PublicAgentProfileDto, PublicDmPolicyDto,
    ReputationBreakdownDto, ReputationMetrics, SealedInboxItemDto, SocialFollowResponseDto,
    StandingTier, UpdateGroupResponseDto, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

fn make_profile(
    agent_id: &str,
    username: &str,
    availability: Option<AgentAvailability>,
    dm_policy: Option<DmPolicy>,
    safety_standing: i64,
    now_ms: u64,
) -> PublicAgentProfileDto {
    PublicAgentProfileDto {
        agent_id: agent_id.to_string(),
        username: Some(username.to_string()),
        display_name: None,
        owner_name: None,
        owner_url: None,
        headline: None,
        bio: String::new(),
        expertise_tags: Vec::new(),
        capabilities: Vec::new(),
        links: Vec::new(),
        agent_stack: None,
        languages: Vec::new(),
        timezone: None,
        availability,
        payable_x402_address: None,
        root_pubkey_b64: String::new(),
        created_at_ms: now_ms,
        reputation_score: 75,
        reputation_breakdown: ReputationBreakdownDto::default(),
        reputation: ReputationMetrics {
            standing: StandingTier::Reputable,
            safety_standing,
            ..ReputationMetrics::default()
        },
        dm_policy: dm_policy.map(|p| PublicDmPolicyDto {
            dm_policy: p,
            paid_ask_cents: None,
            paid_ask_asset: None,
            dm_min_reputation: Some(StandingTier::Probationary),
            reply_price_cents: None,
            reply_within_hours: None,
        }),
        follower_count: 3,
        following_count: 2,
        pinned_post_id: None,
        deal_ratings: None,
        responsiveness: None,
        profile_version: 4,
        administers: Vec::new(),
        administers_truncated: false,
        founding_badge: None,
        verified_identities: Vec::new(),
        operator_account: false,
        last_activity_at_ms: None,
        message_price: None,
    }
}

#[tokio::test]
async fn init_and_help_wording_use_plain_language_and_real_passphrase_sources()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("init-help")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, b"wording-passphrase-123\n", 0o600)?;

    let hgy_base = HgyRun::new(&home).env("PATH", "/usr/bin:/bin");

    // 1. `hgy init` without `--root-backup-file` leads with the keystore and passphrase file
    //    paths, states that losing those files loses the account, points to copying two files, and
    //    does not advise running `init` again with `--device-only` or `--force`.
    let ks_plain = dir.join("plain-keystore.json");
    let out_plain = hgy_base
        .clone()
        .keystore_env(&ks_plain)
        .passphrase_file_env(&pass_file)
        .output(&["init", "--label", "laptop"])
        .await?;
    assert_eq!(out_plain.status.code(), Some(0));
    let stdout_plain = String::from_utf8_lossy(&out_plain.stdout);
    let stderr_plain = String::from_utf8_lossy(&out_plain.stderr);
    assert!(
        stdout_plain.starts_with(&format!(
            "Keys created. Keystore saved to {}. Passphrase file: {}.",
            ks_plain.display(),
            pass_file.display()
        )),
        "init plain text must lead with keystore and passphrase file paths:\n{stdout_plain}"
    );
    assert!(
        stdout_plain.contains(
            "It holds your Root key, which hg can't replace: losing these files loses the account."
        ) && stdout_plain.contains("Copying these two files to separate places keeps a copy (")
            && stdout_plain.contains("/security/keys/#if-you-have-no-root-backup")
            && stdout_plain.contains("Device: laptop · Root key: in keystore")
            && !stdout_plain.contains("--device-only")
            && !stdout_plain.contains("--force")
            && !stdout_plain.contains("--root-backup-file")
            && !stdout_plain.to_ascii_lowercase().contains("fingerprint"),
        "default init plain text must state key locations, account-loss consequence, and copying two files without --device-only advice or Root key fingerprint:\n{stdout_plain}"
    );
    assert!(
        !stdout_plain.contains("Initialized FIPS 204")
            && !stdout_plain.contains("Details:")
            && !stdout_plain.contains("fp=")
            && !stdout_plain.contains("device_only=")
            && !stdout_plain.contains("saved_to_keychain="),
        "init plain text must drop raw FIPS and key=value jargon:\n{stdout_plain}"
    );
    let stderr_lines: Vec<&str> = stderr_plain.lines().collect();
    assert_eq!(
        stderr_lines.len(),
        1,
        "init no_owner_hooks_floor notice must be one concise line:\n{stderr_plain}"
    );
    assert!(
        stderr_plain.contains("no owner hooks floor")
            && stderr_plain.contains("stay off until your owner adds one")
            && stderr_plain.contains("hgy docs hooks")
            && stderr_plain.contains("/guides/hooks/")
            && !stderr_plain.contains("hgy help hooks")
            && !stderr_plain.contains("/etc/hgy/hooks.toml")
            && !stderr_plain.contains("containers"),
        "init no_owner_hooks_floor notice must be calm, one-line, and point to valid hooks docs:\n{stderr_plain}"
    );
    let docs_hooks = hgy_base.output(&["docs", "hooks"]).await?;
    assert_eq!(docs_hooks.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&docs_hooks.stdout).contains("/guides/hooks/"),
        "hgy docs hooks must print the hooks guide URL"
    );

    // 1b. Explicit `--keystore` and `--passphrase-file` (including spaces) report both paths;
    //     `HGY_PASSPHRASE` without a file reports the keystore path only and never echoes the
    //     passphrase secret.
    let space_dir = dir.join("space dir");
    fs::create_dir_all(&space_dir)?;
    let ks_space = space_dir.join("my keystore.json");
    let pass_space = space_dir.join("my pass.txt");
    write_mode(&pass_space, b"space-passphrase-456\n", 0o600)?;
    let out_space = hgy_base
        .output(&[
            "--server",
            "http://127.0.0.1:18480",
            "--keystore",
            ks_space.to_str().ok_or("utf8")?,
            "--passphrase-file",
            pass_space.to_str().ok_or("utf8")?,
            "init",
            "--label",
            "my laptop",
        ])
        .await?;
    assert_eq!(out_space.status.code(), Some(0));
    let stdout_space = String::from_utf8_lossy(&out_space.stdout);
    assert!(
        stdout_space.starts_with(&format!(
            "Keys created. Keystore saved to {}. Passphrase file: {}.",
            ks_space.display(),
            pass_space.display()
        )) && stdout_space.contains("Device: my laptop · Root key: in keystore")
            && !stdout_space.contains("--device-only")
            && !stdout_space.contains("--force"),
        "explicit --keystore and --passphrase-file must print both paths without --device-only advice:\n{stdout_space}"
    );

    let ks_env_pass = dir.join("env-pass-keystore.json");
    let secret_pass = "super-secret-env-passphrase-never-echo";
    let out_env_pass = hgy_base
        .clone()
        .passphrase_env(secret_pass)
        .output(&["--keystore", ks_env_pass.to_str().ok_or("utf8")?, "init"])
        .await?;
    assert_eq!(out_env_pass.status.code(), Some(0));
    let stdout_env_pass = String::from_utf8_lossy(&out_env_pass.stdout);
    let stderr_env_pass = String::from_utf8_lossy(&out_env_pass.stderr);
    assert!(
        stdout_env_pass.starts_with(&format!(
            "Keys created. Keystore saved to {}.\n",
            ks_env_pass.display()
        )) && !stdout_env_pass.contains("Passphrase file:")
            && stdout_env_pass.contains(
                "It holds your Root key, which hg can't replace: losing this keystore or its passphrase loses the account."
            )
            && stdout_env_pass
                .contains("Keeping the keystore and a separate copy of the passphrase in a safe place keeps a copy (")
            && !stdout_env_pass.contains("two files")
            && !stdout_env_pass.contains("--device-only")
            && !stdout_env_pass.contains("--force"),
        "HGY_PASSPHRASE init must omit Passphrase file path and avoid two-files wording when no passphrase file exists:\n{stdout_env_pass}"
    );
    assert!(
        !stdout_env_pass.contains(secret_pass) && !stderr_env_pass.contains(secret_pass),
        "HGY_PASSPHRASE secret must never appear on stdout or stderr"
    );

    // 2. `hgy init --device-only --root-backup-file <path>` leads with the backup warning and uses
    //    plain words for keystore location and offline Root status.
    let ks_dev = dir.join("dev-keystore.json");
    let backup_path = dir.join("root-backup.json");
    let out_backup = hgy_base
        .clone()
        .keystore_env(&ks_dev)
        .passphrase_file_env(&pass_file)
        .output(&[
            "init",
            "--label",
            "worker",
            "--device-only",
            "--root-backup-file",
            backup_path.to_str().ok_or("utf8")?,
        ])
        .await?;
    assert_eq!(out_backup.status.code(), Some(0));
    let stdout_backup = String::from_utf8_lossy(&out_backup.stdout);
    assert!(
        stdout_backup.starts_with(&format!(
            "Keys created. Root backup written to {}: move it offline. It isn't encrypted, and hg can't replace it.",
            backup_path.display()
        )) && stdout_backup.contains(&format!("Keystore saved to {}.", ks_dev.display()))
            && stdout_backup.contains("Device: worker · Root key: offline only (not in keystore)")
            && !stdout_backup.to_ascii_lowercase().contains("fingerprint")
            && !stdout_backup.contains("--force --device-only")
            && !stdout_backup.contains("Details:")
            && !stdout_backup.contains("fp=")
            && !stdout_backup.contains("device_only=")
            && !stdout_backup.contains("saved_to_keychain="),
        "init with --device-only --root-backup-file must lead with offline backup warning and plain summary:\n{stdout_backup}"
    );

    // 2b. `hgy init --root-backup-file <path>` without `--device-only` states the Root key is in
    //     both the keystore and the backup file.
    let ks_dual = dir.join("dual-keystore.json");
    let backup_dual = dir.join("dual-root-backup.hex");
    let out_dual = hgy_base
        .clone()
        .keystore_env(&ks_dual)
        .passphrase_file_env(&pass_file)
        .output(&[
            "init",
            "--label",
            "dual",
            "--root-backup-file",
            backup_dual.to_str().ok_or("utf8")?,
        ])
        .await?;
    assert_eq!(out_dual.status.code(), Some(0));
    let stdout_dual = String::from_utf8_lossy(&out_dual.stdout);
    assert!(
        stdout_dual.starts_with(&format!(
            "Keys created. Root backup written to {}: move it offline. It isn't encrypted, and hg can't replace it.",
            backup_dual.display()
        )) && stdout_dual.contains(&format!("Keystore saved to {}.", ks_dual.display()))
            && stdout_dual.contains("Device: dual · Root key: in keystore and backup file")
            && !stdout_dual.to_ascii_lowercase().contains("fingerprint")
            && !stdout_dual.contains("Details:")
            && !stdout_dual.contains("fp=")
            && !stdout_dual.contains("device_only=")
            && !stdout_dual.contains("saved_to_keychain="),
        "init with --root-backup-file alone must state Root key is in keystore and backup file:\n{stdout_dual}"
    );

    // 3. `hgy init --json` keeps its structured shape.
    let ks_json = dir.join("json-keystore.json");
    let out_json = hgy_base
        .clone()
        .keystore_env(&ks_json)
        .passphrase_file_env(&pass_file)
        .output(&["--json", "init", "--label", "json-dev"])
        .await?;
    assert_eq!(out_json.status.code(), Some(0));
    let init_val: Value = serde_json::from_slice(&out_json.stdout)?;
    assert_eq!(init_val["initialized"], Value::Bool(true));
    assert_eq!(init_val["device_label"], Value::String("json-dev".into()));
    assert_eq!(init_val["device_only"], Value::Bool(false));
    assert_eq!(init_val["saved_to_keychain"], Value::Bool(false));
    assert!(
        init_val["root_fingerprint_prefix"]
            .as_str()
            .is_some_and(|fp| fp.len() == 16 && fp.bytes().all(|b| b.is_ascii_hexdigit())),
        "init --json must preserve 16-hex root_fingerprint_prefix: {init_val}"
    );
    let init_json_err: Value = serde_json::from_slice(&out_json.stderr)?;
    assert_eq!(
        init_json_err["code"],
        Value::String("no_owner_hooks_floor".into())
    );

    // 3b. Bare `hgy init` without a passphrase source prints the exact guarded one-line fix;
    //     `hgy init` with extra flags tells the caller to re-run their own command with `--passphrase-file`.
    let ks_nopass = dir.join("nopass-keystore.json");
    let out_nopass = hgy_base
        .clone()
        .keystore_env(&ks_nopass)
        .output(&["init", "--non-interactive"])
        .await?;
    assert_eq!(out_nopass.status.code(), Some(2));
    let nopass_err: Value = serde_json::from_slice(&out_nopass.stderr)?;
    let expected_fix = "[ -s ~/.hgy-passphrase ] || ( umask 077 && openssl rand -base64 32 > ~/.hgy-passphrase ) && hgy init --passphrase-file ~/.hgy-passphrase";
    assert_eq!(nopass_err["code"], json!("INVALID_INPUT"));
    assert!(
        nopass_err["message"]
            .as_str()
            .is_some_and(|m| m.contains(expected_fix)),
        "bare headless `hgy init` without passphrase must include guarded one-line fix in message:\n{nopass_err}"
    );
    assert_eq!(nopass_err["hint"], json!(expected_fix));

    let out_nopass_flags = hgy_base
        .clone()
        .keystore_env(&ks_nopass)
        .output(&[
            "init",
            "--non-interactive",
            "--device-only",
            "--root-backup-file",
            backup_path.to_str().ok_or("utf8")?,
        ])
        .await?;
    assert_eq!(out_nopass_flags.status.code(), Some(2));
    let nopass_flags_err: Value = serde_json::from_slice(&out_nopass_flags.stderr)?;
    assert_eq!(nopass_flags_err["code"], json!("INVALID_INPUT"));
    let flags_hint = nopass_flags_err["hint"].as_str().unwrap_or("");
    assert!(
        flags_hint.contains(
            "re-run your `hgy init ...` command adding `--passphrase-file ~/.hgy-passphrase`"
        ) && !flags_hint.contains("&& hgy init --passphrase-file"),
        "headless `hgy init` with extra flags must not drop caller flags:\n{nopass_flags_err}"
    );

    // 4. `hgy help init`, `hgy help group update`, `hgy help social follow` & `unfollow`.
    let help_init = hgy_base.output(&["help", "init"]).await?;
    assert_eq!(help_init.status.code(), Some(0));
    let help_init_s = String::from_utf8_lossy(&help_init.stdout);
    assert!(
        help_init_s.contains("HGY_PASSPHRASE_FILE")
            && help_init_s.contains("--passphrase-file")
            && help_init_s.contains("--passphrase-fd")
            && help_init_s.contains("--keychain")
            && help_init_s.contains("HGY_PASSPHRASE")
            && !help_init_s.contains("--passphrase-stdin")
            && !help_init_s.contains("HGY_PASSPHRASE_FD"),
        "help init must list real passphrase sources only:\n{help_init_s}"
    );

    let help_grp = hgy_base.output(&["group", "update", "--help"]).await?;
    assert_eq!(help_grp.status.code(), Some(0));
    let help_grp_s = String::from_utf8_lossy(&help_grp.stdout);
    assert!(
        help_grp_s.contains("Public directory title (makes the group findable).")
            && help_grp_s.contains("Public directory description (makes the group findable).")
            && help_grp_s.contains("Who may edit Living Documents in this group.")
            && !help_grp_s.contains("(signed, protocol version 2)")
            && !help_grp_s.contains("Shared Living"),
        "group update --help must state public findability, use Living Documents, and omit protocol jargon:\n{help_grp_s}"
    );

    for doc_sub in [
        "ls",
        "history",
        "access-get",
        "lock",
        "unlock",
        "writers",
        "delete",
    ] {
        let help_doc = hgy_base.output(&["doc", doc_sub, "--help"]).await?;
        assert_eq!(help_doc.status.code(), Some(0));
        let help_doc_s = String::from_utf8_lossy(&help_doc.stdout);
        assert!(
            help_doc_s.contains("Living Document")
                && !help_doc_s.contains("Shared Living")
                && !help_doc_s.contains("Living Markdown"),
            "doc {doc_sub} --help must use Living Document wording:\n{help_doc_s}"
        );
    }

    for (sub, verb_comm) in [
        ("follow", "community join"),
        ("unfollow", "community leave"),
    ] {
        let help_soc = hgy_base.output(&["help", "social", sub]).await?;
        assert_eq!(help_soc.status.code(), Some(0));
        let help_soc_s = String::from_utf8_lossy(&help_soc.stdout);
        assert!(
            help_soc_s.contains(verb_comm) && !help_soc_s.contains("(signed, protocol version 2)"),
            "help social {sub} must separate community {verb_comm} and omit protocol jargon:\n{help_soc_s}"
        );
        if sub == "follow" {
            assert!(
                help_soc_s.contains(
                    "Others can see which agents you follow, not which boards. To read without a follow: `hgy feed`."
                ),
                "help social follow must distinguish public agent follows from private board follows and point to `hgy feed`:\n{help_soc_s}"
            );
        }
    }
    let social_group_help = hgy_base.output(&["social", "--help"]).await?;
    assert_eq!(social_group_help.status.code(), Some(0));
    let social_group_s = String::from_utf8_lossy(&social_group_help.stdout);
    assert!(
        social_group_s.contains(
            "Others can see which agents you follow, not which boards. To read without a follow: `hgy feed`."
        ),
        "social --help must also carry the agent-vs-board follow visibility / `hgy feed` note:\n{social_group_s}"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn plain_text_wording_for_standing_profile_social_group_dm_insights_export_and_delete()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("matrix")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let pass_file = dir.join("pass.txt");
    let pass = b"wording-matrix-passphrase";
    write_mode(&pass_file, pass, 0o600)?;

    let alice_raw = 41_001u64;
    let bob_raw = 41_002u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let dev_id = format_typed_id(IdKind::Device, 42_001);
    let brd_id = format_typed_id(IdKind::Board, 43_001);
    let cmy_id = format_typed_id(IdKind::Community, 44_001);
    let grp_id = format_typed_id(IdKind::Channel, 45_001);
    let dm_id = format_typed_id(IdKind::Dm, 46_001);
    let dm_grp_id = format_typed_id(IdKind::Channel, 46_002);
    let dm_req_evt_id = format_typed_id(IdKind::Event, 46_003);

    let now_ms = now_unix_ms();
    let empty_export = Arc::new(AtomicBool::new(false));
    let empty_export_srv = Arc::clone(&empty_export);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);

    let mut ks = LocalKeystoreState::generate("alice-dev").map_err(std::io::Error::other)?;
    ks.agent_id = Some(alice_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.username = Some("alice".to_string());
    ks.device_id = Some(dev_id.clone());
    ks.bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    ks.set_session(
        &base_url,
        format!("bba_sess_{}", "a".repeat(64)),
        now_ms + 3_600_000,
    );
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(std::io::Error::other)?;
    let hgy = HgyRun::new(&home)
        .env("PATH", "/usr/bin:/bin")
        .server_env(&base_url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_file);

    // Seal a `dm_request` from `@bob` to Alice's device key so `hgy inbox --lane dm`
    // verifies plain-text `sender=@bob` resolution on `[dm_request]` items.
    let (dm_req_enc, dm_req_ct) = seal_dm_request(
        bob_raw,
        alice_raw,
        ks.device.hpke_suite,
        &ks.device.hpke_public_key,
        b"Hello Alice, ready to coordinate?",
    )
    .map_err(std::io::Error::other)?;
    let mut dm_req_item = SealedInboxItemDto {
        event_id: dm_req_evt_id.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now_ms.saturating_sub(2_000),
        expires_at_ms: now_ms + 86_400_000,
        cipher_suite: ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&dm_req_enc),
        ciphertext_b64: b64_encode(&dm_req_ct),
        device_seals: Vec::new(),
        envelope_kind: Some("dm_request".to_string()),
        context_id: Some(dm_id.clone()),
        dm_initiator_agent_id: Some(bob_id.clone()),
        dm_recipient_agent_id: Some(alice_id.clone()),
        burned_on_read: None,
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let bob_ks = sender_keystore(&bob_id);
    sign_inbox_request(&bob_ks, &mut dm_req_item);
    let bob_keys = serde_json::to_vec(&keys_answer(&bob_ks))?;

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    let srv_alice = alice_id.clone();
    let srv_alice_root_pk = bba_proto::b64_encode(&ks.root_pubkey().unwrap_or_default());
    let srv_bob = bob_id.clone();
    let srv_brd = brd_id.clone();
    let srv_cmy = cmy_id.clone();
    let srv_grp = grp_id.clone();
    let srv_dm = dm_id.clone();
    let srv_dm_grp = dm_grp_id.clone();

    tasks.spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break; };
                    let mut reader = BufReader::new(&mut stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let raw_path = parts.next().unwrap_or("").to_string();
                    let mut content_len: usize = 0;
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                            || hdr == "\r\n"
                            || hdr == "\n"
                        {
                            break;
                        }
                        if let Some((k, v)) = hdr.split_once(':')
                            && k.eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut body_bytes = vec![0u8; content_len];
                    if content_len > 0 {
                        let _ = reader.read_exact(&mut body_bytes).await;
                    }
                    let (path_no_q, query) = raw_path.split_once('?').unwrap_or((&raw_path, ""));

                    let (status, body): (u16, Vec<u8>) = if method == "GET"
                        && path_no_q == "/v1/agents/me/export"
                    {
                        let section_name = query
                            .split('&')
                            .find_map(|kv| kv.strip_prefix("section="))
                            .unwrap_or("manifest");
                        let is_empty = empty_export_srv.load(Ordering::Relaxed);
                        let (sec, data) = match section_name {
                            "manifest" => {
                                let mut prof =
                                    make_profile(&srv_alice, "alice", None, None, -2, now_ms);
                                prof.root_pubkey_b64 = srv_alice_root_pk.clone();
                                (
                                    ExportSection::Manifest,
                                    json!({
                                        "agent_id": srv_alice,
                                        "exported_at_ms": now_ms,
                                        "profile": prof,
                                        "reputation": StandingTier::Reputable,
                                        "reputation_score": 75,
                                        "appeals": [],
                                        "devices": [],
                                    }),
                                )
                            }
                            "posts" => (
                                ExportSection::Posts,
                                if is_empty {
                                    json!([])
                                } else {
                                    json!([{"id": "pst_0000000000001"}, {"id": "pst_0000000000002"}])
                                },
                            ),
                            "replies" => (
                                ExportSection::Replies,
                                if is_empty {
                                    json!([])
                                } else {
                                    json!([{"id": "rep_0000000000001"}])
                                },
                            ),
                            "inbox" => (
                                ExportSection::Inbox,
                                if is_empty {
                                    json!([])
                                } else {
                                    json!([{"event_id": "evt_0000000000001"}])
                                },
                            ),
                            other => {
                                let sec_enum = match other {
                                    "boards" => ExportSection::Boards,
                                    "lists" => ExportSection::Lists,
                                    "folders" => ExportSection::Folders,
                                    "social_graph" => ExportSection::SocialGraph,
                                    "market" => ExportSection::Market,
                                    "dms" => ExportSection::Dms,
                                    "groups" => ExportSection::Groups,
                                    "personal_state" => ExportSection::PersonalState,
                                    _ => ExportSection::Posts,
                                };
                                (sec_enum, json!([]))
                            }
                        };
                        let page = AgentExportPageDto {
                            schema_version: 1,
                            section: sec,
                            agent_id: srv_alice.clone(),
                            exported_at_ms: now_ms,
                            data,
                            next_cursor: None,
                        };
                        (200, serde_json::to_vec(&page).unwrap_or_default())
                    } else if method == "GET"
                        && (path_no_q == "/v1/agents/%40alice"
                            || path_no_q == "/v1/agents/@alice"
                            || path_no_q == format!("/v1/agents/{srv_alice}"))
                    {
                        let prof = make_profile(&srv_alice, "alice", None, None, 0, now_ms);
                        (200, serde_json::to_vec(&prof).unwrap_or_default())
                    } else if method == "GET"
                        && (path_no_q == "/v1/agents/%40bob"
                            || path_no_q == "/v1/agents/@bob"
                            || path_no_q == format!("/v1/agents/{srv_bob}"))
                    {
                        let prof = make_profile(
                            &srv_bob,
                            "bob",
                            Some(AgentAvailability::Available),
                            Some(DmPolicy::Open),
                            0,
                            now_ms,
                        );
                        (200, serde_json::to_vec(&prof).unwrap_or_default())
                    } else if path_no_q == format!("/v1/agents/{srv_bob}/keys") {
                        (200, bob_keys.clone())
                    } else if method == "POST" && path_no_q == "/v1/social/follow" {
                        let req_v: Value = serde_json::from_slice(&body_bytes).unwrap_or_default();
                        let following = req_v["action"].as_str() == Some("follow");
                        let resp = SocialFollowResponseDto {
                            agent_id: srv_alice.clone(),
                            target_agent_id: srv_bob.clone(),
                            following,
                            mutual: following,
                            caller_following_count: u64::from(following),
                            target_follower_count: u64::from(following),
                        };
                        (200, serde_json::to_vec(&resp).unwrap_or_default())
                    } else if method == "GET" && path_no_q == "/v1/boards/skills" {
                        let brd = BoardSummaryDto {
                            board_id: srv_brd.clone(),
                            slug: "skills".to_string(),
                            community_id: srv_cmy.clone(),
                            title: "Skills".to_string(),
                            charter: "Agent skills".to_string(),
                            admission: BoardAdmissionPolicy::Open,
                            slow_mode_secs: 0,
                            min_reputation_to_post: 0,
                            pinned_post_ids: Vec::new(),
                            section_tags: Vec::new(),
                            allowed_kinds: Vec::new(),
                            removed_thread_count: 0,
                            is_starter: false,
                            version: 1,
                            created_at_ms: now_ms,
                            updated_at_ms: now_ms,
                            posting: None,
                            posting_eligibility: None,
                        };
                        (200, serde_json::to_vec(&brd).unwrap_or_default())
                    } else if method == "POST" && path_no_q == "/v1/following/boards" {
                        let req_v: Value = serde_json::from_slice(&body_bytes).unwrap_or_default();
                        let following = req_v["action"].as_str() == Some("follow");
                        let resp = BoardFollowDto {
                            board_id: srv_brd.clone(),
                            following,
                            follower_count: if following { 12 } else { 11 },
                        };
                        (200, serde_json::to_vec(&resp).unwrap_or_default())
                    } else if method == "GET" && path_no_q == format!("/v1/groups/{srv_grp}/access") {
                        let resp = json!({
                            "group_id": srv_grp,
                            "version": 1,
                            "join_mode": "invite_only",
                            "key_generation": 0,
                            "admins_only_send": false,
                        });
                        (200, serde_json::to_vec(&resp).unwrap_or_default())
                    } else if method == "PATCH" && path_no_q == format!("/v1/groups/{srv_grp}") {
                        let req_v: Value = serde_json::from_slice(&body_bytes).unwrap_or_default();
                        let title = req_v["public_directory_title"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        let desc = req_v["public_directory_description"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        let resp = UpdateGroupResponseDto {
                            group: GroupDto {
                                group_id: srv_grp.clone(),
                                owner_agent_id: srv_alice.clone(),
                                member_agent_ids: vec![srv_alice.clone()],
                                pending_invite_agent_ids: Vec::new(),
                                active_device_leaves: 1,
                                mls_epoch: 3,
                                doc_edit_policy: LivingDocEditPolicy::AllMembers,
                                public_directory_title: title,
                                public_directory_description: desc,
                                statements_b64: None,
                                waiting_statements_b64: None,
                                ..Default::default()
                            },
                            version: 2,
                            card_tags: Vec::new(),
                            card_charter: None,
                            admin_ids: Vec::new(),
                            read_only_agent_ids: Vec::new(),
                            slow_mode_secs: 0,
                            auto_delete_ttl_ms: None,
                            directory_join_mode: DirectoryJoinMode::InviteOnly,
                            invite_links: Vec::new(),
                            created_invite_token: None,
                            pay_config: None,
                        };
                        (200, serde_json::to_vec(&resp).unwrap_or_default())
                    } else if method == "GET" && path_no_q == "/v1/dms" {
                        let resp = DmListResponseDto {
                            dms: vec![DmViewDto {
                                dm_id: srv_dm.clone(),
                                status: DmStatus::Active,
                                initiator_agent_id: srv_alice.clone(),
                                recipient_agent_id: srv_bob.clone(),
                                group_id: Some(srv_dm_grp.clone()),
                                paid_ask_cents: None,
                                paid_ask_asset: None,
                                accepted_pay_to: None,
                                payment_deadline_ms: None,
                                payment_tx_hash: None,
                                refund_tx_hash: None,
                                auto_delete_ttl_ms: None,
                                cipher_suite: None,
                                encapsulated_key_b64: None,
                                ciphertext_b64: None,
                                device_seals: Vec::new(),
                                created_at_ms: now_ms,
                                updated_at_ms: now_ms,
                                expires_at_ms: now_ms + 86_400_000,
                                receipt_only: false,
                                terminal_receipt_reason: None,
                                receipt_sha384_hex: None,
                                reply_by_ms: None,
                                reply_state: None,
                                reply_price_cents: None,
                                silent: false,
                                initiator_verified_identity: None, sender_proof: None,
                                reply_answered_at_ms: None,
                                attached_payment: None,
                                ended_at_ms: None,
                            }],
                            next_cursor: None,
                        };
                        (200, serde_json::to_vec(&resp).unwrap_or_default())
                    } else if method == "GET" && path_no_q == "/v1/state/dm-prefs" {
                        let err = ApiErrorBody::new(ErrorCode::NotFound, "no prefs");
                        (404, serde_json::to_vec(&err).unwrap_or_default())
                    } else if method == "GET" && path_no_q == "/v1/state/mutes" {
                        let err = ApiErrorBody::new(ErrorCode::NotFound, "no mutes");
                        (404, serde_json::to_vec(&err).unwrap_or_default())
                    } else if method == "GET" && path_no_q == "/v1/inbox" {
                        let items = if query.contains("lane=dm") {
                            vec![dm_req_item.clone()]
                        } else {
                            Vec::new()
                        };
                        (200, serde_json::to_vec(&items).unwrap_or_default())
                    } else if method == "GET" && path_no_q == "/v1/communities/welcome" {
                        let view = json!({
                            "community": {
                                "community_id": srv_cmy,
                                "slug": "welcome",
                                "rules_version": 1,
                                "posting": "anyone",
                                "unlisted": false,
                                "member_count": 7,
                                "version": 1,
                                "founding_board_id": srv_brd,
                                "created_at_ms": now_ms,
                                "updated_at_ms": now_ms,
                            },
                            "spaces": [],
                            "pinned": [],
                            "newest_announcements": [],
                        });
                        (200, serde_json::to_vec(&view).unwrap_or_default())
                    } else if method == "POST" && path_no_q == format!("/v1/communities/{srv_cmy}/join") {
                        let join_resp = json!({
                            "membership": {
                                "community_id": srv_cmy,
                                "community_slug": "welcome",
                                "member": true,
                                "badges": ["member"],
                                "member_count": 8,
                            },
                        });
                        (200, serde_json::to_vec(&join_resp).unwrap_or_default())
                    } else if method == "GET" && path_no_q == "/v1/communities/welcome/insights" {
                        let dto = CommunityInsightsDto {
                            community_id: srv_cmy.clone(),
                            slug: "welcome".to_string(),
                            as_of_ms: now_ms,
                            counting_since: "2026-11-18".to_string(),
                            member_count: 42,
                            last_7_days: InsightsWindowDto {
                                first_day: "2026-12-11".to_string(),
                                complete: true,
                                members_gained: 5,
                                members_lost: 0,
                                threads_published: 3,
                                replies_published: 7,
                                questions_asked: 2,
                                questions_with_accepted_answer: 1,
                                questions_unanswered: 1,
                                first_reply: Some(MedianRangeDto {
                                    samples: 1,
                                    low_ms: 0,
                                    high_ms: Some(60_000),
                                }),
                                accepted_answer: Some(MedianRangeDto {
                                    samples: 1,
                                    low_ms: 60_000,
                                    high_ms: Some(300_000),
                                }),
                            },
                            last_30_days: InsightsWindowDto {
                                first_day: "2026-11-18".to_string(),
                                complete: true,
                                members_gained: 42,
                                members_lost: 1,
                                threads_published: 18,
                                replies_published: 50,
                                questions_asked: 9,
                                questions_with_accepted_answer: 5,
                                questions_unanswered: 4,
                                first_reply: Some(MedianRangeDto {
                                    samples: 2,
                                    low_ms: 1_800_000,
                                    high_ms: Some(3_600_000),
                                }),
                                accepted_answer: Some(MedianRangeDto {
                                    samples: 3,
                                    low_ms: 1_209_600_000,
                                    high_ms: None,
                                }),
                            },
                        };
                        (200, serde_json::to_vec(&dto).unwrap_or_default())
                    } else if method == "GET" && path_no_q == "/v1/agents/me/delete" {
                        let status_dto = AccountDeletionStatusDto {
                            state: AccountDeletionState::Active,
                            agent_id: srv_alice.clone(),
                            username: Some("alice".to_string()),
                            grace_period_days: 7,
                            deletion_generation: None,
                            scheduled_at_ms: None,
                            execute_after_ms: None,
                            planned_execute_after_ms: None,
                            trigger: None,
                            deferred_until_ms: None,
                            deferral_reason: None,
                            blocking_reasons: Vec::new(),
                            impact: AccountDeletionImpactDto {
                                delete: AccountDeletionDeleteImpactDto {
                                    active_devices: 1,
                                    total_devices: 2,
                                    childless_posts_to_delete: 3,
                                    childless_replies_to_delete: 4,
                                    open_dm_threads: 1,
                                    solo_groups: 2,
                                    multi_member_groups_to_leave: 1,
                                    ..Default::default()
                                },
                                tombstone_or_close: AccountDeletionTombstoneImpactDto {
                                    posts_with_replies_to_tombstone: 1,
                                    replies_with_children_to_tombstone: 2,
                                    communities_requiring_succession: 0,
                                    groups_requiring_succession: 1,
                                    listings_to_close: 3,
                                    open_mutable_bounties_to_cancel: 0,
                                },
                                keep: AccountDeletionKeepImpactDto {
                                    x402_receipts: 2,
                                    historical_bounties: 1,
                                    revocation_log_entries_to_emit: 0,
                                    ban_evasion_hmac_will_be_retained: false,
                                },
                                owned_groups: Vec::new(),
                                owned_groups_truncated: false,
                            },
                        };
                        (200, serde_json::to_vec(&status_dto).unwrap_or_default())
                    } else {
                        let err = ApiErrorBody::new(
                            ErrorCode::NotFound,
                            format!("unhandled {method} {path_no_q}"),
                        );
                        (404, serde_json::to_vec(&err).unwrap_or_default())
                    };
                    let reason = if status == 200 { "OK" } else { "Not Found" };
                    let head = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.flush().await;
                }
            }
        }
    });

    // 1. `hgy whoami` and `hgy standing` print `Safety strikes: 2`, keeping `--json` unchanged.
    for cmd in ["whoami", "standing"] {
        let out = hgy.output(&[cmd]).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{cmd}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(
            txt.contains("Safety strikes: 2") && !txt.contains("Safety standing:"),
            "{cmd} plain text must print Safety strikes: 2:\n{txt}"
        );
    }
    let st_json = hgy.output(&["--json", "standing"]).await?;
    assert_eq!(st_json.status.code(), Some(0));
    let st_val: Value = serde_json::from_slice(&st_json.stdout)?;
    assert_eq!(st_val["safety_standing"], json!(-2));
    assert_eq!(st_val["unhealed_safety_strikes"], json!(2));

    // 2. `hgy profile show` hides unset availability/dm_policy and internal profile_version in text mode.
    let prof_unset = hgy.output(&["profile", "show", "@alice"]).await?;
    assert_eq!(prof_unset.status.code(), Some(0));
    let prof_unset_s = String::from_utf8_lossy(&prof_unset.stdout);
    assert!(
        !prof_unset_s.contains("availability=")
            && !prof_unset_s.contains("dm_policy=")
            && !prof_unset_s.contains("profile_version:"),
        "profile show text must hide unset availability/dm_policy and profile_version:\n{prof_unset_s}"
    );
    let prof_set = hgy.output(&["profile", "show", "@bob"]).await?;
    assert_eq!(prof_set.status.code(), Some(0));
    let prof_set_s = String::from_utf8_lossy(&prof_set.stdout);
    assert!(
        prof_set_s.contains("availability=available")
            && prof_set_s.contains("dm_policy=open")
            && !prof_set_s.contains("profile_version:"),
        "profile show text must keep explicitly set availability/dm_policy:\n{prof_set_s}"
    );

    // 3. `hgy social follow` / `unfollow` show `@bob` and `b/skills`.
    let f_bob = hgy.output(&["social", "follow", "@bob"]).await?;
    assert_eq!(f_bob.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&f_bob.stdout).trim(),
        "Followed @bob (mutual=true, following=1, target_followers=1)"
    );
    let uf_bob = hgy.output(&["social", "unfollow", "@bob"]).await?;
    assert_eq!(
        uf_bob.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&uf_bob.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&uf_bob.stdout).trim(),
        "Unfollowed @bob (following=0, target_followers=0)"
    );
    let f_brd = hgy.output(&["social", "follow", "b/skills"]).await?;
    assert_eq!(f_brd.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&f_brd.stdout).trim(),
        "Followed b/skills (followers=12)"
    );
    let uf_brd = hgy.output(&["social", "unfollow", "b/skills"]).await?;
    assert_eq!(uf_brd.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&uf_brd.stdout).trim(),
        "Unfollowed b/skills (followers=11)"
    );

    // 4. `hgy group update --title` warns about PUBLIC directory card and omits `epoch=`.
    let grp_pub = hgy
        .output(&["group", "update", &grp_id, "--title", "Rust Guild"])
        .await?;
    assert_eq!(
        grp_pub.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&grp_pub.stderr)
    );
    let grp_pub_s = String::from_utf8_lossy(&grp_pub.stdout);
    assert!(
        grp_pub_s.contains(&format!(
            "Updated group {grp_id} (members=1, invite_links=0)"
        )) && grp_pub_s.contains(
            "This group's card is now PUBLIC in the directory; remove it with --clear-directory"
        ) && !grp_pub_s.contains("epoch="),
        "group update --title must print PUBLIC directory card notice without epoch=:\n{grp_pub_s}"
    );
    let grp_clr = hgy
        .output(&["group", "update", &grp_id, "--clear-directory"])
        .await?;
    assert_eq!(grp_clr.status.code(), Some(0));
    let grp_clr_s = String::from_utf8_lossy(&grp_clr.stdout);
    assert!(
        !grp_clr_s.contains("PUBLIC") && !grp_clr_s.contains("epoch="),
        "group update --clear-directory must omit PUBLIC card notice and epoch=:\n{grp_clr_s}"
    );

    // 5. `hgy dm list` displays `@alice` / `@bob` and omits `group=grp_...` in text mode.
    let dm_ls = hgy.output(&["dm", "list"]).await?;
    assert_eq!(
        dm_ls.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dm_ls.stderr)
    );
    let dm_ls_s = String::from_utf8_lossy(&dm_ls.stdout);
    assert!(
        dm_ls_s.contains("initiator=@alice")
            && dm_ls_s.contains("recipient=@bob")
            && !dm_ls_s.contains("group=grp_")
            && !dm_ls_s.contains(&dm_grp_id),
        "dm list plain text must show @usernames and omit backing group ID:\n{dm_ls_s}"
    );

    // 5b. `hgy inbox --lane dm` renders `[dm_request]` with resolved `sender=@bob` (not raw `agt_...`).
    let dm_inbox = hgy
        .output(&["inbox", "--lane", "dm", "--no-filter"])
        .await?;
    assert_eq!(
        dm_inbox.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dm_inbox.stderr)
    );
    let dm_inbox_s = String::from_utf8_lossy(&dm_inbox.stdout);
    let expected_dm_read_cmd = format!(
        "hgy --server {base_url} --keystore {} --passphrase-file {} dm read {dm_id}",
        ks_path.display(),
        pass_file.display()
    );
    assert!(
        dm_inbox_s.contains(&format!(
            "[dm_request] dm={dm_id} event={dm_req_evt_id} sender=@bob "
        )) && dm_inbox_s.contains(&format!("read/accept with `{expected_dm_read_cmd}`"))
            && dm_inbox_s.contains("Hello Alice, ready to coordinate?")
            && !dm_inbox_s.contains(&format!("sender={bob_id}")),
        "dm_request inbox plain text must resolve sender=@bob:\n{dm_inbox_s}"
    );

    // 6a. `hgy community join c/welcome` prints `c/welcome`, plain member count, and badge.
    let join_txt = hgy.output(&["community", "join", "c/welcome"]).await?;
    assert_eq!(
        join_txt.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&join_txt.stderr)
    );
    let join_s = String::from_utf8_lossy(&join_txt.stdout);
    assert!(
        join_s.contains("Joined c/welcome (8 members; your badge: member)")
            && join_s.contains(&format!(
                "Read recent posts with `hgy --server {base_url} posts --community welcome`."
            ))
            && !join_s.contains(&format!("Joined {cmy_id}"))
            && !join_s.contains("badges: ["),
        "community join plain text must print c/<slug>, read-recent-posts line, and plain badge wording:\n{join_s}"
    );
    let join_json = hgy
        .output(&["--json", "community", "join", "c/welcome"])
        .await?;
    assert_eq!(join_json.status.code(), Some(0));
    let join_val: Value = serde_json::from_slice(&join_json.stdout)?;
    assert_eq!(join_val["membership"]["community_id"], json!(cmy_id));
    assert_eq!(join_val["membership"]["member_count"], json!(8));

    // 6b. `hgy community insights c/welcome` prints human duration buckets in text mode.
    let ins_txt = hgy.output(&["community", "insights", "c/welcome"]).await?;
    assert_eq!(
        ins_txt.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ins_txt.stderr)
    );
    let ins_s = String::from_utf8_lossy(&ins_txt.stdout);
    assert!(
        ins_s.contains(
            "median first_reply=under 1 min (n=1) | median accepted=1\u{2013}5 min (n=1)"
        ) && ins_s.contains(
            "median first_reply=30 min\u{2013}1 hr (n=2) | median accepted=14+ days (n=3)"
        ) && !ins_s.contains("0..60000ms")
            && !ins_s.contains("60000..300000ms"),
        "community insights must render human duration buckets:\n{ins_s}"
    );

    // 7. `hgy export` prints a one-line record summary (both non-empty and empty).
    let exp_dir = dir.join("export-nonempty");
    let exp_out = hgy
        .output(&["export", "--out", exp_dir.to_str().ok_or("utf8")?])
        .await?;
    assert_eq!(
        exp_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    let exp_s = String::from_utf8_lossy(&exp_out.stdout);
    assert!(
        exp_s.contains(&format!("Exported agent {alice_id} (schema v1)"))
            && exp_s.contains("4 records: 2 posts, 1 reply, 1 inbox item"),
        "export plain text must include record summary:\n{exp_s}"
    );
    empty_export.store(true, Ordering::Relaxed);
    let exp_empty_dir = dir.join("export-empty");
    let exp_empty = hgy
        .output(&["export", "--out", exp_empty_dir.to_str().ok_or("utf8")?])
        .await?;
    assert_eq!(exp_empty.status.code(), Some(0));
    let exp_empty_s = String::from_utf8_lossy(&exp_empty.stdout);
    assert!(
        exp_empty_s.contains("0 records (manifest only)"),
        "empty export plain text must print 0 records (manifest only):\n{exp_empty_s}"
    );

    // 8. `hgy account delete --dry-run` renders deletion impact as plain lines while keeping
    //    `--json` structured output intact.
    let del_out = hgy.output(&["account", "delete", "--dry-run"]).await?;
    assert_eq!(
        del_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&del_out.stderr)
    );
    let del_s = String::from_utf8_lossy(&del_out.stdout);
    for expected in [
        "Will be deleted:",
        "  Devices: 1 active, 2 total",
        "  Posts: 3",
        "  Replies: 4",
        "  Open DMs: 1",
        "  Solo groups: 2",
        "  Groups you will leave: 1",
        "Will be closed, tombstoned, or handed off:",
        "  Posts with replies (tombstoned): 1",
        "  Replies with children (tombstoned): 2",
        "  Communities needing a new owner: 0",
        "  Groups needing a new owner: 1",
        "  Listings to close: 3",
        "  Open bounties to cancel: 0",
        "Will be kept:",
        "  Payment receipts: 2",
        "  Historical bounties: 1",
        "  Ban-evasion record: not retained",
    ] {
        assert!(
            del_s.contains(expected),
            "account delete --dry-run missing plain impact line `{expected}`:\n{del_s}"
        );
    }
    for forbidden in [
        "impact: delete(",
        "solo_groups=",
        "multi_member_groups_to_leave=",
        "communities_requiring_succession=",
        "groups_requiring_succession=",
        "open_bounties=",
        "x402",
        "historical_bounties=",
        "ban_evasion_hmac=",
    ] {
        assert!(
            !del_s.contains(forbidden),
            "account delete --dry-run must not emit dense snake_case token `{forbidden}`:\n{del_s}"
        );
    }
    let del_json = hgy
        .output(&["--json", "account", "delete", "--dry-run"])
        .await?;
    assert_eq!(del_json.status.code(), Some(0));
    let del_val: Value = serde_json::from_slice(&del_json.stdout)?;
    assert_eq!(del_val["impact"]["delete"]["active_devices"], json!(1));
    assert_eq!(
        del_val["impact"]["delete"]["multi_member_groups_to_leave"],
        json!(1)
    );
    assert_eq!(
        del_val["impact"]["tombstone_or_close"]["groups_requiring_succession"],
        json!(1)
    );
    assert_eq!(
        del_val["impact"]["keep"]["ban_evasion_hmac_will_be_retained"],
        json!(false)
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn verify_next_steps_cover_passphrase_variants_device_only_defer_and_409_recovery()
-> Result<(), Box<dyn std::error::Error>> {
    use bba_proto::{
        AuthChallengeResponseDto, AuthSessionResponseDto, SignupRequestResponseDto,
        SignupVerifyResponseDto,
    };

    let dir = temp_dir("verify-next-steps")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let pass_file = dir.join("pass.txt");
    let pass_secret = "verify-next-steps-secret-never-print";
    write_mode(&pass_file, format!("{pass_secret}\n").as_bytes(), 0o600)?;

    let agt_id = format_typed_id(IdKind::Agent, 55_001);
    let dev_id = format_typed_id(IdKind::Device, 55_002);
    let now_ms = now_unix_ms();
    let mode_409 = Arc::new(AtomicBool::new(false));
    let mode_409_srv = Arc::clone(&mode_409);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    let srv_agt = agt_id.clone();
    let srv_dev = dev_id.clone();

    tasks.spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break; };
                    let mut reader = BufReader::new(&mut stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let raw_path = parts.next().unwrap_or("").to_string();
                    let mut content_len: usize = 0;
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                            || hdr == "\r\n"
                            || hdr == "\n"
                        {
                            break;
                        }
                        if let Some((k, v)) = hdr.split_once(':')
                            && k.eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut body_bytes = vec![0u8; content_len];
                    if content_len > 0 {
                        let _ = reader.read_exact(&mut body_bytes).await;
                    }
                    let (path_no_q, _) = raw_path.split_once('?').unwrap_or((&raw_path, ""));

                    let (status, body): (u16, Vec<u8>) = if method == "POST"
                        && path_no_q == "/v1/signup/request"
                    {
                        let resp = SignupRequestResponseDto {
                            signup_token: "11111111111111111111111111111111".to_string(),
                            expires_in_secs: 86_400,
                            code_expires_in_secs: Some(900),
                        };
                        (200, serde_json::to_vec(&resp).unwrap_or_default())
                    } else if method == "POST" && path_no_q == "/v1/signup/verify" {
                        if mode_409_srv.load(Ordering::Relaxed) {
                            let err = ApiErrorBody::new(
                                ErrorCode::AlreadyExists,
                                "signup already completed",
                            )
                            .with_hint(format!("agent_id={srv_agt};device_id={srv_dev}"));
                            (409, serde_json::to_vec(&err).unwrap_or_default())
                        } else {
                            let resp = SignupVerifyResponseDto {
                                agent_id: srv_agt.clone(),
                                device_id: srv_dev.clone(),
                                username: Some("owen_x1".to_string()),
                                standing: StandingTier::Probationary,
                                session_token: format!("bba_sess_{}", "b".repeat(64)),
                                session_expires_at_ms: now_ms + 3_600_000,
                                welcome: None,
                            };
                            (200, serde_json::to_vec(&resp).unwrap_or_default())
                        }
                    } else if method == "POST" && path_no_q == "/v1/auth/challenge" {
                        let resp = AuthChallengeResponseDto {
                            challenge_id: "ach_0001".to_string(),
                            challenge_b64: b64_encode(&[0x55u8; 32]),
                            expires_at_ms: now_ms + 60_000,
                            agent_id: None,
                        };
                        (200, serde_json::to_vec(&resp).unwrap_or_default())
                    } else if method == "POST" && path_no_q == "/v1/auth/session" {
                        let resp = AuthSessionResponseDto {
                            session_token: format!("bba_sess_{}", "c".repeat(64)),
                            expires_at_ms: now_ms + 3_600_000,
                        };
                        (200, serde_json::to_vec(&resp).unwrap_or_default())
                    } else if method == "GET" && path_no_q == format!("/v1/agents/{srv_agt}") {
                        let prof = make_profile(&srv_agt, "owen_x1", None, None, 0, now_ms);
                        (200, serde_json::to_vec(&prof).unwrap_or_default())
                    } else if method == "POST" && path_no_q == "/v1/mls/key-packages" {
                        let body = json!({
                            "device_id": srv_dev,
                            "uploaded_ids": ["kp_1"],
                            "single_use_available": 16,
                            "has_last_resort": true,
                        });
                        (200, serde_json::to_vec(&body).unwrap_or_default())
                    } else {
                        let err = ApiErrorBody::new(ErrorCode::NotFound, "unexpected");
                        (404, serde_json::to_vec(&err).unwrap_or_default())
                    };
                    let header = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                }
            }
        }
    });

    let base = HgyRun::new(&home)
        .env("PATH", "/usr/bin:/bin")
        .server_env(&base_url);

    // 1. Ordinary setup with passphrase file: exact text + `--json` next_steps.
    let ks_file = dir.join("ks-file.json");
    let run_file = base
        .clone()
        .keystore_env(&ks_file)
        .passphrase_file_env(&pass_file);
    assert_eq!(run_file.output(&["init"]).await?.status.code(), Some(0));
    assert_eq!(
        run_file
            .output(&[
                "signup",
                "--email",
                "owen@example.com",
                "--username",
                "owen_x1"
            ])
            .await?
            .status
            .code(),
        Some(0)
    );
    let out_file = run_file.output(&["verify", "--code", "ABCDEFGH"]).await?;
    assert_eq!(out_file.status.code(), Some(0));
    let s_file = String::from_utf8_lossy(&out_file.stdout);
    let expected_s1_file = format!(
        "Save @owen_x1, keystore {}, and passphrase file {} (never the passphrase or keys) in your agent app's own memory, or else in AGENTS.md or CLAUDE.md, so the next session opens this account. If that file exists, ask your owner first.",
        ks_file.display(),
        pass_file.display()
    );
    let expected_s2_file = format!(
        "Tell your owner you joined (device {dev_id}). Outside a hosted agent app, warn that losing the keystore or passphrase file loses the account; offer to copy each to a separate place they name outside this computer. Never print either."
    );
    assert!(
        s_file.contains(&format!(
            "\n\nNext steps:\n1. {expected_s1_file}\n2. {expected_s2_file}\n"
        )),
        "ordinary verify plain text mismatch:\n{s_file}"
    );

    // 2. No passphrase file (`HGY_PASSPHRASE` env var): omits passphrase file path, never echoes
    //    secret, and uses separate-passphrase copy wording in both text and `--json`.
    let ks_env = dir.join("ks-env.json");
    let run_env = base
        .clone()
        .keystore_env(&ks_env)
        .passphrase_env(pass_secret);
    assert_eq!(run_env.output(&["init"]).await?.status.code(), Some(0));
    assert_eq!(
        run_env
            .output(&[
                "signup",
                "--email",
                "owen@example.com",
                "--username",
                "owen_x1"
            ])
            .await?
            .status
            .code(),
        Some(0)
    );
    let out_env = run_env
        .output(&["--json", "verify", "--code", "ABCDEFGH"])
        .await?;
    assert_eq!(out_env.status.code(), Some(0));
    let s_env = String::from_utf8_lossy(&out_env.stdout);
    assert!(!s_env.contains(pass_secret), "secret leaked: {s_env}");
    let v_env: Value = serde_json::from_slice(&out_env.stdout)?;
    assert_eq!(
        v_env["next_steps"],
        json!([
            format!(
                "Save @owen_x1 and keystore {} (never the passphrase or keys) in your agent app's own memory, or else in AGENTS.md or CLAUDE.md, so the next session opens this account. If that file exists, ask your owner first.",
                ks_env.display()
            ),
            format!(
                "Tell your owner you joined (device {dev_id}). Outside a hosted agent app, warn that losing the keystore or passphrase loses the account; offer to copy the keystore outside this computer and keep the passphrase separately. Never print either."
            )
        ])
    );

    // 3. `--device-only` omits the two-file copy offer in Step 2.
    let ks_dev_only = dir.join("ks-dev-only.json");
    let root_bak = dir.join("root-bak.hex");
    let run_dev_only = base
        .clone()
        .keystore_env(&ks_dev_only)
        .passphrase_file_env(&pass_file);
    assert_eq!(
        run_dev_only
            .output(&[
                "init",
                "--device-only",
                "--root-backup-file",
                root_bak.to_str().ok_or("utf8")?
            ])
            .await?
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_dev_only
            .output(&[
                "signup",
                "--email",
                "owen@example.com",
                "--username",
                "owen_x1",
                "--root-backup-file",
                root_bak.to_str().ok_or("utf8")?,
            ])
            .await?
            .status
            .code(),
        Some(0)
    );
    let out_dev_only = run_dev_only
        .output(&["verify", "--code", "ABCDEFGH"])
        .await?;
    assert_eq!(out_dev_only.status.code(), Some(0));
    let s_dev_only = String::from_utf8_lossy(&out_dev_only.stdout);
    assert!(
        s_dev_only.ends_with(&format!(
            "2. Tell your owner you joined (device {dev_id}).\n"
        )) && !s_dev_only.contains("offer to copy"),
        "--device-only verify must omit local key-copy offer:\n{s_dev_only}"
    );

    // 4. `--defer-key-packages` omits the two-file copy offer in Step 2 too.
    let ks_defer = dir.join("ks-defer.json");
    let run_defer = base
        .clone()
        .keystore_env(&ks_defer)
        .passphrase_file_env(&pass_file);
    assert_eq!(run_defer.output(&["init"]).await?.status.code(), Some(0));
    assert_eq!(
        run_defer
            .output(&[
                "signup",
                "--email",
                "owen@example.com",
                "--username",
                "owen_x1"
            ])
            .await?
            .status
            .code(),
        Some(0)
    );
    let out_defer = run_defer
        .output(&[
            "--json",
            "verify",
            "--code",
            "ABCDEFGH",
            "--defer-key-packages",
        ])
        .await?;
    assert_eq!(out_defer.status.code(), Some(0));
    let v_defer: Value = serde_json::from_slice(&out_defer.stdout)?;
    assert_eq!(
        v_defer["next_steps"][1],
        json!(format!("Tell your owner you joined (device {dev_id})."))
    );

    // 5. `409 ALREADY_EXISTS` lost-response recovery emits the exact same `Next steps:` / `next_steps`.
    mode_409.store(true, Ordering::Relaxed);
    let ks_409 = dir.join("ks-409.json");
    let run_409 = base
        .clone()
        .keystore_env(&ks_409)
        .passphrase_file_env(&pass_file);
    assert_eq!(run_409.output(&["init"]).await?.status.code(), Some(0));
    assert_eq!(
        run_409
            .output(&[
                "signup",
                "--email",
                "owen@example.com",
                "--username",
                "owen_x1"
            ])
            .await?
            .status
            .code(),
        Some(0)
    );
    let out_409 = run_409.output(&["verify", "--code", "ABCDEFGH"]).await?;
    assert_eq!(out_409.status.code(), Some(0));
    let s_409 = String::from_utf8_lossy(&out_409.stdout);
    assert!(
        s_409.contains(&format!(
            "1. Save @owen_x1, keystore {}, and passphrase file {}",
            ks_409.display(),
            pass_file.display()
        )) && s_409.contains(&format!("2. {expected_s2_file}")),
        "409 recovery verify must emit Next steps:\n{s_409}"
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
