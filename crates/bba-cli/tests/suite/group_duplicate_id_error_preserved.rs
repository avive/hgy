//! Verifies that passing two canonical `grp_` group IDs (either two positionals, positional
//! plus `--group`, or repeated `--group`) continues to exit `2` (`INVALID_INPUT`) with the
//! existing `"group ID specified more than once; pass either <grp_id> or --group <grp_id>, not both"`
//! message across `group send`, `group announce`, and sibling single-group commands.

use crate::common::files::temp_dir;
use crate::common::run::HgyRun;
use bba_proto::{IdKind, format_typed_id};
use serde_json::Value;
use std::fs;
use std::path::Path;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const DUPLICATE_GROUP_ID_MSG: &str =
    "group ID specified more than once; pass either <grp_id> or --group <grp_id>, not both";

async fn run_hgy(home: &Path, args: &[&str]) -> TestResult<std::process::Output> {
    Ok(HgyRun::new(home).output(args).await?)
}

#[tokio::test]
async fn duplicate_valid_group_ids_preserve_duplicate_id_error_and_exit_2() -> TestResult {
    let dir = temp_dir("grp-dup-id")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;

    let grp_a = format_typed_id(IdKind::Channel, 0x101);
    let grp_b = format_typed_id(IdKind::Channel, 0x102);

    let cases: &[Vec<&str>] = &[
        vec!["group", "send", &grp_a, &grp_b],
        vec!["--json", "group", "send", &grp_a, &grp_b],
        vec!["group", "send", &grp_a, "--group", &grp_b],
        vec!["group", "send", "--group", &grp_a, &grp_b],
        vec!["group", "send", "--group", &grp_a, "--group", &grp_b],
        vec!["group", "send", &grp_a, "--group", &grp_a],
        vec!["group", "send", &grp_a, "--group", "not_a_group_flag_dup"],
        vec!["group", "announce", &grp_a, &grp_b],
        vec!["--json", "group", "announce", &grp_a, "--group", &grp_b],
        vec!["group", "announce", "--group", &grp_a, &grp_b],
        vec!["group", "read", &grp_a, &grp_b],
        vec!["group", "topic", "ls", &grp_a, "--group", &grp_b],
    ];

    for args in cases {
        let out = run_hgy(&home, args).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?} must exit 2: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stdout.is_empty(),
            "{args:?} stdout must be empty on error: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{args:?}: {err}");
        assert_eq!(err["message"], DUPLICATE_GROUP_ID_MSG, "{args:?}: {err}");
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
