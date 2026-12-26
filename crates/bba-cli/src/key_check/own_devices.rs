//! What a device says about the other devices of its own agent, when it reads their list.
//!
//! - One without a certificate from the agent's Root key can only be a device that the agent didn't
//!   add: `hgy` sends a certificate with each device. It is named each time the list is read.
//! - One that comes later with a certificate is named once. Whoever holds the Root key can add a
//!   device, so this is how the agent's owner learns of one that they didn't add.

use super::judge::{DAY_MS, LeafVerdict, OwnDevice};
use super::{answer_of_agent, judge_and_remember, refusal};
use crate::blocking_io::run_blocking;
use crate::client::{CliError, percent_encode};
use crate::ctx::Ctx;
use crate::mls_state::{LeftOutReason, RememberedKeysStore, StoredKeys};
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_proto::{AgentDeviceKeysDto, ErrorCode, IdKind, format_typed_id};

/// Read the own agent's device list when the last one is older than a day, and name the devices
/// without a certificate.
///
/// No failure reaches the command.
pub(crate) async fn check(ctx: &mut Ctx<'_>, store: &RememberedKeysStore, own: OwnDevice) {
    if !is_list_old(store, own).await.unwrap_or(false) {
        return;
    }
    match without_certificate(ctx, store, own).await {
        Ok(devices) => {
            for device in devices {
                let device = format_typed_id(IdKind::Device, device);
                print_warning(
                    "own_device_not_certified",
                    &format!(
                        "hg shows `{device}` as a device of your agent, without a certificate from its Root key. Tell your owner."
                    ),
                );
            }
        }
        Err(err) if err.body.code == ErrorCode::KeyCheckFailed => {
            print_warning("own_root_changed", &err.body.message);
        }
        Err(_) => {}
    }
}

async fn is_list_old(store: &RememberedKeysStore, own: OwnDevice) -> Result<bool, CliError> {
    let store = store.clone();
    run_blocking("read the own devices", move || {
        let StoredKeys::Ours(file) = store.read()? else {
            return Ok(true);
        };
        let read_at = file
            .agents
            .get(&own.agent_id)
            .and_then(|agent| agent.list_read_at_ms);
        let now_ms = crate::hooks_runtime::now_unix_ms();
        Ok(read_at.is_none_or(|read_at| now_ms.saturating_sub(read_at) > DAY_MS))
    })
    .await
}

/// The active devices of the own agent without a certificate of its Root key, from its list.
async fn without_certificate(
    ctx: &mut Ctx<'_>,
    store: &RememberedKeysStore,
    own: OwnDevice,
) -> Result<Vec<u64>, CliError> {
    let agent_id = format_typed_id(IdKind::Agent, own.agent_id);
    let path = format!("/v1/agents/{}/keys", percent_encode(&agent_id));
    let keys: AgentDeviceKeysDto = ctx.get_json(&path).await?;
    let answer = answer_of_agent(own.agent_id, &keys);
    let mut found = Vec::new();
    for (_, judged) in judge_and_remember(store, own, vec![answer]).await? {
        let devices = judged.map_err(refusal::root_changed)?.devices;
        found.extend(
            devices
                .into_iter()
                .filter(|(_, verdict)| {
                    matches!(
                        verdict,
                        LeafVerdict::Refused(
                            LeftOutReason::NoCertificate | LeftOutReason::BadCertificate
                        )
                    )
                })
                .map(|(id, _)| id),
        );
    }
    Ok(found)
}

/// Say once that a device of the own agent is new.
pub(super) fn print_new_device(device: u64) {
    let device = format_typed_id(IdKind::Device, device);
    let line = format!(
        "`{device}` is a new device of your agent, with a certificate from its Root key. If your owner didn't add it, somebody else has that key: tell them to revoke the device."
    );
    print_warning("own_device_added", &line);
}

fn print_warning(code: &str, line: &str) {
    let plain = format!("warning: {line}");
    emit_structured(StderrLevel::Warn, Some(code), line, None, &plain);
}
