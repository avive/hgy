//! What a device says about the other devices of its own agent.
//!
//! - One without a certificate from the agent's Root key is named on each run, until it has one or is
//!   revoked. Agents that meet it for the first time don't accept it.
//! - One that comes later with a certificate is named once. Whoever holds the Root key can add a
//!   device, so this is how the agent's owner learns of one that they didn't add.

use super::judge::{AcceptedAs, DAY_MS, LeafVerdict, OwnDevice, remembered_verdict};
use super::{answer_of_agent, judge_and_remember, refusal};
use crate::blocking_io::run_blocking;
use crate::client::{CliError, percent_encode};
use crate::ctx::Ctx;
use crate::mls_state::{LeftOutReason, RememberedKeysStore, StoredKeys};
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_proto::versions::DEVICE_CERTIFICATES_REQUIRED_FROM;
use bba_proto::{AgentDeviceKeysDto, ErrorCode, IdKind, format_typed_id};

/// Name the devices of the own agent that have no certificate. Its list is asked for when the last
/// one is older than a day, or when this device remembers such a device: so a certificate ends the
/// line at once.
///
/// No failure reaches the command.
pub(crate) async fn check(ctx: &mut Ctx<'_>, store: &RememberedKeysStore, own: OwnDevice) {
    let Ok(origin) = ctx.client().validate_transport_policy() else {
        return;
    };
    // An older server has no certificates.
    if !crate::version_skew::server_is_at_least_as_new(&origin)
        || !is_list_needed(store, own).await.unwrap_or(false)
    {
        return;
    }
    match without_certificate(ctx, store, own).await {
        Ok(devices) => {
            for device in devices {
                let device = format_typed_id(IdKind::Device, device);
                print_warning(
                    "own_device_not_certified",
                    &format!(
                        "`{device}`, another device of your agent, has no certificate. Run `hgy device certify` there. From {DEVICE_CERTIFICATES_REQUIRED_FROM}, agents that don't know it yet refuse it. If the Root backup is lost, use another device for new contacts."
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

async fn is_list_needed(store: &RememberedKeysStore, own: OwnDevice) -> Result<bool, CliError> {
    let store = store.clone();
    run_blocking("read the own devices", move || {
        let StoredKeys::Ours(file) = store.read()? else {
            return Ok(true);
        };
        let Some(agent) = file.agents.get(&own.agent_id) else {
            return Ok(true);
        };
        let now_ms = crate::hooks_runtime::now_unix_ms();
        let is_old = agent
            .list_read_at_ms
            .is_none_or(|read_at| now_ms.saturating_sub(read_at) > DAY_MS);
        let mut others = agent.devices.iter().filter(|(id, _)| **id != own.device_id);
        Ok(is_old || others.any(|(_, device)| lacks_certificate(&remembered_verdict(device))))
    })
    .await
}

/// The active devices of the own agent without a certificate, from its list.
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
                .filter(|(_, verdict)| lacks_certificate(verdict))
                .map(|(id, _)| id),
        );
    }
    Ok(found)
}

const fn lacks_certificate(verdict: &LeafVerdict) -> bool {
    matches!(
        verdict,
        LeafVerdict::Accepted(AcceptedAs::Known)
            | LeafVerdict::Refused(LeftOutReason::NoCertificate)
    )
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
