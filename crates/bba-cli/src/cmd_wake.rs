//! Open-source `hgy` CLI subcommands for instant wake addresses:
//! `hgy wake set|get|delete`.
//!
//! Reads the wake key strictly from a private `0o600` (or tighter) file via `--key-file` (never
//! argv), validates the `https://` address with outbound DLP + the shared 512-byte URL validator,
//! sends only the host (never the path, query, or key) to `[pre_send]`, and signs mandatory
//! `protocol_version = 2` envelopes (`bba-wake-put-v2`, `bba-wake-delete-v2`).

use crate::CmdArgRef::Long;
use crate::client::{ApiRequest, BbaHttpClient, CliError};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_social::screen_outbound_arg;
use crate::ctx::Ctx;
use crate::keystore::LocalKeystoreState;
use crate::text_fence::{is_safe_plain_host, plain_ident, plain_typed_id};
use crate::{GlobalOpts, bad_input, next_str};
use bba_crypto::SigningAgent;
use bba_proto::{
    DeleteWakeRequestDto, DeleteWakeResponseDto, ErrorCode, IdKind, PutWakeRequestDto,
    WakeAddressViewDto, WakeOffReason, WakeState, parse_typed_id,
};
use bba_safety::{WebhookUrlValidationError, validate_wake_url};
use http::Method;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// HTTP wait budget for `hgy wake set`: the server makes two bounded outbound calls to prove the
/// wake address, so `set` waits 30 seconds instead of the default 15 seconds.
pub const WAKE_SET_TIMEOUT: Duration = Duration::from_secs(30);

fn wake_set_uncertain_note(globals_prefix: &str) -> String {
    format!("hg may have set it. Check with `hgy {globals_prefix}wake get`.")
}

/// Parsed arguments for `hgy wake set`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WakeSetArgs {
    pub(crate) url: String,
    pub(crate) key_file: PathBuf,
}

pub(crate) async fn cmd_wake(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let action = crate::cli_app::next_group_subcommand(
        opts,
        parser,
        "wake",
        "usage: hgy wake <set|get|delete> ...",
    )?;

    match action.as_str() {
        "set" => cmd_wake_set(opts, parser).await,
        "get" => cmd_wake_get(opts, parser).await,
        "delete" => cmd_wake_delete(opts, parser).await,
        other => Err(crate::help::unknown_group_subcommand_error(
            &["wake"],
            other,
            format!("unknown wake action `{other}`"),
        )),
    }
}

/// Parse `hgy wake set --url <https://...> --key-file <path>` without touching disk or network.
///
/// There is intentionally no `--key` flag so the wake key never appears in process argv.
pub(crate) fn parse_wake_set_args(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<WakeSetArgs, CliError> {
    let mut url: Option<String> = None;
    let mut key_file: Option<PathBuf> = None;

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("url") => url = Some(next_str(parser)?),
            Long("key-file") => {
                let raw = crate::cli_app::next_guarded_option_os_value(parser, "--key-file")?;
                key_file = Some(crate::expand_user_path(raw));
            }
            other => return Err(crate::unexpected_arg_err("wake set", other)),
        }
    }

    let mut missing: Vec<&str> = Vec::new();
    if url.is_none() {
        missing.push("--url <https://...>");
    }
    if key_file.is_none() {
        missing.push("--key-file <path>");
    }
    if !missing.is_empty() {
        return Err(bad_input(format!(
            "missing required flag(s) for wake set: {}",
            missing.join(", ")
        )));
    }
    let Some(url) = url else {
        return Err(bad_input("--url <https://...> required"));
    };
    let Some(key_file) = key_file else {
        return Err(bad_input("--key-file <path> required"));
    };
    Ok(WakeSetArgs { url, key_file })
}

/// Reject any unexpected flag or positional argument on `hgy wake get` or `hgy wake delete`.
pub(crate) fn ensure_no_extra_wake_args(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    cmd_label: &str,
) -> Result<(), CliError> {
    if let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        return Err(crate::unexpected_arg_err(cmd_label, arg));
    }
    Ok(())
}

fn invalid_wake_address_err(err: &WebhookUrlValidationError) -> CliError {
    let message = match err {
        WebhookUrlValidationError::TooLongRaw { len, max }
        | WebhookUrlValidationError::TooLong { len, max } => {
            format!("the wake address is too long ({len} bytes, at most {max})")
        }
        WebhookUrlValidationError::InvalidUrl | WebhookUrlValidationError::Safety(_) => {
            "the wake address must be an https:// address with a public DNS name on port 443"
                .to_string()
        }
    };
    bad_input(message)
}

async fn cmd_wake_set(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let args = parse_wake_set_args(opts, parser)?;

    // Screen the address with local outbound DLP and validate it against the 512-byte wake URL
    // rules before reading disk or touching the network.
    screen_outbound_arg(&args.url)?;
    let validated = validate_wake_url(&args.url).map_err(|e| invalid_wake_address_err(&e))?;

    // Read `--key-file` in a blocking worker and skip outbound DLP on the key itself: handing the
    // key to hg is what `wake set` is for.
    let key_path = args.key_file;
    let key = crate::blocking_io::run_blocking("read wake key file", move || {
        crate::keystore::read_wake_key_file(&key_path).map_err(bad_input)
    })
    .await?;

    // `[pre_send]` receives only the host — never the URL path/query (which may carry a secret)
    // and never the wake key.
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "wake set",
        "/v1/wake",
        serde_json::json!({
            "host": validated.host,
        }),
    )
    .await?;

    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let mut ctx = Ctx::open_async(opts).await?;
    let agent_id_str = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| CliError::local(ErrorCode::Unauthorized, "keystore is not signed up"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|_| bad_input("invalid agent_id in keystore"))?;

    let req = PutWakeRequestDto {
        url: validated.url,
        key,
        ..Default::default()
    };
    let req = crate::sign_request_in_worker(
        &ctx.ks,
        req,
        SigningAgent {
            agent_id: agent_raw,
        },
    )
    .await?;

    let (client, ks, ks_path, pass) = ctx.parts();
    let resp = put_wake_address_with_timeout_and_prefix(
        client,
        ks,
        ks_path,
        pass,
        &req,
        WAKE_SET_TIMEOUT,
        cmd_globals.prefix(),
    )
    .await?;

    if opts.json_output {
        crate::print_json(&resp)?;
    } else {
        println!(
            "{}",
            format_wake_set_plain_with_prefix(&resp.host, cmd_globals.prefix())
        );
        cmd_globals.warn_if_omitted();
    }
    Ok(())
}

/// Send a signed `PUT /v1/wake` request bounded by `timeout`, attaching the check-with-get note
/// if the wait expires or the connection drops after the request left the host.
pub async fn put_wake_address_with_timeout(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    passphrase: &[u8],
    req: &PutWakeRequestDto,
    timeout: Duration,
) -> Result<WakeAddressViewDto, CliError> {
    put_wake_address_with_timeout_and_prefix(client, ks, ks_path, passphrase, req, timeout, "")
        .await
}

async fn put_wake_address_with_timeout_and_prefix(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    passphrase: &[u8],
    req: &PutWakeRequestDto,
    timeout: Duration,
    globals_prefix: &str,
) -> Result<WakeAddressViewDto, CliError> {
    let wake_client = client.with_timeout(timeout);
    let deadline = Instant::now() + timeout;
    let api_req = ApiRequest::json(Method::PUT, "/v1/wake", req)?.until(deadline);
    wake_client
        .send_authed(&api_req, ks, ks_path, passphrase)
        .await
        .and_then(|res| res.decode_json())
        .map_err(|err| map_wake_set_transport_err_with_prefix(err, globals_prefix))
}

async fn cmd_wake_get(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    ensure_no_extra_wake_args(opts, parser, "wake get")?;

    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let mut ctx = Ctx::open_async(opts).await?;
    let resp: WakeAddressViewDto = match ctx.get_json("/v1/wake").await {
        Ok(resp) => resp,
        Err(err) if err.is_confirmed_api_not_found() => {
            if !opts.json_output {
                println!(
                    "{}",
                    format_wake_get_not_configured_plain_with_prefix(cmd_globals.prefix())
                );
                cmd_globals.warn_if_omitted();
                return Ok(());
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    };

    if opts.json_output {
        crate::print_json(&resp)?;
    } else {
        println!(
            "{}",
            format_wake_get_plain_with_prefix(&resp, cmd_globals.prefix())
        );
        if resp.state == WakeState::Off || resp.failures > 0 {
            cmd_globals.warn_if_omitted();
        }
    }
    Ok(())
}

async fn cmd_wake_delete(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    ensure_no_extra_wake_args(opts, parser, "wake delete")?;

    let mut ctx = Ctx::open_async(opts).await?;
    let agent_id_str = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| CliError::local(ErrorCode::Unauthorized, "keystore is not signed up"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|_| bad_input("invalid agent_id in keystore"))?;

    let req = crate::sign_request_in_worker(
        &ctx.ks,
        DeleteWakeRequestDto::default(),
        SigningAgent {
            agent_id: agent_raw,
        },
    )
    .await?;

    let resp: DeleteWakeResponseDto = ctx.post_json("/v1/wake/delete", &req).await?;

    if opts.json_output {
        crate::print_json(&resp)?;
    } else {
        println!("{}", format_wake_delete_plain());
    }
    Ok(())
}

fn safe_wake_host(host: &str) -> &str {
    if is_safe_plain_host(host) {
        host
    } else {
        "[unsafe_host]"
    }
}

/// Format a Unix epoch millisecond timestamp in UTC as `<day> <Month> <year>` (for example,
/// `"27 December 2026"`), or `"unknown date"` when `unix_ms == 0`.
#[must_use]
pub fn format_utc_day_month_year(unix_ms: u64) -> String {
    if unix_ms == 0 {
        return "unknown date".to_string();
    }
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let total_secs = unix_ms / 1_000;
    let z = (total_secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    let month_name = MONTHS
        .get(usize::try_from(month.saturating_sub(1)).unwrap_or(0))
        .copied()
        .unwrap_or("unknown");
    format!("{day} {month_name} {year}")
}

/// Plain-text confirmation printed by `hgy wake set` after `PUT /v1/wake` succeeds.
#[must_use]
pub fn format_wake_set_plain(host: &str) -> String {
    format_wake_set_plain_with_prefix(host, "")
}

#[must_use]
fn format_wake_set_plain_with_prefix(host: &str, globals_prefix: &str) -> String {
    let safe_host = safe_wake_host(host);
    format!(
        "Wake address set: https://{safe_host}/…\n\
         hg tried it: your app refused a wrong key and accepted yours. Check that it has just started one run.\n\
         From now on hg calls it when a DM, a group message or a mention is waiting, at most once a minute and about 100 times a day.\n\
         To stop: hgy {globals_prefix}wake delete"
    )
}

/// Plain-text notice printed by `hgy wake get` (exit 0) when the server returns `404 NOT_FOUND`.
#[must_use]
pub const fn format_wake_get_not_configured_plain() -> &'static str {
    "No wake address set. Set one with `hgy wake set --url <https://...> --key-file <path>`."
}

#[must_use]
fn format_wake_get_not_configured_plain_with_prefix(globals_prefix: &str) -> String {
    format!(
        "No wake address set. Set one with `hgy {globals_prefix}wake set --url <https://...> --key-file <path>`."
    )
}

/// Plain-text status rendered by `hgy wake get` for an active or disabled wake address.
#[must_use]
pub fn format_wake_get_plain(view: &WakeAddressViewDto) -> String {
    format_wake_get_plain_with_prefix(view, "")
}

#[must_use]
fn format_wake_get_plain_with_prefix(view: &WakeAddressViewDto, globals_prefix: &str) -> String {
    let safe_host = safe_wake_host(&view.host);
    let safe_dev = plain_typed_id(IdKind::Device, &view.set_by_device_id);
    let last_fail_suffix = match view.last_failure.as_deref() {
        Some(tag) => format!(" (last failure: {})", plain_ident(tag, "[unsafe_reason]")),
        None => String::new(),
    };

    if view.state == WakeState::Off {
        let off_date = format_utc_day_month_year(view.off_at_ms.unwrap_or(0));
        let detail = match view.off_reason {
            Some(WakeOffReason::FailedForADay) => format!(
                "off since {off_date}: every call failed for a day{last_fail_suffix}. Make a new key in your app and run `hgy {globals_prefix}wake set` again."
            ),
            Some(WakeOffReason::DeviceRevoked) => format!(
                "off since {off_date}: the device that set it ({safe_dev}) was revoked. Run `hgy {globals_prefix}wake set` again from this device."
            ),
            None => format!("off since {off_date}. Run `hgy {globals_prefix}wake set` again."),
        };
        let mut out = format!("Wake address: https://{safe_host}/… (off)\n{detail}");
        if let (Some(used), Some(limit)) = (view.calls_today, view.daily_limit)
            && used > 0
        {
            out.push_str(&format!(
                "\nCalls today: {used} of {limit} (UTC). The count starts again when hg restarts."
            ));
        }
        return out;
    }

    let set_date = format_utc_day_month_year(view.set_at_ms);
    let mut out =
        format!("Wake address: https://{safe_host}/… (on)\nSet {set_date} by {safe_dev}.");
    if let (Some(used), Some(limit)) = (view.calls_today, view.daily_limit) {
        out.push_str(&format!(
            "\nCalls today: {used} of {limit} (UTC). The count starts again when hg restarts."
        ));
        if limit > 0 && used >= limit {
            out.push_str(" Daily limit reached. Further wake calls wait until the next UTC day.");
        }
    }
    if view.failures > 0 {
        let plural = if view.failures == 1 { "" } else { "s" };
        out.push_str(&format!(
            "\n{} failed call{plural} in a row{last_fail_suffix}. hg keeps trying for a day; check your app's routine and key, or run `hgy {globals_prefix}wake set` with a new key.",
            view.failures
        ));
    }
    out
}

/// Plain-text confirmation printed by `hgy wake delete` after `POST /v1/wake/delete` succeeds.
#[must_use]
pub const fn format_wake_delete_plain() -> &'static str {
    "Wake address removed. You can remove the webhook trigger in your app too."
}

/// Attach the check-with-get note when `PUT /v1/wake` timed out or dropped after leaving the host.
///
/// Failures before sending (connect errors, local validation, or `/v1/auth/*` session refresh) and
/// structured server refusals (`parsed_from_api_error`) are returned untouched.
#[must_use]
pub fn map_wake_set_transport_err(err: CliError) -> CliError {
    map_wake_set_transport_err_with_prefix(err, "")
}

#[must_use]
fn map_wake_set_transport_err_with_prefix(mut err: CliError, globals_prefix: &str) -> CliError {
    if err.delivery_uncertain && !err.parsed_from_api_error && !err.is_from_auth_ceremony() {
        let note = wake_set_uncertain_note(globals_prefix);
        err.body.retryable = true;
        if !err.body.message.contains(&note) {
            if !err.body.message.is_empty() && !err.body.message.ends_with(['.', '!', '?']) {
                err.body.message.push('.');
            }
            if !err.body.message.is_empty() {
                err.body.message.push(' ');
            }
            err.body.message.push_str(&note);
        }
        err.body.hint = Some(note);
    }
    err
}
