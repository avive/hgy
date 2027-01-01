pub mod blocking_pool;
pub mod callback_capture;
pub mod certified_keystore;
pub mod connect_proxy_double;
pub mod fence;
pub mod files;
pub mod following;
pub mod http1;
pub mod https_test_server;
pub mod intercepting_proxy_double;
pub mod market_relay_mock;
pub mod owned_group;
pub mod run;
pub mod sender_statements;
pub mod settings_slots;
pub mod shown_keys;
pub mod signed_group;
pub mod signed_rows;
pub mod unread_mock_server;
pub mod upgrade_release_server;

/// Format a Unix millisecond timestamp as ISO 8601 UTC to the second (`YYYY-MM-DDTHH:MM:SSZ`),
/// matching `hgy`'s plain-text `HeaderLine::ts` rendering.
pub fn iso8601_utc_ms(ms: u64) -> String {
    let secs = ms / 1_000;
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}
