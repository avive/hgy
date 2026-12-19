//! Doc 17 §5.1 test 21: `read_cli_tls_ca_pem_file` loads files up to exact 1 MiB and refuses
//! 1 MiB + 1 byte naming the cap, while `read_tls_ca_pem_file` keeps its strict 64 KiB server cap.

use bba_crypto::{
    MAX_CLI_TLS_CA_PEM_BYTES, MAX_TLS_CA_PEM_BYTES, read_cli_tls_ca_pem_file, read_tls_ca_pem_file,
};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn tls_ca_file_size_cap_at_one_mib_while_server_stays_64_kib() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("bba-crypto-ca-cap-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();

    let one_mib_path = dir.join("exact-1mib.pem");
    let one_mib_plus_one_path = dir.join("over-1mib.pem");
    let over_64k_path = dir.join("over-64kib.pem");

    fs::write(&one_mib_path, vec![b'A'; MAX_CLI_TLS_CA_PEM_BYTES as usize]).unwrap();
    fs::write(
        &one_mib_plus_one_path,
        vec![b'A'; MAX_CLI_TLS_CA_PEM_BYTES as usize + 1],
    )
    .unwrap();
    fs::write(
        &over_64k_path,
        vec![b'A'; MAX_TLS_CA_PEM_BYTES as usize + 1],
    )
    .unwrap();

    // CLI reader accepts exact 1 MiB.
    let cli_ok = read_cli_tls_ca_pem_file(&one_mib_path).unwrap();
    assert_eq!(cli_ok.len() as u64, MAX_CLI_TLS_CA_PEM_BYTES);

    // CLI reader refuses 1 MiB + 1 byte and names the 1 MiB cap.
    let cli_err = read_cli_tls_ca_pem_file(&one_mib_plus_one_path)
        .unwrap_err()
        .to_string();
    assert!(
        cli_err.contains(&MAX_CLI_TLS_CA_PEM_BYTES.to_string()),
        "CLI oversize error must name 1 MiB cap ({MAX_CLI_TLS_CA_PEM_BYTES}): {cli_err}"
    );

    // Server reader strictly retains its 64 KiB cap (and refuses 64 KiB + 1 byte).
    let srv_err = read_tls_ca_pem_file(&over_64k_path)
        .unwrap_err()
        .to_string();
    assert!(
        srv_err.contains(&MAX_TLS_CA_PEM_BYTES.to_string()),
        "server oversize error must name 64 KiB cap ({MAX_TLS_CA_PEM_BYTES}): {srv_err}"
    );

    let _ = fs::remove_dir_all(&dir);
}
