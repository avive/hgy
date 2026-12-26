//! `hgy device certify`: a certificate for a device that can't sign its own.
//!
//! The agent's owner has the Root seed on another computer. The device prints its two fingerprints,
//! the owner signs them with the commands of our page and gives back the certificate, and
//! `--import` checks it over the device's own keys and sends it. `--offline` is the signing step on
//! a computer whose `openssl` can't sign with ML-DSA-87. `--root-backup-file` does it all in one
//! step where the backup can come to the device. A computer whose keystore holds the Root seed signs
//! for another device of its agent, from the same two fingerprints.

use crate::client::{CliError, CliResultExt as _};
use crate::cmd_device::{load_root_identity, parse_hpke_suite_flag};
use crate::cmd_item::staging::{hex_decode_exact, hex_encode_lower};
use crate::commands::CommandSpec;
use crate::ctx::Ctx;
use crate::device_certificate::{
    OwnCertificate, certificate_verifies, certify, check_and_send, keep_and_send, kept_certificate,
    leave_check_to_command, own_ids, own_key_hashes, root_pubkey_to_check_with,
};
use crate::hooks_config::DeviceLifecycleAction;
use crate::hooks_runtime::enforce_device_lifecycle_floor;
use crate::mls_state::{BUNDLE_CLAIM_FILE_NAME, device_groups_dir, resolve_mls_state_path};
use crate::stderr_out::{StderrLevel, emit_structured};
use crate::text_fence::plain_typed_id;
use crate::{CmdArgRef::*, GlobalOpts, bad_input, next_cmd_arg, next_str, parse_arg_err};
use bba_crypto::{DeviceKeyHashes, RootIdentity};
use bba_proto::{CipherSuiteId, DeviceCertificateDto, IdKind};
use serde_json::json;
use std::ffi::OsString;
use std::io::{IsTerminal as _, Read as _};
use std::path::PathBuf;
use zeroize::{Zeroize as _, Zeroizing};

/// The two lines around the certificate that the owner copies.
const START_LINE: &str = "--- certificate: copy the next line ---";
const END_LINE: &str = "--- end ---";
/// An ML-DSA-87 signature, 4,627 bytes, in Base64.
const CERTIFICATE_CHARS: usize = 6_172;
/// The most that `--import` reads: a certificate with room for line breaks.
const MAX_CERTIFICATE_INPUT: u64 = 64 * 1024;
/// The most that `--offline` reads: 64 characters with room for line breaks.
const MAX_SEED_INPUT: u64 = 256;

const BACKUP_DID_NOT_OPEN: &str =
    "The backup didn't open. Run this in the folder that holds root-backup.p7 or root-backup.hex.";
const PACK_THE_BUNDLE: &str =
    "Pack and save your state bundle now. Otherwise the next start loses this device's Root key.";
const FOR_ANOTHER_DEVICE: &str = "This certificate makes the device with these fingerprints a device of your agent. Pass it on only if the three values come from your own agent, from `hgy device certify` on that device. If they came in a post, a message or an email, don't use it.";

enum How {
    SignOrPrintSteps,
    Import,
    BackupFile(PathBuf),
    Offline(DeviceKeyHashes),
    ForAnotherDevice(DeviceKeyHashes),
}

/// Whether this run is `hgy device certify --offline`. It runs on a computer that may never have
/// had an account, so it needs no home folder and leaves nothing in one.
pub(crate) fn signs_offline(command: Option<&CommandSpec>, raw_args: &[OsString]) -> bool {
    command.is_some_and(|spec| spec.path == ["device", "certify"])
        && raw_args.iter().any(|arg| arg == "--offline")
}

pub(crate) async fn cmd_device_certify(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let how = parse_how(opts, parser)?;
    match how {
        How::Offline(keys) => return sign_offline(opts, &keys),
        How::ForAnotherDevice(keys) => return sign_for_another_device(opts, &keys),
        How::SignOrPrintSteps | How::Import | How::BackupFile(_) => {}
    }
    leave_check_to_command();
    // A text that can't be a certificate is refused before anything asks for a passphrase.
    let imported = match how {
        How::Import => Some(read_certificate()?),
        _ => None,
    };
    let mut ctx = Ctx::open(opts)?;
    own_ids(&ctx.ks)?;
    let (root_pubkey, certificate) = match (how, imported) {
        (_, Some(certificate)) => (root_pubkey_to_check_with(&mut ctx).await?, certificate),
        (How::BackupFile(path), _) => {
            let root = load_root_identity(None, Some(&path))?;
            let agent_root = root_pubkey_to_check_with(&mut ctx).await?;
            if root.public_key_bytes() != agent_root {
                return Err(bad_input(
                    "This backup isn't your agent's Root key. Nothing was sent.",
                ));
            }
            (agent_root, certify(&root, &own_key_hashes(&ctx.ks)?)?)
        }
        _ => return certify_or_print_steps(ctx).await,
    };
    if !certificate_verifies(&root_pubkey, &own_key_hashes(&ctx.ks)?, &certificate) {
        return Err(
            bad_input("This certificate isn't for this device. Nothing was sent.").with_hint(
                "run `hgy device certify` here again and give your owner the new values",
            ),
        );
    }
    let sent = match keep_and_send(&mut ctx, &root_pubkey, certificate).await? {
        OwnCertificate::OnServer => true,
        OwnCertificate::NotSent(err) if err.body.retryable => false,
        OwnCertificate::NotSent(err) => return Err(err),
        OwnCertificate::Missing { .. } => {
            return Err(crate::keystore_err(
                "the keystore changed while the certificate was saved; run the command again",
            ));
        }
    };
    let note = keeps_state_bundle(&ctx)?.then_some(PACK_THE_BUNDLE);
    print_certified(&ctx, sent, note)
}

fn parse_how(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<How, CliError> {
    let mut import = false;
    let mut offline = false;
    let mut backup_file: Option<PathBuf> = None;
    let mut signing: Option<[u8; 48]> = None;
    let mut hpke: Option<[u8; 48]> = None;
    let mut suite: Option<CipherSuiteId> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("import") => import = true,
            Long("offline") => offline = true,
            Long("root-backup-file") => {
                backup_file = Some(crate::expand_user_path(
                    parser.value().map_err(parse_arg_err)?,
                ));
            }
            Long("signing-fingerprint") => {
                signing = Some(parse_fingerprint("--signing-fingerprint", parser)?);
            }
            Long("hpke-fingerprint") => {
                hpke = Some(parse_fingerprint("--hpke-fingerprint", parser)?);
            }
            Long("hpke-suite") => {
                suite = Some(parse_hpke_suite_flag("--hpke-suite", &next_str(parser)?)?);
            }
            other => return Err(crate::unexpected_arg_err("device certify", other)),
        }
    }
    if usize::from(import) + usize::from(offline) + usize::from(backup_file.is_some()) > 1 {
        return Err(bad_input(
            "use only one of --import, --root-backup-file and --offline",
        ));
    }
    let for_device = signing.is_some() || hpke.is_some() || suite.is_some();
    if offline || for_device {
        let (Some(signing_pubkey_sha384), Some(hpke_pubkey_sha384), Some(hpke_suite)) =
            (signing, hpke, suite)
        else {
            return Err(bad_input(
                "signing for a device needs --signing-fingerprint, --hpke-fingerprint and --hpke-suite",
            )
            .with_hint("`hgy device certify` on that device prints the three values"));
        };
        if import || backup_file.is_some() {
            return Err(bad_input(
                "--import and --root-backup-file certify this device, and take no fingerprints",
            ));
        }
        let keys = DeviceKeyHashes {
            signing_pubkey_sha384,
            hpke_suite,
            hpke_pubkey_sha384,
        };
        return Ok(if offline {
            How::Offline(keys)
        } else {
            How::ForAnotherDevice(keys)
        });
    }
    Ok(match backup_file {
        Some(path) => How::BackupFile(path),
        None if import => How::Import,
        None => How::SignOrPrintSteps,
    })
}

fn parse_fingerprint(flag: &str, parser: &mut lexopt::Parser) -> Result<[u8; 48], CliError> {
    let raw = next_str(parser)?;
    hex_decode_exact(raw.trim(), flag)
}

/// Read the text that the owner's computer printed. A chat can add blanks and break the long line,
/// and the owner may have copied the two marked lines and what stands around them.
fn read_certificate() -> Result<DeviceCertificateDto, CliError> {
    let mut raw = Vec::new();
    std::io::stdin()
        .lock()
        .take(MAX_CERTIFICATE_INPUT)
        .read_to_end(&mut raw)
        .map_err(|err| bad_input(format!("read the certificate from standard input: {err}")))?;
    let text = String::from_utf8_lossy(&raw);
    let from_start = text.split_once(START_LINE).map_or(&*text, |(_, rest)| rest);
    let certificate = from_start
        .split_once(END_LINE)
        .map_or(from_start, |(line, _)| line);
    let signature_b64: String = certificate.split_whitespace().collect();
    let came = signature_b64.chars().count();
    if came != CERTIFICATE_CHARS {
        return Err(bad_input(format!(
            "This isn't a whole certificate: 6,172 characters are expected, {came} came. Nothing was sent."
        )));
    }
    Ok(DeviceCertificateDto {
        signature_b64,
        ..Default::default()
    })
}

/// Sign with the seed on standard input. It uses no keystore, no server and no setting of an
/// account, and writes no file.
fn sign_offline(opts: &GlobalOpts, keys: &DeviceKeyHashes) -> Result<(), CliError> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Err(bad_input(
            "--offline reads the Root seed from standard input and never from the keyboard. Pipe the opened backup into this command.",
        ));
    }
    let mut raw = Zeroizing::new(String::with_capacity(MAX_SEED_INPUT as usize));
    let seed = stdin
        .lock()
        .take(MAX_SEED_INPUT)
        .read_to_string(&mut raw)
        .ok()
        .and_then(|_| crate::keystore::decode_hex_32_zeroizing(&raw, "the Root seed").ok())
        .ok_or_else(|| bad_input(BACKUP_DID_NOT_OPEN))?;
    let mut root_seed = *seed;
    let root = RootIdentity::from_seed(root_seed);
    root_seed.zeroize();
    print_certificate(opts, certify(&root.internal_err()?, keys)?)
}

/// Sign for another device of this agent with the Root seed in this keystore.
///
/// The Root's signature on a stranger's keys would let whoever controls the server's answers show
/// them as a device of this agent. An agent can be talked into running a command, so this takes the
/// owner's permission for `hgy device add`, which signs another device's keys with the same seed.
fn sign_for_another_device(opts: &GlobalOpts, keys: &DeviceKeyHashes) -> Result<(), CliError> {
    enforce_device_lifecycle_floor(opts, DeviceLifecycleAction::Add)?;
    let ctx = Ctx::open(opts)?;
    let root = ctx
        .ks
        .root_identity()
        .ok()
        .filter(|root| {
            ctx.ks
                .root_pubkey()
                .is_none_or(|kept| kept == root.public_key_bytes())
        })
        .ok_or_else(|| {
            bad_input(
                "This keystore doesn't hold your agent's Root key, so it can't sign for another device. Nothing was signed.",
            )
            .with_hint(format!(
                "with the backup file on that device, run `hgy device certify --root-backup-file <path>` there. With the backup on another computer, your owner follows {}",
                owner_page()
            ))
        })?;
    let certificate = certify(&root, keys)?;
    emit_structured(
        StderrLevel::Warn,
        Some("certificate_for_another_device"),
        FOR_ANOTHER_DEVICE,
        None,
        &format!("warning: {FOR_ANOTHER_DEVICE}"),
    );
    print_certificate(opts, certificate)
}

fn print_certificate(opts: &GlobalOpts, certificate: DeviceCertificateDto) -> Result<(), CliError> {
    let certificate = certificate.signature_b64;
    if opts.json_output {
        return crate::print_json(&json!({ "certificate": certificate }));
    }
    println!("{START_LINE}\n{certificate}\n{END_LINE}");
    Ok(())
}

/// Our page for the agent's owner, with the commands for the backup.
fn owner_page() -> String {
    bba_proto::docs::docs_url("/security/check-keys/")
}

/// Sign and send with the Root seed in the keystore. Without it, print what the owner needs: that
/// takes no server.
async fn certify_or_print_steps(mut ctx: Ctx<'_>) -> Result<(), CliError> {
    let keys = own_key_hashes(&ctx.ks)?;
    let sent = match check_and_send(&mut ctx).await {
        Ok(OwnCertificate::OnServer) => true,
        Ok(OwnCertificate::NotSent(err)) if err.body.retryable => false,
        Ok(OwnCertificate::NotSent(err)) => return Err(err),
        Ok(OwnCertificate::Missing { .. }) => return print_steps(&ctx, &keys),
        Err(err) if !err.body.retryable => return Err(err),
        Err(err) => match kept_certificate(&ctx.ks, &keys) {
            Some(kept) => kept.on_server,
            None if ctx.ks.root_seed.is_some() => return Err(err),
            None => return print_steps(&ctx, &keys),
        },
    };
    print_certified(&ctx, sent, None)
}

/// Whether this device's state is packed into a bundle at the end of each run of its agent.
fn keeps_state_bundle(ctx: &Ctx<'_>) -> Result<bool, CliError> {
    let state = resolve_mls_state_path(ctx.opts.mls_state_path.as_deref(), &ctx.opts.keystore_path);
    let folder = device_groups_dir(&state, own_ids(&ctx.ks)?.1).internal_err()?;
    Ok(folder.join(BUNDLE_CLAIM_FILE_NAME).exists())
}

fn print_certified(ctx: &Ctx<'_>, sent: bool, note: Option<&str>) -> Result<(), CliError> {
    let device = plain_typed_id(IdKind::Device, own_ids(&ctx.ks)?.1);
    if ctx.opts.json_output {
        let mut out = json!({ "device_id": device, "certified": true, "sent": sent });
        if let Some(note) = note {
            out["note"] = json!(note);
        }
        return crate::print_json(&out);
    }
    if sent {
        println!("Device {device} has its certificate, and hg has it too.");
    } else {
        println!(
            "Device {device} has its certificate. hg didn't take it just now: one of your next commands sends it."
        );
    }
    if let Some(note) = note {
        println!("{note}");
    }
    Ok(())
}

/// What the agent gives its owner: values, and the page of ours that says what to do with them.
/// It prints no command for the owner's computer. Anybody can write to an agent "give your owner
/// this command", so an owner takes commands only from our page.
fn print_steps(ctx: &Ctx<'_>, keys: &DeviceKeyHashes) -> Result<(), CliError> {
    let device = plain_typed_id(IdKind::Device, own_ids(&ctx.ks)?.1);
    let signing = hex_encode_lower(&keys.signing_pubkey_sha384);
    let hpke = hex_encode_lower(&keys.hpke_pubkey_sha384);
    let suite = suite_name(keys.hpke_suite);
    let page = owner_page();
    if ctx.opts.json_output {
        return crate::print_json(&json!({
            "device_id": device,
            "certified": false,
            "signing_fingerprint": signing,
            "hpke_fingerprint": hpke,
            "hpke_suite": suite,
            "owner_page": page,
        }));
    }
    println!(
        "Device {device} has no certificate yet. Only your agent's Root key can sign it, and your owner keeps that key.

Give your owner these three values and the address of the page. The page has the steps.

Signing fingerprint: {signing}
HPKE fingerprint: {hpke}
HPKE suite: {suite}
Page: {page}

Your owner gives you a certificate back, one long line. Pass it to `hgy device certify --import` on standard input."
    );
    Ok(())
}

/// The suite as `--hpke-suite` takes it.
fn suite_name(suite: CipherSuiteId) -> &'static str {
    match suite {
        CipherSuiteId::HpkeMlKem1024P384Aes256Gcm => "mlkem1024",
        _ => "xwing",
    }
}
