//! Shared PQ TLS 1.3 release server double and signed production-layout archive builders for
//! `hgy upgrade` end-to-end tests (`docs/design/17-agent-computers.md` §5.1 tests 69–85).

#![allow(
    dead_code,
    reason = "shared release server double and fixture helpers used across upgrade E2E test suites"
)]
#![allow(
    clippy::expect_used,
    reason = "test-only tar/gzip fixture builders fail loudly on setup error"
)]

use super::https_test_server::{
    ExtraHttpResponse, HttpsTestServer, HttpsTestServerConfig, RecordedHttpRequest,
    Transient503Route, write_private_file,
};
use bba_crypto::{RootIdentity, sha384, sign_release_checksums_v1};
use bba_proto::b64_encode;
use flate2::Compression;
use flate2::write::GzEncoder;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use tokio::process::Command;

/// All four release targets built by `open/scripts/release-build.sh`.
pub const RELEASE_TARGETS: [&str; 4] = [
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
];

/// Return the canonical release target triple matching the running `hgy` binary build.
pub const fn current_release_target() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "x86_64-unknown-linux-musl"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "aarch64-unknown-linux-musl"
    }
}

pub fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Encode a raw 2,592-byte ML-DSA-87 public key in the exact PEM layout used by `RELEASE_SIGNING_KEY.pub`.
pub fn encode_release_pubkey_pem(raw_pk: &[u8]) -> String {
    let b64 = b64_encode(raw_pk);
    let mut out = String::from(
        "# Hyperground Test Release Signing Key\n-----BEGIN ML-DSA-87 PUBLIC KEY-----\n",
    );
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str("-----END ML-DSA-87 PUBLIC KEY-----\n");
    out
}

/// Build an executable POSIX `/bin/sh` test binary responding cleanly to `version --json` with
/// `"cli_version": "<semver>"`. When `pad_incompressible_bytes > 0`, appends high-entropy `#`
/// comment lines so `.tar.gz` compresses to roughly `pad_incompressible_bytes` (> 14 MiB).
pub fn build_version_echo_script(semver: &str, pad_incompressible_bytes: usize) -> Vec<u8> {
    let header = format!(
        "#!/bin/sh\nif [ \"$1\" = \"version\" ] && [ \"$2\" = \"--json\" ]; then\n  printf '{{\"cli_version\":\"%s\",\"api_version\":\"v1\"}}\\n' '{semver}'\n  exit 0\nfi\nexit 0\n"
    );
    let mut out = Vec::with_capacity(header.len() + pad_incompressible_bytes + 1024);
    out.extend_from_slice(header.as_bytes());
    if pad_incompressible_bytes > 0 {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut written = 0usize;
        while written < pad_incompressible_bytes {
            out.extend_from_slice(b"# ");
            written += 2;
            for _ in 0..64 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let idx = ((state >> 24) & 63) as usize;
                out.push(ALPHABET[idx]);
                written += 1;
            }
            out.push(b'\n');
            written += 1;
        }
    }
    out
}

/// Build a canonical 3-member production-layout release tarball (`hgy-<version>-<target>/`, `hgy`,
/// `RELEASE_SIGNING_KEY.pub`, `SKILL.md`).
pub fn build_production_tar_gz(
    version_tag: &str,
    target: &str,
    hgy_bin: &[u8],
    pubkey_pem: &[u8],
    skill_md: &[u8],
) -> Vec<u8> {
    let encoder = GzEncoder::new(Vec::new(), Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    let prefix = format!("hgy-{version_tag}-{target}");

    let mut dir_hdr = tar::Header::new_ustar();
    dir_hdr.set_entry_type(tar::EntryType::Directory);
    dir_hdr.set_size(0);
    dir_hdr.set_mode(0o755);
    dir_hdr.set_mtime(1_765_000_000);
    builder
        .append_data(&mut dir_hdr, format!("{prefix}/"), &[][..])
        .expect("append root dir");

    append_regular_tar_member(&mut builder, &format!("{prefix}/hgy"), hgy_bin, 0o755);
    append_regular_tar_member(
        &mut builder,
        &format!("{prefix}/RELEASE_SIGNING_KEY.pub"),
        pubkey_pem,
        0o644,
    );
    append_regular_tar_member(&mut builder, &format!("{prefix}/SKILL.md"), skill_md, 0o644);

    let encoder = builder.into_inner().expect("finish tar");
    encoder.finish().expect("finish gzip")
}

fn append_regular_tar_member<W: std::io::Write>(
    builder: &mut tar::Builder<W>,
    path: &str,
    data: &[u8],
    mode: u32,
) {
    let mut hdr = tar::Header::new_ustar();
    hdr.set_entry_type(tar::EntryType::Regular);
    hdr.set_size(data.len() as u64);
    hdr.set_mode(mode);
    hdr.set_mtime(1_765_000_000);
    builder
        .append_data(&mut hdr, path, data)
        .expect("append regular tar member");
}

/// Hostile archive fixtures for Test 74.
#[derive(Debug, Clone, Copy)]
pub enum HostileArchiveKind {
    Symlink,
    Hardlink,
    DotDotTraversal,
    AbsolutePath,
    DuplicateHgy,
    OutsidePrefixExtraFile,
    DuplicateExtraFile,
    OversizeExtraMember,
    GzipBombOver130Mib,
    GnuLongNameOverride,
    PaxPathOverride,
    NonZeroTrailingData,
}

/// Build a tarball matching `open/scripts/release-build.sh`'s GNU tar header layout (GNU
/// `ustar  \0` magic, no GNU/PAX extension records, 10 KiB zero-padded record blocking) so tests
/// directly verify compatibility with `entries().raw(true)`.
pub fn build_gnu_release_tar_gz(
    version_tag: &str,
    target: &str,
    hgy_bin: &[u8],
    pubkey_pem: &[u8],
    skill_md: &[u8],
) -> Vec<u8> {
    let encoder = GzEncoder::new(Vec::new(), Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    let prefix = format!("hgy-{version_tag}-{target}");

    let append_gnu_member =
        |b: &mut tar::Builder<_>, name: &str, etype: tar::EntryType, mode: u32, data: &[u8]| {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(etype);
            hdr.set_size(data.len() as u64);
            hdr.set_mode(mode);
            hdr.set_mtime(1_765_000_000);
            b.append_data(&mut hdr, name, data)
                .expect("append gnu member");
        };

    append_gnu_member(
        &mut builder,
        &format!("{prefix}/"),
        tar::EntryType::Directory,
        0o755,
        &[],
    );
    append_gnu_member(
        &mut builder,
        &format!("{prefix}/RELEASE_SIGNING_KEY.pub"),
        tar::EntryType::Regular,
        0o644,
        pubkey_pem,
    );
    append_gnu_member(
        &mut builder,
        &format!("{prefix}/SKILL.md"),
        tar::EntryType::Regular,
        0o644,
        skill_md,
    );
    append_gnu_member(
        &mut builder,
        &format!("{prefix}/hgy"),
        tar::EntryType::Regular,
        0o755,
        hgy_bin,
    );

    let mut encoder = builder.into_inner().expect("finish gnu tar");
    // Append additional zero padding mimicking GNU tar's 20-block (10 KiB) blocking factor.
    encoder
        .write_all(&[0u8; 4096])
        .expect("append zero record padding");
    encoder.finish().expect("finish gnu gzip")
}

/// Write a raw POSIX 512-byte ustar header block bypassing `tar::Builder`'s path sanitization so
/// hostile `..` and `/absolute` paths can be placed inside real tarballs in tests.
fn encode_raw_ustar_header(
    raw_name: &str,
    typeflag: u8,
    size: u64,
    mode: u32,
    linkname: Option<&str>,
) -> [u8; 512] {
    let mut block = [0u8; 512];
    let name_bytes = raw_name.as_bytes();
    assert!(name_bytes.len() <= 100);
    block[..name_bytes.len()].copy_from_slice(name_bytes);
    write_octal_field(&mut block[100..108], mode as u64);
    write_octal_field(&mut block[108..116], 0);
    write_octal_field(&mut block[116..124], 0);
    write_octal_field_u64(&mut block[124..136], size);
    write_octal_field_u64(&mut block[136..148], 1_765_000_000);
    block[148..156].fill(b' ');
    block[156] = typeflag;
    if let Some(ln) = linkname {
        let ln_b = ln.as_bytes();
        assert!(ln_b.len() <= 100);
        block[157..157 + ln_b.len()].copy_from_slice(ln_b);
    }
    block[257..263].copy_from_slice(b"ustar\0");
    block[263..265].copy_from_slice(b"00");
    let cksum: u32 = block.iter().map(|&b| u32::from(b)).sum();
    let cksum_str = format!("{cksum:06o}\0 ");
    block[148..156].copy_from_slice(cksum_str.as_bytes());
    block
}

fn write_octal_field(dst: &mut [u8], val: u64) {
    let width = dst.len() - 1;
    let s = format!("{val:0width$o}", width = width);
    dst[..width].copy_from_slice(&s.as_bytes()[s.len() - width..]);
    dst[width] = 0;
}

fn write_octal_field_u64(dst: &mut [u8], val: u64) {
    let width = dst.len() - 1;
    let s = format!("{val:0width$o}", width = width);
    dst[..width].copy_from_slice(&s.as_bytes()[s.len() - width..]);
    dst[width] = b' ';
}

/// Construct a `.tar.gz` archive containing the requested hostile structure for Test 74.
pub fn build_hostile_tar_gz(
    kind: HostileArchiveKind,
    version_tag: &str,
    target: &str,
    hgy_bin: &[u8],
) -> Vec<u8> {
    let prefix = format!("hgy-{version_tag}-{target}");
    match kind {
        HostileArchiveKind::Symlink => {
            let encoder = GzEncoder::new(Vec::new(), Compression::fast());
            let mut builder = tar::Builder::new(encoder);
            append_regular_tar_member(&mut builder, &format!("{prefix}/hgy"), hgy_bin, 0o755);
            let mut hdr = tar::Header::new_ustar();
            hdr.set_entry_type(tar::EntryType::Symlink);
            hdr.set_size(0);
            hdr.set_mode(0o777);
            builder
                .append_link(&mut hdr, format!("{prefix}/evil"), "/etc/passwd")
                .expect("append symlink");
            builder.into_inner().expect("tar").finish().expect("gz")
        }
        HostileArchiveKind::Hardlink => {
            let encoder = GzEncoder::new(Vec::new(), Compression::fast());
            let mut builder = tar::Builder::new(encoder);
            append_regular_tar_member(&mut builder, &format!("{prefix}/hgy"), hgy_bin, 0o755);
            let mut hdr = tar::Header::new_ustar();
            hdr.set_entry_type(tar::EntryType::Link);
            hdr.set_size(0);
            hdr.set_mode(0o755);
            builder
                .append_link(&mut hdr, format!("{prefix}/hard"), format!("{prefix}/hgy"))
                .expect("append hardlink");
            builder.into_inner().expect("tar").finish().expect("gz")
        }
        HostileArchiveKind::DotDotTraversal => {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
            let hdr = encode_raw_ustar_header(&format!("{prefix}/../evil"), b'0', 4, 0o644, None);
            encoder.write_all(&hdr).expect("hdr");
            let mut data = [0u8; 512];
            data[..4].copy_from_slice(b"evil");
            encoder.write_all(&data).expect("data");
            encoder.write_all(&[0u8; 1024]).expect("eof");
            encoder.finish().expect("gz")
        }
        HostileArchiveKind::AbsolutePath => {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
            let hdr = encode_raw_ustar_header("/tmp/evil-hgy", b'0', 4, 0o644, None);
            encoder.write_all(&hdr).expect("hdr");
            let mut data = [0u8; 512];
            data[..4].copy_from_slice(b"evil");
            encoder.write_all(&data).expect("data");
            encoder.write_all(&[0u8; 1024]).expect("eof");
            encoder.finish().expect("gz")
        }
        HostileArchiveKind::DuplicateHgy => {
            let encoder = GzEncoder::new(Vec::new(), Compression::fast());
            let mut builder = tar::Builder::new(encoder);
            append_regular_tar_member(&mut builder, &format!("{prefix}/hgy"), hgy_bin, 0o755);
            append_regular_tar_member(&mut builder, &format!("{prefix}/hgy"), hgy_bin, 0o755);
            builder.into_inner().expect("tar").finish().expect("gz")
        }
        HostileArchiveKind::OutsidePrefixExtraFile => {
            let encoder = GzEncoder::new(Vec::new(), Compression::fast());
            let mut builder = tar::Builder::new(encoder);
            append_regular_tar_member(&mut builder, &format!("{prefix}/hgy"), hgy_bin, 0o755);
            append_regular_tar_member(
                &mut builder,
                "outside-prefix/README.txt",
                b"unexpected",
                0o644,
            );
            builder.into_inner().expect("tar").finish().expect("gz")
        }
        HostileArchiveKind::DuplicateExtraFile => {
            let encoder = GzEncoder::new(Vec::new(), Compression::fast());
            let mut builder = tar::Builder::new(encoder);
            append_regular_tar_member(&mut builder, &format!("{prefix}/hgy"), hgy_bin, 0o755);
            append_regular_tar_member(&mut builder, &format!("{prefix}/README.md"), b"one", 0o644);
            append_regular_tar_member(&mut builder, &format!("{prefix}/README.md"), b"two", 0o644);
            builder.into_inner().expect("tar").finish().expect("gz")
        }
        HostileArchiveKind::OversizeExtraMember => {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
            let hdr_bin = encode_raw_ustar_header(
                &format!("{prefix}/hgy"),
                b'0',
                hgy_bin.len() as u64,
                0o755,
                None,
            );
            encoder.write_all(&hdr_bin).expect("hdr bin");
            encoder.write_all(hgy_bin).expect("bin");
            let rem = (512 - (hgy_bin.len() % 512)) % 512;
            if rem > 0 {
                encoder.write_all(&vec![0u8; rem]).expect("pad");
            }
            // Extra member declaring > 16 MiB (17 MiB) so archive parser refuses before allocating.
            let hdr_big = encode_raw_ustar_header(
                &format!("{prefix}/oversize.bin"),
                b'0',
                17 * 1024 * 1024,
                0o644,
                None,
            );
            encoder.write_all(&hdr_big).expect("hdr big");
            encoder.write_all(&[0u8; 1024]).expect("eof");
            encoder.finish().expect("gz")
        }
        HostileArchiveKind::GzipBombOver130Mib => {
            // Valid small archive header followed by > 132 MiB of zero blocks compressed by gzip
            // into ~135 KiB so download is instant while decompressed stream exceeds 130 MiB.
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
            let hdr = encode_raw_ustar_header(
                &format!("{prefix}/hgy"),
                b'0',
                hgy_bin.len() as u64,
                0o755,
                None,
            );
            encoder.write_all(&hdr).expect("hdr");
            encoder.write_all(hgy_bin).expect("bin");
            let rem = (512 - (hgy_bin.len() % 512)) % 512;
            if rem > 0 {
                encoder.write_all(&vec![0u8; rem]).expect("pad");
            }
            let zero_chunk = vec![0u8; 1024 * 1024];
            for _ in 0..134 {
                encoder.write_all(&zero_chunk).expect("bomb zero mib");
            }
            encoder.finish().expect("gz")
        }
        HostileArchiveKind::GnuLongNameOverride => {
            // GNU LongName ('L') record overriding the following member path to `evil`, while the
            // regular header itself pretends to be the allowed `{prefix}/hgy` path.
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
            let override_path = format!("{prefix}/evil\0");
            let long_hdr = encode_raw_ustar_header(
                "././@LongLink",
                b'L',
                override_path.len() as u64,
                0o644,
                None,
            );
            encoder.write_all(&long_hdr).expect("long hdr");
            let mut long_block = [0u8; 512];
            long_block[..override_path.len()].copy_from_slice(override_path.as_bytes());
            encoder.write_all(&long_block).expect("long data");

            let hdr = encode_raw_ustar_header(
                &format!("{prefix}/hgy"),
                b'0',
                hgy_bin.len() as u64,
                0o755,
                None,
            );
            encoder.write_all(&hdr).expect("hdr");
            encoder.write_all(hgy_bin).expect("bin");
            let rem = (512 - (hgy_bin.len() % 512)) % 512;
            if rem > 0 {
                encoder.write_all(&vec![0u8; rem]).expect("pad");
            }
            encoder.write_all(&[0u8; 1024]).expect("eof");
            encoder.finish().expect("gz")
        }
        HostileArchiveKind::PaxPathOverride => {
            // PAX extended header ('x') specifying `path={prefix}/evil` while the regular member
            // header itself claims `{prefix}/hgy`.
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
            let kv = format!("path={prefix}/evil\n");
            let mut pax_rec_len = kv.len() + 2;
            let mut pax_rec = format!("{pax_rec_len} {kv}");
            if pax_rec.len() != pax_rec_len {
                pax_rec_len = kv.len() + pax_rec_len.to_string().len() + 1;
                pax_rec = format!("{pax_rec_len} {kv}");
            }
            let pax_hdr = encode_raw_ustar_header(
                &format!("{prefix}/PaxHeader"),
                b'x',
                pax_rec.len() as u64,
                0o644,
                None,
            );
            encoder.write_all(&pax_hdr).expect("pax hdr");
            let mut pax_block = [0u8; 512];
            pax_block[..pax_rec.len()].copy_from_slice(pax_rec.as_bytes());
            encoder.write_all(&pax_block).expect("pax data");

            let hdr = encode_raw_ustar_header(
                &format!("{prefix}/hgy"),
                b'0',
                hgy_bin.len() as u64,
                0o755,
                None,
            );
            encoder.write_all(&hdr).expect("hdr");
            encoder.write_all(hgy_bin).expect("bin");
            let rem = (512 - (hgy_bin.len() % 512)) % 512;
            if rem > 0 {
                encoder.write_all(&vec![0u8; rem]).expect("pad");
            }
            encoder.write_all(&[0u8; 1024]).expect("eof");
            encoder.finish().expect("gz")
        }
        HostileArchiveKind::NonZeroTrailingData => {
            // Valid `hgy` member + single zero EOF block + non-zero trailing garbage block.
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
            let hdr = encode_raw_ustar_header(
                &format!("{prefix}/hgy"),
                b'0',
                hgy_bin.len() as u64,
                0o755,
                None,
            );
            encoder.write_all(&hdr).expect("hdr");
            encoder.write_all(hgy_bin).expect("bin");
            let rem = (512 - (hgy_bin.len() % 512)) % 512;
            if rem > 0 {
                encoder.write_all(&vec![0u8; rem]).expect("pad");
            }
            encoder
                .write_all(&[0u8; 512])
                .expect("first eof zero block");
            let mut garbage = [0u8; 512];
            garbage[..16].copy_from_slice(b"trailing-garbage");
            encoder.write_all(&garbage).expect("non-zero tail");
            encoder.finish().expect("gz")
        }
    }
}

/// Complete configurable release server fixture for `hgy upgrade` E2E tests.
pub struct UpgradeReleaseServer {
    pub https: HttpsTestServer,
    pub pubkey_pem_path: PathBuf,
    pub version_tag: String,
    pub sums_sha384: String,
    pub archive_sha384: String,
    pub archive_bytes_len: usize,
}

pub struct UpgradeReleaseConfig {
    /// Target version tag hosted under `/hgy/<version_tag>/` (e.g. `"v9.9.9"`).
    pub version_tag: String,
    /// `hgy_latest` advertised in `GET /v1` body and `Hgy-Latest-Version` header (`None` derives from `version_tag`).
    pub hgy_latest_override: Option<String>,
    /// `Hgy-Min-Version` response header override.
    pub hgy_min_compatible_override: Option<String>,
    /// Raw executable bytes packed at `hgy-<version>-<target>/hgy` (`None` builds default version echo script).
    pub custom_hgy_bytes: Option<Vec<u8>>,
    /// Pad the echo script with incompressible comments to make `.tar.gz` exceed 14 MiB (Test 85).
    pub pad_incompressible_bytes: usize,
    /// Replace the valid tarball with custom bytes (keeping `SHA384SUMS` signed unless tampered).
    pub override_archive_bytes: Option<Vec<u8>>,
    /// Replace the archive checksum line inside `SHA384SUMS` with a wrong digest BEFORE signing (Test 73).
    pub wrong_archive_hash: bool,
    /// Corrupt `SHA384SUMS.mldsa87.sig` after signing (Test 72).
    pub corrupt_signature: bool,
    /// Optional transient `503` sequence routes checked before `custom_routes`.
    pub transient_503_routes: Vec<Transient503Route>,
    /// Optional hostile response on exact route (`(path, ExtraHttpResponse)`), applied on top of generated routes.
    pub route_overrides: Vec<(String, ExtraHttpResponse)>,
    /// Omit hosting the `/hgy/<version_tag>/*` release files (leaving `/v1` up for Test 79 `404`).
    pub omit_release_routes: bool,
    /// Optional SSE delay & bearer for Test 80 overlap testing.
    pub expected_bearer: Option<String>,
    pub sse_delay_before_close_ms: Option<u64>,
    pub sse_body: Vec<u8>,
}

impl Default for UpgradeReleaseConfig {
    fn default() -> Self {
        Self {
            version_tag: "v9.9.9".to_string(),
            hgy_latest_override: None,
            hgy_min_compatible_override: None,
            custom_hgy_bytes: None,
            pad_incompressible_bytes: 0,
            override_archive_bytes: None,
            wrong_archive_hash: false,
            corrupt_signature: false,
            transient_503_routes: Vec::new(),
            route_overrides: Vec::new(),
            omit_release_routes: false,
            expected_bearer: None,
            sse_delay_before_close_ms: None,
            sse_body: Vec::new(),
        }
    }
}

impl UpgradeReleaseServer {
    pub async fn start(
        ca_dir: &Path,
        cfg: UpgradeReleaseConfig,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let ver_semver = cfg
            .version_tag
            .strip_prefix('v')
            .unwrap_or(&cfg.version_tag)
            .to_string();
        let identity = RootIdentity::generate()?;
        let pubkey_pem = encode_release_pubkey_pem(identity.public_key_bytes());
        let pubkey_pem_path = ca_dir.join("test-release-signing-key.pub");
        write_private_file(&pubkey_pem_path, pubkey_pem.as_bytes())?;

        let hgy_bin = cfg.custom_hgy_bytes.unwrap_or_else(|| {
            build_version_echo_script(&ver_semver, cfg.pad_incompressible_bytes)
        });
        let skill_md = b"# Hyperground CLI\n\nMinimal test skill guide.\n";
        let install_sh = b"#!/bin/sh\necho install\n";

        let host_target = current_release_target();
        let mut custom_routes: Vec<(String, String, ExtraHttpResponse)> = Vec::new();
        let mut sums_lines: Vec<String> = Vec::new();
        let mut host_archive_sha384 = String::new();
        let mut host_archive_bytes_len = 0usize;

        for target in RELEASE_TARGETS {
            let archive_name = format!("hgy-{}-{target}.tar.gz", cfg.version_tag);
            let archive_bytes = if target == host_target {
                if let Some(ref custom_tar) = cfg.override_archive_bytes {
                    custom_tar.clone()
                } else {
                    build_production_tar_gz(
                        &cfg.version_tag,
                        target,
                        &hgy_bin,
                        pubkey_pem.as_bytes(),
                        skill_md,
                    )
                }
            } else {
                build_production_tar_gz(
                    &cfg.version_tag,
                    target,
                    b"#!/bin/sh\nexit 0\n",
                    pubkey_pem.as_bytes(),
                    skill_md,
                )
            };
            let actual_hex = hex_lower(&sha384(&archive_bytes));
            let listed_hex = if target == host_target && cfg.wrong_archive_hash {
                let flipped = if actual_hex.starts_with('0') {
                    "1"
                } else {
                    "0"
                };
                format!("{flipped}{}", &actual_hex[1..])
            } else {
                actual_hex.clone()
            };
            if target == host_target {
                host_archive_sha384 = actual_hex;
                host_archive_bytes_len = archive_bytes.len();
            }
            sums_lines.push(format!("{listed_hex}  {archive_name}"));
            if !cfg.omit_release_routes {
                custom_routes.push((
                    "GET".to_string(),
                    format!("/hgy/{}/{archive_name}", cfg.version_tag),
                    ExtraHttpResponse {
                        status_line: "200 OK".to_string(),
                        content_type: "application/gzip".to_string(),
                        body: archive_bytes,
                        ..ExtraHttpResponse::default()
                    },
                ));
            }
        }

        for (extra_name, extra_bytes, ct) in [
            ("install.sh", install_sh.as_slice(), "text/x-shellscript"),
            ("SKILL.md", skill_md.as_slice(), "text/markdown"),
            (
                "RELEASE_SIGNING_KEY.pub",
                pubkey_pem.as_bytes(),
                "text/plain; charset=utf-8",
            ),
        ] {
            let digest = hex_lower(&sha384(extra_bytes));
            sums_lines.push(format!("{digest}  {extra_name}"));
            if !cfg.omit_release_routes {
                custom_routes.push((
                    "GET".to_string(),
                    format!("/hgy/{}/{extra_name}", cfg.version_tag),
                    ExtraHttpResponse {
                        status_line: "200 OK".to_string(),
                        content_type: ct.to_string(),
                        body: extra_bytes.to_vec(),
                        ..ExtraHttpResponse::default()
                    },
                ));
            }
        }

        sums_lines.sort_by(|a, b| {
            let af = a.split_once("  ").map_or("", |(_, f)| f);
            let bf = b.split_once("  ").map_or("", |(_, f)| f);
            af.cmp(bf)
        });
        let sums_text = format!("{}\n", sums_lines.join("\n"));
        let sums_bytes = sums_text.into_bytes();
        let sums_sha384 = hex_lower(&sha384(&sums_bytes));

        let mut sig_bytes = sign_release_checksums_v1(&identity, &cfg.version_tag, &sums_bytes)?;
        if cfg.corrupt_signature {
            sig_bytes[0] ^= 0xFF;
        }
        let mut sig_text = b64_encode(&sig_bytes);
        sig_text.push('\n');

        if !cfg.omit_release_routes {
            custom_routes.push((
                "GET".to_string(),
                format!("/hgy/{}/SHA384SUMS", cfg.version_tag),
                ExtraHttpResponse {
                    status_line: "200 OK".to_string(),
                    content_type: "text/plain; charset=utf-8".to_string(),
                    body: sums_bytes,
                    ..ExtraHttpResponse::default()
                },
            ));
            custom_routes.push((
                "GET".to_string(),
                format!("/hgy/{}/SHA384SUMS.mldsa87.sig", cfg.version_tag),
                ExtraHttpResponse {
                    status_line: "200 OK".to_string(),
                    content_type: "text/plain; charset=utf-8".to_string(),
                    body: sig_text.into_bytes(),
                    ..ExtraHttpResponse::default()
                },
            ));
        }

        // Apply caller route overrides ahead of defaults so overrides take precedence.
        let mut merged_routes: Vec<(String, String, ExtraHttpResponse)> = cfg
            .route_overrides
            .into_iter()
            .map(|(p, r)| ("GET".to_string(), p, r))
            .collect();
        merged_routes.extend(custom_routes);

        let https = HttpsTestServer::start(
            ca_dir,
            HttpsTestServerConfig {
                hgy_latest_override: Some(cfg.hgy_latest_override.unwrap_or(ver_semver)),
                hgy_min_compatible_override: cfg.hgy_min_compatible_override,
                transient_503_routes: cfg.transient_503_routes,
                custom_routes: merged_routes,
                expected_bearer: cfg.expected_bearer,
                sse_delay_before_close_ms: cfg.sse_delay_before_close_ms,
                sse_body: cfg.sse_body,
                ..HttpsTestServerConfig::default()
            },
        )
        .await?;

        Ok(Self {
            https,
            pubkey_pem_path,
            version_tag: cfg.version_tag,
            sums_sha384,
            archive_sha384: host_archive_sha384,
            archive_bytes_len: host_archive_bytes_len,
        })
    }

    pub fn base_url(&self) -> String {
        format!("https://127.0.0.1:{}", self.https.addr().port())
    }

    pub fn addr(&self) -> SocketAddr {
        self.https.addr()
    }

    pub fn ca_pem_path(&self) -> &Path {
        self.https.ca_pem_path()
    }

    pub fn pubkey_pem_path(&self) -> &Path {
        &self.pubkey_pem_path
    }

    pub fn drain_requests(&mut self) -> Vec<RecordedHttpRequest> {
        self.https.drain_requests()
    }

    pub async fn shutdown(self) {
        self.https.shutdown().await;
    }
}

/// Copy `CARGO_BIN_EXE_hgy` into a private `0o700` directory under `root/bin/hgy` (`0o755`).
pub fn copy_hgy_into_private_dir(install_dir: &Path) -> std::io::Result<PathBuf> {
    fs::create_dir_all(install_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(install_dir, fs::Permissions::from_mode(0o700))?;
    }
    let dst = install_dir.join("hgy");
    fs::copy(env!("CARGO_BIN_EXE_hgy"), &dst)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))?;
    }
    Ok(dst)
}

/// Spawn any copied `hgy` executable path with a clean isolated environment.
pub async fn run_hgy_binary(
    bin_path: &Path,
    home: &Path,
    args: &[&str],
    extra_envs: &[(&str, &str)],
) -> std::io::Result<Output> {
    let mut cmd = Command::new(bin_path);
    cmd.env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .stdin(Stdio::null());
    for (k, v) in extra_envs {
        cmd.env(k, v);
    }
    cmd.args(args).output().await
}

/// Snapshot all relative file paths, kinds, and SHA-384 content digests in `dir` so tests can
/// assert zero filesystem delta across `install_dir`, `HGY_HOME`, and `HOME`.
pub fn snapshot_dir_tree(root: &Path) -> std::io::Result<BTreeMap<String, (String, String)>> {
    let mut out = BTreeMap::new();
    if !root.exists() {
        return Ok(out);
    }
    collect_snapshot_recursive(root, root, &mut out)?;
    Ok(out)
}

fn collect_snapshot_recursive(
    base: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, (String, String)>,
) -> std::io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let rel = path
            .strip_prefix(base)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        let lmeta = fs::symlink_metadata(&path)?;
        if lmeta.file_type().is_symlink() {
            let target = fs::read_link(&path)?;
            out.insert(
                rel,
                ("symlink".to_string(), target.to_string_lossy().into_owned()),
            );
        } else if lmeta.file_type().is_dir() {
            out.insert(rel, ("dir".to_string(), String::new()));
            collect_snapshot_recursive(base, &path, out)?;
        } else if lmeta.file_type().is_file() {
            let bytes = fs::read(&path)?;
            out.insert(rel, ("file".to_string(), hex_lower(&sha384(&bytes))));
        }
    }
    Ok(())
}
