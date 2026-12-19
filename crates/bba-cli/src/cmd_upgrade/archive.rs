//! Pure-Rust bounded archive verification and extraction for `hgy upgrade`.
//!
//! Decompresses release `.tar.gz` archives strictly in memory using `flate2` (`miniz_oxide` pure
//! Rust backend) + `tar` (`default-features = false`), enforcing a hard 130 MiB cumulative
//! decompressed stream cap across all entries and trailing gzip stream data, safe archive member
//! validation scoped under `hgy-<version>-<target>/` (extracting strictly `hgy` while tolerating
//! extra safe regular files for forward compatibility), and bounded content validation before
//! anything is written beside the executable.

use crate::client::CliError;
use bba_crypto::{MAX_RELEASE_PUBKEY_FILE_BYTES, parse_release_signing_pubkey};
use bba_proto::ErrorCode;
use flate2::read::MultiGzDecoder;
use std::collections::BTreeSet;
use std::io::{Cursor, Read};

/// Hard download cap for a release `.tar.gz` archive (`64 MiB`).
pub(crate) const MAX_ARCHIVE_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;
/// Hard ceiling on cumulative decompressed bytes across the entire `.tar.gz` stream (`130 MiB`).
pub(crate) const MAX_ARCHIVE_DECOMPRESSED_STREAM_BYTES: u64 = 130 * 1024 * 1024;
/// Hard ceiling on the extracted `hgy` binary inside the tarball (`128 MiB`).
pub(crate) const MAX_EXTRACTED_BINARY_BYTES: u64 = 128 * 1024 * 1024;
/// Hard ceiling on an optional `SKILL.md` member inside the tarball (`1 MiB`).
pub(crate) const MAX_ARCHIVE_SKILL_BYTES: u64 = 1024 * 1024;
/// Hard ceiling on any single tolerated future-layout regular file member (`16 MiB`).
pub(crate) const MAX_ARCHIVE_EXTRA_MEMBER_BYTES: u64 = 16 * 1024 * 1024;
/// Hard ceiling on the number of tolerated future-layout extra regular file members (`64`).
pub(crate) const MAX_ARCHIVE_EXTRA_MEMBERS: usize = 64;

fn invalid_sig(msg: impl Into<String>) -> CliError {
    CliError::local(ErrorCode::InvalidSignature, msg)
}

/// Counting `Read` wrapper enforcing a strict cumulative ceiling on decompressed archive bytes.
struct DecompressBombGuard<R> {
    inner: R,
    total_read: u64,
    max_bytes: u64,
}

impl<R> DecompressBombGuard<R> {
    fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            total_read: 0,
            max_bytes,
        }
    }
}

impl<R: Read> Read for DecompressBombGuard<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.total_read = self.total_read.checked_add(n as u64).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "decompressed archive byte counter overflowed",
                )
            })?;
            if self.total_read > self.max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "decompressed archive stream exceeds {} byte safety cap",
                        self.max_bytes
                    ),
                ));
            }
        }
        Ok(n)
    }
}

/// Verified extracted payload from a signed `hgy-<version>-<target>.tar.gz` release archive.
pub(crate) struct VerifiedReleaseArchive {
    pub(crate) binary_bytes: Vec<u8>,
}

/// Verify raw entry path syntax cleanly before comparing against exact allowed member paths.
fn decode_safe_raw_tar_path(raw: &[u8]) -> Result<&str, CliError> {
    if raw.is_empty() {
        return Err(invalid_sig("archive contains an entry with an empty path"));
    }
    if raw.contains(&0) {
        return Err(invalid_sig("archive entry path contains NUL byte"));
    }
    let path_str = std::str::from_utf8(raw)
        .map_err(|_| invalid_sig("archive entry path is not valid UTF-8"))?;
    if path_str.starts_with('/') || path_str.contains('\\') {
        return Err(invalid_sig(format!(
            "refusing unsafe archive member path `{path_str}`"
        )));
    }
    for comp in path_str.trim_end_matches('/').split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(invalid_sig(format!(
                "refusing traversal or malformed archive member path `{path_str}`"
            )));
        }
    }
    Ok(path_str)
}

fn read_entry_exact_bounded<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    expected_size: u64,
    cap: u64,
    member_label: &str,
) -> Result<Vec<u8>, CliError> {
    if expected_size > cap {
        return Err(invalid_sig(format!(
            "archive member `{member_label}` ({expected_size} bytes) exceeds {cap} byte limit"
        )));
    }
    let cap_usize = usize::try_from(expected_size)
        .map_err(|_| invalid_sig(format!("archive member `{member_label}` size overflow")))?;
    let mut buf = Vec::with_capacity(cap_usize);
    entry
        .take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| {
            invalid_sig(format!(
                "failed reading archive member `{member_label}`: {e}"
            ))
        })?;
    if buf.len() as u64 > cap {
        return Err(invalid_sig(format!(
            "archive member `{member_label}` exceeds {cap} byte limit"
        )));
    }
    if buf.len() as u64 != expected_size {
        return Err(invalid_sig(format!(
            "archive member `{member_label}` length mismatch (expected {expected_size}, read {})",
            buf.len()
        )));
    }
    Ok(buf)
}

fn skip_entry_exact_bounded<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    expected_size: u64,
    cap: u64,
    member_label: &str,
) -> Result<(), CliError> {
    if expected_size > cap {
        return Err(invalid_sig(format!(
            "archive member `{member_label}` ({expected_size} bytes) exceeds {cap} byte limit"
        )));
    }
    let mut limited = entry.take(cap.saturating_add(1));
    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;
    loop {
        let n = limited.read(&mut buf).map_err(|e| {
            invalid_sig(format!(
                "failed reading archive member `{member_label}`: {e}"
            ))
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > cap {
            return Err(invalid_sig(format!(
                "archive member `{member_label}` exceeds {cap} byte limit"
            )));
        }
    }
    if total != expected_size {
        return Err(invalid_sig(format!(
            "archive member `{member_label}` length mismatch (expected {expected_size}, read {total})"
        )));
    }
    Ok(())
}

/// Decompress and strictly validate a release tarball in memory:
/// - permits only the optional directory `hgy-<version>-<target>/`, one regular `hgy` binary
///   (`<= 128 MiB`, non-empty), one optional `RELEASE_SIGNING_KEY.pub` (`<= 16 KiB`, valid
///   ML-DSA-87 public key), one optional `SKILL.md` (`<= 1 MiB`, valid UTF-8), and up to 64
///   optional extra safe regular files under `hgy-<version>-<target>/` (each `<= 16 MiB`,
///   verified and discarded without writing to disk) for forward compatibility;
/// - refuses paths outside `hgy-<version>-<target>/`, duplicates, symlinks, hardlinks,
///   FIFOs/devices/special entries, PAX/GNU extensions, traversal or unsafe paths, oversize
///   members, and cumulative decompressed streams exceeding `130 MiB`.
pub(crate) fn verify_and_extract_release_archive(
    archive_bytes: &[u8],
    version_tag: &str,
    target_triple: &str,
) -> Result<VerifiedReleaseArchive, CliError> {
    let expected_prefix = format!("hgy-{version_tag}-{target_triple}");
    let expected_dir_noslash = expected_prefix.as_str();
    let expected_dir_slash = format!("{expected_prefix}/");
    let expected_hgy = format!("{expected_prefix}/hgy");
    let expected_pubkey = format!("{expected_prefix}/RELEASE_SIGNING_KEY.pub");
    let expected_skill = format!("{expected_prefix}/SKILL.md");

    let decoder = MultiGzDecoder::new(Cursor::new(archive_bytes));
    let mut bomb_guard = DecompressBombGuard::new(decoder, MAX_ARCHIVE_DECOMPRESSED_STREAM_BYTES);

    let mut seen_dir = false;
    let mut extracted_bin: Option<Vec<u8>> = None;
    let mut seen_pubkey = false;
    let mut seen_skill = false;
    let mut seen_extra_paths: BTreeSet<String> = BTreeSet::new();

    {
        let mut archive = tar::Archive::new(&mut bomb_guard);
        archive.set_preserve_permissions(false);
        archive.set_unpack_xattrs(false);
        let entries = archive
            .entries()
            .map_err(|e| invalid_sig(format!("invalid release archive header stream: {e}")))?
            .raw(true);
        for entry_res in entries {
            let mut entry =
                entry_res.map_err(|e| invalid_sig(format!("malformed release tar entry: {e}")))?;
            let (entry_type, is_gnu_or_ustar, declared_size, has_link_target, raw_path) = {
                let header = entry.header();
                let entry_type = header.entry_type();
                if entry_type.is_gnu_longname()
                    || entry_type.is_gnu_longlink()
                    || entry_type.is_gnu_sparse()
                    || entry_type.is_pax_local_extensions()
                    || entry_type.is_pax_global_extensions()
                {
                    return Err(invalid_sig(format!(
                        "refusing GNU/PAX tar extension record (type `{}`) inside release archive",
                        char::from(entry_type.as_byte())
                    )));
                }
                let is_gnu_or_ustar = header.as_ustar().is_some() || header.as_gnu().is_some();
                let size = header
                    .size()
                    .map_err(|e| invalid_sig(format!("invalid archive member size field: {e}")))?;
                let has_link = header
                    .link_name_bytes()
                    .is_some_and(|bytes| !bytes.is_empty());
                let raw_path = header.path_bytes().into_owned();
                (entry_type, is_gnu_or_ustar, size, has_link, raw_path)
            };

            if !is_gnu_or_ustar {
                return Err(invalid_sig(
                    "refusing non-ustar/non-GNU tar header format inside release archive",
                ));
            }
            if has_link_target {
                return Err(invalid_sig(
                    "refusing archive member containing a symlink or hardlink target",
                ));
            }
            let path_str = decode_safe_raw_tar_path(&raw_path)?.to_string();

            if path_str == expected_dir_noslash || path_str == expected_dir_slash {
                if entry_type != tar::EntryType::Directory {
                    return Err(invalid_sig(format!(
                        "archive root entry `{path_str}` must be a directory"
                    )));
                }
                if declared_size != 0 {
                    return Err(invalid_sig(format!(
                        "archive directory `{path_str}` must have size 0"
                    )));
                }
                if seen_dir {
                    return Err(invalid_sig(format!(
                        "duplicate archive directory entry `{expected_dir_slash}`"
                    )));
                }
                seen_dir = true;
                continue;
            }

            if !entry_type.is_file() {
                return Err(invalid_sig(format!(
                    "refusing non-regular archive member `{path_str}` (type {:?})",
                    entry_type
                )));
            }

            if path_str == expected_hgy {
                if extracted_bin.is_some() {
                    return Err(invalid_sig(format!(
                        "duplicate archive member `{expected_hgy}`"
                    )));
                }
                let bin = read_entry_exact_bounded(
                    &mut entry,
                    declared_size,
                    MAX_EXTRACTED_BINARY_BYTES,
                    "hgy",
                )?;
                if bin.is_empty() {
                    return Err(invalid_sig(
                        "archive `hgy` executable member must not be empty",
                    ));
                }
                extracted_bin = Some(bin);
            } else if path_str == expected_pubkey {
                if seen_pubkey {
                    return Err(invalid_sig(format!(
                        "duplicate archive member `{expected_pubkey}`"
                    )));
                }
                seen_pubkey = true;
                let pk_bytes = read_entry_exact_bounded(
                    &mut entry,
                    declared_size,
                    MAX_RELEASE_PUBKEY_FILE_BYTES as u64,
                    "RELEASE_SIGNING_KEY.pub",
                )?;
                parse_release_signing_pubkey(&pk_bytes).map_err(|e| {
                    invalid_sig(format!(
                        "invalid `RELEASE_SIGNING_KEY.pub` inside release archive: {e}"
                    ))
                })?;
            } else if path_str == expected_skill {
                if seen_skill {
                    return Err(invalid_sig(format!(
                        "duplicate archive member `{expected_skill}`"
                    )));
                }
                seen_skill = true;
                let skill_bytes = read_entry_exact_bounded(
                    &mut entry,
                    declared_size,
                    MAX_ARCHIVE_SKILL_BYTES,
                    "SKILL.md",
                )?;
                if std::str::from_utf8(&skill_bytes).is_err() {
                    return Err(invalid_sig(
                        "`SKILL.md` inside release archive is not valid UTF-8",
                    ));
                }
            } else {
                if !path_str.starts_with(&expected_dir_slash) {
                    return Err(invalid_sig(format!(
                        "refusing archive member `{path_str}` outside `{expected_dir_slash}`"
                    )));
                }
                if seen_extra_paths.len() >= MAX_ARCHIVE_EXTRA_MEMBERS {
                    return Err(invalid_sig(format!(
                        "archive exceeds {MAX_ARCHIVE_EXTRA_MEMBERS} extra regular member limit"
                    )));
                }
                if !seen_extra_paths.insert(path_str.clone()) {
                    return Err(invalid_sig(format!(
                        "duplicate archive member `{path_str}`"
                    )));
                }
                skip_entry_exact_bounded(
                    &mut entry,
                    declared_size,
                    MAX_ARCHIVE_EXTRA_MEMBER_BYTES,
                    &path_str,
                )?;
            }
        }
    }

    // Drain trailing decompressed bytes after tar termination (bounded by the cumulative 130 MiB
    // decompression stream cap) and fail closed on any non-zero trailing byte.
    let mut tail_buf = [0u8; 8192];
    loop {
        let n = bomb_guard.read(&mut tail_buf).map_err(|e| {
            invalid_sig(format!(
                "release archive failed gzip integrity / 130 MiB decompressed stream check: {e}"
            ))
        })?;
        if n == 0 {
            break;
        }
        if tail_buf[..n].iter().any(|&b| b != 0) {
            return Err(invalid_sig(
                "refusing non-zero trailing data after release tar archive end",
            ));
        }
    }

    let binary_bytes = extracted_bin.ok_or_else(|| {
        invalid_sig(format!(
            "release archive does not contain required executable `{expected_hgy}`"
        ))
    })?;

    Ok(VerifiedReleaseArchive { binary_bytes })
}
