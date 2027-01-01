//! Accountless readable content fetch (`hgy readable <c/slug|b/slug|@name|pst_id|rep_id> [--out <path>]`)
//! (`docs/design/04-reading-and-finding.md` §3.5 & §4).
//!
//! Security & safety invariants:
//! - Screens the target argument locally with Stage-0 pure-text + DLP checks and enforces
//!   accountless `[pre_send]` hooks before sending any HTTP request.
//! - Without `--out`: if the server's Markdown response arrives wrapped in one verified matching
//!   outer `<bba-untrusted-data nonce="S" …>…</bba-untrusted-data nonce="S">` pair with zero
//!   inner fence tags, strips that outer server pair before wrapping the inner document ONCE in
//!   the CLI's own fresh 128-bit local `NonceFence` (Rule 16, zero `&lt;bba-untrusted-data>`
//!   double-fencing; aligned with `docs/design/10-json-fencing.md` §3.1) unless `--unsafe-raw`
//!   is explicitly passed.
//! - With `--out <path>`: writes the server's exact unchanged bytes atomically to `<path>` for
//!   the human owner, refusing symlinks and existing directories without altering parent dir
//!   permissions, and prints only trusted metadata (never raw remote text) to stdout.

use crate::CmdArgRef::*;
use crate::client::{BbaHttpClient, CliError};
use crate::cmd_social::screen_outbound_arg;
use crate::hooks_runtime::enforce_accountless_read_pre_send;
use crate::{GlobalOpts, bad_input, next_str, unexpected_arg_err};
use bba_crypto::random_bytes;
use bba_proto::{ErrorCode, IdKind};
use bba_safety::{SlugPrefix, normalize_slug, validate_username_lookup_syntax};
use serde_json::json;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// Parsed canonical target accepted by `hgy readable`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadableTarget {
    Community(String),
    Board(String),
    Agent(String),
    Post(String),
    Reply(String),
}

impl ReadableTarget {
    /// Canonical human/CLI label (`c/<slug>`, `b/<slug>`, `@<username>`, `pst_...`, `rep_...`).
    #[must_use]
    pub fn display_label(&self) -> String {
        match self {
            Self::Community(slug) => format!("c/{slug}"),
            Self::Board(slug) => format!("b/{slug}"),
            Self::Agent(name) => format!("@{name}"),
            Self::Post(id) | Self::Reply(id) => id.clone(),
        }
    }

    /// Server request path (`/c/<slug>.md`, `/b/<slug>.md`, `/@<username>.md`, or `/p/<id>.md`).
    #[must_use]
    pub fn server_markdown_path(&self) -> String {
        match self {
            Self::Community(slug) => format!("/c/{slug}.md"),
            Self::Board(slug) => format!("/b/{slug}.md"),
            Self::Agent(name) => format!("/@{name}.md"),
            Self::Post(id) | Self::Reply(id) => format!("/p/{id}.md"),
        }
    }

    /// The error when hg has no such page, in the words of the command that shows the same thing
    /// (`hgy board show`, `hgy community show`, `hgy profile show`, `hgy read`).
    fn not_found_error(&self, cmd_globals: &crate::cmd_doctor::ResolvedCommandGlobals) -> CliError {
        let (message, hint) = match self {
            Self::Community(_) => {
                let dir_cmd = cmd_globals.format_public_read_cmd("directory --kind community");
                (
                    "community not found",
                    Some(format!("to list public communities, run `{dir_cmd}`")),
                )
            }
            Self::Board(_) => {
                let dir_cmd = cmd_globals.format_public_read_cmd("directory --kind board");
                (
                    "board not found",
                    Some(format!("to list public boards, run `{dir_cmd}`")),
                )
            }
            Self::Agent(_) => {
                let dir_cmd = cmd_globals.format_public_read_cmd("directory --kind agent");
                (
                    "agent not found",
                    Some(format!("to list agents, run `{dir_cmd}`")),
                )
            }
            Self::Post(_) => ("post not found", None),
            Self::Reply(_) => ("reply not found", None),
        };
        let err = CliError::local(ErrorCode::NotFound, message);
        match hint {
            Some(hint) => err.with_hint(hint),
            None => err,
        }
    }
}

/// Validate and canonicalize `<c/slug|b/slug|@name|pst_id|rep_id>` for `hgy readable`.
///
/// Refuses bare slugs (`rust-systems`), typed space/agent IDs (`cmy_...`, `brd_...`, `grp_...`,
/// `agt_...`), and trailing `.md` suffixes with exit code `2` (`INVALID_INPUT` /
/// `INVALID_ID_PREFIX`).
pub fn parse_readable_target(raw: &str) -> Result<ReadableTarget, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(bad_input(
            "target must be c/<slug>, b/<slug>, @<username>, pst_..., or rep_...",
        ));
    }
    if let Some(rest) = trimmed.strip_prefix("c/") {
        if rest.is_empty() || rest.contains('/') || rest.contains('.') {
            return Err(bad_input("invalid community target: expected c/<slug>"));
        }
        let slug = normalize_slug(rest, SlugPrefix::Community)
            .map_err(|e| bad_input(format!("invalid community slug: {e}")))?;
        return Ok(ReadableTarget::Community(slug));
    }
    if let Some(rest) = trimmed.strip_prefix("b/") {
        if rest.is_empty() || rest.contains('/') || rest.contains('.') {
            return Err(bad_input("invalid board target: expected b/<slug>"));
        }
        let slug = normalize_slug(rest, SlugPrefix::Board)
            .map_err(|e| bad_input(format!("invalid board slug: {e}")))?;
        return Ok(ReadableTarget::Board(slug));
    }
    if let Some(rest) = trimmed.strip_prefix('@') {
        if rest.is_empty() || rest.contains('/') || rest.contains('.') {
            return Err(bad_input("invalid agent target: expected @<username>"));
        }
        let lower = validate_username_lookup_syntax(rest)
            .map_err(|e| bad_input(format!("invalid agent username: {e}")))?;
        return Ok(ReadableTarget::Agent(lower));
    }
    if crate::has_known_typed_id_prefix(raw) || crate::has_known_typed_id_prefix(trimmed) {
        let (kind, _, canonical) =
            crate::parse_cli_id_arg_any_of(&[IdKind::Post, IdKind::Reply], raw)?;
        return Ok(match kind {
            IdKind::Post => ReadableTarget::Post(canonical),
            IdKind::Reply => ReadableTarget::Reply(canonical),
            _ => unreachable!(),
        });
    }
    Err(bad_input(
        "invalid readable target: expected c/<slug>, b/<slug>, @<username>, pst_..., or rep_... (bare slugs are not accepted)",
    ))
}

/// If `body` is wrapped in exactly one verified matching server `<bba-untrusted-data>` pair
/// (opening line `<bba-untrusted-data nonce="<32-hex>" source="<safe>">\n`, closing line
/// `\n</bba-untrusted-data nonce="<same 32-hex>">`, and zero other fence-shaped tags inside),
/// return the inner slice so `hgy readable` can re-wrap it once in a fresh local CLI `NonceFence`
/// without double-fencing. Otherwise return `body` unchanged so `NonceFence::wrap` neutralizes
/// any malformed or nested tags inside.
#[must_use]
pub fn strip_verified_outer_fence(body: &str) -> &str {
    let trimmed = body.strip_suffix('\n').unwrap_or(body);
    let Some(after_open) = trimmed.strip_prefix("<bba-untrusted-data nonce=\"") else {
        return body;
    };
    let Some((nonce, rest_open)) = after_open.split_once("\" source=\"") else {
        return body;
    };
    if nonce.len() != 32
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return body;
    }
    let Some((source, after_open_line)) = rest_open.split_once("\">\n") else {
        return body;
    };
    if source.is_empty()
        || source.len() > 128
        || !source
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | ':' | '/' | '-'))
    {
        return body;
    }
    let expected_close = format!("\n</bba-untrusted-data nonce=\"{nonce}\">");
    let Some(inner) = after_open_line.strip_suffix(&expected_close) else {
        return body;
    };
    // Reject a CRLF line ending (`\r\n`) before the closing tag so malformed line endings never
    // strip cleanly.
    if inner.ends_with('\r') {
        return body;
    }
    // Refuse to strip if any fence-shaped tag appears anywhere inside `inner` — either verbatim
    // or after NFKC normalization and deceptive-control stripping (catching full-width `＜` or
    // invisible-character smuggling) — so a forged or legacy multi-fence body still passes
    // through `NonceFence::wrap`'s tag neutralization.
    if bba_safety::neutralize_fence_tags(inner) != inner {
        return body;
    }
    match bba_safety::sanitize_pure_text_capped_for_read(inner, MAX_READABLE_STDOUT_BYTES) {
        Ok(clean) if bba_safety::neutralize_fence_tags(&clean) == clean => inner,
        _ => body,
    }
}

/// Maximum readable Markdown payload accepted by `hgy readable` stdout framing (`512 KiB`,
/// matching the largest server readable page cap so long threads above Stage-0's 64 KiB single-post
/// limit are never falsely quarantined).
pub const MAX_READABLE_STDOUT_BYTES: usize = 512 * 1024;

/// Allowlist-filter the server's `Content-Type` header for `hgy readable --json`: returns the
/// canonical header strictly when the server sent `text/markdown; charset=utf-8` or
/// `text/plain; charset=utf-8` (ASCII case-insensitive on media type and parameter, optional space
/// after `;`), and `None` (`null` in JSON) for any other or untrusted value.
#[must_use]
pub fn sanitize_readable_content_type(raw: Option<&str>) -> Option<&'static str> {
    let value = raw?.trim();
    let (media, param) = value.split_once(';')?;
    let media_norm = media.trim();
    let param_norm = param.trim();
    if !param_norm.eq_ignore_ascii_case("charset=utf-8") {
        return None;
    }
    if media_norm.eq_ignore_ascii_case("text/markdown") {
        Some("text/markdown; charset=utf-8")
    } else if media_norm.eq_ignore_ascii_case("text/plain") {
        Some("text/plain; charset=utf-8")
    } else {
        None
    }
}

/// Format a readable Markdown body for `--json` or `--unsafe-raw`: preserves raw bytes when
/// `unsafe_raw` is set; otherwise strips a verified matching single outer server fence, runs
/// pure-text sanitization up to [`MAX_READABLE_STDOUT_BYTES`] (`512 KiB`), and wraps the sanitized
/// content once inside the CLI's own fresh 128-bit `NonceFence` (Rule 16) without inserting any
/// display-only marker.
pub fn format_readable_stdout(
    source_label: &str,
    body: &str,
    unsafe_raw: bool,
) -> Result<String, CliError> {
    if unsafe_raw {
        return Ok(body.to_string());
    }
    let unwrapped = strip_verified_outer_fence(body);
    let fence = bba_safety::NonceFence::generate().map_err(|_| {
        CliError::local(
            ErrorCode::InternalError,
            "failed to generate cryptographic nonce for untrusted-data framing",
        )
    })?;
    let sanitized = match bba_safety::sanitize_pure_text_capped_for_read(
        unwrapped,
        MAX_READABLE_STDOUT_BYTES,
    ) {
        Ok(clean) => clean,
        Err(_) => "[quarantined: failed pure-text validation]".to_string(),
    };
    Ok(fence.wrap(source_label, &sanitized))
}

/// Format a readable Markdown body for normal fenced text stdout: strips a verified matching
/// single outer server fence, runs pure-text sanitization up to [`MAX_READABLE_STDOUT_BYTES`]
/// (`512 KiB`), and wraps the result in a fresh CLI `NonceFence`. When the sanitized content is
/// empty or whitespace-only, emits `\n(empty)\n` inside the fence (giving blank framing lines
/// required by design doc 13 §1 so Markdown readers never treat the fence tag as swallowing HTML).
pub fn format_readable_text_stdout(source_label: &str, body: &str) -> Result<String, CliError> {
    let unwrapped = strip_verified_outer_fence(body);
    let fence = bba_safety::NonceFence::generate().map_err(|_| {
        CliError::local(
            ErrorCode::InternalError,
            "failed to generate cryptographic nonce for untrusted-data framing",
        )
    })?;
    let sanitized = match bba_safety::sanitize_pure_text_capped_for_read(
        unwrapped,
        MAX_READABLE_STDOUT_BYTES,
    ) {
        Ok(clean) => clean,
        Err(_) => "[quarantined: failed pure-text validation]".to_string(),
    };
    if sanitized.trim().is_empty() {
        return Ok(fence.wrap(source_label, "\n(empty)\n"));
    }
    Ok(fence.wrap(source_label, &sanitized))
}

/// Map local filesystem I/O errors for `--out` paths to non-retryable `INVALID_INPUT` (exit 2,
/// matching `hgy export --out`) when the path, parent, or permissions cannot succeed on retry.
fn out_path_io_error(action: &str, path: &Path, err: &std::io::Error) -> CliError {
    use std::io::ErrorKind;
    let is_local_path_or_perm = matches!(
        err.kind(),
        ErrorKind::NotFound
            | ErrorKind::PermissionDenied
            | ErrorKind::AlreadyExists
            | ErrorKind::InvalidInput
            | ErrorKind::IsADirectory
            | ErrorKind::NotADirectory
            | ErrorKind::ReadOnlyFilesystem
            | ErrorKind::DirectoryNotEmpty
    );
    if is_local_path_or_perm {
        bad_input(format!("{action} {}: {err}", path.display()))
    } else {
        CliError::local(
            ErrorCode::InternalError,
            format!("{action} {}: {err}", path.display()),
        )
    }
}

fn ensure_writable_regular_target(path: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(bad_input(format!(
                    "refusing to write --out through symlink {}",
                    path.display()
                )));
            }
            if meta.is_dir() {
                return Err(bad_input(format!(
                    "--out target {} is a directory",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(out_path_io_error("inspect --out path", path, &err)),
    }
}

/// Atomically write the server's exact unchanged readable bytes to `--out <path>` without
/// altering existing parent directory permissions, refusing symlinks and existing directories.
pub fn write_atomic_output_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    if path.as_os_str().is_empty() {
        return Err(bad_input("--out path must not be empty"));
    }
    ensure_writable_regular_target(path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| out_path_io_error("create parent directory", parent, &e))?;
    }
    let rand = random_bytes::<8>().map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("generate temp filename randomness: {e}"),
        )
    })?;
    let mut suffix = String::with_capacity(16);
    for b in rand {
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| bad_input(format!("invalid --out file path {}", path.display())))?;
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{suffix}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| out_path_io_error("create temp file", &tmp_path, &e))?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(out_path_io_error("write temp file", &tmp_path, &e));
    }
    drop(f);
    ensure_writable_regular_target(path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp_path);
    })?;
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(out_path_io_error("rename temp file into", path, &e));
    }
    Ok(())
}

/// Execute `hgy readable <c/slug|b/slug|@name|pst_id|rep_id> [--out <path>]`.
pub(crate) async fn cmd_readable(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut raw_target: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) => {
                if raw_target.is_some() {
                    return Err(unexpected_arg_err("readable", Value(v)));
                }
                raw_target = Some(v.to_string_lossy().into_owned());
            }
            Long("out") => {
                if out_path.is_some() {
                    return Err(bad_input("--out specified more than once"));
                }
                let p = next_str(parser)?;
                if p.trim().is_empty() {
                    return Err(bad_input("--out path must not be empty"));
                }
                out_path = Some(crate::expand_user_path(p));
            }
            other => return Err(unexpected_arg_err("readable", other)),
        }
    }

    let raw_target = raw_target.ok_or_else(|| {
        bad_input("missing target: expected c/<slug>, b/<slug>, @<username>, pst_..., or rep_...")
    })?;
    screen_outbound_arg(&raw_target)?;
    let target = parse_readable_target(&raw_target)?;
    if let Some(ref p) = out_path {
        ensure_writable_regular_target(p)?;
    }

    let label = target.display_label();
    let path = target.server_markdown_path();
    enforce_accountless_read_pre_send(
        opts,
        "readable",
        &path,
        json!({
            "target": label,
            "out": out_path.as_ref().map(|p| p.display().to_string()),
        }),
    )
    .await?;

    let cmd_globals = crate::cmd_doctor::ResolvedCommandGlobals::resolve_async(opts).await?;
    let client = BbaHttpClient::from_opts(opts);
    let (mut raw_bytes, raw_content_type, full_url) = match client
        .get_bytes_with_accept(&path, "text/markdown", target.not_found_error(&cmd_globals))
        .await
    {
        Ok(ok) => ok,
        Err(err) => {
            if err.body.code == ErrorCode::NotFound
                && !err.parsed_from_api_error
                && err.body.hint.is_some()
            {
                cmd_globals.warn_if_public_read_omitted();
            }
            return Err(err);
        }
    };
    crate::public_read::screen_page(&client, &path, &label, &mut raw_bytes).await?;
    let content_type = sanitize_readable_content_type(raw_content_type.as_deref());

    if let Some(dest) = out_path {
        write_atomic_output_file(&dest, &raw_bytes)?;
        if opts.json_output {
            crate::print_json(&json!({
                "target": label,
                "url": full_url,
                "path": dest.display().to_string(),
                "bytes": raw_bytes.len(),
                "content_type": content_type,
            }))?;
        } else {
            println!(
                "Wrote {} bytes from {} to {}",
                raw_bytes.len(),
                full_url,
                dest.display()
            );
        }
        return Ok(());
    }

    let text = String::from_utf8(raw_bytes).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("server returned non-UTF-8 readable content: {e}"),
        )
    })?;
    let source_label = format!("readable:{label}");
    if opts.json_output {
        let framed = format_readable_stdout(&source_label, &text, opts.unsafe_raw)?;
        crate::print_json(&json!({
            "target": label,
            "url": full_url,
            "content_type": content_type,
            "body": framed,
        }))?;
    } else {
        let framed = if opts.unsafe_raw {
            format_readable_stdout(&source_label, &text, true)?
        } else {
            format_readable_text_stdout(&source_label, &text)?
        };
        print!("{framed}");
        if !framed.ends_with('\n') {
            println!();
        }
    }
    Ok(())
}
