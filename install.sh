#!/bin/sh
# Non-root POSIX sh installer for the Hyperground (`hgy`) CLI release archives.
#
# Defaults to `https://hyperground.net/hgy/${HGY_VERSION}` when `HGY_RELEASE_BASE_URL`
# is unset (any explicit override must still use `https://`). Downloads `SHA384SUMS`
# and the platform tarball strictly over HTTPS (TLS >= 1.2) with bounded connect,
# low-speed, and total transfer timeouts. When an `openssl` with ML-DSA-87 support is
# present, also downloads `SHA384SUMS.mldsa87.sig` and verifies its ML-DSA-87 signature
# (`bba-release-checksums-v1`) against the pinned Hyperground release public key before
# trusting `SHA384SUMS`; otherwise, if `HGY_REQUIRE_SIGNATURE=1` is set, refuses before
# downloading anything (leaving any existing install untouched), and otherwise never
# executes any pre-existing target binary, compares the archive's SHA-384 with the list
# in the GitHub release and refuses a different value, or, when that list can't be read,
# prints an explicit HTTPS-only warning plus the archive's SHA-384 before extracting.
# Requires exactly one `SHA384SUMS` line matching the exact archive filename, verifies
# the SHA-384 digest, extracts in a private temp directory, acquires non-blocking
# `<install_dir>/.hgy-upgrade.lock` via `flock` where available before modifying the
# install directory, stages and verifies `hgy version --json` matches the pinned
# `HGY_VERSION` before atomically replacing `${HGY_INSTALL_DIR:-$HOME/.local/bin}/hgy`
# without touching any existing install on failure, safely adds the default
# `~/.local/bin` install directory to `PATH` (or prints a shell-escaped instruction
# without modifying profiles for custom directories or unsafe targets), and finishes
# with `hgy version`.

set -eu
umask 022

HGY_VERSION="v0.1.22"

# The second place that lists each release's checksums, read only when the signature can't be checked.
GITHUB_RELEASES="https://github.com/avive/hgy/releases/download"
GITHUB_ASSET_HOST="https://release-assets.githubusercontent.com/"

fail() {
    printf 'error: %s\n' "$1" >&2
    exit "${2:-1}"
}

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        fail "required command '$1' not found in PATH" 1
    fi
}

# Validate pinned version string (stamped by scripts/release-build.sh).
case "$HGY_VERSION" in
    v[0-9]*.[0-9]*.[0-9]*)
        case "$HGY_VERSION" in
            */*|*..*|*[[:space:]]*)
                fail "invalid pinned HGY_VERSION '$HGY_VERSION'" 2
                ;;
        esac
        ;;
    *)
        fail "invalid pinned HGY_VERSION '$HGY_VERSION' (expected semantic tag like v0.1.0)" 2
        ;;
esac

# Default to https://hyperground.net/hgy/${HGY_VERSION} when HGY_RELEASE_BASE_URL is unset;
# explicit overrides (including empty values) must still use https://.
IS_DEFAULT_BASE_URL=0
if [ -z "${HGY_RELEASE_BASE_URL+x}" ]; then
    HGY_RELEASE_BASE_URL="https://hyperground.net/hgy/${HGY_VERSION}"
    IS_DEFAULT_BASE_URL=1
fi

case "$HGY_RELEASE_BASE_URL" in
    https://?*)
        ;;
    *)
        fail "HGY_RELEASE_BASE_URL must use https:// (refusing '$HGY_RELEASE_BASE_URL')" 2
        ;;
esac

NL='
'

string_has_colon() {
    case "$1" in
        *:*) return 0 ;;
        *) return 1 ;;
    esac
}

string_has_ctrl() {
    case "$1" in
        *"$NL"*) return 0 ;;
    esac
    orig_len="$(printf '%sx' "$1" | LC_ALL=C wc -c | awk '{print $1}')"
    clean_len="$(printf '%sx' "$1" | LC_ALL=C tr -d '[:cntrl:]' | LC_ALL=C wc -c | awk '{print $1}')"
    [ "$orig_len" != "$clean_len" ]
}

RESOLVED_DIR=""

resolve_physical_dir() {
    r_in="$1"
    [ -n "$r_in" ] || return 1
    string_has_ctrl "$r_in" && return 1
    # Append a non-newline sentinel `x` after `pwd -P` so POSIX command substitution cannot strip
    # trailing newlines from directory names ending in `\n`, clear `CDPATH` and pass `-P` so
    # logical `symlink/../bin` matches OS path resolution, and write into `RESOLVED_DIR` instead
    # of echoing through a caller's `$(...)`.
    r_out="$(CDPATH='' cd -P -- "$r_in" 2>/dev/null && { pwd -P; printf 'x'; })" || return 1
    case "$r_out" in
        *"${NL}x") r_out="${r_out%"${NL}x"}" ;;
        *) return 1 ;;
    esac
    [ -n "$r_out" ] || return 1
    string_has_ctrl "$r_out" && return 1
    RESOLVED_DIR="$r_out"
}

# Reject whitespace or control characters (including embedded newlines) in HGY_RELEASE_BASE_URL
# before invoking curl.
if string_has_ctrl "$HGY_RELEASE_BASE_URL" \
    || printf '%s' "$HGY_RELEASE_BASE_URL" | LC_ALL=C grep -q '[[:space:][:cntrl:]]'; then
    fail "HGY_RELEASE_BASE_URL must not contain whitespace or control characters" 2
fi

BASE_URL="${HGY_RELEASE_BASE_URL%/}"
if [ "$BASE_URL" = "https:/" ] || [ "$BASE_URL" = "https://" ]; then
    fail "HGY_RELEASE_BASE_URL must include a hostname" 2
fi

REQUIRE_SIGNATURE=0
case "${HGY_REQUIRE_SIGNATURE:-0}" in
    0)
        REQUIRE_SIGNATURE=0
        ;;
    1)
        REQUIRE_SIGNATURE=1
        ;;
    *)
        fail "HGY_REQUIRE_SIGNATURE must be 0 or 1" 2
        ;;
esac

require_cmd uname
require_cmd grep
require_cmd curl
require_cmd tar
require_cmd mktemp
require_cmd awk
require_cmd cat
require_cmd wc
require_cmd cp
require_cmd chmod
require_cmd mv
require_cmd ls
require_cmd id
require_cmd dirname
require_cmd tr
require_cmd tail
require_cmd od

# Map uname -s / uname -m to the 4 release triples in scripts/release-build.sh DEFAULT_TARGETS.
OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"

case "${OS_NAME}:${ARCH_NAME}" in
    Linux:x86_64|Linux:amd64)
        TARGET="x86_64-unknown-linux-musl"
        ;;
    Linux:aarch64|Linux:arm64)
        TARGET="aarch64-unknown-linux-musl"
        ;;
    Darwin:arm64|Darwin:aarch64)
        TARGET="aarch64-apple-darwin"
        ;;
    Darwin:x86_64|Darwin:amd64)
        TARGET="x86_64-apple-darwin"
        ;;
    *)
        fail "unsupported platform ${OS_NAME}/${ARCH_NAME} (supported targets: x86_64-unknown-linux-musl, aarch64-unknown-linux-musl, aarch64-apple-darwin, x86_64-apple-darwin)" 1
        ;;
esac

if [ -n "${HGY_INSTALL_DIR:-}" ]; then
    INSTALL_DIR="$HGY_INSTALL_DIR"
    IS_DEFAULT_INSTALL_DIR=0
else
    if [ -z "${HOME:-}" ]; then
        fail "HOME is unset and HGY_INSTALL_DIR is not set" 2
    fi
    INSTALL_DIR="${HOME}/.local/bin"
    IS_DEFAULT_INSTALL_DIR=1
fi

if string_has_ctrl "$INSTALL_DIR"; then
    fail "HGY_INSTALL_DIR must not contain control characters" 2
fi

compute_sha384() {
    file="$1"
    if command -v sha384sum >/dev/null 2>&1; then
        sha384sum "$file" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 384 "$file" | awk '{print tolower($1)}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha384 "$file" | awk '{print tolower($NF)}'
    else
        fail "need sha384sum, shasum, or openssl in PATH to verify SHA-384 checksums" 1
    fi
}

REAL_INSTALL_DIR=""

check_dir_not_world_writable_unsticky() {
    ww_dir="$1"
    ww_label="$2"
    ww_status="$(LC_ALL=C ls -ldn -- "$ww_dir" | awk '
        NR == 1 {
            mode = $1
            if (substr(mode, 1, 1) != "d") { print "notdir"; exit }
            other_w = substr(mode, 9, 1)
            sticky = substr(mode, 10, 1)
            if (other_w == "w" && sticky != "t" && sticky != "T") { print "unsticky:" mode; exit }
            print "ok"
            exit
        }
    ')"
    case "$ww_status" in
        ok)
            ;;
        unsticky:*)
            fail "${ww_label} '${ww_dir}' is world-writable without the sticky bit (${ww_status#unsticky:}); refusing unsafe directory" 1
            ;;
        *)
            fail "${ww_label} '${ww_dir}' is not a valid directory" 1
            ;;
    esac
}

check_ancestors_not_world_writable_unsticky() {
    wa_dir="$1"
    wa_label="$2"
    wa_parent_label="$3"
    check_dir_not_world_writable_unsticky "$wa_dir" "$wa_label"
    wa_cur="$wa_dir"
    while [ "$wa_cur" != "/" ]; do
        wa_parent="$(dirname -- "$wa_cur")"
        if [ "$wa_parent" = "$wa_cur" ]; then
            break
        fi
        check_dir_not_world_writable_unsticky "$wa_parent" "$wa_parent_label"
        wa_cur="$wa_parent"
    done
}

check_dir_private_owner() {
    dir="$1"
    label="$2"
    if ! resolve_physical_dir "$dir"; then
        fail "cannot access ${label} '${dir}' (or path contains control characters)" 1
    fi
    real_dir="$RESOLVED_DIR"
    my_uid="$(id -u)"
    dir_status="$(LC_ALL=C ls -ldn -- "$real_dir" | awk -v uid="$my_uid" '
        NR == 1 {
            mode = $1
            owner = $3
            if (substr(mode, 1, 1) != "d") { print "notdir"; exit }
            if (owner != uid) { print "owner:" owner; exit }
            if (substr(mode, 6, 1) == "w" || substr(mode, 9, 1) == "w") { print "writable:" mode; exit }
            print "ok"
            exit
        }
    ')"
    case "$dir_status" in
        ok)
            ;;
        owner:*)
            fail "${label} '${dir}' is owned by uid ${dir_status#owner:}, not current user (uid ${my_uid})" 1
            ;;
        writable:*)
            fail "${label} '${dir}' is group- or world-writable (${dir_status#writable:}); refusing to install into shared directory" 1
            ;;
        *)
            fail "${label} '${dir}' is not a valid directory" 1
            ;;
    esac
    # Hard-refuse world-writable non-sticky (0777) ancestors before staging or executing the
    # binary. Group-writable (0775) ancestors remain installable because single-user macOS
    # volumes (the `staff` group, including the nextest RAM disk `/Volumes/hg-test-ram`) and
    # Linux UPG trees are normally 0775 under our single-user honest-operator threat model;
    # `configure_shell_path` still refuses to add them to PATH and recommends reinstalling into
    # a private directory with safe ancestry.
    anc_cur="$(dirname -- "$real_dir")"
    while [ "$anc_cur" != "$real_dir" ]; do
        check_dir_not_world_writable_unsticky "$anc_cur" "${label} ancestor"
        if [ "$anc_cur" = "/" ]; then
            break
        fi
        anc_next="$(dirname -- "$anc_cur")"
        if [ "$anc_next" = "$anc_cur" ]; then
            break
        fi
        anc_cur="$anc_next"
    done
    REAL_INSTALL_DIR="$real_dir"
}

REAL_TMPDIR=""

check_tmpdir_safe() {
    tmp_base="${TMPDIR:-/tmp}"
    if string_has_ctrl "$tmp_base"; then
        fail "TMPDIR must not contain control characters" 1
    fi
    if ! resolve_physical_dir "$tmp_base"; then
        fail "TMPDIR '${tmp_base}' does not exist or is not accessible" 1
    fi
    real_tmp="$RESOLVED_DIR"
    check_ancestors_not_world_writable_unsticky "$real_tmp" "TMPDIR" "TMPDIR parent"
    REAL_TMPDIR="$real_tmp"
}

TMP_DIR=""
STAGE_BIN=""
LOCK_HELD=0

cleanup() {
    if [ -n "$STAGE_BIN" ] && [ -e "$STAGE_BIN" ]; then
        rm -f "$STAGE_BIN"
    fi
    STAGE_BIN=""
    if [ "$LOCK_HELD" -eq 1 ]; then
        exec 9>&-
        LOCK_HELD=0
    fi
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
    TMP_DIR=""
}
trap cleanup EXIT
trap 'cleanup; exit 129' HUP
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

probe_openssl_mldsa87() {
    command -v openssl >/dev/null 2>&1 || return 1
    probe_out=""
    probe_rc=0
    probe_out="$(openssl list -signature-algorithms 2>/dev/null)" || probe_rc=$?
    if [ "$probe_rc" -eq 0 ]; then
        if printf '%s\n' "$probe_out" | LC_ALL=C grep -qi 'ML-DSA-87'; then
            return 0
        fi
        return 1
    fi
    # `openssl list -signature-algorithms` failed. Allow fallback ONLY when `openssl version`
    # confirms a known legacy implementation that lacks `list -signature-algorithms` (such as
    # macOS LibreSSL, OpenSSL 0.x/1.x, or BoringSSL); fail closed on operational OpenSSL 3+/4+
    # probe errors (e.g. broken provider config) so signature verification is never silently
    # bypassed.
    ver_out=""
    ver_rc=0
    ver_out="$(openssl version 2>/dev/null)" || ver_rc=$?
    if [ "$ver_rc" -eq 0 ]; then
        case "$ver_out" in
            "LibreSSL "*|"OpenSSL 0."*|"OpenSSL 1."*|"BoringSSL"*)
                return 1
                ;;
        esac
    fi
    return 2
}

# Probe OpenSSL ML-DSA-87 capability before creating directories or downloading anything:
# fail closed on unexpected probe errors from modern OpenSSL, and when `HGY_REQUIRE_SIGNATURE=1`
# is set refuse immediately before downloading if `openssl` is absent or lacks ML-DSA-87.
MLDSA_SKIPPED=0
mldsa_probe_rc=0
probe_openssl_mldsa87 || mldsa_probe_rc=$?
if [ "$mldsa_probe_rc" -eq 2 ]; then
    fail "openssl capability probe ('openssl list -signature-algorithms') failed unexpectedly; refusing to skip ML-DSA-87 signature verification (existing installation left untouched)" 1
elif [ "$mldsa_probe_rc" -ne 0 ]; then
    if [ "$REQUIRE_SIGNATURE" -eq 1 ]; then
        fail "HGY_REQUIRE_SIGNATURE=1 requires an openssl with ML-DSA-87 support (OpenSSL 3.5 or later); openssl is not installed or lacks ML-DSA-87, so nothing was downloaded or installed (existing installation left untouched)" 1
    fi
    MLDSA_SKIPPED=1
fi

check_tmpdir_safe

# Validate install directory and target before creating temp files or downloading.
mkdir -p -- "$INSTALL_DIR"
check_dir_private_owner "$INSTALL_DIR" "HGY_INSTALL_DIR"
TARGET_BIN="${REAL_INSTALL_DIR%/}/hgy"
if [ -d "$TARGET_BIN" ]; then
    fail "install target '${TARGET_BIN}' is an existing directory (or symlink to a directory); refusing to install" 1
fi

# Create the staging directory explicitly under the validated TMPDIR (defaulting to `/tmp`),
# rather than bare `mktemp -d`, so BSD/macOS mktemp honors `TMPDIR` and never falls back to
# `/var/folders/.../T` when `TMPDIR` is unset in sandboxes or CI.
TMP_DIR="$(mktemp -d "${REAL_TMPDIR%/}/hgy-install.XXXXXX")"
chmod 0700 "$TMP_DIR"

PKG_DIR="hgy-${HGY_VERSION}-${TARGET}"
ARCHIVE_NAME="${PKG_DIR}.tar.gz"
SUMS_PATH="${TMP_DIR}/SHA384SUMS"
ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE_NAME}"

parse_retry_after_seconds() {
    ra_hdr_file="$1"
    [ -r "$ra_hdr_file" ] || {
        printf '5\n'
        return 0
    }
    LC_ALL=C awk '
        {
            sub(/\r$/, "")
            low = tolower($0)
            if (low ~ /^http\//) {
                ra = ""
                next
            }
            if (low ~ /^retry-after[[:space:]]*:/) {
                val = $0
                sub(/^[^:]*:[[:space:]]*/, "", val)
                sub(/[[:space:]]*$/, "", val)
                if (val ~ /^[0-9]+$/) {
                    if (length(val) > 2) {
                        ra = 30
                    } else {
                        n = val + 0
                        if (n < 1) ra = 1
                        else if (n > 30) ra = 30
                        else ra = n
                    }
                } else {
                    ra = ""
                }
            }
        }
        END {
            if (ra != "") print ra
            else print 5
        }
    ' "$ra_hdr_file"
}

download_https() {
    url="$1"
    dest="$2"
    max_time="$3"
    max_size="$4"
    hdr_file="${TMP_DIR}/download.headers"
    if [ "$IS_DEFAULT_BASE_URL" -eq 1 ]; then
        dl_max_redirs=0
    else
        dl_max_redirs=5
    fi
    dl_attempt=1
    while [ "$dl_attempt" -le 3 ]; do
        rm -f "$dest" "$hdr_file"
        rc=0
        # Omit `-f` so old curl builds still dump the response headers (including `Retry-After`)
        # via `-D` on HTTP 503; every non-200 HTTP status is explicitly handled below.
        http_code="$(curl -q --globoff --proto '=https' --proto-redir '=https' --tlsv1.2 \
            --max-redirs "$dl_max_redirs" \
            --connect-timeout 15 --speed-limit 1024 --speed-time 10 \
            --max-time "$max_time" --max-filesize "$max_size" \
            -sSL -D "$hdr_file" -w '%{http_code}' -o "$dest" "$url")" || rc=$?
        if [ "$rc" -ne 0 ]; then
            rm -f "$dest" "$hdr_file"
            if [ "$IS_DEFAULT_BASE_URL" -eq 1 ] && [ "$rc" -eq 47 ]; then
                fail "refusing redirect for default-origin download ${url} (redirects are disabled for the default origin)" 1
            fi
            if [ "$rc" -eq 28 ]; then
                fail "download timed out for ${url} (curl exit 28; connect, low-speed, or max-time limit exceeded)" 1
            fi
            fail "failed to download ${url} over HTTPS (curl exit ${rc})" 1
        fi
        if [ "$http_code" = "503" ]; then
            if [ "$dl_attempt" -lt 3 ]; then
                retry_secs="$(parse_retry_after_seconds "$hdr_file")"
                rm -f "$dest" "$hdr_file"
                printf 'server returned HTTP 503 for %s (busy); retrying in %ss (attempt %s of 3)...\n' "$url" "$retry_secs" "$((dl_attempt + 1))" >&2
                sleep "$retry_secs"
                dl_attempt=$((dl_attempt + 1))
                continue
            fi
            rm -f "$dest" "$hdr_file"
            fail "server returned HTTP 503 for ${url} after 3 attempts; server is busy or downloads are unavailable, please try again later" 1
        fi
        rm -f "$hdr_file"
        if [ "$http_code" != "200" ]; then
            rm -f "$dest"
            if [ "$IS_DEFAULT_BASE_URL" -eq 1 ]; then
                case "$http_code" in
                    4[0-9][0-9]|5[0-9][0-9])
                        fail "failed to download ${url} over HTTPS (HTTP ${http_code}, curl exit 22)" 1
                        ;;
                    *)
                        fail "refusing non-200 HTTP status ${http_code:-unknown} for default-origin download ${url}" 1
                        ;;
                esac
            else
                case "$http_code" in
                    4[0-9][0-9]|5[0-9][0-9])
                        fail "failed to download ${url} over HTTPS (HTTP ${http_code}, curl exit 22)" 1
                        ;;
                    *)
                        fail "refusing non-200 HTTP status ${http_code:-unknown} for download ${url}" 1
                        ;;
                esac
            fi
        fi
        break
    done
    # Defense-in-depth for curl < 8.4.0 hosts where --max-filesize does not abort chunked bodies.
    downloaded_bytes="$(wc -c < "$dest" | awk '{print $1}')"
    if [ -z "$downloaded_bytes" ] || [ "$downloaded_bytes" -gt "$max_size" ]; then
        rm -f "$dest"
        fail "downloaded file from ${url} exceeded size limit (${max_size} bytes)" 1
    fi
}

download_https "${BASE_URL}/SHA384SUMS" "$SUMS_PATH" 60 262144

# Pinned Hyperground Official Release Signing Public Key (NIST FIPS 204 ML-DSA-87,
# open/RELEASE_SIGNING_KEY.pub wrapped in RFC 9881 SubjectPublicKeyInfo DER/PEM).
# Never fetched from HGY_RELEASE_BASE_URL.
write_pinned_release_pubkey_pem() {
    cat <<'PUBKEY_EOF' > "$1"
-----BEGIN PUBLIC KEY-----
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
UjankqrkGC50UYkuo4O9l2lT1muU6A==
-----END PUBLIC KEY-----
PUBKEY_EOF
}

write_u32_be() {
    u32_n="$1"
    u32_o0="$(printf '%03o' $(( (u32_n / 16777216) % 256 )))"
    u32_o1="$(printf '%03o' $(( (u32_n / 65536) % 256 )))"
    u32_o2="$(printf '%03o' $(( (u32_n / 256) % 256 )))"
    u32_o3="$(printf '%03o' $(( u32_n % 256 )))"
    printf '%b' "\\0${u32_o0}\\0${u32_o1}\\0${u32_o2}\\0${u32_o3}"
}

# Verify the ML-DSA-87 signature on SHA384SUMS (`bba-release-checksums-v1`) whenever an
# `openssl` with ML-DSA-87 support is present. Detect algorithm support independently of
# loading the pinned key so key-load errors on an ML-DSA-87-capable OpenSSL are always fatal
# rather than silently downgrading to checksum-only, and fail closed on unexpected probe errors
# from modern OpenSSL. When OpenSSL is absent or confirmed to lack ML-DSA-87 (and
# `HGY_REQUIRE_SIGNATURE=1` is not set), never execute any existing target binary as a verifier;
# print the HTTPS-only warning and archive SHA-384 before extraction or running the staged binary.
if [ "$MLDSA_SKIPPED" -eq 0 ]; then
    PUBKEY_PEM="${TMP_DIR}/release-pubkey.pem"
    write_pinned_release_pubkey_pem "$PUBKEY_PEM"
    if ! openssl pkey -pubin -inform PEM -in "$PUBKEY_PEM" -noout >/dev/null 2>&1; then
        fail "openssl supports ML-DSA-87, but failed to load the pinned Hyperground release public key; refusing to install (existing installation left untouched)" 1
    fi
    SUMS_BYTES="$(wc -c < "$SUMS_PATH" | awk '{print $1}')"
    if [ -z "$SUMS_BYTES" ] || [ "$SUMS_BYTES" -lt 1 ] || [ "$SUMS_BYTES" -gt 262144 ]; then
        fail "SHA384SUMS size (${SUMS_BYTES:-0} bytes) outside 1..=262144 byte signed manifest limit" 1
    fi
    SIG_PATH="${TMP_DIR}/SHA384SUMS.mldsa87.sig"
    SIG_RAW="${TMP_DIR}/SHA384SUMS.mldsa87.sig.raw"
    MSG_PATH="${TMP_DIR}/release-checksums-msg.bin"
    download_https "${BASE_URL}/SHA384SUMS.mldsa87.sig" "$SIG_PATH" 60 16384
    SIG_FILE_BYTES="$(wc -c < "$SIG_PATH" | awk '{print $1}')"
    if [ "$SIG_FILE_BYTES" = "4627" ]; then
        cp "$SIG_PATH" "$SIG_RAW"
    else
        if ! awk '{ gsub(/[[:space:]]+/, ""); printf "%s", $0 }' "$SIG_PATH" \
            | openssl base64 -d -A > "$SIG_RAW" 2>/dev/null; then
            fail "failed to decode SHA384SUMS.mldsa87.sig as base64 ML-DSA-87 signature" 1
        fi
    fi
    SIG_RAW_BYTES="$(wc -c < "$SIG_RAW" | awk '{print $1}')"
    if [ "$SIG_RAW_BYTES" != "4627" ]; then
        fail "invalid ML-DSA-87 signature length in SHA384SUMS.mldsa87.sig (expected 4627 bytes, got ${SIG_RAW_BYTES:-0})" 1
    fi
    VER_BYTES="$(printf '%s' "$HGY_VERSION" | wc -c | awk '{print $1}')"
    {
        printf 'bba-release-checksums-v1'
        # NUL (0x00) || PROTOCOL_VERSION u16 BE (0x0001) || CipherSuiteId::MlDsa87 u16 BE (0x0101)
        printf '%b' '\0000\0000\0001\0001\0001'
        write_u32_be "$VER_BYTES"
        printf '%s' "$HGY_VERSION"
        write_u32_be "$SUMS_BYTES"
        cat "$SUMS_PATH"
    } > "$MSG_PATH"
    if ! openssl pkeyutl -verify -rawin -pubin -keyform PEM -inkey "$PUBKEY_PEM" \
        -in "$MSG_PATH" -sigfile "$SIG_RAW" >/dev/null 2>&1; then
        fail "ML-DSA-87 signature verification failed for SHA384SUMS (${HGY_VERSION}); refusing to install (existing installation left untouched)" 1
    fi
    printf 'Verified SHA384SUMS ML-DSA-87 signature with OpenSSL against the pinned Hyperground release key.\n' >&2
fi

# Print the SHA-384 that the checksum list "$1" gives for exactly ${ARCHIVE_NAME}, or ERROR:<reason>.
list_sha384() {
    awk -v target="$ARCHIVE_NAME" '
    {
        sub(/\r$/, "")
        if ($0 == "") next
        if ($2 == target || $2 == ("*" target) || $2 == ("./" target)) {
            matches++
            d = $1
            if (length(d) == 96 && d ~ /^[0-9A-Fa-f]+$/ && $0 == (d "  " target)) {
                digest = tolower(d)
            } else {
                bad = 1
            }
        }
    }
    END {
        if (matches == 0) {
            print "ERROR:missing"
        } else if (matches > 1) {
            print "ERROR:duplicate:" matches
        } else if (bad != 0 || digest == "") {
            print "ERROR:malformed"
        } else {
            print digest
        }
    }
' "$1"
}

EXPECTED_SHA384="$(list_sha384 "$SUMS_PATH")"

case "$EXPECTED_SHA384" in
    ERROR:missing)
        fail "SHA384SUMS does not contain an entry for exact archive '${ARCHIVE_NAME}'" 1
        ;;
    ERROR:duplicate:*)
        fail "SHA384SUMS contains multiple entries (${EXPECTED_SHA384#ERROR:duplicate:}) for '${ARCHIVE_NAME}'" 1
        ;;
    ERROR:malformed)
        fail "SHA384SUMS entry for '${ARCHIVE_NAME}' is malformed (expected '<96-hex-sha384>  ${ARCHIVE_NAME}')" 1
        ;;
esac

download_https "${BASE_URL}/${ARCHIVE_NAME}" "$ARCHIVE_PATH" 1800 67108864

ACTUAL_SHA384="$(compute_sha384 "$ARCHIVE_PATH")"
if ! printf '%s\n' "$ACTUAL_SHA384" | awk 'length($0) == 96 && $0 ~ /^[0-9a-f]+$/ { ok = 1 } END { exit(ok ? 0 : 1) }'; then
    fail "failed to compute valid 96-hex SHA-384 digest for '${ARCHIVE_NAME}'" 1
fi

if [ "$ACTUAL_SHA384" != "$EXPECTED_SHA384" ]; then
    fail "SHA-384 digest mismatch for '${ARCHIVE_NAME}' (expected ${EXPECTED_SHA384}, got ${ACTUAL_SHA384})" 1
fi

# Without a signature check, compare with a second list, the one in the GitHub release. It catches a
# download and list changed in one place only, and is weaker than the signature. Ask GitHub for the
# download address first, check that it is on release-assets.githubusercontent.com, and only then
# download with redirects disabled. A different value refuses the install. A list that can't be read
# or a redirect to another host leaves the warning below, so an install never depends on GitHub.
# Skipped with HGY_RELEASE_BASE_URL, whose list may come from GitHub too.
GITHUB_SHA384=""
if [ "$MLDSA_SKIPPED" -eq 1 ] && [ "$IS_DEFAULT_BASE_URL" -eq 1 ]; then
    GITHUB_SUMS_PATH="${TMP_DIR}/SHA384SUMS.github"
    GITHUB_URL="$(curl -q --globoff --proto '=https' --tlsv1.2 \
        --max-redirs 0 \
        --connect-timeout 15 --speed-limit 1024 --speed-time 10 \
        --max-time 60 --max-filesize 262144 \
        -fsS -o /dev/null -w '%{redirect_url}' \
        "${GITHUB_RELEASES}/${HGY_VERSION}/SHA384SUMS")" || GITHUB_URL=""
    GITHUB_URL_OK=0
    case "$GITHUB_URL" in
        *[[:space:]]*)
            ;;
        "${GITHUB_ASSET_HOST}"?*)
            if ! string_has_ctrl "$GITHUB_URL"; then
                GITHUB_URL_OK=1
            fi
            ;;
    esac
    if [ "$GITHUB_URL_OK" -eq 1 ]; then
        if curl -q --globoff --proto '=https' --proto-redir '=https' --tlsv1.2 \
                --max-redirs 0 \
                --connect-timeout 15 --speed-limit 1024 --speed-time 10 \
                --max-time 60 --max-filesize 262144 \
                -fsSL -o "$GITHUB_SUMS_PATH" -- "$GITHUB_URL" \
            && [ "$(wc -c < "$GITHUB_SUMS_PATH" | awk '{print $1}')" -le 262144 ]; then
            GITHUB_SHA384="$(list_sha384 "$GITHUB_SUMS_PATH")"
        fi
    elif [ -n "$GITHUB_URL" ]; then
        printf 'GitHub redirected to another host (expected release-assets.githubusercontent.com); skipping second comparison.\n' >&2
    fi
    case "$GITHUB_SHA384" in
        ""|ERROR:*)
            GITHUB_SHA384=""
            printf 'GitHub'\''s list of checksums could not be read, so there was no second comparison.\n' >&2
            ;;
        "$ACTUAL_SHA384")
            printf 'The release signature was NOT checked: openssl is not installed or lacks ML-DSA-87 (it needs OpenSSL 3.5).\n' >&2
            printf 'The SHA-384 of %s is the same in two places, hyperground.net and the GitHub release of avive/hgy. Continuing.\n' "$ARCHIVE_NAME" >&2
            printf 'SHA-384: %s\n' "$ACTUAL_SHA384" >&2
            ;;
        *)
            printf 'hyperground.net: %s\ngithub.com/avive/hgy: %s\n' "$ACTUAL_SHA384" "$GITHUB_SHA384" >&2
            fail "refusing to install: hyperground.net and GitHub list different SHA-384 values for '${ARCHIVE_NAME}'; nothing was unpacked or installed (existing installation left untouched)" 1
            ;;
    esac
fi

if [ "$MLDSA_SKIPPED" -eq 1 ] && [ -z "$GITHUB_SHA384" ]; then
    printf 'warning: openssl with ML-DSA-87 support was not found; skipped ML-DSA-87 signature verification of SHA384SUMS (relying on HTTPS and archive SHA-384 verification only; never executing any existing target binary).\n' >&2
    printf 'Archive SHA-384 (%s): %s\n' "$ARCHIVE_NAME" "$ACTUAL_SHA384" >&2
    printf 'To verify this archive SHA-384 before unpacking on hosts without ML-DSA-87 OpenSSL, use the manual install without a script steps at https://hyperground.net/docs/start/agent-apps/; use `hgy upgrade` for ML-DSA-87 signed upgrades.\n' >&2
fi

# Inspect archive entries before extraction: refuse absolute paths, `..` traversal,
# symlinks, or hardlinks, then extract strictly the single `${PKG_DIR}/hgy` member.
unset TAR_OPTIONS
ARCHIVE_MEMBER="${PKG_DIR}/hgy"
TAR_LIST="$(tar -tzf "$ARCHIVE_PATH")" \
    || fail "failed to inspect '${ARCHIVE_NAME}'" 1
LIST_CHECK="$(printf '%s\n' "$TAR_LIST" | awk -v member="$ARCHIVE_MEMBER" '
    {
        sub(/\r$/, "")
        if ($0 == "") next
        if ($0 ~ /^\//) { err = "abs:" $0; exit }
        if ($0 == ".." || $0 ~ /^\.\.\// || $0 ~ /\/\.\.\// || $0 ~ /\/\.\.$/) { err = "traversal:" $0; exit }
        if ($0 == member) { found = 1 }
    }
    END {
        if (err != "") { print err }
        else if (!found) { print "missing" }
        else { print "ok" }
    }
')"
case "$LIST_CHECK" in
    ok)
        ;;
    abs:*)
        fail "refusing archive '${ARCHIVE_NAME}' containing absolute path '${LIST_CHECK#abs:}'" 1
        ;;
    traversal:*)
        fail "refusing archive '${ARCHIVE_NAME}' containing path traversal '${LIST_CHECK#traversal:}'" 1
        ;;
    *)
        fail "archive '${ARCHIVE_NAME}' does not contain expected member '${ARCHIVE_MEMBER}'" 1
        ;;
esac

TAR_VERBOSE="$(tar -tvzf "$ARCHIVE_PATH")" \
    || fail "failed to inspect archive entry types in '${ARCHIVE_NAME}'" 1
LINK_CHECK="$(printf '%s\n' "$TAR_VERBOSE" | awk '
    /^[lh]/ { bad = 1; exit }
    END { if (bad) print "link"; else print "ok" }
')"
case "$LINK_CHECK" in
    ok)
        ;;
    *)
        fail "refusing archive '${ARCHIVE_NAME}' containing symlink or hardlink entry" 1
        ;;
esac

EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR" "$ARCHIVE_MEMBER" \
    || fail "failed to extract '${ARCHIVE_MEMBER}' from '${ARCHIVE_NAME}'" 1

EXTRACTED_DIR="${EXTRACT_DIR}/${PKG_DIR}"
EXTRACTED_BIN="${EXTRACTED_DIR}/hgy"
if [ -L "$EXTRACTED_DIR" ] || [ ! -d "$EXTRACTED_DIR" ]; then
    fail "archive '${ARCHIVE_NAME}' package directory '${PKG_DIR}' is missing or is a symlink" 1
fi
if [ ! -f "$EXTRACTED_BIN" ] || [ -L "$EXTRACTED_BIN" ]; then
    fail "archive '${ARCHIVE_NAME}' does not contain regular executable '${PKG_DIR}/hgy'" 1
fi

check_dir_private_owner "$INSTALL_DIR" "HGY_INSTALL_DIR"
TARGET_BIN="${REAL_INSTALL_DIR%/}/hgy"
if [ -d "$TARGET_BIN" ]; then
    fail "install target '${TARGET_BIN}' is an existing directory (or symlink to a directory); refusing to install" 1
fi

check_upgrade_lock_private_owner() {
    lock_p="$1"
    lock_close_fd="${2:-0}"
    if [ -L "$lock_p" ]; then
        if [ "$lock_close_fd" -eq 1 ]; then
            exec 9>&-
        fi
        fail "refusing symlink or non-regular upgrade lock '${lock_p}'" 1
    fi
    if [ ! -e "$lock_p" ]; then
        if [ "$lock_close_fd" -eq 1 ]; then
            exec 9>&-
            fail "refusing symlink or non-regular upgrade lock '${lock_p}'" 1
        fi
        return 0
    fi
    if [ ! -f "$lock_p" ]; then
        if [ "$lock_close_fd" -eq 1 ]; then
            exec 9>&-
        fi
        fail "refusing symlink or non-regular upgrade lock '${lock_p}'" 1
    fi
    lock_uid="$(id -u)"
    lock_status="$(LC_ALL=C ls -ldn -- "$lock_p" | awk -v uid="$lock_uid" '
        NR == 1 {
            mode = $1
            owner = $3
            if (substr(mode, 1, 1) != "-") { print "notfile:" mode; exit }
            if (owner != uid) { print "owner:" owner; exit }
            if (substr(mode, 5, 6) != "------") { print "perms:" mode; exit }
            print "ok"
            exit
        }
    ')"
    case "$lock_status" in
        ok)
            ;;
        owner:*)
            if [ "$lock_close_fd" -eq 1 ]; then
                exec 9>&-
            fi
            fail "refusing upgrade lock '${lock_p}' owned by uid ${lock_status#owner:}, not current user (uid ${lock_uid})" 1
            ;;
        perms:*)
            if [ "$lock_close_fd" -eq 1 ]; then
                exec 9>&-
            fi
            fail "refusing upgrade lock '${lock_p}' with group/other permissions (${lock_status#perms:}; expected mode 0600)" 1
            ;;
        *)
            if [ "$lock_close_fd" -eq 1 ]; then
                exec 9>&-
            fi
            fail "refusing symlink or non-regular upgrade lock '${lock_p}'" 1
            ;;
    esac
}

LOCK_PATH="${REAL_INSTALL_DIR%/}/.hgy-upgrade.lock"
check_upgrade_lock_private_owner "$LOCK_PATH" 0
if command -v flock >/dev/null 2>&1; then
    # Coordinate with `hgy upgrade` using the same non-blocking exclusive flock on
    # `<install_dir>/.hgy-upgrade.lock` (mode 0600, owned by current UID, kept in place rather
    # than unlinked so concurrent lockers always contend on the same inode).
    old_umask="$(umask)"
    umask 077
    exec 9>>"$LOCK_PATH"
    umask "$old_umask"
    check_upgrade_lock_private_owner "$LOCK_PATH" 1
    if ! flock -n 9; then
        exec 9>&-
        fail "another hgy install or upgrade is in progress (lock held: '${LOCK_PATH}')" 1
    fi
    LOCK_HELD=1
fi

STAGE_BIN="$(mktemp "${REAL_INSTALL_DIR%/}/.hgy.install.XXXXXX")"
cp "$EXTRACTED_BIN" "$STAGE_BIN"
chmod 0755 "$STAGE_BIN"

# Verify the staged binary runs cleanly and reports the exact pinned version
# before atomically replacing any existing install.
EXPECTED_CLI_VERSION="${HGY_VERSION#v}"
SELFCHECK_ERR="${TMP_DIR}/selfcheck.err"
if ! VERSION_JSON="$(HGY_HOME='' HGY_DOCS_URL='' "$STAGE_BIN" version --json 2>"$SELFCHECK_ERR")"; then
    if [ -s "$SELFCHECK_ERR" ]; then
        cat "$SELFCHECK_ERR" >&2
    fi
    fail "extracted hgy binary failed self-check ('hgy version --json'); existing installation left untouched" 1
fi
REPORTED_CLI_VERSION="$(printf '%s\n' "$VERSION_JSON" | awk '
    {
        rest = $0
        while (match(rest, /"cli_version"[[:space:]]*:[[:space:]]*"[^"]*"/)) {
            s = substr(rest, RSTART, RLENGTH)
            sub(/^"cli_version"[[:space:]]*:[[:space:]]*"/, "", s)
            sub(/"$/, "", s)
            count++
            ver = s
            rest = substr(rest, RSTART + RLENGTH)
        }
    }
    END {
        if (count == 1 && ver ~ /^[0-9]+\.[0-9]+\.[0-9]+([+-][A-Za-z0-9._-]+)?$/) {
            print ver
        }
    }
')"
if [ -z "$REPORTED_CLI_VERSION" ]; then
    fail "extracted hgy binary did not report a valid cli_version in 'hgy version --json'; existing installation left untouched" 1
fi
if [ "$REPORTED_CLI_VERSION" != "$EXPECTED_CLI_VERSION" ]; then
    fail "extracted hgy binary reported version '${REPORTED_CLI_VERSION}', expected '${EXPECTED_CLI_VERSION}' (pinned ${HGY_VERSION}); existing installation left untouched" 1
fi

mv -f -- "$STAGE_BIN" "$TARGET_BIN"
STAGE_BIN=""
if [ "$LOCK_HELD" -eq 1 ]; then
    exec 9>&-
    LOCK_HELD=0
fi

quote_posix_single() {
    printf "'%s'" "$(printf '%s' "$1" | LC_ALL=C awk '
        BEGIN { sq = sprintf("%c", 39); bs = sprintf("%c", 92) }
        {
            n = length($0)
            for (i = 1; i <= n; i++) {
                c = substr($0, i, 1)
                if (c == sq) printf "%s", sq bs sq sq
                else printf "%s", c
            }
        }
    ')"
}

quote_fish_single() {
    printf "'%s'" "$(printf '%s' "$1" | LC_ALL=C awk '
        BEGIN { sq = sprintf("%c", 39); bs = sprintf("%c", 92) }
        {
            n = length($0)
            for (i = 1; i <= n; i++) {
                c = substr($0, i, 1)
                if (c == bs) printf "%s", bs bs
                else if (c == sq) printf "%s", bs sq
                else printf "%s", c
            }
        }
    ')"
}

quote_csh_single() {
    printf "'%s'" "$(printf '%s' "$1" | LC_ALL=C awk '
        BEGIN { sq = sprintf("%c", 39); bs = sprintf("%c", 92) }
        {
            n = length($0)
            for (i = 1; i <= n; i++) {
                c = substr($0, i, 1)
                if (c == sq) printf "%s", sq bs sq sq
                else if (c == "!") printf "%s", sq bs "!" sq
                else printf "%s", c
            }
        }
    ')"
}

is_path_entry_safe_dir() {
    # Validate a single physical directory against local replacement:
    # - role="leaf": must be a directory owned by current uid, neither group- nor world-writable.
    # - role="ancestor": must be a directory owned by uid 0 or current uid, and either neither
    #   group- nor world-writable, OR owned by uid 0 with the sticky bit set (e.g. /tmp 1777).
    chk_d="$1"
    chk_role="$2"
    chk_uid="$(id -u)"
    chk_status="$(LC_ALL=C ls -ldn -- "$chk_d" 2>/dev/null | awk -v uid="$chk_uid" -v role="$chk_role" '
        NR == 1 {
            mode = $1
            owner = $3
            if (substr(mode, 1, 1) != "d") { print "bad"; exit }
            gw = substr(mode, 6, 1)
            ow = substr(mode, 9, 1)
            st = substr(mode, 10, 1)
            if (role == "leaf") {
                if (owner != uid || gw == "w" || ow == "w") { print "bad"; exit }
                print "ok"; exit
            }
            if (owner != uid && owner != "0") { print "bad"; exit }
            if (gw == "w" || ow == "w") {
                if (owner == "0" && (st == "t" || st == "T")) {
                    print "ok"; exit
                }
                print "bad"; exit
            }
            print "ok"; exit
        }
    ')"
    [ "$chk_status" = "ok" ]
}

is_dir_and_ancestors_safe() {
    walk_dir="$1"
    [ -n "$walk_dir" ] || return 1
    resolve_physical_dir "$walk_dir" || return 1
    walk_real="$RESOLVED_DIR"
    is_path_entry_safe_dir "$walk_real" "leaf" || return 1
    walk_cur="$walk_real"
    while [ "$walk_cur" != "/" ]; do
        walk_parent="$(dirname -- "$walk_cur")"
        if [ "$walk_parent" = "$walk_cur" ]; then
            break
        fi
        is_path_entry_safe_dir "$walk_parent" "ancestor" || return 1
        walk_cur="$walk_parent"
    done
    return 0
}

is_symlink_owner_safe() {
    sym_path="$1"
    sym_uid="$(id -u)"
    sym_ok="$(LC_ALL=C ls -ldn -- "$sym_path" 2>/dev/null | awk -v uid="$sym_uid" '
        NR == 1 {
            owner = $3
            if (owner == uid || owner == "0") { print "ok"; exit }
            print "bad"; exit
        }
    ')"
    [ "$sym_ok" = "ok" ]
}

is_logical_chain_ancestors_safe() {
    # Validate EVERY logical ancestor and every symlink hop of an absolute path against local
    # replacement:
    # - Rejects relative paths, control chars, `.` and `..` components.
    # - Requires `is_path_entry_safe_dir <comp> "ancestor"` on EVERY non-symlink directory along
    #   the logical path (including `/` and every ancestor above any symlink, such as a 0777
    #   `/srv/team` above `/srv/team/private/link/alice`).
    # - For every symlink encountered, requires owner uid or 0, then expands the shallowest
    #   (leftmost, matching OS kernel lookup order) symlink one hop via `readlink` (bounded to
    #   20 hops; fails closed if `readlink` is unavailable or hops exceed 20) and re-validates
    #   the expanded path so intermediate symlinks in writable directories are caught too.
    lc_path="$1"
    lc_hops=0
    while :; do
        [ -n "$lc_path" ] || return 1
        string_has_ctrl "$lc_path" && return 1
        case "$lc_path" in
            /*) ;;
            *) return 1 ;;
        esac
        while [ "$lc_path" != "/" ]; do
            case "$lc_path" in
                */) lc_path="${lc_path%/}" ;;
                *) break ;;
            esac
        done
        case "/${lc_path}/" in
            */./*|*/../*) return 1 ;;
        esac

        lc_cur="$lc_path"
        lc_next_hop=""
        while :; do
            if [ -L "$lc_cur" ]; then
                is_symlink_owner_safe "$lc_cur" || return 1
                # Walking from leaf up to `/` overwrites `lc_next_hop`, leaving the shallowest
                # (leftmost) symlink to expand first while still validating every ancestor above
                # it on this pass.
                lc_next_hop="$lc_cur"
            else
                is_path_entry_safe_dir "$lc_cur" "ancestor" || return 1
            fi
            if [ "$lc_cur" = "/" ]; then
                break
            fi
            lc_parent="$(dirname -- "$lc_cur")"
            if [ "$lc_parent" = "$lc_cur" ]; then
                break
            fi
            lc_cur="$lc_parent"
        done

        if [ -z "$lc_next_hop" ]; then
            return 0
        fi
        lc_hops=$((lc_hops + 1))
        if [ "$lc_hops" -gt 20 ]; then
            return 1
        fi
        command -v readlink >/dev/null 2>&1 || return 1
        lc_target="$(readlink -- "$lc_next_hop" 2>/dev/null && printf 'x')" || return 1
        case "$lc_target" in
            *"${NL}x") lc_target="${lc_target%"${NL}x"}" ;;
            *) return 1 ;;
        esac
        [ -n "$lc_target" ] || return 1
        string_has_ctrl "$lc_target" && return 1
        lc_hop_parent="$(dirname -- "$lc_next_hop")"
        case "$lc_target" in
            /*) lc_resolved_hop="$lc_target" ;;
            *)
                if [ "$lc_hop_parent" = "/" ]; then
                    lc_resolved_hop="/${lc_target}"
                else
                    lc_resolved_hop="${lc_hop_parent}/${lc_target}"
                fi
                ;;
        esac
        lc_suffix="${lc_path#"$lc_next_hop"}"
        lc_path="${lc_resolved_hop}${lc_suffix}"
    done
}

is_profile_file_safe_to_edit() {
    prof_path="$1"
    string_has_ctrl "$prof_path" && return 1
    if [ -L "$prof_path" ]; then
        return 1
    fi
    prof_parent="$(dirname -- "$prof_path")"
    [ -d "$prof_parent" ] && [ ! -L "$prof_parent" ] || return 1
    is_dir_and_ancestors_safe "$prof_parent" || return 1
    if [ -e "$prof_path" ]; then
        [ -f "$prof_path" ] && [ -r "$prof_path" ] && [ -w "$prof_path" ] || return 1
        prof_uid="$(id -u)"
        prof_status="$(LC_ALL=C ls -ldn -- "$prof_path" 2>/dev/null | awk -v uid="$prof_uid" '
            NR == 1 {
                mode = $1
                owner = $3
                if (substr(mode, 1, 1) != "-") { print "bad"; exit }
                if (owner != uid) { print "bad"; exit }
                if (substr(mode, 6, 1) == "w" || substr(mode, 9, 1) == "w") { print "bad"; exit }
                print "ok"
                exit
            }
        ')"
        [ "$prof_status" = "ok" ]
    else
        [ -w "$prof_parent" ]
    fi
}

append_path_line_if_safe() {
    prof_path="$1"
    export_line="$2"
    is_profile_file_safe_to_edit "$prof_path" || return 1
    if [ -e "$prof_path" ]; then
        grep_rc=0
        LC_ALL=C grep -Fqx -- "$export_line" "$prof_path" >/dev/null 2>&1 || grep_rc=$?
        if [ "$grep_rc" -eq 0 ]; then
            return 0
        elif [ "$grep_rc" -ne 1 ]; then
            return 1
        fi
        if [ -s "$prof_path" ]; then
            last_byte_hex="$(tail -c 1 "$prof_path" 2>/dev/null | od -An -tx1 | tr -d '[:space:]')" || return 1
            if [ -z "$last_byte_hex" ]; then
                return 1
            fi
            if [ "$last_byte_hex" != "0a" ]; then
                printf '\n' >> "$prof_path" || return 1
            fi
        fi
    fi
    printf '# Added by Hyperground hgy installer\n%s\n' "$export_line" >> "$prof_path" || return 1
    return 0
}

ensure_private_subdir() {
    sub_dir="$1"
    string_has_ctrl "$sub_dir" && return 1
    if [ -L "$sub_dir" ]; then
        return 1
    fi
    if [ -d "$sub_dir" ]; then
        [ -w "$sub_dir" ] && is_dir_and_ancestors_safe "$sub_dir"
        return $?
    fi
    if [ -e "$sub_dir" ]; then
        return 1
    fi
    sub_parent="$(dirname -- "$sub_dir")"
    [ -d "$sub_parent" ] && [ ! -L "$sub_parent" ] && [ -w "$sub_parent" ] \
        && is_dir_and_ancestors_safe "$sub_parent" || return 1
    mkdir -- "$sub_dir" 2>/dev/null || return 1
    is_dir_and_ancestors_safe "$sub_dir"
}

zshenv_mentions_zdotdir() {
    zenv_file="$1"
    [ -r "$zenv_file" ] || return 0
    # Ignore only full-line comments (`^[[:space:]]*#`), NOT inline `#...`, because `#` inside
    # quotes (e.g. `foo="#" ZDOTDIR=/elsewhere`) is not a comment. Conservative matches simply
    # fall back to printing manual PATH instructions rather than editing the wrong zsh profile.
    LC_ALL=C awk '
        /^[[:space:]]*#/ { next }
        /(^|[^A-Za-z0-9_])ZDOTDIR([^A-Za-z0-9_]|$)/ {
            found = 1
            exit
        }
        END { exit(found ? 0 : 1) }
    ' "$zenv_file" 2>/dev/null
}

configure_shell_path() {
    inst_dir="$1"
    is_default_dir="$2"
    if [ "$inst_dir" != "/" ]; then
        inst_dir="${inst_dir%/}"
    fi
    resolve_physical_dir "$inst_dir" || return 0
    real_inst="$RESOLVED_DIR"

    # Check if already on PATH (skip check if path contains ':' or control chars to avoid
    # false matches against empty or split PATH components).
    if ! string_has_ctrl "$real_inst" && ! string_has_colon "$real_inst"; then
        case ":${PATH:-}:" in
            *":${real_inst}:"*|*":${real_inst}/:"*)
                return 0
                ;;
        esac
    fi
    if ! string_has_ctrl "$inst_dir" && ! string_has_colon "$inst_dir"; then
        case ":${PATH:-}:" in
            *":${inst_dir}:"*|*":${inst_dir}/:"*)
                return 0
                ;;
        esac
    fi

    shell_name="${SHELL:-}"
    shell_name="${shell_name##*/}"
    home_clean="${HOME:-}"
    if [ -n "$home_clean" ] && [ "$home_clean" != "/" ]; then
        home_clean="${home_clean%/}"
    fi

    # Classify whether the resolved install directory is safe to place on PATH at all.
    unsafe_path_kind=""
    unsafe_path_reason=""
    if string_has_ctrl "$real_inst"; then
        unsafe_path_kind="ctrl"
        unsafe_path_reason="ctrl"
    elif string_has_colon "$real_inst"; then
        unsafe_path_kind="colon"
        unsafe_path_reason="directory path contains ':' (which introduces an empty PATH component)"
    elif ! is_dir_and_ancestors_safe "$real_inst"; then
        unsafe_path_kind="ancestry"
        unsafe_path_reason="directory or an ancestor directory is group/world-writable or owned by another user"
    fi

    if [ -n "$unsafe_path_kind" ]; then
        if [ "$unsafe_path_kind" = "ctrl" ]; then
            printf 'Installed hgy to your configured install directory, which contains control characters and cannot safely be added to PATH (shell profile was not modified).\n' >&2
            printf 'Reinstall hgy into a private directory without control characters (such as ~/.local/bin) before adding it to PATH.\n' >&2
        elif [ "$unsafe_path_kind" = "ancestry" ]; then
            printf 'Installed hgy to %s/hgy, which cannot safely be added to PATH (%s; shell profile was not modified).\n' "$real_inst" "$unsafe_path_reason" >&2
            printf 'Reinstall hgy into a private directory with safe ancestry (such as ~/.local/bin) rather than relying on a shared parent directory.\n' >&2
        else
            abs_bin="${real_inst}/hgy"
            case "$shell_name" in
                fish) abs_bin_q="$(quote_fish_single "$abs_bin")" ;;
                csh|tcsh) abs_bin_q="$(quote_csh_single "$abs_bin")" ;;
                *) abs_bin_q="$(quote_posix_single "$abs_bin")" ;;
            esac
            printf 'Installed hgy to %s/hgy, which cannot safely be added to PATH (%s; shell profile was not modified).\n' "$real_inst" "$unsafe_path_reason" >&2
            printf 'Invoke hgy by its absolute path instead:\n  %s --version\n' "$abs_bin_q" >&2
        fi
        return 0
    fi

    # Validate whether the logical default `$HOME/.local/bin` path itself is safe to reference in
    # both auto-edited shell profiles and manual fallback instructions (rejecting relative `$HOME`,
    # unsafe symlinks, or replaceable logical ancestors; when unsafe, fall back to the validated
    # quoted physical `$real_inst` directory).
    logical_default_safe=0
    if [ "$is_default_dir" -eq 1 ] \
        && [ -n "$home_clean" ] \
        && ! string_has_ctrl "$home_clean" \
        && ! string_has_colon "$home_clean" \
        && [ ! -L "${home_clean}/.local" ] \
        && [ ! -L "${home_clean}/.local/bin" ] \
        && is_logical_chain_ancestors_safe "$home_clean"; then
        if resolve_physical_dir "$home_clean"; then
            real_home="$RESOLVED_DIR"
            if [ "$real_inst" = "${real_home}/.local/bin" ] \
                && is_path_entry_safe_dir "$real_home" "leaf" \
                && is_path_entry_safe_dir "${real_home}/.local" "leaf"; then
                logical_default_safe=1
            fi
        fi
    fi

    allow_auto_edit=0
    if [ "${HGY_NO_MODIFY_PATH:-0}" != "1" ] && [ "$logical_default_safe" -eq 1 ]; then
        allow_auto_edit=1
    fi

    if [ "$logical_default_safe" -eq 1 ]; then
        posix_line='case ":${PATH:-}:" in *":$HOME/.local/bin:"*) ;; *) export PATH="$HOME/.local/bin${PATH:+:$PATH}" ;; esac'
        fish_line='contains -- "$HOME/.local/bin" $PATH; or set -gx PATH "$HOME/.local/bin" $PATH'
        csh_line='if ( ! $?PATH ) setenv PATH ""; if ( ":${PATH}:" !~ *":${HOME}/.local/bin:"* ) set path = ( "${HOME}/.local/bin" $path:q )'
    else
        posix_q="$(quote_posix_single "$real_inst")"
        fish_q="$(quote_fish_single "$real_inst")"
        csh_q="$(quote_csh_single "$real_inst")"
        posix_line="case \":\${PATH:-}:\" in *\":\"${posix_q}\":\"*) ;; *) export PATH=${posix_q}\"\${PATH:+:\$PATH}\" ;; esac"
        fish_line="contains -- ${fish_q} \$PATH; or set -gx PATH ${fish_q} \$PATH"
        csh_line="if ( ! \$?PATH ) setenv PATH \"\"; if ( \":\${PATH}:\" !~ *\":\"${csh_q}\":\"* ) set path = ( ${csh_q} \$path:q )"
    fi

    # Resolve real shell startup files first so both auto-edit and manual fallback match the
    # files the user's shell actually reads.
    skip_reason=""
    z_base=""
    z_can_edit=0
    bash_login_prof=""
    fish_cfg_root=""
    fish_xdg_set=0

    case "$shell_name" in
        fish)
            display_line="$fish_line"
            case "${XDG_CONFIG_HOME:-}" in
                /*)
                    fish_xdg_set=1
                    fish_cfg_root="${XDG_CONFIG_HOME%/}"
                    if [ -z "$fish_cfg_root" ]; then
                        fish_cfg_root="/"
                    fi
                    suggested_profile='$XDG_CONFIG_HOME/fish/conf.d/hgy.fish'
                    ;;
                *)
                    fish_cfg_root="${home_clean}/.config"
                    suggested_profile='$HOME/.config/fish/conf.d/hgy.fish'
                    ;;
            esac
            ;;
        csh|tcsh)
            display_line="$csh_line"
            suggested_profile="\$HOME/.${shell_name}rc"
            ;;
        zsh)
            display_line="$posix_line"
            if [ -n "${ZDOTDIR:-}" ]; then
                z_base="${ZDOTDIR%/}"
                if [ -z "$z_base" ]; then
                    z_base="/"
                fi
                suggested_profile='$ZDOTDIR/.zshrc and $ZDOTDIR/.zprofile'
                case "$z_base" in
                    /*)
                        if ! string_has_ctrl "$z_base" \
                            && [ -d "$z_base" ] \
                            && [ ! -L "$z_base" ] \
                            && is_logical_chain_ancestors_safe "$z_base" \
                            && is_dir_and_ancestors_safe "$z_base"; then
                            if { [ -e "${z_base}/.zshenv" ] || [ -L "${z_base}/.zshenv" ]; } \
                                && zshenv_mentions_zdotdir "${z_base}/.zshenv"; then
                                suggested_profile='${ZDOTDIR:-$HOME}/.zshrc and ${ZDOTDIR:-$HOME}/.zprofile'
                                skip_reason='$ZDOTDIR/.zshenv references ZDOTDIR (or is unreadable), so zsh may redirect startup files to another directory'
                            else
                                z_can_edit=1
                            fi
                        fi
                        ;;
                esac
            elif [ -n "$home_clean" ] && { [ -e "${home_clean}/.zshenv" ] || [ -L "${home_clean}/.zshenv" ]; } \
                && zshenv_mentions_zdotdir "${home_clean}/.zshenv"; then
                suggested_profile='${ZDOTDIR:-$HOME}/.zshrc and ${ZDOTDIR:-$HOME}/.zprofile'
                skip_reason='$HOME/.zshenv references ZDOTDIR (or is unreadable), so zsh may read startup files outside $HOME'
            else
                z_base="$home_clean"
                suggested_profile='$HOME/.zshrc and $HOME/.zprofile'
                z_can_edit=1
            fi
            ;;
        bash)
            display_line="$posix_line"
            if [ -n "$home_clean" ] && { [ -e "${home_clean}/.bash_profile" ] || [ -L "${home_clean}/.bash_profile" ]; }; then
                bash_login_prof="${home_clean}/.bash_profile"
                suggested_profile='$HOME/.bashrc and $HOME/.bash_profile'
            elif [ -n "$home_clean" ] && { [ -e "${home_clean}/.bash_login" ] || [ -L "${home_clean}/.bash_login" ]; }; then
                bash_login_prof="${home_clean}/.bash_login"
                suggested_profile='$HOME/.bashrc and $HOME/.bash_login'
            else
                bash_login_prof="${home_clean}/.profile"
                suggested_profile='$HOME/.bashrc and $HOME/.profile'
            fi
            ;;
        *)
            display_line="$posix_line"
            suggested_profile='$HOME/.profile'
            ;;
    esac

    updated_list=""
    all_targets_ok=0
    if [ "$allow_auto_edit" -eq 1 ]; then
        case "$shell_name" in
            zsh)
                if [ "$z_can_edit" -eq 1 ] && [ -n "$z_base" ]; then
                    z_ok=1
                    for z_prof in "${z_base}/.zshrc" "${z_base}/.zprofile"; do
                        if append_path_line_if_safe "$z_prof" "$posix_line"; then
                            if [ -n "$updated_list" ]; then
                                updated_list="${updated_list}, ${z_prof}"
                            else
                                updated_list="$z_prof"
                            fi
                        else
                            z_ok=0
                        fi
                    done
                    if [ "$z_ok" -eq 1 ] && [ -n "$updated_list" ]; then
                        all_targets_ok=1
                    fi
                fi
                ;;
            bash)
                b_ok=1
                for b_prof in "${home_clean}/.bashrc" "$bash_login_prof"; do
                    if append_path_line_if_safe "$b_prof" "$posix_line"; then
                        if [ -n "$updated_list" ]; then
                            updated_list="${updated_list}, ${b_prof}"
                        else
                            updated_list="$b_prof"
                        fi
                    else
                        b_ok=0
                    fi
                done
                if [ "$b_ok" -eq 1 ] && [ -n "$updated_list" ]; then
                    all_targets_ok=1
                fi
                ;;
            fish)
                if [ -n "$fish_cfg_root" ] \
                    && ! string_has_ctrl "$fish_cfg_root" \
                    && { [ "$fish_xdg_set" -eq 0 ] || {
                        [ ! -L "$fish_cfg_root" ] \
                            && case "/${fish_cfg_root}/" in */./*|*/../*) false ;; *) true ;; esac \
                            && { { [ -e "$fish_cfg_root" ] && is_logical_chain_ancestors_safe "$fish_cfg_root"; } \
                                || { [ ! -e "$fish_cfg_root" ] && is_logical_chain_ancestors_safe "$(dirname -- "$fish_cfg_root")"; }; }
                    }; } \
                    && ensure_private_subdir "$fish_cfg_root" \
                    && ensure_private_subdir "${fish_cfg_root}/fish" \
                    && ensure_private_subdir "${fish_cfg_root}/fish/conf.d"; then
                    f_prof="${fish_cfg_root}/fish/conf.d/hgy.fish"
                    if append_path_line_if_safe "$f_prof" "$fish_line"; then
                        updated_list="$f_prof"
                        all_targets_ok=1
                    fi
                fi
                ;;
            sh|dash|ash|ksh|mksh|"")
                s_prof="${home_clean}/.profile"
                if append_path_line_if_safe "$s_prof" "$posix_line"; then
                    updated_list="$s_prof"
                    all_targets_ok=1
                fi
                ;;
            *)
                all_targets_ok=0
                ;;
        esac
    fi

    if [ "$logical_default_safe" -eq 1 ]; then
        bin_display='~/.local/bin/hgy'
    else
        raw_bin="${real_inst%/}/hgy"
        case "$shell_name" in
            fish) bin_display="$(quote_fish_single "$raw_bin")" ;;
            csh|tcsh) bin_display="$(quote_csh_single "$raw_bin")" ;;
            *) bin_display="$(quote_posix_single "$raw_bin")" ;;
        esac
    fi

    if [ "$all_targets_ok" -eq 1 ]; then
        printf 'Added %s to PATH in %s.\n' "$real_inst" "$updated_list" >&2
        printf 'Start a new shell (or run `%s`), or call it as %s.\n' "$display_line" "$bin_display" >&2
    elif [ -n "$updated_list" ]; then
        printf 'Added %s to PATH in %s (other shell profile files were left untouched).\n' "$real_inst" "$updated_list" >&2
        printf 'Start a new shell, call it as %s, or add this line to your shell profile (%s):\n  %s\n' "$bin_display" "$suggested_profile" "$display_line" >&2
    elif [ -n "$skip_reason" ]; then
        printf 'Installed hgy to %s/hgy, which is not on your PATH (shell profile was not modified: %s).\n' "$real_inst" "$skip_reason" >&2
        printf 'Call it as %s, or add this line to your shell profile (%s) and run it in your current shell:\n  %s\n' "$bin_display" "$suggested_profile" "$display_line" >&2
    else
        printf 'Installed hgy to %s/hgy, which is not on your PATH (shell profile was not modified).\n' "$real_inst" >&2
        printf 'Call it as %s, or add this line to your shell profile (%s) and run it in your current shell:\n  %s\n' "$bin_display" "$suggested_profile" "$display_line" >&2
    fi
}

configure_shell_path "$INSTALL_DIR" "$IS_DEFAULT_INSTALL_DIR"

if ! HGY_HOME='' HGY_CONNECT_RETRIES=0 "${REAL_INSTALL_DIR%/}/hgy" version --check 2>/dev/null; then
    if ! HGY_HOME='' "${REAL_INSTALL_DIR%/}/hgy" version 2>/dev/null; then
        HGY_HOME='' HGY_DOCS_URL='' "${REAL_INSTALL_DIR%/}/hgy" version || true
    fi
fi
